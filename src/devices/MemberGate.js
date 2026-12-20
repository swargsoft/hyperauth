// MemberGate — Protomux channel that enforces vault membership on every
// incoming Hyperswarm connection.
//
// On each new connection the gate opens a Protomux channel and exchanges
// cryptographic proofs. Each side signs a hash that binds the Noise session
// handshake hash, the vault discovery key, and which side is the initiator —
// so a proof cannot be replayed on a different connection or reflected back.
//
// Once a remote peer proves it owns a writer key, the gate calls verdict() to
// check whether that key is still a member. If it is, admit() is called and
// replication starts. If it has been removed, the gate sends a removal notice
// and closes the connection after a short grace period.

import b4a from 'b4a'
import c from 'compact-encoding'
import Hypercore from 'hypercore'
import hypercoreCrypto from 'hypercore-crypto'
import Protomux from 'protomux'

const PROTOCOL = 'hyperauth/member/v1'
const EVICT_GRACE_MS = 3000
const DEPARTED_GRACE_MS = 60_000
const NOTICE_FLUSH_MS = 1000
const NOTICE_REMOVED = 1

export const VERDICT = Object.freeze({
  MEMBER: 'member',
  REMOVED: 'removed',
  DEPARTED: 'departed',
  UNKNOWN: 'unknown',
  OPEN: 'open'
})

const NAMESPACE = b4a.from(PROTOCOL)

const proofEncoding = {
  preencode(state, m) {
    c.buffer.preencode(state, m.manifest)
    c.fixed64.preencode(state, m.signature)
  },
  encode(state, m) {
    c.buffer.encode(state, m.manifest)
    c.fixed64.encode(state, m.signature)
  },
  decode(state) {
    return { manifest: c.buffer.decode(state), signature: c.fixed64.decode(state) }
  }
}

function signable(stream, discoveryKey, initiator) {
  return hypercoreCrypto.hash([
    NAMESPACE,
    stream.handshakeHash,
    discoveryKey,
    b4a.from([initiator ? 1 : 0])
  ])
}

function createProof(stream, discoveryKey, core) {
  const manifest = core.getManifest({ raw: true })
  const secretKey = core.keyPair?.secretKey
  if (!manifest || !secretKey) return null
  const signature = hypercoreCrypto.sign(signable(stream, discoveryKey, stream.isInitiator), secretKey)
  return { manifest, signature }
}

function verifyProof(stream, discoveryKey, proof) {
  try {
    if (!proof?.manifest || !proof?.signature || !stream.handshakeHash) return null
    const manifest = Hypercore.parseManifest(proof.manifest)
    if (!manifest || manifest.signers.length !== 1 || manifest.quorum !== 1) return null
    const ok = hypercoreCrypto.verify(
      signable(stream, discoveryKey, !stream.isInitiator),
      proof.signature,
      manifest.signers[0].publicKey
    )
    return ok ? Hypercore.key(manifest) : null
  } catch {
    return null
  }
}

export class MemberGate {
  // discoveryKey — Buffer(32)
  // localCore    — () => Hypercore | null  (called lazily on each connection)
  // verdict      — async (writerKey: Buffer) => VERDICT.*
  // admit        — (stream, writerKey: Buffer) => void  starts replication
  // onRemoved    — (writerKey: Buffer) => void  optional
  constructor({ discoveryKey, localCore, verdict, admit, onRemoved = () => {} }) {
    this.discoveryKey = discoveryKey
    this._localCore = localCore
    this._verdict = verdict
    this._admit = admit
    this._onRemoved = onRemoved
    this._peers = new Set()
    this._closed = false
  }

  add(stream) {
    if (this._closed) return
    const peer = {
      stream,
      writer: null,
      admitted: false,
      open: false,
      evictTimer: null,
      checking: false,
      again: false,
      notice: null,
      noticeSent: false
    }
    const mux = Protomux.from(stream)
    const channel = mux.createChannel({
      protocol: PROTOCOL,
      id: this.discoveryKey,
      onopen: () => this._sendProof(peer, proofMsg)
    })
    if (!channel) return
    const proofMsg = channel.addMessage({
      encoding: proofEncoding,
      onmessage: (msg) => this._onProof(peer, msg)
    })
    peer.notice = channel.addMessage({
      encoding: c.uint,
      onmessage: (code) => this._onNotice(peer, code)
    })
    this._peers.add(peer)
    stream.once('close', () => this._forget(peer))
    channel.open()
  }

  admitted() {
    return [...this._peers].filter((p) => p.admitted).map((p) => p.writer)
  }

  recheck() {
    for (const peer of this._peers) if (peer.writer) this._evaluate(peer)
  }

  close() {
    this._closed = true
    for (const peer of this._peers) clearTimeout(peer.evictTimer)
    this._peers.clear()
  }

  _sendProof(peer, message) {
    const core = this._localCore()
    const proof = core && createProof(peer.stream, this.discoveryKey, core)
    if (proof) message.send(proof)
  }

  _onProof(peer, proof) {
    if (peer.writer) return
    const writer = verifyProof(peer.stream, this.discoveryKey, proof)
    if (!writer) { peer.stream.destroy(); return }
    peer.writer = writer
    this._evaluate(peer)
  }

  async _evaluate(peer) {
    if (peer.checking) { peer.again = true; return }
    peer.checking = true
    try {
      do {
        peer.again = false
        const verdict = await this._verdict(peer.writer).catch(() => VERDICT.UNKNOWN)
        if (!this._peers.has(peer)) return
        this._apply(peer, verdict)
      } while (peer.again && this._peers.has(peer))
    } finally {
      peer.checking = false
    }
  }

  _apply(peer, verdict) {
    if (verdict === VERDICT.MEMBER) {
      this._cancelEvict(peer)
      peer.open = false
      this._doAdmit(peer)
    } else if (verdict === VERDICT.OPEN) {
      if (!peer.admitted) peer.open = true
      this._doAdmit(peer)
    } else if (verdict === VERDICT.DEPARTED) {
      if (peer.admitted) this._scheduleEvict(peer, DEPARTED_GRACE_MS)
      else peer.stream.destroy()
    } else if (verdict === VERDICT.REMOVED) {
      this._sendRemoved(peer)
      this._scheduleEvict(peer, peer.admitted ? EVICT_GRACE_MS : NOTICE_FLUSH_MS)
    } else if (verdict === VERDICT.UNKNOWN && peer.open) {
      if (peer.admitted) this._scheduleEvict(peer, EVICT_GRACE_MS)
      else peer.stream.destroy()
    }
  }

  _sendRemoved(peer) {
    if (peer.noticeSent) return
    peer.noticeSent = true
    try { peer.notice.send(NOTICE_REMOVED) } catch {}
  }

  _onNotice(peer, code) {
    if (code !== NOTICE_REMOVED || !peer.writer) return
    try { this._onRemoved(peer.writer) } catch {}
  }

  _doAdmit(peer) {
    if (peer.admitted) return
    peer.admitted = true
    try { this._admit(peer.stream, peer.writer) } catch {}
  }

  _scheduleEvict(peer, graceMs) {
    if (peer.evictTimer) return
    peer.evictTimer = setTimeout(() => {
      peer.evictTimer = null
      if (this._peers.has(peer)) peer.stream.destroy()
    }, graceMs)
  }

  _cancelEvict(peer) {
    clearTimeout(peer.evictTimer)
    peer.evictTimer = null
  }

  _forget(peer) {
    this._cancelEvict(peer)
    this._peers.delete(peer)
  }
}
