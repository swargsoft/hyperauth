// HostPairing — the inviting side of the pairing handshake.
//
// One instance per auth session. The host creates an invite, listens on the
// DHT for a joiner, verifies the joiner's identity, shows a pairing code for
// the user to confirm, then releases the encryption key masked with the
// joiner's box key.
//
// Status steps emitted to the subscriber:
//   idle → connected → authenticating → confirmation → authorizing → done
//   (or: expired | rejected | error at any point)
//
// The host never releases the key until the user calls confirm(). Calling
// reject() denies the current candidate and removes the invite.

import b4a from 'b4a'
import BlindPairing from 'blind-pairing'
import Autobase from 'autobase'
import { platform } from 'bare-os'

import {
  maskedReply,
  pairingCode,
  inviteHostBox,
  provesWriterKey
} from '../crypto/pairing.js'
import { hasAuthCap, CAP_AUTH_V1 } from '../crypto/caps.js'
import { encodeInvite, decodeInvite } from './invite.js'
import { INVITE_EXPIRY_MS, INVITE_POLL_MS, ERR } from '../constants.js'

// ─── helpers ─────────────────────────────────────────────────────────────────

function parseUserData(buffer) {
  try {
    const parsed = JSON.parse(b4a.toString(buffer))
    if (typeof parsed?.key !== 'string' || !/^[0-9a-f]{64}$/i.test(parsed.key)) return null
    const box =
      typeof parsed.box === 'string' && /^[0-9a-f]{64}$/i.test(parsed.box)
        ? b4a.from(parsed.box, 'hex')
        : null
    return {
      keyHex: parsed.key.toLowerCase(),
      platform: parsed.platform || '',
      deviceName: String(parsed.deviceName || '').trim().slice(0, 40),
      proof: parsed.proof || null,
      box,
      caps: typeof parsed.caps === 'string' ? parsed.caps.slice(0, 256) : ''
    }
  } catch {
    return null
  }
}

// ─── HostPairing ─────────────────────────────────────────────────────────────

export class HostPairing {
  // store       — Corestore (used to derive the local writer key)
  // swarm       — Hyperswarm instance
  // encryptionKey — Buffer(32): the vault/session encryption key to hand over
  // discoveryKey  — Buffer(32): the autobase discovery key (used as the member topic)
  // storage     — pluggable invite storage: { get, set, remove }
  //               get()        → { id, invite, publicKey, expires } | null
  //               set(value)   → void
  //               remove()     → void
  // onStatus    — (status) => void  called on every state change
  constructor({ store, swarm, encryptionKey, discoveryKey, storage, onStatus = () => {} }) {
    this._store = store
    this._swarm = swarm
    this._encryptionKey = encryptionKey
    this._discoveryKey = discoveryKey
    this._storage = storage
    this._onStatus = onStatus

    this._pairing = null
    this._member = null
    this._busy = null
    this._pending = null
    this._rejected = new Set()
    this._lastStatus = null
    this._expiryTimer = null
    this._syncing = Promise.resolve()
    this._queued = null
    this._closed = false
  }

  // ── public API ──────────────────────────────────────────────────────────────

  async createInvite({ regenerate = false } = {}) {
    const existing = await this._storage.get()
    if (existing && !regenerate && !this._isExpired(existing)) return existing

    if (existing) await this._storage.remove()

    const expiresAt = Date.now() + INVITE_EXPIRY_MS
    const { id, invite, publicKey, discoveryKey, expires } = BlindPairing.createInvite(this._discoveryKey, {
      expires: expiresAt
    })
    const hostBox = inviteHostBox(this._encryptionKey, id)
    const value = {
      id: b4a.toString(id, 'hex'),
      invite: encodeInvite({
        invite: b4a.toString(invite, 'hex'),
        hostBox: b4a.toString(hostBox, 'hex')
      }),
      publicKey: b4a.toString(publicKey, 'hex'),
      discoveryKey: b4a.toString(discoveryKey, 'hex'),
      expires: expires || expiresAt
    }
    await this._storage.set(value)
    this._sync().catch(() => {})
    return value
  }

  // Re-attach to a new swarm (e.g. after a rebuild) without recreating the invite.
  async resume(swarm) {
    if (swarm) this._swarm = swarm
    this._sync().catch(() => {})
  }

  async suspend() {
    return this._pairing?.suspend()
  }

  confirm() {
    if (this._pending?.shown) this._pending.finish({ ok: true })
  }

  async reject() {
    const pending = this._pending
    if (pending) {
      this._rejected.add(pending.joiner.keyHex)
      try { pending.candidate.deny() } catch {}
      pending.finish({ ok: false, status: { step: 'idle' } })
    }
    await this._storage.remove().catch(() => {})
  }

  async close() {
    this._closed = true
    await this._stopMember()
  }

  // ── internal ────────────────────────────────────────────────────────────────

  _emit(status) {
    this._lastStatus = status
    try { this._onStatus(status) } catch {}
  }

  _isExpired(invite) {
    return !!invite?.expires && invite.expires <= Date.now()
  }

  _sync() {
    if (this._queued) return this._queued
    const run = this._syncing.then(() => {
      this._queued = null
      return this._applyInviteState()
    })
    this._queued = run
    this._syncing = run.catch(() => {})
    return run
  }

  async _applyInviteState() {
    if (this._closed || this._busy) return
    const invite = await this._storage.get().catch(() => null)
    const usable = !!invite && !this._isExpired(invite)
    if (usable && this._member) return
    if (this._member) await this._stopMember()
    if (usable) await this._startMember(invite)
  }

  async _startMember(invite) {
    // Use the discoveryKey embedded in the invite — BlindPairing derives it
    // from the key passed to createInvite, so it differs from this._discoveryKey.
    const memberDiscoveryKey = invite.discoveryKey
      ? b4a.from(invite.discoveryKey, 'hex')
      : this._discoveryKey
    this._pairing = new BlindPairing(this._swarm, { poll: 500 })
    await this._pairing.ready()
    this._member = this._pairing.addMember({
      discoveryKey: memberDiscoveryKey,
      onadd: (candidate) => this._onCandidate(candidate)
    })
    if (invite.expires) {
      this._expiryTimer = setTimeout(
        () => this._sync().catch(() => {}),
        invite.expires - Date.now() + 1000
      )
      this._expiryTimer.unref?.()
    }
    await this._member.flushed()
  }

  async _stopMember() {
    const { _member: member, _pairing: pairing } = this
    clearTimeout(this._expiryTimer)
    this._expiryTimer = null
    this._member = null
    this._pairing = null
    await member?.close().catch(() => {})
    await pairing?.close().catch(() => {})
  }

  async _onCandidate(candidate) {
    const who = `${b4a.toString(candidate.inviteId, 'hex')}:${b4a.toString(candidate.userData || b4a.alloc(0), 'hex')}`
    if (this._busy) {
      if (who === this._busy) return
      try { candidate.deny() } catch {}
      return
    }
    this._busy = who
    try {
      await this._handle(candidate)
    } catch (err) {
      // surface to caller as an error status rather than crashing
      this._emit({ step: 'error', reason: String(err?.message || err) })
    } finally {
      this._busy = null
      this._pending = null
      this._sync().catch(() => {})
    }
  }

  async _handle(candidate) {
    const invite = await this._storage.get()
    if (!invite) {
      this._emit({ step: 'idle', reason: ERR.INVITE_REMOVED })
      return
    }
    if (b4a.toString(candidate.inviteId, 'hex') !== invite.id) return
    if (this._isExpired(invite)) {
      candidate.deny()
      await this._storage.remove()
      this._emit({ step: 'expired', progress: 0, reason: ERR.INVITE_EXPIRED })
      return
    }

    this._emit({ step: 'connected', progress: 30 })
    await candidate.open(b4a.isBuffer(invite.publicKey) ? invite.publicKey : b4a.from(invite.publicKey, 'hex'))
    this._emit({ step: 'authenticating', progress: 50 })

    const joiner = parseUserData(candidate.userData)
    if (!joiner || this._rejected.has(joiner.keyHex)) {
      candidate.deny()
      this._emit({ step: 'idle' })
      return
    }

    if (!joiner.box) {
      candidate.deny()
      this._emit({ step: 'error', progress: 0, reason: ERR.JOINER_OUTDATED })
      return
    }

    // invite.invite is the encoded hyperauth:// link — decode back to raw buffer
    const rawInvite = decodeInvite(invite.invite)?.invite
    if (!rawInvite) {
      candidate.deny()
      this._emit({ step: 'error', reason: 'corrupt invite in storage' })
      return
    }

    let reply, code
    try {
      reply = maskedReply({
        encryptionKey: this._encryptionKey,
        inviteId: candidate.inviteId,
        invite: rawInvite,
        joinerBox: joiner.box
      })
      code = await pairingCode(candidate.inviteId, b4a.from(joiner.keyHex, 'hex'), joiner.box)
    } catch {
      candidate.deny()
      this._emit({ step: 'idle' })
      return
    }

    const confirmed = await this._awaitConfirmation(candidate, joiner, invite, code)
    if (!confirmed.ok) {
      this._emit(confirmed.status)
      return
    }

    this._emit({ step: 'authorizing', progress: 80 })
    candidate.confirm({ key: this._discoveryKey, ...reply })
    await this._storage.remove()
    this._emit({ step: 'done', progress: 100, joiner })
  }

  _awaitConfirmation(candidate, joiner, invite, code) {
    return new Promise((resolve) => {
      let settled = false
      const finish = (result) => {
        if (settled) return
        settled = true
        clearInterval(poll)
        clearTimeout(expiry)
        this._pending = null
        resolve(result)
      }
      this._pending = { candidate, joiner, finish }

      const poll = setInterval(async () => {
        try {
          if (!(await this._storage.get())) {
            finish({ ok: false, status: { step: 'idle', reason: ERR.INVITE_REMOVED } })
          }
        } catch {}
      }, INVITE_POLL_MS)

      const expiry = setTimeout(
        () => finish({ ok: false, status: { step: 'expired', progress: 0, reason: ERR.INVITE_EXPIRED } }),
        Math.max((invite.expires || 0) - Date.now(), 1000)
      )

      // Auto-confirm a returning device that can prove its writer key.
      const pending = this._pending
      Promise.resolve()
        .then(async () => {
          if (settled) return
          if (provesWriterKey(candidate.inviteId, joiner.keyHex, joiner.box, joiner.proof)) {
            return finish({ ok: true })
          }
          pending.shown = true
          this._emit({
            step: 'confirmation',
            code,
            platform: joiner.platform,
            deviceName: joiner.deviceName,
            requestedAt: Date.now(),
            progress: 70
          })
        })
        .catch(() => {})
    })
  }
}
