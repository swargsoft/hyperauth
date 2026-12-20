// Recovery — regain access when all devices are lost.
//
// Every own device derives ownTopic = hash(mnemonic) and announces on it.
// Only someone who holds the mnemonic can compute the same topic, so the
// channel is private by construction.
//
// Restoring device flow:
//   1. Enter 24-word mnemonic
//   2. Derive ownTopic + identity key pair
//   3. Join the DHT topic, send { t: 'ask', identity: identityPublicKeyHex }
//   4. Own device challenges with a random nonce
//   5. Restoring device signs the nonce with the identity secret key
//   6. Own device verifies the signature → emits 'recovery:request' to the user
//   7. User taps Allow → own device calls answer(id, true) → sends a normal invite link
//   8. Restoring device receives the invite link and calls requestToJoin() as usual
//
// Own device flow (call listen() once the mnemonic is loaded):
//   swarm.on('connection') → opens Protomux channel on ownTopic
//   on 'ask'      → send challenge nonce
//   on 'proof'    → verify signature → emit 'recovery:request' with { id }
//   answer(id, true)  → call createInvite() → send link
//   answer(id, false) → send denial

import b4a from 'b4a'
import sodium from 'sodium-universal'
import Protomux from 'protomux'
import c from 'compact-encoding'
import { Identity } from './Identity.js'
import { RECOVERY_TIMEOUT_MS, RECOVERY_LOOK_AGAIN_MS, RECOVERY_ANNOUNCE_AGAIN_MS } from '../constants.js'

const PROTOCOL = 'hyperauth/recovery/v1'

// ─── topic derivation ────────────────────────────────────────────────────────

// Only holders of the mnemonic can derive this topic — it is the privacy
// guarantee that makes the channel safe to announce on the public DHT.
export function ownTopic (mnemonic) {
  const inner = b4a.alloc(32)
  sodium.crypto_generichash(inner, b4a.from(mnemonic.trim()))
  const out = b4a.alloc(32)
  sodium.crypto_generichash(out, b4a.from(PROTOCOL), inner)
  return out
}

// ─── helpers ─────────────────────────────────────────────────────────────────

function randomNonce () {
  const buf = b4a.alloc(32)
  sodium.randombytes_buf(buf)
  return b4a.toString(buf, 'hex')
}

function signNonce (nonce, secretKey) {
  const msg = b4a.from(PROTOCOL + ':' + nonce)
  const sig = b4a.alloc(sodium.crypto_sign_BYTES)
  sodium.crypto_sign_detached(sig, msg, secretKey)
  return b4a.toString(sig, 'hex')
}

function verifyNonce (nonce, sigHex, identityPublicKey) {
  try {
    const msg = b4a.from(PROTOCOL + ':' + nonce)
    const sig = b4a.from(sigHex, 'hex')
    return sodium.crypto_sign_verify_detached(sig, msg, identityPublicKey)
  } catch {
    return false
  }
}

function openChannel (conn, topic, onMessage) {
  const mux = Protomux.from(conn)
  const ch = mux.createChannel({
    protocol: PROTOCOL,
    id: topic,
    onopen () { onMessage({ t: 'open' }, send) }
  })
  if (!ch) return null
  const msg = ch.addMessage({
    encoding: c.json,
    onmessage (m) { try { onMessage(m, send) } catch {} }
  })
  function send (m) { try { msg.send(m) } catch {} }
  ch.open()
  return ch
}

// ─── per-swarm state ─────────────────────────────────────────────────────────

const states = new WeakMap()

function stateFor (swarm) {
  let s = states.get(swarm)
  if (!s) {
    s = {
      topicHex: null,
      identityPublicKey: null,
      handlers: new Set(),
      pending: new Map(),
      next: 1,
      onConn: null,
      announceTimer: null
    }
    states.set(swarm, s)
  }
  return s
}

function addHandler (swarm, handler) {
  const s = stateFor(swarm)
  s.handlers.add(handler)
  if (!s.onConn) {
    s.onConn = (conn) => { for (const h of s.handlers) h(conn) }
    swarm.on('connection', s.onConn)
  }
  for (const conn of swarm.connections || []) handler(conn)
}

// ─── listen (own device) ─────────────────────────────────────────────────────

// Call once the mnemonic is loaded. `onRequest(id)` is called when a restoring
// device proves it holds the identity — call answer(swarm, id, true/false).
// `createInvite` is an async function that returns { invite } (the link string).
export function listen (swarm, mnemonic, identityPublicKey, createInvite, onRequest) {
  if (!swarm || !mnemonic || !identityPublicKey) return

  const s = stateFor(swarm)
  const topic = ownTopic(mnemonic)
  const topicHex = b4a.toString(topic, 'hex')

  if (s.topicHex === topicHex) return
  if (s.topicHex) {
    try { swarm.leave(b4a.from(s.topicHex, 'hex')) } catch {}
  }

  s.topicHex = topicHex
  s.identityPublicKey = identityPublicKey
  s.createInvite = createInvite

  const listener = (conn) => {
    let nonce = null
    openChannel(conn, topic, (msg, send) => {
      if (msg.t === 'ask' && typeof msg.identity === 'string') {
        // Only respond if the claimed identity matches ours
        if (msg.identity !== b4a.toString(identityPublicKey, 'hex')) return
        nonce = randomNonce()
        send({ t: 'challenge', nonce })
      } else if (msg.t === 'proof' && nonce && typeof msg.sig === 'string') {
        if (!verifyNonce(nonce, msg.sig, identityPublicKey)) {
          send({ t: 'no' })
          return
        }
        nonce = null
        const id = s.next++
        s.pending.set(id, send)
        try { onRequest(id) } catch {}
      }
    })
  }

  s.listener = listener
  addHandler(swarm, listener)

  try { swarm.join(topic, { server: true, client: true }) } catch {}

  // Re-announce periodically so a lookup that races the initial announce still finds us
  let i = 0
  const again = () => {
    const ms = i < RECOVERY_ANNOUNCE_AGAIN_MS.length
      ? RECOVERY_ANNOUNCE_AGAIN_MS[i++]
      : 5 * 60 * 1000
    const t = setTimeout(() => {
      try {
        const d = swarm.status(topic)
        if (d?.refresh) d.refresh().catch(() => {})
      } catch {}
      again()
    }, ms)
    if (t.unref) t.unref()
    s.announceTimer = t
  }
  again()
}

// ─── answer (own device) ─────────────────────────────────────────────────────

export async function answer (swarm, id, allow) {
  const s = stateFor(swarm)
  const send = s.pending.get(id)
  if (!send) throw new Error('Recovery request not found or already answered.')
  s.pending.delete(id)
  if (!allow) {
    send({ t: 'no' })
    return { ok: true }
  }
  const { invite } = await s.createInvite()
  send({ t: 'link', invite })
  return { ok: true }
}

// ─── ask (restoring device) ──────────────────────────────────────────────────

// Enter the 24-word mnemonic on a new device. Resolves with the invite link
// once an own device allows it, or rejects on timeout/denial.
export async function ask (swarm, mnemonic, { timeout = RECOVERY_TIMEOUT_MS } = {}) {
  const trimmed = mnemonic.trim()
  const identity = await Identity.from(trimmed)
  const identityPublicKey = identity.identityPublicKey
  const identityPublicKeyHex = b4a.toString(identityPublicKey, 'hex')

  // Access the raw secret key for signing the challenge
  const secretKey = identity._key.identityKeyPair.secretKey

  const topic = ownTopic(trimmed)
  const s = stateFor(swarm)

  return new Promise((resolve, reject) => {
    let done = false
    let lookTimer = null

    const finish = (err, invite) => {
      if (done) return
      done = true
      clearTimeout(timer)
      clearTimeout(lookTimer)
      s.handlers.delete(handler)
      try { swarm.leave(topic) } catch {}
      identity.clear()
      err ? reject(err) : resolve(invite)
    }

    const timer = setTimeout(
      () => finish(new Error('No own device answered. Open the app on one of your other devices and try again.')),
      timeout
    )

    const handler = (conn) => {
      openChannel(conn, topic, (msg, send) => {
        if (msg.t === 'open') {
          send({ t: 'ask', identity: identityPublicKeyHex })
        } else if (msg.t === 'challenge' && typeof msg.nonce === 'string' && /^[0-9a-f]{64}$/.test(msg.nonce)) {
          send({ t: 'proof', sig: signNonce(msg.nonce, secretKey) })
        } else if (msg.t === 'link' && typeof msg.invite === 'string') {
          finish(null, msg.invite)
        } else if (msg.t === 'no') {
          finish(new Error('Your other device denied the recovery request.'))
        }
      })
    }

    addHandler(swarm, handler)
    try { swarm.join(topic, { server: true, client: true }) } catch {}

    // Re-lookup periodically in case the first lookup misses
    let i = 0
    const lookAgain = () => {
      if (done || i >= RECOVERY_LOOK_AGAIN_MS.length) return
      lookTimer = setTimeout(() => {
        if (done) return
        try {
          const d = swarm.status(topic)
          if (d?.refresh) d.refresh().catch(() => {})
        } catch {}
        lookAgain()
      }, RECOVERY_LOOK_AGAIN_MS[i++])
    }
    lookAgain()
  })
}
