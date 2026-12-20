// requestToJoin — the joining side of the pairing handshake.
//
// The joiner creates a fresh Corestore, derives its local writer key, and
// sends it to the host along with a one-time box key and a join proof. The
// host replies with the masked encryption key. The joiner unmasks it and
// returns it to the caller, which can then open the shared vault.
//
// Returns:
//   { step: 'added', encryptionKey, localKey }   — success
//   { step: 'rejected' | 'timeout' | 'error' | 'host_outdated' | 'host_unverified', localKey }

import b4a from 'b4a'
import BlindPairing from 'blind-pairing'
import Autobase from 'autobase'
import Hyperswarm from 'hyperswarm'
import { platform } from 'bare-os'

import { unmaskReply, createJoinProof, pairingCode, createJoinerBox } from '../crypto/pairing.js'
import { CAP_AUTH_V1 } from '../crypto/caps.js'
import { decodeInvite } from './invite.js'
import { PAIRING_TIMEOUT_MS } from '../constants.js'

async function localWriterProof(store, inviteId, box) {
  const local = Autobase.getLocalCore(store)
  await local.ready()
  try {
    return { key: local.key, proof: createJoinProof(local, inviteId, box) }
  } finally {
    await local.close()
  }
}

export async function requestToJoin({ store, swarm, invite, deviceName, onCode, bootstrap }) {
  const decoded = typeof invite === 'string' ? decodeInvite(invite) : null
  if (!decoded || !decoded.hostBox) throw new Error('Invalid invite link')

  const inviteBuffer = decoded.invite
  const hostBox = decoded.hostBox
  const inviteId = BlindPairing.decodeInvite(inviteBuffer).id
  const joinerBox = createJoinerBox()

  const { key: localKey, proof } = await localWriterProof(store, inviteId, joinerBox.publicKey)
  onCode?.(await pairingCode(inviteId, localKey, joinerBox.publicKey))

  // The caller owns the swarm; we just add a candidate to it.
  const ownSwarm = !swarm
  if (ownSwarm) {
    swarm = new Hyperswarm({
      keyPair: await store.createKeyPair('hyperauth-pairing'),
      ...(bootstrap ? { bootstrap } : {})
    })
    swarm.on('connection', (conn) => {
      conn.on('error', () => {})
      store.replicate(conn)
    })
  }

  const pairing = new BlindPairing(swarm, { poll: 500 })
  let candidate = null
  let timer = null

  try {
    const outcome = await new Promise((resolve) => {
      candidate = pairing.addCandidate({
        invite: inviteBuffer,
        userData: b4a.from(JSON.stringify({
          key: b4a.toString(localKey, 'hex'),
          platform: platform(),
          deviceName: String(deviceName || '').trim().slice(0, 40),
          proof,
          box: b4a.toString(joinerBox.publicKey, 'hex'),
          caps: CAP_AUTH_V1
        })),
        onadd: (result) => {
          try {
            resolve({
              step: 'added',
              result: unmaskReply({ result, inviteId, joinerBox, expectedHostBox: hostBox })
            })
          } catch (err) {
            const known = err?.code === 'HOST_OUTDATED' || err?.code === 'HOST_UNVERIFIED'
            resolve({ step: known ? err.code.toLowerCase() : 'error' })
          }
        }
      })
      candidate.request?.on('rejected', (err) => {
        if (err?.code === 'PAIRING_REJECTED') resolve({ step: 'rejected' })
      })
      Promise.resolve(candidate.pairing).catch(() => resolve({ step: 'error' }))
      timer = setTimeout(() => resolve({ step: 'timeout' }), PAIRING_TIMEOUT_MS)
    })

    if (outcome.step === 'added') {
      return { step: 'added', encryptionKey: outcome.result.encryptionKey, localKey }
    }
    return { step: outcome.step, localKey }
  } finally {
    clearTimeout(timer)
    await candidate?.close().catch(() => {})
    await pairing.close().catch(() => {})
    if (ownSwarm) await swarm.destroy().catch(() => {})
  }
}
