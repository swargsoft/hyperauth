// Pure cryptographic primitives for the pairing handshake.
//
// The host creates an invite. The joiner sends its writer key + a one-time box
// key. The host replies with the vault encryption key XOR'd with a mask derived
// from a DH exchange between the two box keys — so the key is never in the
// clear on the wire, and only a device that holds the original invite can
// derive the same mask and unmask it.
//
// A human-visible pairing code (Argon2id over the shared context) lets both
// sides confirm they are talking to each other before the host releases the key.

import b4a from 'b4a'
import BlindPairing from 'blind-pairing'
import Hypercore from 'hypercore'
import hypercoreCrypto from 'hypercore-crypto'
import sodium from 'sodium-universal'

import { NS, PAIRING_CODE_OPSLIMIT, PAIRING_CODE_MEMLIMIT } from '../constants.js'

// ─── low-level helpers ───────────────────────────────────────────────────────

function nsHash(parts) {
  return hypercoreCrypto.hash(parts.map((p) => (typeof p === 'string' ? b4a.from(p) : p)))
}

function boxKeyPair(seed) {
  const publicKey = b4a.alloc(sodium.crypto_box_PUBLICKEYBYTES)
  const secretKey = b4a.alloc(sodium.crypto_box_SECRETKEYBYTES)
  if (seed) sodium.crypto_box_seed_keypair(publicKey, secretKey, seed)
  else sodium.crypto_box_keypair(publicKey, secretKey)
  return { publicKey, secretKey }
}

const xor = (a, b) => b4a.from(a.map((byte, i) => byte ^ b[i]))

// ─── host box ────────────────────────────────────────────────────────────────

// The host box key pair is deterministically derived from the vault encryption
// key and the invite id. This lets the joiner verify that the answering device
// actually holds the vault key — it is the only one that can produce the right
// host box public key, which is embedded in the invite link.
function hostBoxKeyPair(encryptionKey, inviteId) {
  return boxKeyPair(nsHash([b4a.from(NS.hostBox), encryptionKey, inviteId]))
}

export function inviteHostBox(encryptionKey, inviteId) {
  return hostBoxKeyPair(encryptionKey, inviteId).publicKey
}

// ─── key mask ────────────────────────────────────────────────────────────────

function keyMask(secretKey, remotePublicKey, inviteId, hostBoxPublicKey, joinerBoxPublicKey) {
  const shared = b4a.alloc(sodium.crypto_scalarmult_BYTES)
  sodium.crypto_scalarmult(shared, secretKey, remotePublicKey)
  return nsHash([
    b4a.from(NS.keyMask),
    inviteId,
    shared,
    hostBoxPublicKey,
    joinerBoxPublicKey
  ])
}

// ─── join proof ──────────────────────────────────────────────────────────────

// The joiner proves it owns the writer key it claims by signing a hash that
// binds the invite id, the key, and the joiner's box public key. A known
// writer key skips the confirmation dialog only when this proof verifies.
function joinSignable(inviteId, key, box) {
  return nsHash([b4a.from(NS.joinProof), inviteId, key, box])
}

export function createJoinProof(core, inviteId, box) {
  const manifest = core.getManifest({ raw: true })
  const secretKey = core.keyPair?.secretKey
  if (!manifest || !secretKey) return null
  return {
    manifest: b4a.toString(manifest, 'hex'),
    signature: b4a.toString(
      hypercoreCrypto.sign(joinSignable(inviteId, core.key, box), secretKey),
      'hex'
    )
  }
}

export function provesWriterKey(inviteId, keyHex, box, proof) {
  try {
    if (!box || typeof proof?.manifest !== 'string' || typeof proof?.signature !== 'string') {
      return false
    }
    const manifest = Hypercore.parseManifest(b4a.from(proof.manifest, 'hex'))
    if (!manifest || manifest.signers.length !== 1 || manifest.quorum !== 1) return false
    const key = Hypercore.key(manifest)
    if (b4a.toString(key, 'hex') !== keyHex) return false
    return hypercoreCrypto.verify(
      joinSignable(inviteId, key, box),
      b4a.from(proof.signature, 'hex'),
      manifest.signers[0].publicKey
    )
  } catch {
    return false
  }
}

// ─── masked reply (host → joiner) ────────────────────────────────────────────

// The host XORs the encryption key with a mask derived from the DH exchange.
// The joiner can reverse the XOR only if it holds the matching joiner box
// secret key — so the key is useless to any observer.
export function maskedReply({ encryptionKey, inviteId, invite, joinerBox }) {
  const host = hostBoxKeyPair(encryptionKey, inviteId)
  const mask = keyMask(host.secretKey, joinerBox, inviteId, host.publicKey, joinerBox)
  const { seed } = BlindPairing.decodeInvite(b4a.isBuffer(invite) ? invite : b4a.from(invite, 'hex'))
  return {
    encryptionKey: xor(encryptionKey, mask),
    additional: {
      data: host.publicKey,
      signature: hypercoreCrypto.sign(host.publicKey, hypercoreCrypto.keyPair(seed).secretKey)
    }
  }
}

export function unmaskReply({ result, inviteId, joinerBox, expectedHostBox }) {
  const hostBox = result?.data
  if (!hostBox) {
    const err = new Error('The answering device runs an older version')
    err.code = 'HOST_OUTDATED'
    throw err
  }
  if (hostBox.byteLength !== sodium.crypto_box_PUBLICKEYBYTES) {
    throw new Error('Invalid host box key')
  }
  if (!expectedHostBox || !b4a.equals(hostBox, expectedHostBox)) {
    const err = new Error('The answering device is not the one in the invite')
    err.code = 'HOST_UNVERIFIED'
    throw err
  }
  const mask = keyMask(joinerBox.secretKey, hostBox, inviteId, hostBox, joinerBox.publicKey)
  const encryptionKey = xor(result.encryptionKey, mask)
  if (!b4a.equals(inviteHostBox(encryptionKey, inviteId), expectedHostBox)) {
    const err = new Error('The answering device sent a key that does not match the invite')
    err.code = 'HOST_UNVERIFIED'
    throw err
  }
  return { ...result, encryptionKey }
}

// ─── pairing code ────────────────────────────────────────────────────────────

// Argon2id over the shared context — slow enough to be meaningful as a
// human-visible fingerprint, fast enough to not block the UI noticeably.
export async function pairingCode(inviteId, writerKey, joinerBox) {
  const seed = nsHash([b4a.from(NS.pairingCode), inviteId, writerKey, joinerBox])
  const out = b4a.alloc(32)
  await sodium.crypto_pwhash_async(
    out,
    seed,
    seed.subarray(0, sodium.crypto_pwhash_SALTBYTES),
    PAIRING_CODE_OPSLIMIT,
    PAIRING_CODE_MEMLIMIT,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  )
  return formatPairingCode(out)
}

// Emoji fingerprint — visually distinct, language-neutral, hard to misread.
const EMOJIS = ['🥑','🍐','🍎','🍊','🍋','🍌','🍉','🍇','🍓','🫐','🍒','🍑','🥝','🥥','🍍','🥭']

export function formatPairingCode(bytes) {
  if (!bytes || bytes.length < 6) return ''
  let emojis = ''
  for (let i = 0; i < 3; i++) emojis += EMOJIS[bytes[i] % EMOJIS.length]
  let hex = ''
  for (let i = 3; i < 6; i++) hex += bytes[i].toString(16).padStart(2, '0')
  return `${emojis} (${hex.slice(0, 5)})`
}

// ─── joiner box ──────────────────────────────────────────────────────────────

export function createJoinerBox() {
  return boxKeyPair()
}
