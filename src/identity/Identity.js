// Identity — portable identity derived from a 24-word mnemonic.
//
// The mnemonic is the root secret. The identityPublicKey derived from it is
// stable across all devices and reinstalls. Each device gets its own fresh
// key pair attested by the identity, so the identity secret never leaves the
// device that holds the mnemonic.
//
// Usage:
//   const mnemonic = Identity.generateMnemonic()   // 24 words — back this up
//   const identity = await Identity.from(mnemonic)
//   const { deviceKeyPair, deviceProof } = await identity.bootstrapDevice()
//
//   // Sign data (e.g. a writer key, a pairing payload)
//   const proof = identity.attest(payload, deviceKeyPair, deviceProof)
//
//   // Verify on any peer
//   const result = Identity.verify(proof, payload, identity.identityPublicKey)
//   // result.identityPublicKey — stable identity
//   // result.devicePublicKey  — which device signed it

import IdentityKey from 'keet-identity-key'
import hypercoreCrypto from 'hypercore-crypto'
import b4a from 'b4a'

export class Identity {
  constructor (_key) {
    this._key = _key
  }

  get identityPublicKey () {
    return this._key.identityPublicKey
  }

  // Mint a fresh per-device key pair and get the identity's attestation for it.
  // Returns { deviceKeyPair, deviceProof } — store deviceProof alongside the
  // device record; deviceKeyPair.secretKey never leaves this device.
  async bootstrapDevice () {
    const deviceKeyPair = hypercoreCrypto.keyPair()
    const deviceProof = await this._key.bootstrap(deviceKeyPair.publicKey)
    return { deviceKeyPair, deviceProof }
  }

  // Sign a payload with the device key, anchored to the identity.
  // deviceProof is what bootstrapDevice() returned.
  attest (payload, deviceKeyPair, deviceProof) {
    return IdentityKey.attestData(
      b4a.isBuffer(payload) ? payload : b4a.from(payload),
      deviceKeyPair,
      deviceProof
    )
  }

  // Wipe the identity secret from memory.
  clear () {
    this._key.clear()
  }

  // ── static ────────────────────────────────────────────────────────────────

  static generateMnemonic () {
    return IdentityKey.generateMnemonic()
  }

  static async from (mnemonic) {
    const key = await IdentityKey.from({ mnemonic: mnemonic.trim() })
    return new Identity(key)
  }

  // Verify a proof produced by attest(). Returns
  //   { identityPublicKey, devicePublicKey, receipt } on success, null on failure.
  static verify (proof, payload, expectedIdentityPublicKey) {
    return IdentityKey.verify(
      proof,
      b4a.isBuffer(payload) ? payload : b4a.from(payload),
      { expectedIdentity: expectedIdentityPublicKey }
    )
  }
}
