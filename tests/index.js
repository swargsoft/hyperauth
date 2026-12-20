// Integration test: full host ↔ joiner pairing handshake on a local testnet.
//
// Run with: bare tests/index.js

import test from 'brittle'
import createTestnet from '@hyperswarm/testnet'
import Corestore from 'corestore'
import Hyperswarm from 'hyperswarm'
import b4a from 'b4a'
import { tmpdir } from 'bare-os'
import path from 'bare-path'
import crypto from 'bare-crypto'

import {
  HyperAuth,
  MemoryInviteStore,
  MemoryDeviceStore,
  VERDICT,
  pairingCode,
  encodeInvite,
  decodeInvite,
  isValidInviteLink,
  formatPairingCode,
  Identity,
  ownTopic,
  listen,
  answer,
  ask
} from '../index.js'

// ─── helpers ─────────────────────────────────────────────────────────────────

function tmpStore(label) {
  const dir = path.join(tmpdir(), 'hyperauth-test-' + label + '-' + Date.now())
  return new Corestore(dir)
}

async function makeSwarm(bootstrap) {
  const swarm = new Hyperswarm({ bootstrap })
  return swarm
}

// ─── unit: invite link encode/decode ─────────────────────────────────────────

test('encodeInvite / decodeInvite round-trip', (t) => {
  const invite = crypto.randomBytes(32)
  const hostBox = crypto.randomBytes(32)
  const link = encodeInvite({ invite, hostBox })
  t.ok(link.startsWith('hyperauth://'), 'uses hyperauth scheme')
  t.ok(isValidInviteLink(link), 'isValidInviteLink returns true')
  const decoded = decodeInvite(link)
  t.ok(b4a.equals(decoded.invite, invite), 'invite round-trips')
  t.ok(b4a.equals(decoded.hostBox, hostBox), 'hostBox round-trips')
  t.is(decoded.namespace, 'default', 'default namespace')
})

test('decodeInvite returns null for garbage', (t) => {
  t.is(decodeInvite('not-a-link'), null)
  t.is(decodeInvite('hyperauth://x/tooshort?v=1&h=abc'), null)
  t.is(isValidInviteLink('garbage'), false)
})

// ─── unit: pairing code format ────────────────────────────────────────────────

test('formatPairingCode produces emoji + hex', (t) => {
  const bytes = crypto.randomBytes(32)
  const code = formatPairingCode(bytes)
  t.ok(code.includes('('), 'contains hex part')
  t.ok(code.length > 5, 'non-empty')
})

// ─── unit: MemoryInviteStore ──────────────────────────────────────────────────

test('MemoryInviteStore get/set/remove', async (t) => {
  const store = new MemoryInviteStore()
  t.is(await store.get(), null)
  await store.set({ id: 'abc', expires: Date.now() + 60000 })
  t.is((await store.get()).id, 'abc')
  await store.remove()
  t.is(await store.get(), null)
})

// ─── unit: MemoryDeviceStore ──────────────────────────────────────────────────

test('MemoryDeviceStore get/set/getAll/remove', async (t) => {
  const store = new MemoryDeviceStore()
  await store.set('k1', { title: 'Phone', localKey: 'aaa' })
  await store.set('k2', { title: 'Desktop', localKey: 'bbb' })
  t.is((await store.get('k1')).title, 'Phone')
  const all = await store.getAll()
  t.is(all.length, 2)
  await store.remove('k1')
  t.is(await store.get('k1'), null)
})

// ─── unit: Identity ──────────────────────────────────────────────────────────

test('Identity.generateMnemonic produces 24 words', (t) => {
  const mnemonic = Identity.generateMnemonic()
  t.is(mnemonic.trim().split(/\s+/).length, 24, '24 words')
})

test('Identity.from derives stable identityPublicKey', async (t) => {
  const mnemonic = Identity.generateMnemonic()
  const a = await Identity.from(mnemonic)
  const b = await Identity.from(mnemonic)
  t.ok(b4a.equals(a.identityPublicKey, b.identityPublicKey), 'same mnemonic → same identity key')
  a.clear()
  b.clear()
})

test('Identity.from different mnemonics → different keys', async (t) => {
  const a = await Identity.from(Identity.generateMnemonic())
  const b = await Identity.from(Identity.generateMnemonic())
  t.absent(b4a.equals(a.identityPublicKey, b.identityPublicKey), 'different mnemonics → different keys')
  a.clear()
  b.clear()
})

test('Identity bootstrapDevice + attest + verify round-trip', async (t) => {
  const mnemonic = Identity.generateMnemonic()
  const identity = await Identity.from(mnemonic)
  const { deviceKeyPair, deviceProof } = await identity.bootstrapDevice()

  const payload = b4a.from('hello hyperauth')
  const proof = identity.attest(payload, deviceKeyPair, deviceProof)

  const result = Identity.verify(proof, payload, identity.identityPublicKey)
  t.ok(result, 'proof verifies')
  t.ok(b4a.equals(result.identityPublicKey, identity.identityPublicKey), 'identity key matches')
  t.ok(b4a.equals(result.devicePublicKey, deviceKeyPair.publicKey), 'device key matches')
  identity.clear()
})

test('Identity.verify rejects tampered payload', async (t) => {
  const mnemonic = Identity.generateMnemonic()
  const identity = await Identity.from(mnemonic)
  const { deviceKeyPair, deviceProof } = await identity.bootstrapDevice()

  const proof = identity.attest(b4a.from('original'), deviceKeyPair, deviceProof)
  const result = Identity.verify(proof, b4a.from('tampered'), identity.identityPublicKey)
  t.is(result, null, 'tampered payload fails verification')
  identity.clear()
})

test('Identity.verify rejects wrong identity', async (t) => {
  const mnemonic = Identity.generateMnemonic()
  const identity = await Identity.from(mnemonic)
  const other = await Identity.from(Identity.generateMnemonic())
  const { deviceKeyPair, deviceProof } = await identity.bootstrapDevice()

  const payload = b4a.from('hello')
  const proof = identity.attest(payload, deviceKeyPair, deviceProof)
  const result = Identity.verify(proof, payload, other.identityPublicKey)
  t.is(result, null, 'wrong identity fails verification')
  identity.clear()
  other.clear()
})

// ─── unit: ownTopic ───────────────────────────────────────────────────────────

test('ownTopic is deterministic and private', (t) => {
  const mnemonic = Identity.generateMnemonic()
  const t1 = ownTopic(mnemonic)
  const t2 = ownTopic(mnemonic)
  t.ok(b4a.equals(t1, t2), 'same mnemonic → same topic')

  const other = ownTopic(Identity.generateMnemonic())
  t.absent(b4a.equals(t1, other), 'different mnemonic → different topic')
})

// ─── integration: recovery handshake ─────────────────────────────────────────

test('recovery: restoring device gets invite from own device', { timeout: 30000 }, async (t) => {
  const testnet = await createTestnet(3)
  const { bootstrap } = testnet
  t.teardown(() => testnet.destroy())

  const mnemonic = Identity.generateMnemonic()
  const identity = await Identity.from(mnemonic)
  const identityPublicKey = identity.identityPublicKey
  identity.clear()

  // ── own device (already has the app) ──
  const ownSwarm = new Hyperswarm({ bootstrap })
  t.teardown(() => ownSwarm.destroy())

  // The invite the own device will hand to the restoring device
  const fakeInviteLink = 'hyperauth://default/' + b4a.toString(crypto.randomBytes(70), 'hex') + '?v=1&h=' + b4a.toString(crypto.randomBytes(32), 'hex')

  const requestIds = []
  listen(
    ownSwarm,
    mnemonic,
    identityPublicKey,
    async () => ({ invite: fakeInviteLink }),  // createInvite
    (id) => {
      requestIds.push(id)
      // Auto-allow
      setImmediate(() => answer(ownSwarm, id, true))
    }
  )

  // ── restoring device (lost all devices, enters mnemonic) ──
  const restoreSwarm = new Hyperswarm({ bootstrap })
  t.teardown(() => restoreSwarm.destroy())

  const receivedInvite = await ask(restoreSwarm, mnemonic)

  t.is(receivedInvite, fakeInviteLink, 'restoring device received the invite link')
  t.is(requestIds.length, 1, 'own device received exactly one recovery request')
})

test('recovery: wrong mnemonic gets no response', { timeout: 30000 }, async (t) => {
  const testnet = await createTestnet(3)
  const { bootstrap } = testnet
  t.teardown(() => testnet.destroy())

  const mnemonic = Identity.generateMnemonic()
  const identity = await Identity.from(mnemonic)
  const identityPublicKey = identity.identityPublicKey
  identity.clear()

  const ownSwarm = new Hyperswarm({ bootstrap })
  t.teardown(() => ownSwarm.destroy())

  listen(ownSwarm, mnemonic, identityPublicKey, async () => ({ invite: 'x' }), () => {})

  const restoreSwarm = new Hyperswarm({ bootstrap })
  t.teardown(() => restoreSwarm.destroy())

  // Different mnemonic → different topic → own device never sees it
  const wrongMnemonic = Identity.generateMnemonic()
  const err = await ask(restoreSwarm, wrongMnemonic, { timeout: 5000 }).then(() => null, (e) => e)
  t.ok(err instanceof Error, 'wrong mnemonic times out with an error')
})

test('recovery: own device can deny the request', { timeout: 30000 }, async (t) => {
  const testnet = await createTestnet(3)
  const { bootstrap } = testnet
  t.teardown(() => testnet.destroy())

  const mnemonic = Identity.generateMnemonic()
  const identity = await Identity.from(mnemonic)
  const identityPublicKey = identity.identityPublicKey
  identity.clear()

  const ownSwarm = new Hyperswarm({ bootstrap })
  t.teardown(() => ownSwarm.destroy())

  listen(
    ownSwarm,
    mnemonic,
    identityPublicKey,
    async () => ({ invite: 'x' }),
    (id) => setImmediate(() => answer(ownSwarm, id, false))  // deny
  )

  const restoreSwarm = new Hyperswarm({ bootstrap })
  t.teardown(() => restoreSwarm.destroy())

  const err = await ask(restoreSwarm, mnemonic).then(() => null, (e) => e)
  t.ok(err instanceof Error, 'denial produces an error')
  t.ok(err.message.includes('denied'), 'error message mentions denial')
})

// ─── integration: full pairing handshake ─────────────────────────────────────

test('host ↔ joiner pairing completes', { timeout: 30000 }, async (t) => {
  const testnet = await createTestnet(3)
  const { bootstrap } = testnet
  t.teardown(() => testnet.destroy())

  const encryptionKey = crypto.randomBytes(32)
  const discoveryKey = crypto.randomBytes(32)

  // ── host setup ──
  const hostStore = tmpStore('host')
  const hostSwarm = await makeSwarm(bootstrap)
  t.teardown(() => Promise.all([hostSwarm.destroy(), hostStore.close()]))

  const hostInviteStore = new MemoryInviteStore()
  const hostDeviceStore = new MemoryDeviceStore()

  let hostLocalCore = null
  const hostAuth = new HyperAuth({
    store: hostStore,
    swarm: hostSwarm,
    encryptionKey,
    discoveryKey,
    inviteStore: hostInviteStore,
    deviceStore: hostDeviceStore,
    localCore: () => hostLocalCore,
    verdict: async () => VERDICT.MEMBER
  })
  t.teardown(() => hostAuth.close())

  // ── joiner setup ──
  const joinerStore = tmpStore('joiner')
  const joinerSwarm = await makeSwarm(bootstrap)
  t.teardown(() => Promise.all([joinerSwarm.destroy(), joinerStore.close()]))

  const joinerInviteStore = new MemoryInviteStore()
  const joinerDeviceStore = new MemoryDeviceStore()

  const joinerAuth = new HyperAuth({
    store: joinerStore,
    swarm: joinerSwarm,
    encryptionKey: crypto.randomBytes(32), // joiner does not know the key yet
    discoveryKey,
    inviteStore: joinerInviteStore,
    deviceStore: joinerDeviceStore,
    localCore: () => null,
    verdict: async () => VERDICT.OPEN
  })
  t.teardown(() => joinerAuth.close())

  // ── create invite ──
  const invite = await hostAuth.createInvite()
  t.ok(invite.invite, 'invite link created')
  t.ok(isValidInviteLink(invite.invite), 'invite link is valid')

  // ── host listens for status ──
  const statusSteps = []
  hostAuth.onPairingStatus((status) => {
    statusSteps.push(status.step)
    // Auto-confirm when the code is shown
    if (status.step === 'confirmation') {
      setImmediate(() => hostAuth.confirmPairing())
    }
  })

  // ── joiner joins ──
  const result = await joinerAuth.join(invite.invite, { deviceName: 'Test Phone' })

  t.is(result.step, 'added', 'joiner received added step')
  t.ok(b4a.isBuffer(result.encryptionKey), 'joiner received encryption key')
  t.ok(b4a.equals(result.encryptionKey, encryptionKey), 'encryption key matches')
  t.ok(statusSteps.includes('done'), 'host reached done step')
})
