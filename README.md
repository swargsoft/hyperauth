# @swargsoft/hyperauth

Authentication and multi-device pairing for Pears-stack apps. Works on desktop, mobile, and terminal — anywhere the Bare runtime runs.

- **Invite-based pairing** — host creates a 10-minute `hyperauth://` link. Joiner scans it (QR or deep link). An Argon2id-derived emoji code lets both sides confirm they are talking to each other before the encryption key is released.
- **Key masking** — the encryption key is never sent in the clear. It is XOR'd with a mask derived from a Diffie-Hellman exchange between one-time box keys, so only the intended joiner can unmask it.
- **MemberGate** — every Hyperswarm connection is gated by a Noise-session-bound cryptographic proof. Removed devices are evicted with a configurable grace period.
- **DeviceRegistry** — tracks devices with pluggable storage. Bring your own HyperDB/Hyperbee adapter or use the built-in in-memory adapter for tests.

## Install

```sh
npm install @swargsoft/hyperauth
```

Requires the [Bare](https://github.com/nicolo-ribaudo/bare) runtime (`bare-crypto`, `bare-os`). If you are building a Pear app this is already available.

## Pairing flow

```
Host                                    Joiner
────                                    ──────
createInvite()
  → hyperauth://default/<invite>?h=<hostBox>
                                        join(inviteLink)
                                          derives localKey + joinerBox
                                          sends { key, box, proof, deviceName }
onPairingStatus('connected')
onPairingStatus('authenticating')
  verifies joiner userData
  computes pairingCode (Argon2id)
onPairingStatus('confirmation')         onCode(pairingCode)
  ← user confirms on host UI
confirmPairing()
onPairingStatus('authorizing')
  sends masked encryptionKey
onPairingStatus('done')                 result.step === 'added'
                                        result.encryptionKey  ← open vault
```

Returning devices that can prove their writer key skip the confirmation dialog and are auto-confirmed.

## Usage

### Host side

```js
import Corestore from 'corestore'
import Hyperswarm from 'hyperswarm'
import { HyperAuth, MemoryInviteStore, MemoryDeviceStore, VERDICT } from '@swargsoft/hyperauth'

const store = new Corestore('./data')
const swarm = new Hyperswarm()

const auth = new HyperAuth({
  store,
  swarm,
  encryptionKey,          // Buffer(32) — your vault/session encryption key
  discoveryKey,           // Buffer(32) — your Autobase discovery key
  inviteStore: new MemoryInviteStore(),
  deviceStore: new MemoryDeviceStore(),
  localCore: () => autobase.local,
  verdict: async (writerKey) => {
    const known = await myDeviceStore.get(writerKey.toString('hex'))
    return known ? VERDICT.MEMBER : VERDICT.REMOVED
  }
})

// Create an invite link and share it (QR code, copy-paste, deep link, etc.)
const invite = await auth.createInvite()
console.log(invite.invite)  // hyperauth://default/<hex>?v=1&h=<hex>

// Listen for pairing events
auth.onPairingStatus((status) => {
  switch (status.step) {
    case 'confirmation':
      // Show status.code to the user and wait for them to confirm
      console.log('Pairing code:', status.code)
      console.log('Device:', status.deviceName, 'on', status.platform)
      auth.confirmPairing()   // or auth.rejectPairing() to deny
      break
    case 'done':
      // Joiner is confirmed — wire them into your Autobase
      autobase.addWriter(Buffer.from(status.joiner.keyHex, 'hex'))
      auth.devices.add({ title: status.joiner.deviceName, localKey: status.joiner.keyHex })
      break
    case 'expired':
    case 'rejected':
    case 'error':
      console.error('Pairing failed:', status.step, status.reason)
      break
  }
})
```

### Joiner side

```js
import Corestore from 'corestore'
import Hyperswarm from 'hyperswarm'
import { HyperAuth, MemoryInviteStore, MemoryDeviceStore, VERDICT } from '@swargsoft/hyperauth'

const store = new Corestore('./data')
const swarm = new Hyperswarm()

const auth = new HyperAuth({
  store,
  swarm,
  encryptionKey: crypto.randomBytes(32),  // placeholder — replaced after pairing
  discoveryKey,
  inviteStore: new MemoryInviteStore(),
  deviceStore: new MemoryDeviceStore(),
  localCore: () => null,
  verdict: async () => VERDICT.OPEN
})

const result = await auth.join(inviteLink, {
  deviceName: 'My Phone',
  onCode: (code) => console.log('Confirm this code on the host:', code)
})

if (result.step === 'added') {
  // Open your vault with the received key
  const vault = new Corestore('./vault', { encryptionKey: result.encryptionKey })
  // result.localKey — this device's Autobase writer key
}
```

### Device management

```js
// Add a device record after pairing
await auth.devices.add({ title: 'My Desktop', localKey: writerKeyHex })

// List all devices
const devices = await auth.devices.getAll()
// [{ key, title, localKey, addedAt }, ...]

// Remove a device (triggers eviction via MemberGate)
await auth.devices.remove(key)
```

### Lifecycle

```js
await auth.suspend()        // call before app goes to background
await auth.resume(newSwarm) // call after app comes back (pass new swarm if rebuilt)
await auth.close()          // call on shutdown
```

## API reference

### `new HyperAuth(options)`

| Option | Type | Description |
|---|---|---|
| `store` | `Corestore` | Corestore for this peer |
| `swarm` | `Hyperswarm` | Hyperswarm instance (caller owns it) |
| `encryptionKey` | `Buffer(32)` | Vault/session encryption key |
| `discoveryKey` | `Buffer(32)` | Autobase discovery key |
| `inviteStore` | `InviteStore` | Pluggable invite storage |
| `deviceStore` | `DeviceStore` | Pluggable device storage |
| `localCore` | `() => Hypercore\|null` | Returns this peer's local writer core |
| `verdict` | `async (writerKey) => VERDICT` | Called per connection to decide membership |

### `VERDICT`

| Value | Meaning |
|---|---|
| `VERDICT.MEMBER` | Known, trusted writer — admit immediately |
| `VERDICT.OPEN` | Unknown writer — admit without proof (use during pairing) |
| `VERDICT.REMOVED` | Revoked writer — send removal notice, evict after grace period |
| `VERDICT.DEPARTED` | Writer left voluntarily — evict after longer grace period |
| `VERDICT.UNKNOWN` | Cannot determine — evict if already admitted, destroy otherwise |

### Pairing status steps

| Step | When |
|---|---|
| `connected` | Joiner reached the host |
| `authenticating` | Host is verifying joiner userData |
| `confirmation` | Host is waiting for user to confirm the pairing code |
| `authorizing` | User confirmed — host is sending the masked key |
| `done` | Pairing complete. `status.joiner` has `{ keyHex, deviceName, platform }` |
| `expired` | Invite expired before pairing completed |
| `rejected` | Host or user rejected the joiner |
| `error` | Unexpected error. `status.reason` has the message |
| `idle` | Invite was removed or consumed |

### `join()` result steps

| Step | Meaning |
|---|---|
| `added` | Success. `result.encryptionKey` and `result.localKey` are set |
| `rejected` | Host denied the request |
| `timeout` | No response within 3 minutes |
| `host_outdated` | Host did not send a box key (older version) |
| `host_unverified` | Host box key does not match the invite |
| `error` | Unexpected error |

### `ERR` codes

```js
import { ERR } from '@swargsoft/hyperauth'

ERR.HOST_UNVERIFIED   // answering device is not the one in the invite
ERR.JOINER_OUTDATED   // joiner did not send a box key
ERR.INVITE_EXPIRED    // invite TTL elapsed
ERR.INVITE_REMOVED    // invite was consumed or manually removed
ERR.PAIRING_REJECTED  // host denied the candidate
ERR.PAIRING_TIMEOUT   // no response within PAIRING_TIMEOUT_MS
```

## Storage adapters

`@swargsoft/hyperauth` owns no storage. Provide adapters that match these interfaces:

**InviteStore**
```js
{
  get()           // → { id, invite, publicKey, discoveryKey, expires } | null
  set(value)      // → void
  remove()        // → void
}
```

**DeviceStore**
```js
{
  get(key)        // → { title, localKey, ... } | null
  getAll()        // → [{ key, title, localKey, ... }]
  set(key, value) // → void
  remove(key)     // → void
}
```

### Example: Hyperbee adapter

```js
class HyperbeeInviteStore {
  constructor(bee) { this._bee = bee }
  async get() {
    const node = await this._bee.get('invite')
    return node ? JSON.parse(node.value) : null
  }
  async set(value) { await this._bee.put('invite', JSON.stringify(value)) }
  async remove() { await this._bee.del('invite') }
}
```

For Autobase-backed storage, write invite/device records as ops into your `apply` handler so all peers converge on the same state.

## Advanced

### Use primitives directly

```js
import {
  HostPairing,
  requestToJoin,
  MemberGate,
  DeviceRegistry,
  encodeInvite,
  decodeInvite,
  pairingCode,
  maskedReply,
  unmaskReply
} from '@swargsoft/hyperauth'
```

`HyperAuth` is a thin wrapper. If you need to wire things differently (e.g. one swarm serving multiple vaults), use the primitives directly.

## Tests

```sh
npm test
```

Requires the `bare` runtime. Runs a full host ↔ joiner handshake on a local `@hyperswarm/testnet`.

## License

MIT © [SwargSoft](https://github.com/swargsoft)
