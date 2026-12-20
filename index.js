// hyperauth — public API surface

export { HyperAuth } from './HyperAuth.js'

// Pairing
export { HostPairing } from './src/pairing/HostPairing.js'
export { requestToJoin } from './src/pairing/join.js'
export { encodeInvite, decodeInvite, isValidInviteLink } from './src/pairing/invite.js'

// Devices
export { MemberGate, VERDICT } from './src/devices/MemberGate.js'
export { DeviceRegistry } from './src/devices/DeviceRegistry.js'

// Identity + recovery
export { Identity } from './src/identity/Identity.js'
export { ownTopic, listen, answer, ask } from './src/identity/recovery.js'

// Crypto primitives (for advanced use / testing)
export {
  inviteHostBox,
  createJoinProof,
  provesWriterKey,
  maskedReply,
  unmaskReply,
  pairingCode,
  formatPairingCode,
  createJoinerBox
} from './src/crypto/pairing.js'
export { CAP_AUTH_V1, hasCap, withCap, hasAuthCap } from './src/crypto/caps.js'

// Store adapters
export { MemoryInviteStore, MemoryDeviceStore } from './src/store/memory.js'

// Constants
export { ERR, INVITE_EXPIRY_MS, PAIRING_TIMEOUT_MS, RECOVERY_TIMEOUT_MS } from './src/constants.js'
