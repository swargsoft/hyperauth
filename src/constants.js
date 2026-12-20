// Namespaces — every derivation is domain-separated so keys from one context
// cannot be confused with keys from another, even if the inputs are the same.
export const NS = {
  joinProof: 'hyperauth/join-proof/v1',
  hostBox: 'hyperauth/host-box/v1',
  keyMask: 'hyperauth/key-mask/v1',
  pairingCode: 'hyperauth/pairing-code/v1'
}

// Invite link format: <scheme>://<namespace>/<hex-invite>?v=<version>&h=<host-box-hex>
export const INVITE_SCHEME = 'hyperauth'
export const INVITE_VERSION = 1

// Pairing timeouts
export const PAIRING_TIMEOUT_MS = 180_000
export const INVITE_EXPIRY_MS = 10 * 60 * 1000   // 10 minutes
export const INVITE_POLL_MS = 800

// Argon2id parameters for the human-visible pairing code
export const PAIRING_CODE_OPSLIMIT = 3
export const PAIRING_CODE_MEMLIMIT = 32 * 1024 * 1024

// Device capability flags — comma-separated string on the device record
export const CAP_AUTH_V1 = 'hyperauth1'

// Error codes surfaced to callers
export const ERR = {
  HOST_UNVERIFIED: 'HOST_UNVERIFIED',
  JOINER_OUTDATED: 'JOINER_OUTDATED',
  HOST_OUTDATED: 'HOST_OUTDATED',
  INVITE_EXPIRED: 'INVITE_EXPIRED',
  INVITE_REMOVED: 'INVITE_REMOVED',
  PAIRING_REJECTED: 'PAIRING_REJECTED',
  PAIRING_TIMEOUT: 'PAIRING_TIMEOUT'
}

// Recovery timeouts and retry schedule
export const RECOVERY_TIMEOUT_MS = 110_000
export const RECOVERY_LOOK_AGAIN_MS = [3000, 7000, 15000, 30000, 30000]
export const RECOVERY_ANNOUNCE_AGAIN_MS = [10000, 20000, 30000]
