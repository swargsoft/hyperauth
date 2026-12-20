// Device capability flags — a comma-separated string stored on each device
// record so every peer can read what a remote device supports without a
// round-trip. New capabilities are added here; old ones are never removed so
// that older builds can still read the field.

export const CAP_AUTH_V1 = 'hyperauth1'

const capsOf = (caps) => (typeof caps === 'string' && caps ? caps.split(',') : [])

export const hasCap = (caps, cap) => capsOf(caps).includes(cap)

export const withCap = (caps, cap) => (hasCap(caps, cap) ? caps : [...capsOf(caps), cap].join(','))

export const hasAuthCap = (caps) => hasCap(caps, CAP_AUTH_V1)
