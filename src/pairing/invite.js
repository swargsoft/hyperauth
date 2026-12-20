// Invite link encoding/decoding.
//
// Format: hyperauth://<namespace>/<hex-invite>?v=<version>&h=<host-box-hex>
//
// The host box hex is embedded so the joiner can verify the answering device
// actually holds the vault key before accepting the encryption key it sends.
// Without it, any device that intercepts the invite could answer and send a
// wrong key — the joiner would open an empty vault instead of the real one.

import b4a from 'b4a'
import { INVITE_SCHEME, INVITE_VERSION } from '../constants.js'

const HEX64 = /^[0-9a-f]{64}$/i
const HEXMIN = /^[0-9a-f]{64,}$/i

export function encodeInvite({ invite, hostBox, namespace = 'default' }) {
  const inviteHex = b4a.isBuffer(invite) ? b4a.toString(invite, 'hex') : invite
  const hostBoxHex = b4a.isBuffer(hostBox) ? b4a.toString(hostBox, 'hex') : hostBox
  if (!HEXMIN.test(inviteHex) || !HEX64.test(hostBoxHex)) {
    throw new Error('encodeInvite: invalid invite or hostBox')
  }
  return `${INVITE_SCHEME}://${namespace}/${inviteHex}?v=${INVITE_VERSION}&h=${hostBoxHex}`
}

export function decodeInvite(link) {
  const s = String(link || '').trim()
  if (!s.startsWith(INVITE_SCHEME + '://')) return null
  const rest = s.slice(INVITE_SCHEME.length + 3)
  const slashIdx = rest.indexOf('/')
  if (slashIdx < 0) return null
  const namespace = rest.slice(0, slashIdx)
  const afterSlash = rest.slice(slashIdx + 1)
  const qIdx = afterSlash.indexOf('?')
  const inviteHex = qIdx < 0 ? afterSlash : afterSlash.slice(0, qIdx)
  const query = qIdx < 0 ? '' : afterSlash.slice(qIdx + 1)
  if (!inviteHex || !/^[0-9a-f]+$/i.test(inviteHex)) return null
  const params = {}
  for (const part of query.split('&')) {
    const i = part.indexOf('=')
    if (i > 0) params[part.slice(0, i)] = part.slice(i + 1)
  }
  const hostBox = params.h && HEX64.test(params.h) ? b4a.from(params.h, 'hex') : null
  return { namespace, invite: b4a.from(inviteHex, 'hex'), hostBox, version: Number(params.v) || 1 }
}

export function isValidInviteLink(link) {
  const decoded = decodeInvite(link)
  return !!(decoded && decoded.hostBox)
}
