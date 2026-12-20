// DeviceRegistry — tracks the set of devices that belong to a session.
//
// Devices are stored as plain objects in the pluggable store. The registry
// does not own the store — it delegates all persistence to the store adapter
// provided by the caller. This keeps it decoupled from Autobase, HyperDB, or
// any other storage backend.
//
// Each device record:
//   { key, title, deviceType, platform, localKey, caps, addedAt, updatedAt }
//
// `localKey` is the hex writer key of the device's Autobase local core.
// `key` is a random hex identifier for the record itself (not the writer key).

import b4a from 'b4a'
import crypto from 'bare-crypto'
import { platform } from 'bare-os'
import { withCap, CAP_AUTH_V1 } from '../crypto/caps.js'

const DEVICE_NAME_MAX = 40

function sanitize(name) {
  return String(name || '').replace(/\s+/g, ' ').trim().slice(0, DEVICE_NAME_MAX)
}

export class DeviceRegistry {
  // store — { get(key), getAll(), set(key, value), remove(key) }
  //   All methods may be async.
  constructor(store) {
    this._store = store
  }

  async add({ title, deviceType, platform: plat, localKey }) {
    const key = b4a.toString(crypto.randomBytes(32), 'hex')
    const now = Date.now()
    const value = {
      title: sanitize(title),
      deviceType: deviceType || (plat === 'ios' || plat === 'android' ? 'mobile' : 'desktop'),
      platform: plat || platform(),
      localKey,
      caps: CAP_AUTH_V1,
      addedAt: now,
      updatedAt: now
    }
    await this._store.set(key, value)
    return { key, ...value }
  }

  async update({ key, title }) {
    const existing = await this._store.get(key)
    if (!existing) return false
    await this._store.set(key, { ...existing, title: sanitize(title), updatedAt: Date.now() })
    return true
  }

  async remove(key) {
    await this._store.remove(key)
  }

  async get(key) {
    return this._store.get(key)
  }

  async getAll() {
    return this._store.getAll()
  }

  async findByLocalKey(localKeyHex) {
    const all = await this.getAll()
    return all.find((d) => d.value?.localKey === localKeyHex || d.localKey === localKeyHex) || null
  }

  // Publish this device's swarm key and caps so peers can see it is online.
  async publishPresence({ key, swarmKey }) {
    const existing = await this._store.get(key)
    if (!existing) return
    const caps = withCap(existing.caps || existing.value?.caps || '', CAP_AUTH_V1)
    const record = existing.value || existing
    await this._store.set(key, {
      ...record,
      caps,
      swarmKey: swarmKey || record.swarmKey,
      lastSeenAt: Date.now(),
      updatedAt: Date.now()
    })
  }
}
