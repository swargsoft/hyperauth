// HyperAuth — the top-level integration class.
//
// Wires together HostPairing, MemberGate, and DeviceRegistry into a single
// object that an application can instantiate and drive. The caller provides:
//
//   store         — Corestore
//   swarm         — Hyperswarm
//   encryptionKey — Buffer(32): the vault/session encryption key
//   discoveryKey  — Buffer(32): the Autobase discovery key
//   inviteStore   — { get, set, remove }  (use MemoryInviteStore or a HyperDB adapter)
//   deviceStore   — { get, getAll, set, remove }  (use MemoryDeviceStore or a HyperDB adapter)
//   localCore     — () => Hypercore | null  (for MemberGate proofs)
//   verdict       — async (writerKey: Buffer) => VERDICT.*
//
// Usage:
//
//   const auth = new HyperAuth({ store, swarm, encryptionKey, discoveryKey,
//                                inviteStore, deviceStore, localCore, verdict })
//
//   // Host side — create an invite and wait for a joiner
//   const invite = await auth.createInvite()
//   auth.onPairingStatus((status) => { ... })
//   // user confirms → auth.confirmPairing()
//
//   // Joiner side — consume an invite link
//   const result = await auth.join(inviteLink, { deviceName: 'My Phone' })
//
//   // Device management
//   await auth.devices.add({ title, localKey })
//   const all = await auth.devices.getAll()

import { HostPairing } from './src/pairing/HostPairing.js'
import { requestToJoin } from './src/pairing/join.js'
import { MemberGate } from './src/devices/MemberGate.js'
import { DeviceRegistry } from './src/devices/DeviceRegistry.js'

export class HyperAuth {
  constructor({
    store,
    swarm,
    encryptionKey,
    discoveryKey,
    inviteStore,
    deviceStore,
    localCore,
    verdict,
    onStatus = () => {}
  }) {
    this._store = store
    this._swarm = swarm

    this.devices = new DeviceRegistry(deviceStore)

    this._host = new HostPairing({
      store,
      swarm,
      encryptionKey,
      discoveryKey,
      storage: inviteStore,
      onStatus
    })

    this._gate = new MemberGate({
      discoveryKey,
      localCore,
      verdict,
      admit: (conn, writer) => {
        store.replicate(conn)
        this.emit('peer-admitted', writer)
      },
      onRemoved: (writer) => this.emit('peer-removed', writer)
    })

    this._listeners = new Map()

    // Wire every new swarm connection through the member gate.
    swarm.on('connection', (conn) => {
      conn.on('error', () => {})
      this._gate.add(conn)
    })
  }

  // ── pairing: host side ────────────────────────────────────────────────────

  createInvite(opts) {
    return this._host.createInvite(opts)
  }

  onPairingStatus(cb) {
    this._host._onStatus = cb
  }

  confirmPairing() {
    this._host.confirm()
  }

  rejectPairing() {
    return this._host.reject()
  }

  // ── pairing: joiner side ──────────────────────────────────────────────────

  join(inviteLink, { deviceName, onCode } = {}) {
    return requestToJoin({
      store: this._store,
      swarm: this._swarm,
      invite: inviteLink,
      deviceName,
      onCode
    })
  }

  // ── lifecycle ─────────────────────────────────────────────────────────────

  async suspend() {
    return this._host.suspend()
  }

  async resume(swarm) {
    return this._host.resume(swarm)
  }

  async close() {
    await this._host.close()
    this._gate.close()
  }

  // ── minimal event emitter ─────────────────────────────────────────────────

  on(event, cb) {
    if (!this._listeners.has(event)) this._listeners.set(event, new Set())
    this._listeners.get(event).add(cb)
    return this
  }

  off(event, cb) {
    this._listeners.get(event)?.delete(cb)
    return this
  }

  emit(event, ...args) {
    for (const cb of this._listeners.get(event) || []) {
      try { cb(...args) } catch {}
    }
  }
}
