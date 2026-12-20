// In-memory invite storage adapter — useful for tests and simple apps.
// Replace with a HyperDB/Hyperbee adapter in production.

export class MemoryInviteStore {
  constructor() {
    this._value = null
  }
  async get() { return this._value }
  async set(value) { this._value = value }
  async remove() { this._value = null }
}

// In-memory device store adapter.
export class MemoryDeviceStore {
  constructor() {
    this._map = new Map()
  }
  async get(key) { return this._map.get(key) ?? null }
  async getAll() { return [...this._map.entries()].map(([key, value]) => ({ key, ...value })) }
  async set(key, value) { this._map.set(key, value) }
  async remove(key) { this._map.delete(key) }
}
