import test from 'node:test'
import assert from 'node:assert/strict'
import { createKeyCache } from './keycache.ts'

function setup() {
  let t = 0
  let calls = 0
  let version = 0
  const get = createKeyCache(
    async () => {
      calls++
      return new Uint8Array([++version])
    },
    { maxAgeMs: 1000, minForceGapMs: 100, now: () => t },
  )
  return { get, calls: () => calls, tick: (ms: number) => (t += ms) }
}

test('the key is fetched once and reused until it is old', async () => {
  const c = setup()
  assert.deepEqual(await c.get(), new Uint8Array([1]))
  await c.get()
  assert.equal(c.calls(), 1)
  c.tick(1001)
  assert.deepEqual(await c.get(), new Uint8Array([2]))
  assert.equal(c.calls(), 2)
})

test('forged signatures cannot force a fetch on every request', async () => {
  const c = setup()
  await c.get()
  await c.get(true) // first forced refresh (key rotation) is allowed
  assert.equal(c.calls(), 2)
  for (let i = 0; i < 50; i++) await c.get(true)
  assert.equal(c.calls(), 2, 'later forced refreshes inside the gap use the cache')
  c.tick(101)
  await c.get(true)
  assert.equal(c.calls(), 3, 'after the gap one more refresh is allowed')
})

test('concurrent first requests share one fetch', async () => {
  const c = setup()
  await Promise.all([c.get(), c.get(), c.get(true)])
  assert.equal(c.calls(), 1)
})

test('a failed fetch is not cached', async () => {
  let fail = true
  let calls = 0
  const get = createKeyCache(async () => {
    calls++
    if (fail) throw new Error('down')
    return new Uint8Array([7])
  })
  await assert.rejects(get())
  fail = false
  assert.deepEqual(await get(), new Uint8Array([7]))
  assert.equal(calls, 2)
})
