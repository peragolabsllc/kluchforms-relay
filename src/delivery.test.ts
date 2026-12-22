import test from 'node:test'
import assert from 'node:assert/strict'
import { classifyStatus, sendClassified } from './delivery.ts'

const payload = JSON.stringify({ hello: 'world' })

test('a failure before the body is taken is a definite, retryable failure', async () => {
  // Connection refused, DNS or TLS failure: fetch rejects without reading the body.
  assert.deepEqual(await sendClassified(async () => { throw new TypeError('connect ECONNREFUSED') }, payload), { kind: 'failed' })
  // Timeout while still connecting.
  assert.deepEqual(
    await sendClassified(() => new Promise((_, reject) => setTimeout(() => reject(new DOMException('timed out', 'TimeoutError')), 5)), payload),
    { kind: 'failed' },
  )
})

test('a failure after the body was handed over is uncertain', async () => {
  const outcome = await sendClassified(async (body) => {
    const text = await new Response(body).text()
    assert.equal(text, payload)
    throw new DOMException('timed out', 'TimeoutError')
  }, payload)
  assert.deepEqual(outcome, { kind: 'uncertain' })
})

test('receiver statuses: 2xx delivered, "not processed" statuses retryable, others uncertain', async () => {
  const reply = (status: number) => sendClassified(async (body) => { await new Response(body).text(); return new Response(status === 204 ? null : 'x', { status }) }, payload)
  assert.deepEqual(await reply(204), { kind: 'delivered', status: 204 })
  for (const s of [408, 425, 429, 503]) assert.deepEqual(await reply(s), { kind: 'failed', status: s })
  for (const s of [400, 404, 500, 502, 504]) assert.deepEqual(await reply(s), { kind: 'uncertain', status: s })
  assert.equal(classifyStatus(200).kind, 'delivered')
})
