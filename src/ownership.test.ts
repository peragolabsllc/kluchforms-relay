import test from 'node:test'
import assert from 'node:assert/strict'
import { registerHooks } from 'node:module'
import { tokenMatches, validBinding, sameBinding } from './ownership.ts'
registerHooks({ resolve(specifier, context, next) {
  if (specifier === 'cloudflare:workers') return { url: 'data:text/javascript,export class DurableObject { constructor(ctx) { this.ctx = ctx } }', shortCircuit: true }
  if (specifier.startsWith('./') && !specifier.endsWith('.ts') && !specifier.endsWith('.js')) return next(`${specifier}.ts`, context)
  return next(specifier, context)
} })
const { RelayKeys } = await import('./index.ts')
const binding = { integration_id: 'integration', form_id: 'form', workspace_id: 'workspace' }
function relayState() {
  const data = new Map<string, unknown>()
  const storage = { async get(key: string) { return data.get(key) }, async put(key: string, value: unknown) { data.set(key, value) }, async delete(key: string) { data.delete(key) }, async transaction(fn: (tx: unknown) => unknown) { return fn(storage) } }
  return { state: new RelayKeys({ storage } as never, {} as never), data }
}
test('owner token is required; a public key or wrong token never authenticates', async () => {
  const token = 'a'.repeat(40)
  assert.equal(await tokenMatches(null, token), false)
  assert.equal(await tokenMatches(`Bearer ${'b'.repeat(40)}`, token), false)
  assert.equal(await tokenMatches(`Bearer ${token}`, token), true)
  assert.equal(await tokenMatches('Bearer short', 'short'), false)
  assert.equal(validBinding(binding), true)
  assert.equal(validBinding({ ...binding, form_id: '../other' }), false)
  assert.equal(sameBinding(binding, { ...binding, workspace_id: 'attacker' }), false)
})
test('pairing cannot overwrite; tenant/form checks, expiry and revocation fail closed', async () => {
  const {state, data} = relayState()
  assert.equal(await state.bound(binding), false)
  assert.equal(await state.pair(binding), true)
  assert.equal(await state.pair({ ...binding, form_id: 'attacker' }), false)
  assert.equal(await state.bound(binding), true)
  assert.equal(await state.bound({ ...binding, workspace_id: 'attacker' }), false)
  const saved = data.get('binding:integration') as Record<string, unknown>
  data.set('binding:integration', {...saved, expires_at: 0})
  assert.equal(await state.bound(binding), false)
  data.set('binding:integration', saved)
  assert.equal(await state.revoke({ ...binding, form_id: 'attacker' }), false)
  assert.equal(await state.revoke(binding), true)
  assert.equal(await state.bound(binding), false)
  assert.equal(await state.pair(binding), false)
})
test('durable delivery records prevent replay and stop ambiguous downstream repeats', async () => {
  const {state, data} = relayState()
  assert.equal(await state.claim('i:s', false), 'claimed')
  assert.equal(await state.claim('i:s', false), 'uncertain')
  await state.finish('i:s', 'done')
  assert.equal(await state.claim('i:s', false), 'done')
  assert.equal(await state.retry('i:s'), 'done')
  await state.claim('i:unknown', false)
  data.set('delivery:i:unknown', { state: 'sending', at: Date.now() - 61_000 })
  assert.equal(await state.claim('i:unknown', false), 'uncertain')
  assert.equal(await state.retry('i:unknown'), 'enabled')
  assert.equal(await state.claim('i:unknown', false), 'claimed')
  data.set('delivery:i:idempotent', { state: 'sending', at: Date.now() - 31_000 })
  assert.equal(await state.claim('i:idempotent', true), 'claimed')
  // A send that certainly never reached the webhook can be claimed again at once.
  await state.finish('i:failed', 'failed')
  assert.equal(await state.claim('i:failed', false), 'claimed')
  assert.equal(await state.claim('i:failed', false), 'uncertain')
  assert.equal(await state.retry('i:fresh-sending'), 'absent')
  await state.claim('i:fresh-sending', false)
  assert.equal(await state.retry('i:fresh-sending'), 'running')
  await state.finish('i:failed2', 'failed')
  assert.equal(await state.retry('i:failed2'), 'failed')
})
test('a valid platform signature cannot inject into an unpaired or differently bound relay', async () => {
  const { default: worker } = await import('./index.ts')
  const { ed25519 } = await import('@noble/curves/ed25519.js')
  const { toB64 } = await import('./crypto.ts')
  const { state } = relayState()
  const secret=ed25519.utils.randomSecretKey()
  const token='owner-only-pairing-code-012345678901234567890'
  const env={KEYS:{get:()=>state,idFromName:()=>0},WEBHOOK_URL:'https://example.invalid',KLUCHFORMS_PUBLIC_KEY:toB64(ed25519.getPublicKey(secret)),RELAY_PAIRING_TOKEN:token} as never
  const health=await worker.fetch(new Request('https://relay.example/'),env)
  assert.equal((await health.json() as Record<string,unknown>).public_key,undefined)
  assert.equal((await worker.fetch(new Request('https://relay.example/key',{method:'POST'}),env)).status,403)
  const deliver=async (form_id:string)=>{
    const body=JSON.stringify({integration_id:binding.integration_id,workspace_id:binding.workspace_id,form:{id:form_id},submission:{id:'s'}})
    const ts=Math.floor(Date.now()/1000)
    return worker.fetch(new Request('https://relay.example/deliver',{method:'POST',headers:{'x-kluchforms-timestamp':String(ts),'x-kluchforms-signature':toB64(ed25519.sign(new TextEncoder().encode(`${ts}.${body}`),secret))},body}),env)
  }
  assert.equal((await deliver(binding.form_id)).status,403)
  const pair=await worker.fetch(new Request('https://relay.example/pair',{method:'POST',headers:{authorization:`Bearer ${token}`},body:JSON.stringify(binding)}),env)
  assert.equal(pair.status,200)
  assert.equal((await deliver('attacker-form')).status,403)
  assert.equal((await deliver(binding.form_id)).status,422,'only matching binding reaches ciphertext verification')
})
test('webhook outcomes map to retry later (503), hold for the owner (409) or done (200)', async () => {
  const { deliveryResponse } = await import('./index.ts')
  const { state, data } = relayState()
  assert.equal((await deliveryResponse({ kind: 'failed' }, 'i:a', state, false)).status, 503)
  assert.equal((data.get('delivery:i:a') as { state: string }).state, 'failed')
  assert.equal(await state.claim('i:a', false), 'claimed', 'a definite failure is retried automatically')
  assert.equal((await deliveryResponse({ kind: 'uncertain' }, 'i:b', state, false)).status, 409)
  assert.equal(await state.claim('i:b', false), 'uncertain')
  assert.equal((await deliveryResponse({ kind: 'uncertain', status: 500 }, 'i:c', state, true)).status, 502)
  assert.equal((await deliveryResponse({ kind: 'delivered', status: 200 }, 'i:d', state, false)).status, 200)
  assert.equal(await state.claim('i:d', false), 'done')
})
