/**
 * KluchForms relay: a Cloudflare Worker that YOU run, holding the only key that
 * lets an integration read your form's responses.
 *
 * KluchForms sends it ciphertext; it decrypts here, inside your Cloudflare
 * account, and forwards the answers to your WEBHOOK_URL: plain JSON for Zapier,
 * Make, n8n or your API; a chat message for Slack, Discord and Google Chat. KluchForms never sees the plaintext or where it goes.
 *
 * Nothing to copy from KluchForms: on first start the relay makes its own key
 * pair and keeps the private key in a Durable Object in your account. When you
 * connect it, your browser seals the form's key to the relay's public key.
 *
 * Settings:
 *   WEBHOOK_URL          (secret) where decrypted responses go
 *   KLUCHFORMS_ORIGIN      (var) KluchForms to trust, default https://kluchforms.com
 *   KLUCHFORMS_PUBLIC_KEY  (var, optional) pin KluchForms's delivery key instead of
 *                        fetching it; needed when KluchForms isn't reachable
 *                        from Cloudflare, e.g. local development
 *   WEBHOOK_FORMAT       (var, optional) slack | discord | google_chat | teams | json,
 *                        when the guess from WEBHOOK_URL is wrong
 *   WEBHOOK_SERVICE      (optional service binding) deliver to another Worker in
 *                        your account; workers.dev Workers can't fetch each other by URL
 */
import { DurableObject } from 'cloudflare:workers'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { decryptSubmission, fromB64, publicKeyFor, toB64 } from './crypto'
import { bodyFor, deliveryFields, targetFor, type Readable } from './format'
import { sameBinding, validBinding, tokenMatches, type Binding } from './ownership'
import { sendClassified } from './delivery'
import { createKeyCache } from './keycache'

export interface Env {
  KEYS: DurableObjectNamespace<RelayKeys>
  WEBHOOK_URL: string
  RELAY_PAIRING_TOKEN: string
  /** Set only when the receiver guarantees deduplication by Idempotency-Key. */
  WEBHOOK_IDEMPOTENT?: string
  KLUCHFORMS_ORIGIN?: string
  KLUCHFORMS_PUBLIC_KEY?: string
  WEBHOOK_SERVICE?: Fetcher
  /** Optional: slack, discord, google_chat, teams or json. Otherwise guessed from WEBHOOK_URL. */
  WEBHOOK_FORMAT?: string
}

/**
 * Holds the relay's private key. A Durable Object gives one strongly
 * consistent copy, so two Cloudflare locations can't each create a key.
 */
export class RelayKeys extends DurableObject {
  async secretKey(): Promise<Uint8Array> {
    return this.ctx.storage.transaction(async tx => {
      const existing = await tx.get<Uint8Array>('relay_sk')
      if (existing) return new Uint8Array(existing)
      const sk = x25519.utils.randomSecretKey()
      await tx.put('relay_sk', sk)
      return sk
    })
  }
  async pair(binding: Binding): Promise<boolean> {
    return this.ctx.storage.transaction(async tx => {
      const key = `binding:${binding.integration_id}`
      // IDs are immutable, including expired/revoked bindings. Reconnect with a new ID.
      if (await tx.get(key)) return false
      await tx.put(key, { integration_id: binding.integration_id, form_id: binding.form_id, workspace_id: binding.workspace_id, expires_at: Date.now() + 90 * 86400_000, revoked: false })
      return true
    })
  }
  async bound(binding: Binding): Promise<boolean> {
    const saved = await this.ctx.storage.get<Binding & { expires_at: number; revoked: boolean }>(`binding:${binding.integration_id}`)
    return !!saved && !saved.revoked && saved.expires_at > Date.now() && sameBinding(saved, binding)
  }
  async revoke(binding: Binding): Promise<boolean> {
    return this.ctx.storage.transaction(async tx => {
      const key = `binding:${binding.integration_id}`
      const saved = await tx.get<Binding>(key)
      if (!saved || !sameBinding(saved, binding)) return false
      await tx.put(key, { ...saved, revoked: true, expires_at: 0 })
      return true
    })
  }
  async claim(key: string, idempotent: boolean): Promise<string> {
    return this.ctx.storage.transaction(async tx => {
      const saved = await tx.get<{ state: string; at: number }>(`delivery:${key}`)
      if (saved?.state === 'done') return 'done'
      // `failed`: the webhook certainly never got it, so sending again is safe.
      if (saved && saved.state !== 'failed' && !(idempotent && Date.now() - saved.at > 30_000)) return 'uncertain'
      await tx.put(`delivery:${key}`, { state: 'sending', at: Date.now() })
      return 'claimed'
    })
  }
  async finish(key: string, outcome: 'done' | 'uncertain' | 'failed'): Promise<void> {
    await this.ctx.storage.put(`delivery:${key}`, { state: outcome, at: Date.now() })
  }
  /**
   * Owner-authorized retry. `enabled`: an uncertain record was cleared;
   * `absent`/`failed`: nothing to clear, a retry is already safe; `done`: the
   * webhook got it, a retry is answered as a duplicate; `running`: a send may
   * still be in flight (under a minute old), so nothing changes.
   */
  async retry(key: string): Promise<'enabled' | 'absent' | 'failed' | 'done' | 'running'> {
    return this.ctx.storage.transaction(async tx => {
      const saved = await tx.get<{ state: string; at: number }>(`delivery:${key}`)
      if (!saved) return 'absent'
      if (saved.state === 'done' || saved.state === 'failed') return saved.state
      if (Date.now() - saved.at < 60_000) return 'running'
      await tx.delete(`delivery:${key}`)
      return 'enabled'
    })
  }
}

async function relaySecretKey(env: Env): Promise<Uint8Array> {
  return env.KEYS.get(env.KEYS.idFromName('relay')).secretKey()
}

/** One cache per KluchForms origin (a Worker's env does not change between requests). */
const keyCaches = new Map<string, ReturnType<typeof createKeyCache>>()

/**
 * KluchForms's Ed25519 delivery key: pinned by config, else fetched and
 * cached. `forceRefresh` (after a failed signature) is rate-limited inside
 * the cache, so forged requests cannot make the relay refetch every time.
 */
async function kluchformsKey(env: Env, forceRefresh = false): Promise<Uint8Array> {
  if (env.KLUCHFORMS_PUBLIC_KEY) return fromB64(env.KLUCHFORMS_PUBLIC_KEY)
  const origin = (env.KLUCHFORMS_ORIGIN || 'https://kluchforms.com').replace(/\/$/, '')
  let cache = keyCaches.get(origin)
  if (!cache) {
    cache = createKeyCache(async () => {
      const res = await fetch(`${origin}/.well-known/kluchforms-delivery-key`)
      if (!res.ok) throw new Error(`could not fetch KluchForms key (HTTP ${res.status})`)
      const body = (await res.json()) as { public_key: string }
      return fromB64(body.public_key)
    })
    keyCaches.set(origin, cache)
  }
  return cache(forceRefresh)
}

type Field = { id: string; type: string; label: string }

type Delivery = {
  integration_id: string
  workspace_id: string
  form: { id: string; title: string; schema: { fields?: Field[] } }
  submission: { id: string; key_version: number; sealed_key: string; ciphertext: string; created_at: number }
  sealed_form_sk: string
}

const MAX_SKEW_SECS = 300
const LAYOUT = new Set(['heading', 'text', 'divider', 'link'])

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

/** Turns decrypted answers into { question, answer } rows, in form order. */
function readable(delivery: Delivery, answers: Record<string, unknown>) {
  const fields = (delivery.form.schema.fields ?? []).filter((f) => !LAYOUT.has(f.type))
  for (const id of Object.keys(answers)) if (!fields.some(f => f.id === id)) fields.push({ id, type: 'unknown', label: `Archived field (${id})` })
  return fields.map((f) => {
    let value = answers[f.id] ?? null
    // File answers carry a decryption key: forward name/type/size only.
    if (Array.isArray(value) && value.some(x => x && typeof x === 'object' && 'file_id' in x)) {
      value = value.map((x: Record<string, unknown>) => ({ name: x.name, type: x.type, size: x.size }))
    }
    return { id: f.id, question: f.label, type: f.type, answer: value }
  })
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)

    // Health check: KluchForms compares this public key with the one it
    // registered, so a mistyped URL or someone else's relay is refused.
    if (request.method === 'GET' && url.pathname === '/') {
      return json({
        service: 'kluchforms-relay',
        ok: true,
        pairing_required: true,
        webhook_configured: Boolean(env.WEBHOOK_URL),
        webhook_kind: env.WEBHOOK_URL ? targetFor(env.WEBHOOK_URL, env.WEBHOOK_FORMAT) : null,
      })
    }

    const ownerPath = ['/key', '/pair', '/retry'].includes(url.pathname)
    if (ownerPath) {
      if (!(await tokenMatches(request.headers.get('authorization'), env.RELAY_PAIRING_TOKEN))) return json({ error: 'owner pairing code required' }, 403)
      if (url.pathname === '/key' && request.method === 'POST') return json({ service: 'kluchforms-relay', public_key: toB64(publicKeyFor(await relaySecretKey(env))), webhook_configured: Boolean(env.WEBHOOK_URL) })
      if (request.method !== 'POST') return json({ error: 'method not allowed' }, 405)
      const text = await limitedText(request)
      if (text === null) return json({ error: 'request too large' }, 413)
      let data: Binding & { submission_id?: string }
      try { data = JSON.parse(text) } catch { return json({ error: 'invalid JSON' }, 400) }
      if (!validBinding(data)) return json({ error: 'invalid binding' }, 400)
      const state = env.KEYS.get(env.KEYS.idFromName('relay'))
      if (url.pathname === '/pair') return await state.pair(data) ? json({ paired: true, expires_in_days: 90 }) : json({ error: 'binding already exists; reconnect with a new integration' }, 409)
      if (!(await state.bound(data)) || !data.submission_id || data.submission_id.length > 128) return json({ error: 'invalid retry' }, 400)
      const outcome = await state.retry(`${data.integration_id}:${data.submission_id}`)
      return outcome === 'running' ? json({ error: 'delivery may still be running; try again in a minute', state: outcome }, 409) : json({ retry_enabled: true, state: outcome })
    }
    if (request.method !== 'POST' || !['/deliver', '/revoke'].includes(url.pathname)) return json({ error: 'not found' }, 404)
    if (!env.WEBHOOK_URL && url.pathname === '/deliver') return json({ error: 'WEBHOOK_URL is not set' }, 500)

    // Only KluchForms can make the relay decrypt: deliveries carry an Ed25519
    // signature over "<timestamp>.<body>" from KluchForms's delivery key.
    const body = await limitedText(request)
    if (body === null) return json({ error: 'request too large' }, 413)
    const ts = Number(request.headers.get('x-kluchforms-timestamp') ?? '0')
    const sigB64 = request.headers.get('x-kluchforms-signature') ?? ''
    if (!ts || Math.abs(Date.now() / 1000 - ts) > MAX_SKEW_SECS) return json({ error: 'stale request' }, 401)
    const message = new TextEncoder().encode(`${ts}.${body}`)
    let sig: Uint8Array
    try {
      sig = fromB64(sigB64)
    } catch {
      return json({ error: 'bad signature' }, 401)
    }
    const verify = async (refresh: boolean) => {
      try {
        return sig.length === 64 && ed25519.verify(sig, message, await kluchformsKey(env, refresh))
      } catch {
        return false
      }
    }
    // One refetch covers KluchForms rotating its key.
    if (!(await verify(false)) && !(await verify(true))) return json({ error: 'bad signature' }, 401)

    let delivery: Delivery
    try { delivery = JSON.parse(body) } catch { return json({ error: 'invalid JSON' }, 400) }
    const binding = { integration_id: delivery.integration_id, workspace_id: delivery.workspace_id, form_id: delivery.form?.id }
    if (!validBinding(binding)) return json({ error: 'invalid binding' }, 400)
    const state = env.KEYS.get(env.KEYS.idFromName('relay'))
    if (url.pathname === '/revoke') return await state.revoke(binding) ? json({ revoked: true }) : json({ error: 'unknown binding' }, 403)
    if (!(await state.bound(binding))) return json({ error: 'unpaired, expired, or revoked relay; reconnect using the owner pairing code' }, 403)
    if (!delivery.submission?.id || delivery.submission.id.length > 128) return json({ error: 'invalid submission' }, 400)
    let answers: Record<string, unknown>
    let submittedAt: number
    try {
      const envelope = decryptSubmission(await relaySecretKey(env), {
        form_id: delivery.form.id, key_version: delivery.submission.key_version,
        sealed_form_sk: delivery.sealed_form_sk, sealed_key: delivery.submission.sealed_key,
        ciphertext: delivery.submission.ciphertext,
      })
      answers = envelope.answers
      submittedAt = envelope.submitted_at
      delivery.form.schema = { fields: deliveryFields(delivery.form.schema?.fields, envelope.schema?.fields) }
    } catch {
      return json({ error: 'could not decrypt; reconnect this relay' }, 422)
    }
    const deliveryId = `${delivery.integration_id}:${delivery.submission.id}`
    const claim = await state.claim(deliveryId, env.WEBHOOK_IDEMPOTENT === '1')
    if (claim === 'done') return json({ delivered: true, duplicate: true })
    if (claim !== 'claimed') return json({ error: 'delivery outcome uncertain; owner must verify receiver and authorize retry' }, 409)

    const out: Readable = {
      source: 'kluchforms',
      form: { id: delivery.form.id, title: delivery.form.title },
      submission_id: delivery.submission.id,
      submitted_at: new Date(submittedAt || delivery.submission.created_at * 1000).toISOString(),
      answers: readable(delivery, answers),
    }
    const payload = JSON.stringify(bodyFor(targetFor(env.WEBHOOK_URL, env.WEBHOOK_FORMAT), out))
    const send = (body: ReadableStream<Uint8Array>) => {
      const init = {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'user-agent': 'kluchforms-relay/2', 'idempotency-key': `kluchforms:${deliveryId}` },
        // Shorter than KluchForms's 15 s wait for the relay, so it hears the outcome.
        signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
        body,
      }
      return env.WEBHOOK_SERVICE ? env.WEBHOOK_SERVICE.fetch(env.WEBHOOK_URL, init) : fetch(env.WEBHOOK_URL, init)
    }
    return deliveryResponse(await sendClassified(send, payload), deliveryId, state, env.WEBHOOK_IDEMPOTENT === '1')
  },
}

const WEBHOOK_TIMEOUT_MS = 10_000

/**
 * Records the outcome and tells KluchForms what to do: 200 done; 503 retry
 * later (the webhook never got it); 409 hold for the owner (it may have).
 */
export async function deliveryResponse(
  outcome: Awaited<ReturnType<typeof sendClassified>>,
  deliveryId: string,
  state: { finish(key: string, outcome: 'done' | 'uncertain' | 'failed'): Promise<void> },
  idempotent: boolean,
): Promise<Response> {
  if (outcome.kind === 'delivered') {
    await state.finish(deliveryId, 'done')
    return json({ delivered: true, webhook_status: outcome.status })
  }
  if (outcome.kind === 'failed') {
    await state.finish(deliveryId, 'failed')
    return json({ delivered: false, retryable: true, webhook_status: outcome.status ?? null, error: 'webhook not reached; retry later' }, 503)
  }
  await state.finish(deliveryId, 'uncertain')
  return json({ delivered: false, webhook_status: outcome.status ?? null, error: 'downstream outcome uncertain' }, idempotent ? 502 : 409)
}

async function limitedText(request: Request): Promise<string | null> {
  const reader = request.body?.getReader()
  if (!reader) return ''
  const chunks: Uint8Array[] = []; let size = 0
  while (true) {
    const part = await reader.read(); if (part.done) break
    size += part.value.byteLength
    if (size > 2 * 1024 * 1024) { await reader.cancel(); return null }
    chunks.push(part.value)
  }
  const all = new Uint8Array(size); let offset = 0
  for (const chunk of chunks) { all.set(chunk, offset); offset += chunk.length }
  return new TextDecoder().decode(all)
}
