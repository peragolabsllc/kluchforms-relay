/**
 * One webhook POST, classified by what the relay can actually know about it.
 *
 * - `delivered`: the receiver answered 2xx.
 * - `failed`: the receiver certainly did not get the request (the connection,
 *   DNS or TLS failed, or the request timed out, before the body was handed
 *   over) or it answered with a status that means "not processed, try later"
 *   (408, 425, 429, 503). Safe to retry automatically.
 * - `uncertain`: the body was handed over and then the connection failed or
 *   timed out, or the receiver answered with any other error. It may have
 *   applied the request, so only the owner can authorize a retry.
 */
export type Outcome =
  | { kind: 'delivered'; status: number }
  | { kind: 'failed'; status?: number }
  | { kind: 'uncertain'; status?: number }

/** Statuses that promise the request was not processed. */
const NOT_PROCESSED = new Set([408, 425, 429, 503])

export function classifyStatus(status: number): Outcome {
  if (status >= 200 && status < 300) return { kind: 'delivered', status }
  if (NOT_PROCESSED.has(status)) return { kind: 'failed', status }
  return { kind: 'uncertain', status }
}

type FixedLengthStreamCtor = new (length: number) => { readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array> }

/**
 * A request body that records whether the runtime has taken it. Nothing can
 * reach the receiver before the runtime reads the body, so an error while it
 * is still unread is a definite non-delivery.
 *
 * In Workers a FixedLengthStream keeps the Content-Length header (some
 * webhooks refuse chunked bodies); its writes complete only as the reader
 * consumes them. Elsewhere (tests) a pull-based ReadableStream is used.
 */
export function trackedBody(bytes: Uint8Array): { body: ReadableStream<Uint8Array>; taken: () => boolean } {
  let taken = false
  const Fixed = (globalThis as { FixedLengthStream?: FixedLengthStreamCtor }).FixedLengthStream
  if (Fixed) {
    const { readable, writable } = new Fixed(bytes.byteLength)
    const writer = writable.getWriter()
    writer.write(bytes).then(() => { taken = true; return writer.close() }).catch(() => {})
    return { body: readable, taken: () => taken }
  }
  let done = false
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (done) return
      done = true
      taken = true
      controller.enqueue(bytes)
      controller.close()
    },
  }, { highWaterMark: 0 }) // pull only when the consumer reads
  return { body, taken: () => taken }
}

/** Sends `payload` with `send` and classifies the result; never throws. */
export async function sendClassified(
  send: (body: ReadableStream<Uint8Array>) => Promise<Response>,
  payload: string,
): Promise<Outcome> {
  const { body, taken } = trackedBody(new TextEncoder().encode(payload))
  try {
    const res = await send(body)
    // The status line is all the relay needs; don't keep the connection open.
    res.body?.cancel().catch(() => {})
    return classifyStatus(res.status)
  } catch {
    return taken() ? { kind: 'uncertain' } : { kind: 'failed' }
  }
}
