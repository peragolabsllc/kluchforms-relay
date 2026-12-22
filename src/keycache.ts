/**
 * Caches KluchForms's Ed25519 delivery key.
 *
 * A delivery whose signature fails is retried once with a fresh key, which
 * covers KluchForms rotating it. Anyone can send a bad signature, though, so
 * forced refreshes are limited to one per `minForceGapMs`: otherwise each
 * forged request would make this relay fetch the key again, hammering
 * KluchForms and spending the owner's Worker request quota.
 */
export type KeyFetcher = () => Promise<Uint8Array>

export function createKeyCache(
  fetchKey: KeyFetcher,
  { maxAgeMs = 3600_000, minForceGapMs = 300_000, now = () => Date.now() } = {},
) {
  let cached: { key: Uint8Array; at: number } | null = null
  let lastForced = -Infinity
  let inflight: Promise<Uint8Array> | null = null

  const refresh = () => {
    // One fetch at a time: concurrent requests share it.
    inflight ??= fetchKey()
      .then((key) => {
        cached = { key, at: now() }
        return key
      })
      .finally(() => {
        inflight = null
      })
    return inflight
  }

  return async function get(force = false): Promise<Uint8Array> {
    const t = now()
    if (cached && !force && t - cached.at < maxAgeMs) return cached.key
    if (cached && force) {
      if (t - lastForced < minForceGapMs) return cached.key
      lastForced = t
    }
    return refresh()
  }
}
