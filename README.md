# KluchForms relay

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/peragolabsllc/kluchforms-relay)

A tiny Cloudflare Worker that **you** run to send [KluchForms](https://kluchforms.com) responses to Zapier, Make, n8n, Slack, Discord, Google Chat or your own API, without KluchForms ever being able to read them. It runs on Cloudflare's free plan.

## How it works

```
respondent's browser ──(encrypted)──▶ KluchForms ──(still encrypted, signed)──▶ your relay ──(readable JSON)──▶ your webhook
```

- KluchForms responses are end-to-end encrypted. On first start the relay **makes its own key pair** and keeps the private key in a Durable Object in **your** Cloudflare account. Nobody copies keys around.
- When you connect it, your browser seals the form's key to the relay's public key, the same way KluchForms shares a form with a teammate.
- KluchForms sends the relay ciphertext signed with KluchForms's Ed25519 key. The relay checks the signature, decrypts **inside your Cloudflare account**, and posts readable JSON to your `WEBHOOK_URL`.
- KluchForms never sees the decrypted answers, and it never learns your `WEBHOOK_URL`. The relay only reports back an HTTP status.
- Anything you send to a webhook can be read by that service. Only connect tools you trust with this data.

## Set up

1. In KluchForms, open a form → **Integrations** → **Deploy relay to my Cloudflare** (or use the button above).
2. Sign in to Cloudflare (a free account is enough). Fill in two secrets, leave the other settings as they are, then deploy:
   - **`WEBHOOK_URL`**: where responses should go, e.g. a Zapier "Catch Hook" or Slack incoming-webhook URL.
   - **`RELAY_PAIRING_TOKEN`**: an owner pairing code of at least 32 random characters that you make up, e.g. from a password manager or `openssl rand -hex 32`. Keep it: you need it to connect the relay and to retry held deliveries.
3. Copy the Worker's address (`https://kluchforms-relay.<you>.workers.dev`), paste it and your pairing code into KluchForms, and click **Connect relay**.

If Cloudflare shows **No URLs enabled**, open the Worker → **Settings → Domains & Routes** and turn on `workers.dev`.

No encryption keys to copy: the pairing code only proves to the relay that you own it, and KluchForms never stores it. A relay deployed without `RELAY_PAIRING_TOKEN` can't be connected: add the secret under **Settings → Variables and Secrets** and connect again. To send a form somewhere else, change `WEBHOOK_URL` in Cloudflare, or deploy another relay.

Command line instead:

```bash
npm install && npx wrangler deploy
npx wrangler secret put WEBHOOK_URL
npx wrangler secret put RELAY_PAIRING_TOKEN   # 32+ random characters, e.g. openssl rand -hex 32
```

For `wrangler dev`, copy `.dev.vars.example` to `.dev.vars` and fill in both.

| Setting | Kind | Meaning |
|---|---|---|
| `WEBHOOK_URL` | secret | Where decrypted responses go |
| `KLUCHFORMS_ORIGIN` | var | The KluchForms to trust (default `https://kluchforms.com`) |
| `KLUCHFORMS_PUBLIC_KEY` | var | Optional: pin KluchForms's delivery key instead of fetching it (local testing) |
| `RELAY_PAIRING_TOKEN` | secret | Owner pairing code (32+ random characters). Entered in KluchForms to connect the relay and to authorize retries; KluchForms never stores it |
| `WEBHOOK_IDEMPOTENT` | var | Optional: `1` only if your receiver deduplicates by `Idempotency-Key` |

**Your webhook is another Worker in the same account?** Cloudflare doesn't let one `workers.dev` Worker call another by URL. Add a service binding named `WEBHOOK_SERVICE` to that Worker, and the relay will deliver through it.

## What your webhook receives

**Slack** (`hooks.slack.com/services/…`), **Discord** (`discord.com/api/webhooks/…`), **Google Chat** (`chat.googleapis.com/…`) and **Microsoft Teams** (Teams Workflows webhooks, or older `*.webhook.office.com` connectors) get a chat message listing each question and answer. Long responses are cut to the chat's size limit. Teams messages also carry the plain `fields` below, for Power Automate flows on the same address.

If the format is guessed wrong, set the variable `WEBHOOK_FORMAT` to `slack`, `discord`, `google_chat`, `teams` or `json`.

Everything else (Zapier, Make, n8n, your API) gets this JSON:

```json
{
  "source": "kluchforms",
  "form": { "id": "…", "title": "Patient intake" },
  "submission_id": "…",
  "submitted_at": "2026-09-28T19:30:00.000Z",
  "fields": {
    "Full name": "Robin",
    "Symptoms": ["Cough", "Fever"],
    "Insurance card": ["card.jpg"]
  }
}
```

Question labels come from the form as KluchForms saved it when the response arrived. The copy of the form inside the respondent's encrypted response only names questions that saved copy lacks, so a respondent cannot relabel your questions.

Each question is a key, so in Zapier, Make or n8n you map **fields → Full name** directly, and it keeps working if you reorder the form. A repeated question gets a suffix: `Name`, `Name (2)`. Checkboxes come as lists, and files as their names.

File contents aren't forwarded, only their names. Download files from KluchForms.

## Delivery outcomes and retries

Every response is delivered at most once unless you decide otherwise:

- **Delivered** (your webhook answered 2xx): recorded, and a repeat from KluchForms is answered as a duplicate without calling your webhook again.
- **Not reached** (connection, DNS or TLS failure, or a timeout before the relay handed over the request body; or your webhook answered 408, 425, 429 or 503): your webhook certainly did not process it. The relay answers 503 and KluchForms retries automatically with backoff.
- **Uncertain** (the request body was handed over and then the connection failed or timed out after 10 seconds, or your webhook answered another error): your webhook may have processed it. The relay answers 409 and KluchForms holds the delivery. In KluchForms, open the form's **Integrations**, check your receiving tool, then **Review held deliveries**, enter your `RELAY_PAIRING_TOKEN` and click **Retry**. The relay refuses a retry while an attempt is less than a minute old.

If your receiver deduplicates by the `Idempotency-Key` header (`kluchforms:<integration>:<submission>`), set `WEBHOOK_IDEMPOTENT=1` and uncertain deliveries are retried automatically after 30 seconds.

## Security notes

- `POST /deliver` rejects anything not signed by KluchForms's Ed25519 delivery key (over `timestamp.body`, with a 5-minute window). The relay fetches that public key from `KLUCHFORMS_ORIGIN/.well-known/kluchforms-delivery-key` and caches it.
- The relay never logs answers. Observability is off by default.
- To revoke a relay, remove it in KluchForms. The form then gets a new key, so the old relay can't read new responses. Then delete the Worker.
- Crypto is `@noble/curves`, `@noble/ciphers` and `@noble/hashes` (audited, pure JS), matching libsodium's sealed boxes and XChaCha20-Poly1305. Run `npm test` to check interop with KluchForms's browser code.
