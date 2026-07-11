# abundera-sign (Ruby)

Official Ruby SDK for [Abundera Sign](https://sign.abundera.ai).

E-signatures with cryptographic evidence: hash-chained audit trails, RFC 3161
timestamps, independent anchors, and public verification.

Targets the Abundera Sign **v1** API (`/api/v1/*`). The client speaks the canonical
`{ ok, data, error, request_id }` envelope for you — methods return the unwrapped
resource on success and raise `AbunderaSign::ApiError` (carrying `code` / `message`
/ `request_id`) on failure, so you never touch the envelope directly.

**Zero runtime dependencies** — everything is Ruby standard library (`net/http`,
`json`, `openssl`, `base64`). Ed25519 webhook verification uses OpenSSL 3's native
support, so there is no native-extension gem to build.

## Install

Not yet on RubyGems. Add from GitHub in your Gemfile:

```ruby
gem "abundera-sign", git: "https://github.com/abundera/sign-ruby.git"
```

## Quickstart

```ruby
require "abundera_sign"

client = AbunderaSign::Client.new(api_key: ENV.fetch("ABUNDERA_SIGN_KEY")) # abnd_sign_...

envelope = client.create_envelope(
  template_id: "nda-mutual",
  signers: [{ email: "ana@example.com", name: "Ana García" }],
  fields: { effective_date: "2026-07-10" }
)
puts envelope["id"] # => "env_3f9a2c10"

# Poll or, better, receive a webhook (below).
status = client.get_envelope(envelope["id"])
puts status["status"] # => "sent" | "completed" | ...
```

Every method returns plain Ruby hashes/arrays with **string keys** (the raw JSON
`data`). Errors raise `AbunderaSign::ApiError`:

```ruby
begin
  client.get_envelope("env_missing")
rescue AbunderaSign::ApiError => e
  e.status     # => 404
  e.code       # => "not_found"  (stable machine code)
  e.request_id # => "req_..."     (quote in support tickets)
end
```

## Reliability

- **Retries** `409`, `429`, and `5xx` automatically (default 3 attempts),
  honoring `Retry-After` when present, otherwise **exponential backoff with full
  jitter** (so many clients don't retry in lockstep). Other `4xx` are never retried.
- **Idempotency** — every mutating `POST` carries an `Idempotency-Key` that stays
  **stable across a call's internal retries**, so a retry after a network blip or
  `5xx` replays the server's cached response instead of creating a second envelope.
  A fresh key is generated per logical call. Pass your own to make retries
  idempotent across process restarts:

  ```ruby
  client.create_envelope({ template_id: "nda-mutual", signers: [...] },
                         { idempotency_key: "order-4417" })
  ```

- **Timeouts** default to 30s; override with `timeout:`.
- Network errors are retried the same way.

```ruby
client = AbunderaSign::Client.new(api_key: key, timeout: 10, max_retries: 5)
```

## Verifying webhooks

Abundera Sign signs every delivery with [Standard Webhooks](https://www.standardwebhooks.com/).
Verify the **raw** request body against your endpoint secret before trusting it:

```ruby
verified = AbunderaSign.verify_webhook_signature(
  webhook_id:        request.headers["webhook-id"],
  webhook_timestamp: request.headers["webhook-timestamp"],
  webhook_signature: request.headers["webhook-signature"],
  body:              raw_request_body,          # exact bytes, NOT re-serialized JSON
  secret:            ENV.fetch("SIGN_WEBHOOK_SECRET") # whsec_...
)
# => true, or raises AbunderaSign::WebhookVerificationError
```

- `secret:` (`whsec_…`) verifies the `v1` HMAC-SHA256 signature (default).
- `public_key:` (`whpk_…`) verifies the `v1a` Ed25519 signature (Business tier,
  non-repudiation). Pass **both** during a secret rotation — any one match verifies.
- The timestamp is checked against a ±5 minute window (`tolerance_seconds:` to
  override). Comparison is constant-time.

**Always verify the raw body.** Re-serializing the JSON (key reordering, spacing)
changes the bytes and the signature will not match.

## Method reference

Envelopes: `create_envelope`, `list_envelopes`, `get_envelope`, `update_envelope`,
`void_envelope`, `archive_envelope`, `remind`, `get_audit_trail`,
`get_evidence_checklist`, `get_declaration_pdf`.

Templates: `list_templates`, `get_template`, `list_template_categories`,
`create_template`, `update_template`, `delete_template`.

Webhooks: `list_webhooks`, `create_webhook`, `delete_webhook`, `ping_webhook`,
`list_webhook_deliveries`, `get_webhook_delivery`.

Public verification: `verify_document(id:)` or `verify_document(hash:)`.

The canonical wire contract is [`sign.abundera.ai/docs/openapi.json`](https://sign.abundera.ai/docs/openapi.json).

## Development

```bash
cd sdks/ruby
ruby -Ilib -Itest -e 'Dir["test/test_*.rb"].each { |f| require File.expand_path(f) }'
```

The suite includes a cross-implementation **contract test** (`test/test_contract.rb`)
that verifies signatures produced by the real platform signer
(`functions/lib/webhook-delivery.js`), loaded from `sdks/fixtures/webhook-signatures.json`.
If the wire format drifts on either side, it goes red.

## License

MIT © Abundera, Inc.
