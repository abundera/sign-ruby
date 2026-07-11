# Changelog

All notable changes to this SDK are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [0.1.0] - 2026-07-10

Initial release.

- Full client for the core API surface (envelopes, templates, webhooks, audit
  trail, evidence checklist, public verification) — every method returns the
  unwrapped `data` payload as plain Ruby hashes/arrays.
- Bearer-token auth (`abnd_sign_…`) with retry on 409/429/5xx (honors
  `Retry-After`, otherwise exponential backoff with full jitter) plus
  network-error retry, per-request timeout, and central `/api/*` → `/api/v1/*`
  rewrite.
- Automatic idempotency keys on mutating POSTs (stable across a call's internal
  retries; caller-overridable) so a retried create never double-creates.
- Canonical `{ ok, data, error, request_id }` envelope unwrapped on every call;
  failures raise `AbunderaSign::ApiError` with the API's error code and request id.
- `AbunderaSign.verify_webhook_signature(...)` for the Standard Webhooks scheme:
  `v1` HMAC-SHA256 (`whsec_…`) and `v1a` Ed25519 (`whpk_…`), constant-time
  comparison, ±5 min replay window, rotation-friendly multi-token headers.
- Binary support for the court-ready declaration PDF.
- MIT licensed; **zero runtime dependencies** (Ruby stdlib only; Ed25519 via
  OpenSSL 3).
