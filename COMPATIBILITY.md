# Registry compatibility

These notes cover the registry change in `89b76ee`, not drop-in source compatibility with the previous SDK.

Live v1 and v2 registry checks run in [dnsid-sdk-compliance](https://github.com/dnsid-ai/dnsid-sdk-compliance) (`make registry-interop`), shared with the Go and Python SDKs. The Vitest suite here covers SDK-local contracts: queued work, malformed and proxy answers, busy/5xx outcomes, confirmed `not_found` versus unrelated 404s, invalid acceptance and search evidence, creation error facts, listing mappings, unsupported v2 operations before I/O, target mismatches before key access or writes, and legacy records without API or URL fields.

## V2 contract baseline

V2 targets [Open DNSid Server contract `0.3.0`](https://github.com/dnsid-ai/server/blob/5b0c813a4f08e9ff03616c1eaa8e5d2e1ea439f8/api/openapi.yaml).
The SDK does not negotiate by `info.version`.

V2 requires a lowercase SHA-256 `entry_hash` on every chain head and limits
capabilities URLs to 256 ASCII characters (256 bytes). Lifecycle `stream_moved`
errors set `registrationReplaced` without a status read. The flag means the saved
stream is not current, not that re-registration occurred. Known 422 validation
refusals reject the submitted bytes without another status read. Submission
`stream_moved` remains indeterminate until saved-stream recovery resolves it.

A v2 list page can contain fewer than the requested limit and still return
`nextCursor`. Continue until that cursor is absent. The server targets 1 MiB per
page but returns an oversized single row alone.

## Caller migrations

- Injected managed-registry clients and wrappers must expose `registryUrl` and `api`; old three-method wrappers need an update. Runtime tests reject missing target fields before key access or I/O.
- Missing saved API fields mean v1. Only legacy v1 recovery can inherit a missing URL from the original supplied v1 client. Explicit target mismatches fail; v2 needs complete saved registration and stream bindings.
- For v2 managed operations, supply the original registration and a confirmation reader bound to its stream. Direct submissions need the registration ID and verified-history search when status no longer resolves the bytes.
- Foundry remains v1-only. The shared `UnsupportedRegistry` error is not a `FoundryError` subclass.
- V1 cancellation cannot condition the request on a saved ID. Its test preserves this limitation; the optional ID argument does not protect a replacement.

See the [registry README](packages/registry/README.md) and [SDK README](packages/sdk/README.md) for the public contracts.
