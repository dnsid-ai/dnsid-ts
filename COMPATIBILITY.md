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

## Verification error baseline

Verification fetch errors follow compliance commit `1b07343`. `VerificationError.httpStatus`
carries unexpected response statuses. Only HTTP 408, 429, and 500–599 are transient.
Network failures use `JWKSUnavailable` or `StatusUnavailable`. TLS/HTTPS/redirect-host
failures use non-transient `TLSError`; address policy, credentials/fragments, and redirect-count
denials use non-transient `FetchPolicyDenied`. The default fetchers reject URL fragments. Malformed JSON, invalid JWKS/status documents, and decoded
response-size violations use non-transient `RecordInvalid`. Update handlers that previously
used transient `TLSError` for JWKS network failures. These changes apply to cold verification,
full and status-only refreshes, and injected fetchers. Registry submission outcomes and
optional low-level v2 idempotency behavior are unchanged. Validated inactive status now takes
precedence over all transient identity failures as well as runtime JWKS HTTP errors; observed
permanent integrity or policy failures retain precedence.

## AWS KMS RFC 7638 thumbprint key IDs

`@dnsid-ai/key-aws` now reports the RFC 7638 SHA-256 JWK thumbprint as `kid` on public JWKs (`signingKey()`, `jwk()`), `listKeyIds()`, `generateKey()`, and `AwsKmsKeyProvider.create().kid` — matching `@dnsid-ai/key-gcp` and `LocalKeyProvider`. `AwsKmsKeyState` (`activeKeyId`, `retainedKeyIds`, `pendingKeyIds`), `stateSnapshot()`, `AwsKmsKeyProvider.create().keyRef`, and `keySource.keyRef` continue to hold canonical AWS KMS key IDs/ARNs, so persisted `AwsKmsKeyState` snapshots reload unchanged across restarts. `KeyProvider` lookup and lifecycle methods (`jwk()`, `signKey()`, `activate()`, `supersede()`, `purge()`) accept RFC 7638 thumbprint `kid` values and fail closed on raw KMS key IDs or untracked aliases. Loading duplicate canonical KMS keys in `AwsKmsKeyState` and loading or generating distinct KMS keys with duplicate public key material also fail closed. `load()` pre-validates `algorithm`/`keySpec` compatibility before calling AWS KMS. On post-creation validation failure, `generateKey()` rejects without modifying local state and includes the created AWS KMS key ID in the error message for operator reconciliation.

**Caller migration:** older versions of `@dnsid-ai/key-aws` published AWS KMS key ARNs/IDs as JWK `kid` values and accepted raw KMS IDs/ARNs in `jwk()`, `signKey()`, `activate()`, `supersede()`, and `purge()`. Callers invoking those methods directly must now pass the RFC 7638 thumbprint `kid` values returned by `signingKey()`, `listKeyIds()`, `generateKey()`, or `create().kid`. The same KMS key now publishes its RFC 7638 thumbprint instead of its ARN, and `constructIdentityManager` rejects a mismatch between the provider's `kid` and the verified `ku` JWKS. For an existing identity that published an ARN/key-ID `kid`, arrange approved key-binding continuity or key rotation before upgrading its signer rather than silently replacing the published identifier.

## Caller migrations

- Managed issuance/rotation options and saved states retain the existing `idempotencyKey` on both APIs. V2 uses it only as a local recovery identifier and sends no idempotency header. Existing states need no additional operation-identifier field or migration.

- Injected managed-registry clients and wrappers must expose `registryUrl` and `api`; old three-method wrappers need an update. Runtime tests reject missing target fields before key access or I/O.
- Missing saved API fields mean v1. Only legacy v1 recovery can inherit a missing URL from the original supplied v1 client. Explicit target mismatches fail; v2 needs complete saved registration and stream bindings.
- For v2 managed operations, supply the original registration and a confirmation reader bound to its stream. Direct submissions need the registration ID and verified-history search when status no longer resolves the bytes.
- Foundry remains v1-only. The shared `UnsupportedRegistry` error is not a `FoundryError` subclass.
- V1 cancellation cannot condition the request on a saved ID. Its test preserves this limitation; the optional ID argument does not protect a replacement.

See the [registry README](packages/registry/README.md) and [SDK README](packages/sdk/README.md) for the public contracts.
