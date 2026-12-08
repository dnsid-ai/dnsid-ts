# Security Operations

Operational security details for this repository. For vulnerability reporting, see [SECURITY.md](../SECURITY.md).

## SAST / Code Scanning

This repository uses GitHub CodeQL (Actions workflow) for static analysis. Critical and high findings are triaged within 1 business day; medium findings within 5 business days.

## Secret Scanning

GitHub Secret Scanning is enabled on this repository. Any detected secrets are revoked and rotated immediately upon alert. Contributors must never commit credentials; use environment variables or GitHub Actions secrets instead.

## SBOM

Software Bill of Materials is available via the GitHub Dependency Graph. For a machine-readable SBOM, use:
```
gh api /repos/dnsid-ai/dnsid-ts/dependency-graph/sbom
```
Alternatively, generate locally with Syft:
```
syft dnsid-ai/dnsid-ts -o spdx-json
```

## Monitoring

Repository activity is monitored via GitHub audit logs and Dependabot alerts. Unusual activity (force pushes, new admin grants, secret alerts) is escalated to the security team within 1 business day.

## Key rotation and token overlap

DNSid has two key roles in draft-01 records:

- **`ek` accountable-entity / record-signing key** — signs the identity record.
- **`ku` operational key** — signs runtime artifacts such as DNSid JOSE JWTs, HTTP Message Signatures, and lifecycle events.

The SDK's managed rotation path rotates the operational `ku` key as an immediate cutover. `rotateOperationalKey()` generates a pending key, publishes a JWKS containing only the new operational key, writes a `KEY_ROTATION` lifecycle event linking the previous and new key material, activates the new key, and then supersedes the previous key in the configured `KeyProvider`. Draft-01 operational JWKS validation expects exactly one current signing key, so this SDK release does not support publishing old and new operational signing keys together for JWT overlap.

### JWTs after signing-key rotation

DNSid JOSE JWTs carry the signing key's bare `kid` in the JWT header. Verification resolves the issuer's current DNSid identity, reads the issuer's current published JWKS, finds that `kid`, checks the JWT time claims, checks algorithm/key consistency, and verifies the signature.

That means a JWT signed before rotation remains verifiable only while all of the following stay true:

1. the JWT is still within its `exp`, `iat`, `nbf`, `maxLifetime`, and clock-skew limits;
2. the verifier can still resolve a non-expired DNSid identity result whose JWKS contains the old key; and
3. the status endpoint still reports the agent as `ACTIVE`.

New calls to `createJWT()` use the active key returned by the `KeyProvider`. The default DNSid JOSE lifetime and maximum accepted lifetime are both 15 minutes, with 60 seconds of clock skew. Because this release publishes exactly one current operational signing key, operators should pause or drain old-key JWT issuance and wait for existing JWTs to expire before cutover. If you configure a longer JOSE lifetime, extend that drain period to match it.

### Recommended overlap and cleanup

Use this minimum drain/overlap calculation before cutting over to a new operational key or deleting retained key material:

```
max JWT lifetime
+ allowed clock skew
+ DNS TTL for _dnsid records and any CDN/JWKS cache TTL
+ IdentityManager cache lifetime
+ status refresh interval
+ operational deployment skew
```

For the defaults in this repository, start with at least 20 minutes for short-lived JWTs, then add your published DNS/JWKS/cache TTLs and deployment skew. Production operators usually choose a longer conservative window, such as one to several hours, when downstream caches or partner verifiers are not tightly controlled. With the built-in managed helper, treat that interval as a pre-cutover drain period because old and new operational signing keys are not published together.

For SDK-managed rotation, the old operational key is superseded as part of the successful rotation transaction. Do not call the provider's `supersede(kid)` again for that old key after the drain period; by then `LocalKeyProvider` has already removed it from the local key store, and `AwsKmsKeyProvider` has already removed it from provider state and, when `scheduleKeyDeletionOnPurge` is enabled, scheduled AWS KMS deletion. The final KMS deletion timing is governed by AWS KMS policy.

Choose rotation intervals from your operational risk model. The SDK enforces `ka` when the identity record includes a maximum operational key age, so set rotation cadence comfortably below that limit. If no `ka` is published, use your internal key-management standard, incident-response requirements, and cloud KMS/HSM policy as the rotation driver.

### Revocation, JWKS, status, and cache implications

A non-`ACTIVE` status response is a revocation signal for SDK verification. On a fresh verification, `verifyDomain()` fetches the status document and rejects states other than `ACTIVE`. On a cached verification, `statusCheckInterval` controls whether the cached identity can be reused before re-fetching status:

- default `statusCheckInterval` is `0`, so cached results re-fetch status on each `verifyDomain()` call;
- when `statusCheckInterval > 0`, a cached result may be reused without a status fetch until that interval elapses;
- if status refresh returns a non-`ACTIVE` state, the cache entry is evicted and verification fails.

Identity cache entries also expire at the earliest of the DNS TXT TTL, the TLS certificate expiry, or the `ka` maximum key age when present. The Node default resolver queries the system DNS server list for remaining wire TXT TTLs (capped at one day), so no explicit server is needed on ordinary setups. When wire lookup cannot answer, it falls back to the native resolver with TTL 0 (no caching); scoped/split DNS may need an explicitly configured or injected resolver. Explicitly call `evictDomain(domain)` after emergency rotation or revocation if you need a local process to drop a cached identity immediately.

### Provider-specific notes

- **Local keys** (`LocalKeyProvider`) are file-backed and intended for local development, examples, and tightly controlled deployments. Keep stores private and back them up if identity continuity matters. SDK-managed operational rotation removes the old retained key during the successful rotation transaction.
- **AWS KMS** (`@dnsid-ai/key-aws`) keeps private key material in AWS KMS and exposes the DNSid `KeyProvider` contract. KMS deletion, recovery windows, aliases, grants, and audit retention are AWS operational policy, not DNSid SDK policy.
- **Other KMS/HSMs** can implement `KeyProvider`, but this repo does not currently publish production GCP, Azure, or generic HSM providers. Match their retained-key and deletion behavior to the overlap formula above.
- **Runtime examples** show local and AWS-backed key providers where supported. Browser/client runtimes should not hold DNSid private signing keys.

## Production operational behavior

### API versioning and compatibility

The TypeScript SDK is pre-1.0. Package versions are synchronized across this monorepo, and package interdependencies use matching release-line semver ranges. DNSid protocol compatibility is driven by the current identity-record parser, JWKS validation, lifecycle log verification, and status document validation in `@dnsid-ai/protocol`. Upgrade SDK and server/registry components together when protocol behavior changes.

### HTTP fetch, redirects, timeouts, retries, and response caps

The protocol verifier is runtime-neutral. It only performs network I/O when a caller injects a `JsonFetcher`; the Node helpers wire that to `@dnsid-ai/transport`.

Browser JSON fetchers, including the SDK's `createBrowserJsonFetcher`, return `tlsCert: null` after browser-validated HTTPS because browser APIs do not expose the certificate. `createBrowserJsonFetcher` applies the Node `fetchJson()` policy and error codes, except that it checks `allowedHost` on the final URL after redirects (browsers hide intermediate hops), omits credentials, bypasses the HTTP cache, and has no private-address checks. It therefore throws in server runtimes unless created with `serverRuntime: 'no-private-network'`. The verifier accepts null only with the explicit `browserManagedTls: true` dependency; otherwise a missing certificate fails verification with `TLSError`. Such results are not reusable through the SDK identity cache. The SDK does not synthesize SANs or certificate expiry, and `fl=mtls` still requires a caller-supplied peer certificate. Consumers must handle null certificate fields in verification results.

`createBrowserC2spResourceFetcher` accepts an independently configured HTTPS-origin allowlist and declares browser-managed networking. It bounds reads, requires HTTP 200, omits credentials, rejects redirects, and enforces request deadlines. It cannot perform the Node transport's private-address rejection or connection-time DNS pinning. Fetcher validation rejects this browser network model in server runtimes (any runtime exposing `process.versions.node`, including Node, Bun, and Deno) unless the caller passes `serverRuntime: 'no-private-network'`. Pass it only where the platform's fetch cannot reach private networks, such as Cloudflare Workers; it is not a substitute for the default transport's SSRF protections on a server that can. On Workers, the browser fetchers and `createDohResolver` need `compatibility_date` 2024-11-11 or later: earlier dates reject the `cache: 'no-store'` request option. With that date, full verification (including non-revocation and `refreshDomain`) was checked in local `workerd` (wrangler 4.166), with and without `nodejs_compat`. Browser callers also need CORS access to identity and log resources. The browser log transport sends no script-set `Cache-Control` header; on revalidation the Fetch `no-store` cache mode makes the browser send `Cache-Control: no-cache` without a CORS preflight. Freshness still rests on signed checkpoint age and bundle expiry, not on intermediary cache behavior.

Node `fetchJson()` behavior:

- HTTPS only; plain HTTP URLs are rejected.
- Optional `allowedHost` pinning is used by JWKS verification: `ek`/record-signing JWKS may be on the governance domain or a subdomain, and `ku` runtime JWKS must be on the agent FQDN. Status fetches use the record's `su` URL with HTTPS, SSRF-safe lookup, and response-size enforcement, but without JWKS-style host pinning.
- SSRF-safe lookup rejects private, loopback, link-local, multicast, documentation, CGN, reserved, 6to4/Teredo, and IPv4-mapped/compatible unsafe addresses. The only opt-out is `transport.privateAddressHosts` (hostnames or `.suffix` entries such as `.test`), which permits loopback/private-use answers for matching hostnames only; there is no built-in exemption for any TLD.
- Redirects are followed up to 5 hops, but every redirect must stay HTTPS and satisfy the same host policy.
- Default timeout is 10 seconds per request; pass `timeoutMs` in transport options where you call `fetchJson` directly.
- Default body cap is 1 MiB. Protocol verification uses tighter caps: 256 KiB for JWKS and 16 KiB for status.
- Only HTTP 200 is accepted. Unexpected responses raise `HTTPError` with `httpStatus`, without parsing the error body. Only HTTP 408, 429, and 500–599 are transient; other statuses, including non-200 2xx, 404, and 410, are not.
- DNS/connect failures, per-request timeouts, and interrupted reads raise transient `JWKSUnavailable` for either JWKS endpoint or `StatusUnavailable` for status. Direct `fetchJson()` calls default to JWKS context; pass `resourceType: 'status'` for status documents. Invocation cancellation and deadlines remain separate.
- TLS certificate, non-HTTPS URL/redirect, and redirect-host failures raise non-transient `TLSError`.
- Destination-address policy rejection, URL credentials/fragments, and redirect-count exhaustion raise non-transient `FetchPolicyDenied`. These failures need changed input or configuration, not automatic retry. `httpStatus` is present only on `HTTPError`.
- Malformed JSON, invalid JWKS/status documents, and decoded response-size violations raise non-transient `RecordInvalid`. Fetch, parse, and validation errors retain their underlying causes.

These mappings apply to cold verification, `refreshDomain()`, cached status refreshes, and injected `JsonFetcher` implementations. Injected fetchers must enforce the supplied response cap and URL/redirect constraints. They must report HTTP failures with `VerificationError`, `code: VerificationCode.HTTPError`, and `httpStatus`; report TLS/HTTPS/redirect-host failures as non-transient `TLSError`, other fetch-policy rejections as `FetchPolicyDenied`, and size violations as `RecordInvalid`. The verifier classifies untyped transport errors by endpoint and recognizes TLS error codes, including nested causes. `classifyVerificationFetchError()` is available to custom transports. Browser APIs can hide TLS, DNS, CORS, and redirect-count failures behind the same `TypeError`; when the platform supplies no distinguishing evidence, the browser fetcher reports an unavailable endpoint.

The core retry helper `retryTransientVerification()` defaults to 3 total attempts, 100 ms initial delay, multiplier 2, 2 second max delay, and full jitter. It retries only `VerificationError` instances marked `transient` unless you provide a custom `shouldRetry` callback. Integrity, policy, malformed-record, signature, and revocation failures are not retried by default.

### DNS lookup, DNSSEC, and caching

`IdentityManager.verifyDomain()` looks up `_dnsid.<agent-fqdn>` TXT records through the injected `DNSResolver`. Missing TXT records produce a DNS-resolution verification failure. The native Node resolver returns empty records for `ENODATA`/`ENOTFOUND`; the wire resolver returns empty records for NXDOMAIN/NODATA. The default also checks native resolution on empty wire answers. Both report DNSSEC `UNKNOWN` for answers and treat SERVFAIL as a DNS-resolution error: neither validates DNSSEC.

DNSSEC modes are:

- `auto` (default): accepts `VALID`, `UNSIGNED`, or `UNKNOWN`; rejects `FAILED`.
- `validated`: accepts `VALID` or `UNSIGNED`; rejects `UNKNOWN` and `FAILED`.
- `required`: accepts only `VALID`.

The default `InMemoryIdentityCache` is per manager/process. It caches successful `VerifiedDomain` results until `VerifiedDomain.expiry()`, which is the earliest DNS TTL, TLS certificate expiry, or `ka` key-age deadline. It does not negative-cache failed lookups. Custom caches must evict expired entries and be safe for concurrent use.

`createDohResolver(endpoint)` (runtime-neutral) sends RFC 8484 GET queries with the runtime's `fetch`. It requires an HTTPS endpoint, rejects redirects, omits credentials, bypasses HTTP caches, bounds responses to 64 KiB, and applies a 10-second deadline per lookup. It maps the resolver's AD bit to `VALID` and otherwise reports `UNKNOWN`; it does not validate DNSSEC itself, and the resolver observes every name looked up. CNAME handling, TTL capping, and SERVFAIL rejection match the Node wire resolver. The endpoint is caller configuration and is not subject to the SSRF guard.

`createDnsResolverFromServer()` accepts a DNS server host, `host:port`, or `[ipv6]:port`. If the DNS server is provided as a hostname, that hostname is resolved once and cached for the resolver lifetime. Wire TXT answers from either the system-listed or configured DNS server carry their remaining TTL (capped at one day); native fallback answers carry TTL 0.

#### Choosing a DoH endpoint

The SDK has no default DoH endpoint: the resolver decides what DNSSEC `VALID` means and sees every name looked up, so the caller must choose it. These public endpoints met the resolver's requirements when checked on 2026-12-02: RFC 8484 GET wire format, an AD bit on DNSSEC-signed answers, SERVFAIL for broken DNSSEC, no filtering, `Access-Control-Allow-Origin: *` for browsers, and HTTP/1.1 for Node's built-in `fetch`.

| Endpoint | Operator | Notes |
|---|---|---|
| `https://cloudflare-dns.com/dns-query` | Cloudflare | Suggested first choice. Does not send EDNS Client Subnet. |
| `https://dns.google/dns-query` | Google | Sends EDNS Client Subnet, so the agent's authoritative DNS operator sees the verifier's approximate network. |
| `https://doh.dns.sb/dns-query` | DNS.SB | For callers who want neither Cloudflare nor Google. A much smaller operator. |

```ts
import { createDohResolver, createIdentityVerifier } from '@dnsid-ai/sdk';

const verifier = createIdentityVerifier({}, {
  dnsResolver: createDohResolver('https://cloudflare-dns.com/dns-query'),
  fetchJson,
  logRegistry,
});
```

Endpoints that did not qualify on that date: Quad9 and Mullvad require HTTP/2, which Node's `fetch` does not use; AdGuard, OpenDNS, and Wikimedia DNS send no CORS header, so browsers cannot read their answers; filtering endpoints can turn an agent's `_dnsid` lookup into NXDOMAIN. Providers change these properties, so recheck an endpoint before relying on it: `npm run build && node scripts/check-doh-endpoints.mjs [endpoint ...]` tests HTTP/1.1 from Node, `VALID` on a signed name, rejection of broken DNSSEC, and the CORS header with the SDK's resolver ([script](https://github.com/dnsid-ai/dnsid-ts/blob/main/scripts/check-doh-endpoints.mjs)). Filtering and EDNS Client Subnet come from provider documentation and are not tested. A resolver that returns no AD bit gives `UNKNOWN`, which fails `dnssecMode: required`.

### Concurrency, async model, and lifecycle

Public verification, signing, key-provider, registry, transport, and log APIs are asynchronous and return promises. There is no synchronous domain verification path, because DNS, HTTPS, key storage, KMS, and log reads are asynchronous boundaries.

`IdentityManager`, `JoseProfile`, HTTP signature profiles, transport fetchers, and key providers are intended to be reused. Reuse preserves caches and avoids rebuilding DNS/HTTPS/KMS state. `InMemoryIdentityCache` uses timers that are `unref()`'d when supported, so cache timers do not keep Node running. The SDK does not expose a general `close()` or `dispose()` method; release resources owned by injected dependencies according to those dependencies' own lifecycle rules.

### Logging and errors

The SDK does not install a logger, emit structured logs, or write to console during normal library operation. To log, wrap injected dependencies such as `dnsResolver`, `fetchJson`, `KeyProvider`, registry `fetch`, or lifecycle log readers/writers. To disable SDK-originated logs, no action is needed beyond avoiding logging wrappers.

Common error mapping:

| Failure | Typical error surface |
| --- | --- |
| DNS timeout, network failure, or ordinary SERVFAIL | Transient `VerificationError` with `DNSResolution` |
| No `_dnsid` record (NXDOMAIN or NOERROR/NODATA), after DNSSEC policy passes | Non-transient `VerificationError` with `RecordNotFound`; later verification can succeed after publication |
| DNSSEC failed/unknown under strict policy | `VerificationError` with `DNSSECFailed` |
| Malformed TXT record, JWKS/status, invalid JSON, or decoded size violation during verification | Non-transient `VerificationError` with `RecordInvalid` |
| TLS failure, expired certificate, hostname mismatch, non-HTTPS URL, or redirect-host violation | Non-transient `VerificationError` with `TLSError` |
| Unsafe destination address, URL credentials/fragments, or redirect-count exhaustion | Non-transient `VerificationError` with `FetchPolicyDenied` |
| JWKS DNS/connect/timeout failure or interrupted read | Transient `VerificationError` with `JWKSUnavailable` |
| Unexpected response from a JWKS/status endpoint | `VerificationError` with `HTTPError` and `httpStatus`; only 408, 429, and 500–599 are transient |
| Invalid record/JWT/JWS/HTTP signature | `VerificationError` with `SignatureInvalid` or `RecordInvalid` |
| Expired JWT or JWT lifetime/claim violation | `VerificationError` with `RecordInvalid` |
| Status DNS/connect/timeout failure or interrupted read | Transient `VerificationError` with `StatusUnavailable` |
| Revoked, retired, suspended, or otherwise non-active identity status | `VerificationError` with `StatusNotActive` and `agentState` |
| Operational key older than `ka` | `VerificationError` with `KeyAgeExceeded` |
| Lifecycle log read, continuity, or revocation-check failure | `VerificationError` with `LogError` |

After authenticating the identity record signature, verification fetches operational keys and status concurrently. Runtime JWKS HTTP errors and all transient identity errors, including JWKS outages and transient log failures, let status complete within the invocation budget. Validated non-ACTIVE status takes precedence over those failures. Observed permanent identity errors, including TLS, fetch-policy, key validation, key-age, and log-integrity failures, retain precedence. An unavailable, malformed, or ACTIVE status does not replace an identity failure. An HTTP 410 response alone is not proof of revocation. Any validated inactive status evicts cached ACTIVE evidence and prevents older workers from restoring it, even when another error is returned. Caller cancellation and deadlines take precedence over both branches. A returned transient verification failure is protocol INDETERMINATE, never verified-ACTIVE.

### Proxy and TLS behavior

The built-in Node protocol transport does not read `HTTP_PROXY`, `HTTPS_PROXY`, or `SOCKS_PROXY` environment variables, and it does not include authenticated proxy support. If your environment requires a proxy, inject a fetcher/dispatcher that enforces the same DNSid HTTPS, host, response-size, timeout, redirect, and SSRF protections.

TLS verification uses Node's TLS stack with `rejectUnauthorized: true`. `DNSID_CA_BUNDLE` / `caBundlePath` appends an extra PEM CA bundle to Node's root certificates for SDK-managed HTTPS. The SDK does not currently expose first-class options for client certificates, certificate pinning, FIPS mode selection, or enterprise trust-store integration beyond what your Node runtime and injected transport provide. For mTLS DNSid policy (`fl=mtls`), pass the peer certificate to `verifyDomain(domain, peerCert)`; verification requires a SAN matching the agent FQDN.

### Resource and performance guidance

Create and reuse managers, profiles, resolvers, fetchers, and key providers instead of constructing them per request. Keep response caps at or below the protocol defaults unless you have a clear reason to accept larger remote documents. Use `statusCheckInterval` carefully: raising it reduces status endpoint load but increases how long a process may reuse a cached identity before observing revocation. Use `evictDomain()` after emergency revocation, key compromise, or forced cache invalidation.
