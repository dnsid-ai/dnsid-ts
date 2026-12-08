# @dnsid-ai/transport

Node.js transport implementation for DNSid TypeScript packages.

Use this package when you want default Node DNS and HTTPS/TLS plumbing for `@dnsid-ai/protocol` or `@dnsid-ai/sdk/node`.

## Responsibilities

- DNS TXT resolution through system DNS or a configured DNS server
- DNS server parsing and lookup helpers
- HTTPS JSON fetching
- SSRF-safe `fetch` for profile packages that need connection-time DNS checks
- TLS certificate capture
- custom CA bundle support
- custom DNS server support

This package is Node-only and intentionally separate from `@dnsid-ai/protocol`.

## Install

```sh
npm install @dnsid-ai/transport
```

## Example

```ts
import { createDefaultDnsResolver, createSsrfSafeFetch, fetchJson } from '@dnsid-ai/transport';

const dnsResolver = createDefaultDnsResolver({ dnsServer: process.env.DNSID_DNS_SERVER });
const result = await fetchJson('https://agent.example/.well-known/dnsid-status.json', {
  resourceType: 'status',
  allowedHost: 'agent.example',
  dnsServer: process.env.DNSID_DNS_SERVER,
  caBundlePath: process.env.DNSID_CA_BUNDLE,
});

const safeFetch = createSsrfSafeFetch({ dnsServer: process.env.DNSID_DNS_SERVER });
```

## Verification fetch errors

`fetchJson()` and the browser JSON fetcher require HTTP 200. Unexpected statuses raise
`HTTPError` with `httpStatus`; only 408, 429, and 500–599 are transient. Error bodies need
not be JSON. Only `HTTPError` carries `httpStatus`. TLS, non-HTTPS URLs/redirects, and
redirect-host violations raise non-transient `TLSError`. Unsafe destination addresses,
URL credentials/fragments, and redirect-count exhaustion raise non-transient `FetchPolicyDenied`.
DNS/connect failures, request timeouts, and interrupted reads raise transient
`JWKSUnavailable`, or `StatusUnavailable` with `resourceType: 'status'`. Malformed JSON
and response-size violations raise non-transient `RecordInvalid`, as do invalid
JWKS/status documents during protocol verification. Underlying failures remain in `cause`.
Invocation cancellation is separate from a request timeout.

The verifier supplies the endpoint context on cold verification and refreshes. Injected
fetchers must enforce the supplied size and URL/redirect constraints and report HTTP
failures with `VerificationError`, `code: VerificationCode.HTTPError`, and `httpStatus`.
See [security operations](https://github.com/dnsid-ai/dnsid-ts/blob/main/docs/security.md#http-fetch-redirects-timeouts-retries-and-response-caps)
for browser limitations and injected-fetcher requirements.

## Single-send signed-response transport

`createResponseSignatureTransport(config?)` returns the `responseTransport`
function required by `HttpSignaturesProfile.createSignedFetch` when
`signing.responseSignature` is present. It accepts a prepared `Request` and returns
`{ response, peerCert }`. It performs one HTTPS request per call, reuses keep-alive
connections across calls, never follows redirects or retries, never caches, and
preserves encoded content bytes without transparent decompression. Request bodies
are sent with `Content-Length`. The certificate comes from the connection that
carried the response, so it can satisfy
`fl=mtls`; the profile still validates its SAN against the expected DNSid agent.

The transport honors the request abort signal and has a 30-second ceiling.
The signed client supplies a shared finite send/read/verification budget and
bounded content reads (8 MiB). Standalone transport consumers must also bound
body reads, cancel rejected responses, and not expose unverified content.
Protocol upgrades and tunnel establishment reject. HTTP errors and ordinary
redirect responses are returned to the profile for signature verification.

Custom DNS and CA settings follow `createDnsidFetch`. Like that function, this
transport does not filter private addresses: callers must select a trusted target
or inject a transport with their required network-address policy. It is separate
from WBA's SSRF-safe discovery transport and does not change that profile.

Most Node applications should use this through `@dnsid-ai/sdk/node` or profile defaults.

The default resolver queries the DNS servers returned by Node's `dns.getServers()` in order, using UDP with TCP fallback to capture the recursive server's remaining TXT TTL (capped at one day). `dnsServer` can override this list. On failures or empty answers it falls back to Node's native TXT lookup with TTL `0`, disabling identity caching for that result. Node's server list may omit macOS scoped/split-DNS routing, so even positive wire answers are not guaranteed to match the platform resolver in those setups. Neither path validates DNSSEC (`UNKNOWN`); SERVFAIL is a resolution error. `validated`/`required` DNSSEC modes still need an injected validating resolver. Cached verification still re-fetches status unless `verification.statusCheckInterval` is set.

`createSsrfSafeFetch()` enforces unsafe-address rejection in the lookup used by the outgoing socket and returns redirects without following them automatically. Trusted test/private deployments may pass `privateAddressHosts`: exact hostnames or leading-dot suffixes such as `.test` (label-bounded, case-insensitive); only RFC 1918/ULA private and loopback results are then accepted for matching hosts, while link-local, mixed public/private, and IP-literal URLs remain blocked. Nothing is allowed by default, not even `.test`; a local `dnsid` stack needs `privateAddressHosts: ['.test']` (or `DNSID_PRIVATE_HOSTS=.test` through `loadEnvironment`). Profile packages that accept a custom `fetch` cannot force equivalent behavior on arbitrary implementations, so custom fetch injection remains trusted infrastructure.
