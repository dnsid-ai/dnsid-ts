# Browser-only DNSid verification

Verify a DNSid identity with the TypeScript SDK in Chrome. The browser resolves
`_dnsid` through RFC 8484 DoH and verifies the identity record signature,
entity/operational key separation, bilateral ISSUANCE, operational continuity,
current status, and witnessed log non-revocation.

The build produces two self-contained pages that open directly from disk:

- `dist/live.html` verifies a live identity (`10n245pchwqkgv.ac` by default)
  against the real DNSid services, with Cloudflare DoH and the SDK's managed log
  trust. See [Verify a live identity](#verify-a-live-identity).
- `dist/index.html` verifies an identity in an isolated `dnsid local` fixture with
  a pinned log policy. Setup creates it, and the smoke check tampers with its
  evidence.

Each page contains the SDK, application script, and log configuration; it needs
no page server or adjacent JavaScript/configuration files. `index.template.html`
is build input, not a runnable page.

The servers provide DNS and identity evidence. They do not run SDK verification
or return a verification decision. The browser bundle contains no Node transport,
Node built-ins, or `Buffer` polyfill. No signing keys enter the browser.

## Requirements

- The repository's supported Node.js version and `npm install` at the repo root.
- Docker with Compose, and a current `dnsid` CLI with `local` and `log issue` commands.
- Google Chrome for the isolated launcher and automated smoke check.
- Free loopback ports: `443` for local identity HTTPS, `17755` for the registry,
  `17753` for DNS, and `18444` for the DoH endpoint.

Use port 443 for identity HTTPS. The local server currently publishes `ek` and
`ku` URLs without a port even when its proxy uses a nonstandard port.

## Run

From the repository root:

```sh
npm install
npm run setup -w @dnsid-ai/example-browser-verification
npm run smoke -w @dnsid-ai/example-browser-verification
```

Setup creates a separate `dnsid local` environment under this example's ignored
`.local/` directory. It registers `demo.browser.test` and countersigns its
ISSUANCE with the CLI. It also:

- Adds read-only CORS grants for the file page to the generated local Caddy
  configuration, including the separate entity-key host.
- Pins the local log policy into `.local/browser-config.json`, then embeds it in
  the HTML before the browser reads any identity record.
- Starts a CoreDNS 1.12.0 DoH listener forwarding to the local authoritative DNS
  server. Caddy terminates HTTPS at `/dns-query`; the internal Docker hop is HTTP.
- Builds the self-contained `dist/index.html`. Port 18444 serves only DoH.

The smoke command opens a temporary headless Chrome profile. It maps the local
hostnames to loopback and permits certificate exceptions only for the public-key
fingerprints of the generated local leaf certificates. It does not change the
system hosts file or CA trust store, and it does not disable certificate checks
for other certificates.

The check performs real browser network requests and verifies that:

1. The HTML opens with `file://`, without fetching application scripts or configuration.
2. The identity and non-revocation checks succeed with `ACTIVE` status.
3. The page has no Node `Buffer` or `process` globals and makes no API verification calls.
4. A modified DNS record signature fails with `SignatureInvalid`.
5. A modified log entry fails with `LogError`.

For the negative checks, Playwright modifies evidence captured from the successful
browser run. Playwright does not supply a verification result.

To see Chrome during the check:

```sh
HEADED=1 npm run smoke -w @dnsid-ai/example-browser-verification
```

## Open without changing hosts or certificate trust

```sh
npm run open -w @dnsid-ai/example-browser-verification
```

This opens the local HTML in a separate temporary Chrome profile and keeps the
window open. Click **Verify in browser**. Close the window to exit. Like the smoke
check, the launcher maps `*.browser.test` to loopback only in that Chrome session
and permits certificate exceptions only for the generated local leaf public keys.
It changes neither your hosts file nor your system certificate trust. It uses no
page server and does not modify evidence or run verification for you. Keep the
local evidence services running. Use this temporary profile only for the demo.

## Use your existing browser profile (optional)

Map these hostnames to `127.0.0.1` through your system's hosts file or local DNS:

```text
127.0.0.1 registry.browser.test demo.browser.test dnsid.browser.test
```

Trust `.local/certs/root-ca.pem` in the browser for the evidence services. The CA
is a disposable development CA; remove its trust when finished. Do not import or
share `root-ca-key.pem`.

Open `examples/browser-verification/dist/index.html` directly in Chrome. On macOS,
from the repository root:

```sh
open -a "Google Chrome" examples/browser-verification/dist/index.html
```

The script and configuration are inline. Rebuild after source changes with
`npm run build -w @dnsid-ai/example-browser-verification`; rerun setup after
replacing the local fixture so the embedded trust policy matches it. A build
without setup writes only `dist/live.html`.

Click **Verify in browser**. Developer Tools shows direct DoH, JWKS, status,
checkpoint, and tile requests. The log verifier scans the small local log and
verifies its completeness against a witnessed checkpoint. It does not depend on
a server-provided stream bundle.

## Stop

```sh
npm run down -w @dnsid-ai/example-browser-verification
```

This stops both sets of containers and preserves the isolated state. Run setup
again to restart. Local agent changes can regenerate the Caddyfile and remove the
example's CORS grants; rerun setup after those changes. Keep the services on
loopback. The local registry has development authentication, not production
access control.

File pages send `Origin: null`. The disposable local proxies grant anonymous
read access to that origin for the evidence endpoints, including DoH. Other
opaque origins, such as sandboxed iframes, can also send `Origin: null`; do not
copy this CORS policy to production. Requests omit credentials. The generated
HTML uses a CSP hash for its inline application script.

## Browser transport and trust

The SDK's `createDohResolver` sends standard DNS wire messages over HTTPS, preserves
TXT chunks and remaining TTLs, and checks response IDs, questions, bounds, and CNAME
chains. A trusted resolver's AD bit maps to `VALID`; without it the result is `UNKNOWN`.
The resolver sees every name looked up.
SERVFAIL rejects the lookup. This is reliance on the resolver's DNSSEC validation,
not independent validation of a DNSSEC chain in JavaScript. The local unsigned
zone reports `UNKNOWN`, accepted by the SDK's default `auto` policy.

### Browser HTTPS validation

With normal certificate verification enabled, the browser checks the server's
certificate chain, hostname, and validity dates. It rejects HTTPS connections
with expired, untrusted, or hostname-mismatched certificates, including for
cross-origin fetches. CORS adds a separate restriction on reading responses;
it does not replace TLS authentication. Browsers can reuse established TLS
connections, so each fetch does not necessarily cause a new certificate check.

The SDK's `createBrowserJsonFetcher` requires HTTPS, enforces the JWKS host
constraints on the final URL after redirects, requires HTTP 200, bounds responses,
omits credentials, and applies a request deadline. The browser's Fetch API does not
expose the peer certificate, including its expiry or SANs. The fetcher therefore
returns `tlsCert: null`, and the page creates the
verifier with `browserManagedTls: true` to accept it. Without that option the SDK
rejects a missing certificate. Normal browser TLS
authentication does not depend on JavaScript receiving this metadata. The SDK
cannot independently check certificate expiry or use it to bound cached evidence,
so null certificate metadata disables SDK identity caching. DNS TTL and key-age
checks remain active. Callers must handle nullable `tlsCert` fields. Records
requiring `fl=mtls` still need an actual peer certificate and cannot be verified
with this ordinary browser transport.

The local `open` and `smoke` commands pass Chrome's
`--ignore-certificate-errors-spki-list` flag for the generated local public keys.
This permits certificate-error bypass for matching keys, including expiry errors.
These runs check identity and log verification, not normal browser certificate
rejection. To check normal TLS behavior, use the existing-browser-profile steps
above with the local CA trusted and no certificate-error override. Do not use
these exceptions in production.

### Log transport and verification

The log resource fetcher accepts only explicitly configured HTTPS origins. It
uses browser-managed DNS and TLS, not the Node transport's private-address checks
or connection-time DNS pinning. Browser CORS and local-network restrictions do not
provide equivalent address checks. An allowlisted origin can still resolve to a
private address. CORS grants access to a response; it does not make that response
trustworthy. The SDK still checks signatures, proofs, continuity,
and checkpoint freshness. This demo accepts checkpoints at most ten minutes old.
The in-memory checkpoint store protects against rollback only within the current
verification session; the demo creates a new verifier for each click.

The page's trusted log policy and origin stay pinned to this local fixture.
Changing the domain input does not add trust in another log.

## Verify a live identity

```sh
npm run build -w @dnsid-ai/example-browser-verification
open -a "Google Chrome" examples/browser-verification/dist/live.html
```

Or check it automatically in a clean headless Chrome profile with ordinary DNS and
no certificate exceptions:

```sh
npm run smoke:live -w @dnsid-ai/example-browser-verification   # HEADED=1 to watch
npm run open:live -w @dnsid-ai/example-browser-verification    # interactive
```

The live page needs no local services. It resolves `_dnsid` through Cloudflare
(`https://cloudflare-dns.com/dns-query`; see
[Choosing a DoH endpoint](../../docs/security.md#choosing-a-doh-endpoint)) and
trusts logs through `createDnsidManagedVerificationRegistry`: the SDK's bundled
trust roots, selected only for exact managed log references, with
`DNSID_MANAGED_LOG_ORIGINS` as the browser fetch allowlist. Managed verification
reads signed stream bundles, so Developer Tools shows `/streams/` reads, not tiles.
The smoke check verifies the identity and rejects a tampered DNS signature; it does
not tamper with stream bundles.

Every endpoint the identity uses must send `Access-Control-Allow-Origin: *`: the
entity-key and agent JWKS, the status URL, and the log. File pages send
`Origin: null`, which `*` allows. Until DNSid's production services send this
header, live verification fails at the first such read with `TLSError`, because
browsers report a CORS refusal as a network failure. Customers who host their own
JWKS must add the header themselves.

You can enter another domain or DoH endpoint. A domain whose log is not in the
managed catalog fails: changing the inputs does not add trust in another log.

This example does not establish DNSSEC validation, durable rollback protection,
or behavior in browsers other than Chrome.
