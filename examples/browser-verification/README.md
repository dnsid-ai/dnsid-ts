# Browser-only DNSid verification

Verifies a live DNSid identity entirely in the browser with the TypeScript SDK: the
record signature, entity/operational key binding, ISSUANCE and log history, current
status, and non-revocation. No server returns a verification result, and no signing
keys enter the browser.

The build produces one self-contained `dist/index.html` that opens directly from
disk. It contains the SDK and the page script; its bundle has no Node transport,
Node built-ins, or `Buffer` polyfill.

## Run

From the repository root:

```sh
npm install
npm run build -w @dnsid-ai/example-browser-verification
open -a "Google Chrome" examples/browser-verification/dist/index.html
```

Click **Verify in browser**. The page defaults to `10n245pchwqkgv.ac` and
Cloudflare DoH; you can change either.

To check it automatically in a clean headless Chrome profile (ordinary DNS, normal
certificate checks), which also confirms that a tampered DNS record signature is
rejected:

```sh
npm run smoke -w @dnsid-ai/example-browser-verification
DOMAIN=agent.example npm run smoke -w @dnsid-ai/example-browser-verification
HEADED=1 npm run smoke -w @dnsid-ai/example-browser-verification   # watch it
npm run open -w @dnsid-ai/example-browser-verification             # interactive
```

The smoke check needs Google Chrome.

## What the page uses

[`src/main.ts`](src/main.ts) wires three browser components from the SDK into
`createIdentityVerifier`:

- `createDohResolver(endpoint)` resolves `_dnsid` over RFC 8484 DoH. DNSSEC state
  is the resolver's AD bit, not local validation. See
  [Choosing a DoH endpoint](https://github.com/dnsid-ai/dnsid-ts/blob/main/docs/security.md#choosing-a-doh-endpoint).
- `createBrowserJsonFetcher()` fetches the JWKS and status documents. Browsers do
  not expose the TLS certificate, so the verifier is created with
  `browserManagedTls: true`, which also disables identity caching.
- `createDnsidManagedVerificationRegistry` with
  `createBrowserC2spResourceFetcher(DNSID_MANAGED_LOG_ORIGINS)` verifies log
  evidence against the trust roots bundled with the SDK. A domain whose log is not
  in the managed catalog fails; changing the inputs does not add trust in a log.

[Security considerations](https://github.com/dnsid-ai/dnsid-ts/blob/main/docs/security.md)
covers the browser trust model, including what browser fetchers cannot check.

## Requirements on the identity's services

Every endpoint the identity uses must send `Access-Control-Allow-Origin: *`: the
entity-key and agent JWKS, the status URL, and the log. A page opened from disk
sends `Origin: null`, which `*` allows. DNSid-hosted endpoints send this header;
customers who host their own JWKS must add it. Without it, verification fails at
that read with `TLSError`, because browsers report a CORS refusal as a network
failure.

This example does not establish DNSSEC validation, durable rollback protection, or
behavior in browsers other than Chrome.
