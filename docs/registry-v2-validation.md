# Registry management v2 validation

## Baselines

- Design: `dnsid-sdk-compliance`, branch `feat/v2-api`, documents 01, 05, 11, 12 and 13. The management API table and v2 submission outcomes govern the adapter.
- Server: PR #247, commit `ef58e02`; `/openapi.json` reports `info.version: 0.4.0`. Server main reported 0.3.0 at the start of this work.
- SDK: built workspace packages, exercised from Node.js 24.23.0 in a Linux container. The Go server was built with `make build` and ran locally.

## Local server check

`test/registry-v2-local.mjs` requires an isolated server. It creates and ends
`issued.test`, `retired.test` and `cancelled.test`; do not point it at a shared
registry. Run after `npm run build`:

```sh
DNSID_V2_URL=http://127.0.0.1:8080 \
DNSID_DNS_SERVER=127.0.0.1:15353 \
DNSID_CA_BUNDLE=/path/to/local-ca.pem \
node test/registry-v2-local.mjs
```

The test server needs zone `test`, entity `registry.test`, external URL
`https://registry.test`, anonymous loopback management access, a zonefile DNS
provider, and its standard tiled log. Its TLS front end must serve the entity
and agent hosts, including HTTPS port 443 for operational key URLs. The local
check used CoreDNS 1.13.1 for the server's TXT zone files and local address
records, and a Node TLS reverse proxy in an isolated Docker network. No public
URL was rewritten and TLS verification remained enabled. The local operator's
log policy and entity key were trusted for this isolated check. The system DNS
resolver reports DNSSEC state `UNKNOWN`; this was not a DNSSEC validation test.

The final run passed with 37 SDK management requests:

- Registration and issuance, with persisted exact bytes and common SDK recovery.
- A deliberately discarded submission response after the server accepted it. Status recovery completed issuance with only one event POST.
- DNS TXT, entity/operational JWKS, status, checkpoint, witness and lifecycle verification through the SDK's configured DNS/TLS transport.
- Operational key rotation, signing pause, verified new publication and continuity, local activation and signing resume.
- Revocation and retirement, including their log entries and protocol status.
- Cancellation before issuance, without inventing protocol revocation status.
- Name reuse: a stale cancellation could not cancel a replacement stream.
- Exact-byte recovery of an earlier ISSUANCE after a later REVOCATION, and again after the name had a replacement stream, using verified history from the saved stream.
- No `Idempotency-Key` header on any v2 management request.

The v1 suite and new adapter tests passed: 2,099 tests passed, one existing test
skipped. Typechecking, per-package typechecking, workspace builds, generated
reference docs and packed ESM/CJS/browser package smoke checks also passed.
The adapter tests cover logged/queued, missing or mismatched hashes, malformed
answers, busy/unavailable errors, lost responses, wrong-state conflicts,
conditional 422 rejection, pending/head sequence recovery and target mismatch.

## Gaps and choices

The exercised 0.4.0 routes and fields matched the current design. These recovery
and deployment details needed explicit choices:

1. Older SDK managed-operation records have neither a registry URL nor an API selection. The design defaults a missing API to v1 but requires resume to reject a different URL. A missing URL cannot establish that binding. Recovery therefore refuses it before key access or I/O; restore the known original `registryUrl` in the saved record before resuming. Do not copy an arbitrary current deployment URL. Records with a URL but no API remain v1.
2. A process can stop after sending bytes but before persisting the response. The v2 adapter reads status on every submission call, including the first, so recovery does not depend on a separate persisted "request sent" flag. It only sends identical bytes when the status rules permit it. There is no proof-confirmation mode or additional polling cache.
3. The server's zonefile provider reports `dns: published` after writing the file, before CoreDNS reloads it. One repeat run therefore reached SDK publication verification before the TXT record was visible and correctly failed with `RecordNotFound`. The design's publication pseudocode verifies DNS after management readiness without specifying retries for propagation. The SDK retains its fail-closed behavior. The local check explicitly waits until DNS shows the expected stream before asking the SDK to verify publication; production callers must also allow for propagation and retry verification as needed.
4. The shared `UnsupportedRegistry` error retains Foundry's `category` and `resumable` fields, but no longer inherits from `FoundryError`. Consumers should catch the shared error or inspect its category. Injected registry clients must report both `registryUrl` and `api`.

Hosted bearer-authenticated deployments, deliberate server write-timeout faults,
and production DNS propagation were not exercised. Error outcome mapping was
checked with deterministic adapter responses; the real-server check discarded
one applied response rather than modifying server behavior.
