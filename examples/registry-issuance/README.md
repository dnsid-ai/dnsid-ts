# Registry issuance with v1 and v2

Register an Ed25519 operational key, countersign ISSUANCE, submit it through the
registry, and verify log inclusion and both lifecycle signatures. Use an unused
FQDN for each run. The registration stays on the server.

Start with [`src/index.ts`](src/index.ts). Only registration setup differs:

```ts
const request: registry.AgentRegistrationInput = { domain, name: 'TypeScript issuance example', publicKeyJwk };
let creationKey: string | undefined;
let issuanceKey: string | undefined;

if (api === 'v1') {
  request.managed = true;
  creationKey = `create-${publicKeyJwk.kid}`;
  issuanceKey = `issuance-${publicKeyJwk.kid}`;
}

const registration = await registry.registerAgent(request, creationKey);
```

The example validates and countersigns the returned `issuanceEntry`. On v1,
it uses the matching `issuanceIdempotencyKey` from `registration.json` or
calls `prepareIssuance` with the saved fallback key if the pair is absent.
On v2, it submits during `PROVISIONING`, before DNS publication.

## Setup

From this repository's root:

```sh
npm install
npm run build
npm run typecheck -w @dnsid-ai/example-registry-issuance
```

## Run v2

Start Open DNSid Server in another terminal:

```sh
cd ~/server
go run ./cmd/dnsid-server serve --listen 127.0.0.1:8080
```

Then, from this SDK's root:

```sh
npm run start -w @dnsid-ai/example-registry-issuance -- \
  --api v2 --registry http://127.0.0.1:8080 --domain example.test
```

The server's no-file profile manages `test`, permits anonymous loopback requests,
and keeps state in memory. Its records do not resolve on the public Internet.

## Run v1

Use a separate local registry with an explicit managed zone and unused ports.
This leaves your normal local registry configuration unchanged:

```sh
state=$(mktemp -d)
dnsid local up --state "$state" --zone dev.dnsid.test \
  --registry-port 17755 --dns-port 17753 --proxy-port 18443
npm run start -w @dnsid-ai/example-registry-issuance -- \
  --api v1 --registry http://127.0.0.1:17755 --domain example.dev.dnsid.test
```

The current local v1 server has an ownership mismatch with its default
single-label `test` zone: direct creation uses the fixed local organization,
while subsequent status reads select a per-domain organization and return 403.
The dotted zone above uses one organization for both requests and supports
registry-managed publication. The SDK does not bypass failed status reads.

After the run, stop this registry with `dnsid local down --state "$state"`.
Keep its state directory if you need to inspect the registration later.

Change the FQDN if your registry manages a different zone. Set `DNSID_API_KEY`
if either local server requires a bearer token. This example accepts only HTTP
loopback IP registry URLs, not hosted servers.

A successful run prints the saved-files directory, domain, stream ID, and:

```text
issuance inclusion and both signatures verified: c2sp-tlog:...@...
```

## API differences

| Area | v1 | v2 |
|---|---|---|
| Management prefix | `/api/v1` (SDK default) | `/v2`, explicitly selected |
| Registration | `domain`, `public_key`, `managed: true` | Explicit `fqdn` and `public_key`; always managed |
| Creation replay | Optional `Idempotency-Key` | Identical request replay only before issuance submission, without a chain head or pending entries |
| Preparation and submission | Keyed `/tlog/issuance/prepare` and `/tlog/events` | Unkeyed `/prepare/issuance` and `/events`; exact-byte deduplication |
| Submission reconciliation | Original bytes and key | SDK reads status first; uncertain outcomes can require verified saved-stream history |
| Ready status | `READY` | `ACTIVE` |

Save the returned registration ID, registry URL/API, and publication configuration.
On v2, the ID is the immutable `stream_id`; reusing a domain can create a different
registration. Pass that ID to submission and lifecycle calls. Changing `--api`
does not transfer an identity between servers.

v2 rejects v1 governance/root/zone/tier/environment selectors, metadata, and
creation idempotency keys. It has no OIDC issuer, client-controlled signature
publication, unregister, Live registration, onboarding, remote domain verification, or
Foundry provisioning. Outside explicit loopback configurations, v2 requires a
bearer token. See the [registry package](../../packages/registry/README.md#management-apis)
for the full contract and recovery rules.

## Saved files and limits

The program creates a private temporary directory and prints its path. To select
a permanent location, add `--state /path/to/new-directory`. Its parent must exist;
the directory itself must not. Existing directories are never reused.

The directory contains `keys.json` (private key), `request.json` (original creation
input and v1 keys), `registration.json` (including the registry target and
publication configuration), the exact countersigned `issuance.json`, and, after
acceptance, `submission.json`. The program saves signed bytes before submitting.
Keep these files private, including after an error.

This is a single-run example with a two-minute deadline. It follows known queued
submissions but does not implement restart or uncertain-outcome recovery. After
an error, reconcile the saved registration before retrying. Do not generate a new
key, repeat creation blindly, or re-prepare an uncertain issuance. Production
recovery needs durable coordination with `issueManagedIdentity` and
`resumeManagedIssuance`, plus a proof-verifying saved-stream client.

[`src/local.ts`](src/local.ts) routes advertised public HTTPS reads to the selected
HTTP loopback listener while preserving Host. It forwards no credentials and
follows no redirects. This development-only transport avoids local DNS/TLS setup.
The selected server supplies the initial entity key and log policy; checkpoint
trust lasts one run. Production requires independent trust and durable checkpoint
storage. Do not use this transport in production.

The example verifies issuance only. It does not verify public DNS/JWKS/status
publication or enable application signing.
