# Registry compatibility checks

These checks target the registry change in `89b76ee`, not drop-in source compatibility with the previous SDK.

## Validation result

Local Docker runs passed on Linux arm64:

- Pre-merge SDK against v1 with API selection omitted.
- Current SDK against that same v1 process, with selection omitted and with explicit `v1`.
- Current SDK with explicit `v2` against the open server.
- Real old-SDK unresolved issuance/rotation recovery, verified publication and signing after upgrade.

`npm test` passed 2,138 tests; the one skip is the opt-in AWS LocalStack test. Root and package typechecks and `npm run smoke:pack` passed. GitHub-hosted execution still needs the credentials listed below; these local passes are not a hosted CI result.

## Reproduce

Requirements: Git, Go 1.27.3 or newer, OpenSSL with `-addext`, and Docker with Compose v2. The server checkouts must contain these commits; the SDK checkout must contain its pre-merge history.

| Component | Pinned revision |
| --- | --- |
| Identity Digital v1 (`Identity-Digital/dnsid`) | `721b7a796c43ff55caf050c9c7f55c356db84cc0` |
| Open server v2, contract 0.3.0 (`dnsid-ai/server`) | `ccc35be53e8caf2dd1bc1a835b758e5b3331ad24` |
| Pre-merge TypeScript SDK | `fc228ded6aa927e5a3aa20ff9067226cb7b4e746` |

```sh
npm run test:registry:v1 -- "$HOME/dnsid"
npm run test:registry:v2 -- "$HOME/server"
```

`scripts/test-registry-servers.sh` archives the pinned server source, builds a static Linux binary, and copies the SDK working tree into a temporary directory. It installs locked npm dependencies and builds the workspace there. Node and CoreDNS images are pinned by digest. No host ports are published. Each run has its own Docker network, keys, certificates, database and log. Cleanup removes that run's containers and files, including on failure; failures print container logs.

The v1 run builds the old SDK first and uses the same running server for the old baseline, current default selection, and explicit `v1`. It waits 61 seconds before the explicit pass to respect the production handler's ten-creations-per-minute limit. The old SDK has no API selector or listing method. It also produces unresolved issuance and rotation files and file-backed keys for the current SDK to reopen. These are actual old-SDK records, not hand-written legacy shapes.

`test/registry-server-local.mjs` extends the former v2-only local check. Its response-loss injection consumes an applied server answer and raises a transport error. It does not substitute DNS records, TLS evidence, public documents or lifecycle entries.

## What the server checks establish

| Scenario | v1 baseline | Current default/v1 | Explicit v2 |
| --- | --- | --- | --- |
| Registration, status and original publication bindings | Checked | Checked | Checked |
| Listing with one-row pages and immutable IDs | Not exposed | Checked | Checked |
| Managed issuance, verified TXT/JWKS/status/log evidence | Checked | Checked | Checked |
| JWS signing and verification before and after rotation | Checked | Checked | Checked |
| Lost submission responses; one issuance and one rotation in verified history | Checked | Checked | Checked |
| Revocation, cancellation and retirement | Checked | Checked | Checked |
| Lost retirement response, status reconciliation, no duplicate retirement | Checked | Checked | Checked |
| Real pre-merge unresolved state and saved publication snapshots | Produces records | Reopens with default v1 | Not applicable |
| Wrong API selection fails without route probing/fallback | No selector | Checked | Checked |
| Lost creation response and pre-issuance creation replay | Not checked | Not checked | Checked |
| Original-stream recovery after later entries and name replacement | Not checked | Not checked | Checked |
| Cancel retry, name reuse and stale-ID protection | No stale-ID protection | No stale-ID protection | Checked |

Completion requires `READY` on v1 and `ACTIVE` on v2, plus public verification. The v1 submission check compares retry bytes and idempotency keys. The v2 check rejects any SDK management request carrying `Idempotency-Key` and checks that status resolves lost issuance without another POST. Rotation must keep the old signer while unresolved, then activate only after publication and continuity verification.

The Vitest suite supplies focused contract coverage for queued work, malformed/proxy answers, busy/5xx outcomes, confirmed `not_found` versus unrelated 404s, invalid acceptance/search evidence, creation error facts, server-supplied URLs, environment selection, listing mappings, and unsupported v2 operations before I/O. It also checks target mismatches before key access or writes, missing legacy API/URL fields, and Foundry restart phases with legacy-shaped saved records. Foundry legacy records in those unit tests are simulated; they are not records from a real Live server.

A local HTTP fixture checks bearer authentication and native same-origin redirects for both APIs. The default management fetch follows redirects; the SDK does not independently select a fallback API. Foundry and public-document transport have their own redirect rules.

## CI

`.github/workflows/registry-compatibility.yml` runs the same Docker commands on Ubuntu for same-repository PRs, pushes to main, and manual dispatch. It checks out both server revisions through an API matrix. Configure these repository or organization secrets:

- `DNSID_V1_COMPAT_TOKEN`: read-only Contents access to `Identity-Digital/dnsid`.
- `DNSID_V2_COMPAT_TOKEN`: read-only Contents access to `dnsid-ai/server`.

The repositories have different owners, so separate fine-grained tokens avoid a broad cross-organization PAT. Checkout does not persist credentials. A missing token fails its job with a configuration error. Fork PRs cannot run these private-server jobs; that skip is not compatibility evidence. An authenticated maintainer run is required before treating a fork change as server-tested. The existing compile and packed-package jobs remain separate.

## Caller migrations

- Injected managed-registry clients and wrappers must expose `registryUrl` and `api`; old three-method wrappers need an update. Runtime tests reject missing target fields before key access or I/O.
- Missing saved API fields mean v1. Only legacy v1 recovery can inherit a missing URL from the original supplied v1 client. Explicit target mismatches fail; v2 needs complete saved registration and stream bindings.
- For v2 managed operations, supply the original registration and a confirmation reader bound to its stream. Direct submissions need the registration ID and verified-history search when status no longer resolves the bytes.
- Foundry remains v1-only. The shared `UnsupportedRegistry` error is not a `FoundryError` subclass.
- V1 cancellation cannot condition the request on a saved ID. Its test preserves this limitation; the optional ID argument does not protect a replacement.

See the [registry README](packages/registry/README.md) and [SDK README](packages/sdk/README.md) for the public contracts.

## Remaining limits

These are local interoperability results, not production acceptance:

- DNS uses real CoreDNS zone files and HTTPS verifies real private-CA certificates. Management traffic uses loopback HTTP, without production authentication. V1 uses production handlers with local auth, JSON persistence and synchronous workflow adapters. V2 uses anonymous local auth and file-backed SQLite/tessera, not a hosted deployment.
- V1 client-controlled publication, selectors, onboarding, Live/proof, unregister and OIDC retain their existing unit coverage; this runner does not establish their real-server compatibility. The pinned v1 local server does not publish complete Live DNS/JWKS/records. Full Live/Foundry validation needs coordinated server infrastructure.
- Long-lived queues, real proxy/5xx faults, server crashes during submission, and production authorization boundaries are not exercised here. Their unit coverage does not prove deployment behavior. V1 lost-creation reconciliation is not a real-server result from this run.
- Server checks use built workspace packages. `npm run smoke:pack` separately checks installed package entrypoints and mocked service integrations; it is not a real-server test of installed tarballs. AWS LocalStack remains opt-in. No shared compliance/server code was changed.
- The workflow requires the two secrets above. Local runs do not prove that GitHub-hosted CI has been configured or executed successfully.
