# DNSid TypeScript SDK

**[Upgrade to 0.41.0](UPGRADING-0.41.0.md)** — Check AWS key IDs and finish pending rotations before upgrading.

Cryptographically verifiable identity for agents, anchored in DNS. DNSid binds an agent's identity to a domain the operator controls — a DNS TXT record plus JWKS documents — so any peer can verify who an agent is with nothing but DNS and HTTPS.

Node-specific packages, subpaths, tooling, and the CLI require Node.js 22.23.4+ (22.x),
24.22.1+ (24.x), or 26.12.1+.
Packages ship dual ESM/CJS builds; the default `@dnsid-ai/sdk`
entrypoint is also safe to bundle for browsers.

## Compatibility

| Area | Supported/tested baseline | Notes |
| --- | --- | --- |
| Node.js | Node.js 22.23.4 in CI; Node-bound package metadata requires `^22.23.4 \|\| ^24.22.1 \|\| >=26.12.1`. | `@dnsid-ai/transport`, `@dnsid-ai/oidc`, `@dnsid-ai/key-aws`, `@dnsid-ai/key-gcp`, the `@dnsid-ai/sdk/node` subpath, examples, and development tooling are Node-oriented. |
| Browser and non-Node runtimes | Root `@dnsid-ai/sdk` entrypoint and runtime-neutral packages can be bundled when callers inject DNS, JSON fetch, cache, log, and key-provider implementations. | The SDK ships `createDohResolver`, `createBrowserJsonFetcher`, and `createBrowserC2spResourceFetcher` for browsers, but no defaults: callers must inject them and choose the DoH endpoint. DNSSEC state comes from the DoH resolver's AD bit; the SDK does not validate DNSSEC itself. There is no browser key custody. Do not put private signing keys in browser/client code. |
| TypeScript | `typescript` 6.0.3 from `package-lock.json`; `tsconfig.json` targets ES2022 with `module: ESNext`, `moduleResolution: bundler`, `strict: true`, and `lib: ["ES2022", "dom"]`. | Published packages include declaration files from `tsup --dts`. |
| Registry management | Identity Digital v1 (`/api/v1`, default); Open DNSid Server v2 (`/v2`, contract 0.3.0). | Select `RegistryClient({ api: 'v2', baseUrl })` or `DNSID_REGISTRY_API=v2`; v2 requires an explicit URL. |
| Module formats | ESM and CommonJS package exports. | Packages use `type: "module"` and expose both `import` (`dist/*.js`) and `require` (`dist/*.cjs`) entries. |
| Runtime dependencies | Locked by npm lockfile v3 and installed in CI with `npm ci`. Current key versions: `@noble/curves` 2.4.0, `@noble/hashes` 2.4.0, `jose` 6.2.4, `structured-headers` 2.0.3, `undici` 8.12.3, `uuid` 14.0.1. | Published packages declare semver ranges; applications should use their own lockfile and upgrade through normal dependency review. |
| Package manager | npm with the committed `package-lock.json`. | CI uses `npm ci`; other package managers are not part of the tested baseline. |
| OS/architecture | Ubuntu Linux x64 in GitHub Actions. | macOS, Windows, Linux arm64, and other platforms are not intentionally blocked, but they are not release-gating test targets in this repository. |
| Examples | Example apps are development/demo workspaces, typechecked with Node-oriented tooling. | They are not published SDK packages and may carry extra demo dependencies or local-service assumptions. |

The Node.js security minimums include the [compromised emSign intermediate-key
blocklist](https://github.com/nodejs/node/pull/66871). Upgrade the deployed Node.js
runtime and restart applications; an SDK or `undici` update alone does not apply
this protection. Package engine requirements are advisory unless the package
manager enforces them. Runtime-neutral packages remain browser-compatible and
have no package-wide Node.js engine requirement.

Registry API migration notes are in [COMPATIBILITY.md](COMPATIBILITY.md).

## Install

```sh
npm install @dnsid-ai/sdk @dnsid-ai/transport @dnsid-ai/log-c2sp-tlog
```

## Verify your first domain

The `.example` domains below are placeholders; replace them with published
DNSid identities for networked flows. Local CLI examples use the `.test` zone.

```ts
import { createC2spTlogVerificationRegistry } from '@dnsid-ai/log-c2sp-tlog';
import { createNodeIdentityVerifier } from '@dnsid-ai/sdk/node';

const logRegistry = await createC2spTlogVerificationRegistry({
  // Explicitly trusted configuration for DNSid's public test log.
  policyUrl: 'https://log.dev.dnsid.ai/dnsid-policy',
  // Local policy for any non-revocation checks made through this registry.
  checkpointMaxAge: 24 * 60 * 60 * 1000,
});
// Optional: accept only these accountable entities (exact governance-ID match).
const idm = await createNodeIdentityVerifier(
  { verification: { trustedEntities: [{ governanceId: 'your-agent.example' }] } },
  { logRegistry },
);

const verified = await idm.verifyDomain('your-agent.example');
console.log(verified.domain, verified.cachedState());

// Before an operation your application has classified as high value or irreversible:
if (verified.requiresLogCheck()) {
  const evidence = await verified.verifyNonRevocation();
  console.log(evidence.logReference, evidence.freshnessTime);
}
```

`fl=logchk` does not classify an operation as high value. The application makes
that policy decision and calls `verifyNonRevocation()` before relying on the
identity. Local policy may require the same check even when the record does not
advertise `logchk`. The returned evidence identifies the verified history bounds, completeness
mechanism, checkpoint, and freshness boundary; it does not contain the events. Log unavailability or stale evidence fails the check closed.

Never derive the policy URL from an unverified identity record or log reference. The factory's default checkpoint store protects against rollback only for the process lifetime; production deployments that need protection across restarts should inject durable storage.

A runnable version lives in [`examples/validate-domain`](examples/validate-domain/README.md). The Node helpers use the system or configured resolver by default. It reports DNSSEC state `UNKNOWN`, which the default `auto` policy accepts and preserves; inject a DNSSEC-aware resolver for stricter policy.

## Packages

| Package | Purpose |
| --- | --- |
| `@dnsid-ai/sdk` | Runtime-neutral SDK entrypoint. Verification requires injected DNS and JSON fetch implementations; local identity operations also require key providers. |
| `@dnsid-ai/sdk/node` | Node.js SDK convenience subpath: local file-backed keys, env config, and optional Node transport defaults. |
| `@dnsid-ai/protocol` | Protocol core: TXT/JWKS parsing, validation, identity verification, injected runtime interfaces. |
| `@dnsid-ai/transport` | Node.js DNS/HTTPS transport implementation. Node-only; uses Node built-ins and `undici`. |
| `@dnsid-ai/oidc` | DNSid OIDC federation profile helpers. |
| `@dnsid-ai/jose` | DNSid JOSE JWT/JWS profile helpers. |
| `@dnsid-ai/http-signatures` | DNSid RFC 9421 HTTP Message Signatures profile helpers. |
| `@dnsid-ai/web-bot-auth` | DNSid Web Bot Auth request signing/verification and signed key directories. |
| `@dnsid-ai/registry` | Registry client and TXT publishing helpers. |
| `@dnsid-ai/log-c2sp-tlog` | Portable C2SP lifecycle reader/verifier with Node transport defaults and an injected browser transport; `/writer` and `/version` subpaths support lightweight consumers. |
| `@dnsid-ai/key-aws` | AWS KMS-backed key provider. |

`@dnsid-ai/key-gcp` is an optional Node.js provider for software Ed25519 Google Cloud KMS versions, with explicit first-version creation through `create()`. Ordinary configuration opens existing versions only. See its package README for the runtime API and current configuration/lifecycle limits.

## Package layout

- **Root export (`@dnsid-ai/sdk`)** — runtime-neutral: no Node built-ins, `Buffer`, filesystem, or `undici`. You inject `dnsResolver`, `fetchJson`, and key providers. Safe to bundle for browsers and other non-Node runtimes.
- **`@dnsid-ai/sdk/node` subpath** — Node conveniences (`LocalKeyProvider`, configuration loaders, `createNodeIdentityManager`, `createNodeIdentityManagerFromEnvironment`, `createNodeIdentityManagerFromDnsid`, `createNodeIdentityManagerFromFile`). Loads the optional `@dnsid-ai/transport` peer only when HTTPS defaults are needed.
- **OIDC lives in its own package** — `@dnsid-ai/oidc` is deliberately not re-exported from the root because its default transport is Node-bound, and private-key token minting belongs in server-side code. Import it directly.

## Runtime-neutral usage

Use the root SDK when your application provides runtime dependencies explicitly:

```ts
import { createIdentityManager } from '@dnsid-ai/sdk';

const idm = createIdentityManager({ identity, verification }, {
  keyProvider,       // operational ku key
  entityKeyProvider, // accountable-entity ek key
  dnsResolver,
  fetchJson,
});
```

For verification without a local identity or signing keys:

```ts
import { createIdentityVerifier } from '@dnsid-ai/sdk';

const verifier = createIdentityVerifier({}, { dnsResolver, fetchJson, logRegistry });
const verified = await verifier.verifyDomain('agent.example');
```

For OIDC minting (server-side only — private keys never belong in browser/client code):

```ts
import { LocalKeyProvider } from '@dnsid-ai/sdk/node';
import { mintOIDCToken } from '@dnsid-ai/oidc';

const keyProvider = await LocalKeyProvider.load(process.env.DNSID_KEY_STORE ?? '.dnsid/keys.json', true);
const token = await mintOIDCToken({
  domain: process.env.DNSID_DOMAIN!,
  keyProvider,
  audience: process.env.AGENTCORE_GATEWAY_AUDIENCE!,
  issuer: process.env.DNSID_OIDC_ISSUER,
  serverUrl: process.env.DNSID_OIDC_ISSUER ? undefined : process.env.DNSID_SERVER_URL,
  scopes: ['openid', 'dnsid'],
});
```

If you pass `OIDCProfile` or `OIDCTokenMinter` a custom `fetch`, that fetch replaces the safe default; only inject trusted/test transports that enforce equivalent DNS/SSRF checks.

## Node.js convenience usage

```ts
import { createNodeIdentityManagerFromEnvironment } from '@dnsid-ai/sdk/node';

// Under `dnsid local run`: identity from DNSID_*, keys from DNSID_CONFIG_DIR, log trust from DNSID_LOG_POLICY_URL.
// Without DNSID_DOMAIN: a verification-only manager.
const idm = await createNodeIdentityManagerFromEnvironment();
```

Configuration follows one rule: **loaders parse; constructors default.** `loadEnvironment()`, `loadFile(path)`, `loadDocument(document, sourceLabel?)`, and `loadCliDirectory(dir)` each return only the fields present in their source as a `LoadedConfig` (`dnsid`, `logTrust`, `registry`, `registration`, `keySource`); `mergeLoadedConfig(base, overlay)` combines sources field-wise (presence wins, lists replace, `logTrust` atomic); `constructIdentityManager(loaded, deps)` fills `deps.logRegistry` from `logTrust` and key providers from `keySource` only when you did not supply them, then calls the ordinary constructor, which applies every default and validation. The one-call constructors are exactly `Load → Merge → Construct`:

```ts
import { constructIdentityManager, loadEnvironment, loadFile, mergeLoadedConfig } from '@dnsid-ai/sdk/node';

const loaded = mergeLoadedConfig(await loadFile('dnsid.json'), await loadEnvironment());
const idm = await constructIdentityManager(loaded, { cache });
```

Explicit wiring still works when you hold the pieces yourself:

```ts
import { createNodeIdentityManager, LocalKeyProvider } from '@dnsid-ai/sdk/node';

const keyProvider = await LocalKeyProvider.load('.dnsid/keys.json', true);
const entityKeyProvider = await LocalKeyProvider.load('.dnsid/entity.keys.json', true);
const idm = await createNodeIdentityManager({ identity, verification }, { keyProvider, entityKeyProvider });
```

`LocalKeyProvider.load(path)` loads an existing store; pass `true` to create one when missing.
By default, the Node helper uses the system or configured DNS resolver. Because Node cannot expose DNSSEC validation results, that resolver reports `UNKNOWN`, which the default `auto` policy permits and preserves. Inject a DNSSEC-aware resolver for `validated` or `required` policy.

If the registry CLI has already written `~/.dnsid/config.json` and `~/.dnsid/<fqdn>/private.jwk`:

```ts
import { createNodeIdentityManagerFromDnsid } from '@dnsid-ai/sdk/node';

const idm = await createNodeIdentityManagerFromDnsid(); // ~/.dnsid; pass a directory to read another
```

The CLI loader maps the persisted publication fields as written. A `config.json` missing `status_url` or `log_ref` fails construction with `ArgumentError` unless the overlay supplies the field; nothing is derived from `server_url`.

`@dnsid-ai/transport` is an optional peer of `@dnsid-ai/sdk`; it provides the Node DNS and HTTPS defaults. DNSSEC modes are: `auto` (default), which rejects `FAILED` and permits `VALID`, `UNSIGNED`, or `UNKNOWN`; `validated`, which permits `VALID` or `UNSIGNED`; and `required`, which permits only `VALID`.

### Migrating mixed deployment files

`@dnsid-ai/sdk/node` no longer exports `FoundryConfig` or includes `foundry` in
`LoadedConfig`. Both `loadFile` and `loadDocument` reject a top-level `foundry`
member, even if it is empty.

For DNSid alone, remove that member. To keep the file unchanged, use a version
of `@knownsystems/sdk` that provides these Node exports:

```ts
import { loadDocument, loadFile, mergeLoadedConfig } from '@knownsystems/sdk/node';
import type { FoundryConfig, LoadedConfig } from '@knownsystems/sdk/node';
```

If you used the private Foundry workspace from a source checkout, import the
workflows from `@knownsystems/sdk/foundry`.

### Registering an agent

**Local (default).** The registry client talks to the local registry from `dnsid local up` unless told otherwise, and needs no credential to start:

```sh
dnsid local up --zone test                 # local registry, DNS, and CA in Docker
dnsid local run my-agent -- node app.js    # registers my-agent if needed, runs with DNSID_* set
```

```ts
import { createRegistryClientFromEnvironment } from '@dnsid-ai/sdk/node';

// DNSID_REGISTRY_URL and DNSID_API_KEY when set; otherwise http://127.0.0.1:7755 with no credential.
const registry = await createRegistryClientFromEnvironment();
```

To export the same variables into your shell instead of wrapping one command: `eval "$(dnsid local env my-agent)"`.
If nothing is listening, calls fail with `no registry at 127.0.0.1:7755; run \`dnsid local up\` or set DNSID_REGISTRY_URL`.

**Hosted.** Set `DNSID_REGISTRY_URL` and `DNSID_API_KEY` from the console; the same code then talks to the hosted registry:

```sh
export DNSID_REGISTRY_URL=https://api.dnsid.ai
export DNSID_API_KEY=...   # console-issued owner key
```

`registerAgent({ publicKeyJwk }, idempotencyKey?)` requests an assigned sandbox name without legacy defaults. Add `domain`, `rootDomain`, or `governanceDomain` for explicit selection; hosting is resolved by the registry. Persist the returned `id`, `publicationConfig`, and any `oidcIssuerUrl`. Legacy helpers retain production defaults: `registerSelfManagedAgent({ domain })`, `registerInZone({ zoneId, publicKeyJwk })`, and `registerLiveAgent({ publicKeyJwk, name }, idempotencyKey?)` for Live. Supply and retain an idempotency key and the complete input for retry safety; never automatically retry an unknown creation outcome without a key.

### Environment variables

`loadEnvironment()` reads the configuration variables below. `DNSID_API_KEY` is read only by `createRegistryClientFromEnvironment()` and never returned in `LoadedConfig`. Unset, empty, or whitespace-only values are absent; unknown `DNSID_*` variables are ignored. Nothing is defaulted or derived here — the constructors do that.

| Variable | Maps to | Notes |
| --- | --- | --- |
| `DNSID_DOMAIN` | `dnsid.identity.domain` | Agent FQDN. Omit for a verification-only manager. |
| `DNSID_GOVERNANCE_ID` | `dnsid.identity.governanceId` | Accountable entity's registrant domain (`gi`); these self-governed examples use the agent domain. |
| `DNSID_STATUS_URL` | `dnsid.identity.statusUrl` | Required for a local identity; never derived from the registry URL. |
| `DNSID_LOG_REF` | `dnsid.identity.logRef` | Required for a local identity; no placeholder is substituted. |
| `DNSID_EK_URL` | `dnsid.identity.ekUrl` | Accountable-entity JWKS URL (draft-01 publishing). |
| `DNSID_KU_URL` | `dnsid.identity.kuUrl` | Operational JWKS URL (draft-01 publishing). |
| `DNSID_PUBLISH_PROFILE` | `dnsid.identity.publishProfile` | |
| `DNSID_CAPABILITIES_URL` | `dnsid.identity.capabilitiesUrl` | |
| `DNSID_DNSSEC_MODE` | `dnsid.verification.dnssecMode` | `auto`, `validated`, or `required`; anything else fails loading. |
| `DNSID_DNS_SERVER` | `dnsid.transport.dnsServer` | |
| `DNSID_CA_BUNDLE` | `dnsid.transport.caBundlePath` | |
| `DNSID_PRIVATE_HOSTS` | `dnsid.transport.privateAddressHosts` | Comma-separated; entries trimmed, empties dropped. |
| `DNSID_LOG_POLICY_URL` | `logTrust.policyUrl` | Trusted C2SP `tlog-policy` URL; `dnsid local env` exports one. |
| `DNSID_LOG_POLICY_FILE` | `logTrust.policyDocument` | Path; the loader reads the bytes. |
| `DNSID_LOG_TRUST_PROFILE_FILE` | `logTrust.profiles` | Path to one `dnsid-c2sp-tlog-trust-profile@v1` document. Replaces the whole trust section with a one-entry catalog. |
| `DNSID_REGISTRY_URL` | `registry.registryUrl` | v1 defaults to `http://127.0.0.1:7755`; v2 requires an explicit URL. |
| `DNSID_REGISTRY_API` | `registry.api` | `v1` (constructor default) or `v2`; other nonempty values are rejected. |
| `DNSID_API_KEY` | `createRegistryClientFromEnvironment()` only | Owner API key for registry workflows; not loaded configuration. |
| `DNSID_CONFIG_DIR` | `keySource.cliDirectory` | DNSid CLI identity directory; supplies the operational key provider. |
| `DNSID_KEY_STORE` | `keySource.keyStorePath` | `LocalKeyProvider` store; used only when `DNSID_CONFIG_DIR` is absent. |

Select one `logTrust` source. Only `managed: true` can also include `profiles`. `DNSID_PUBLIC_URL`, `DNSID_AGENT_PORT`, `DNSID_AGENT_NAME`, and `DNSID_SERVER` are deployment-tooling variables, not SDK configuration; read them in your application.

A deployment file (`loadFile`) is the JSON form of the same shape minus secrets and key sources: `{ "dnsid": {...}, "logTrust": { "managed": true } | { "policyUrl": "..." } | { "profiles": [{...}] } | { "discovery": true }, "registry": { "registryUrl": "..." } }`. Replace a previous `profile` member with a one-element `profiles` array. Unknown members are rejected.

`discovery: true` trusts the advertised HTTPS log to choose its current signing keys and witnesses. It does not establish witness independence. The SDK contacts the log after it verifies the record signature but before it checks `trustedEntities`. A private-host allowance permits counterparty-selected HTTPS paths and ports on matching hosts. Use [pinned profiles](packages/log-c2sp-tlog/README.md) if the log must not control its own trust roots.

Minimal hosted-registry configuration (the local registry needs none of this — `dnsid local run` exports it):

```sh
DNSID_DOMAIN=alice.example
DNSID_GOVERNANCE_ID=alice.example
DNSID_STATUS_URL=https://api.dnsid.ai/api/v1/agent/alice.example/status
DNSID_LOG_REF=c2sp-tlog:public:https://log.dnsid.ai#...
DNSID_EK_URL=https://alice.example/.well-known/entity-jwks.json
DNSID_KU_URL=https://alice.example/.well-known/jwks.json
DNSID_REGISTRY_URL=https://api.dnsid.ai
DNSID_API_KEY=...
```

Minimal direct-status configuration:

```sh
DNSID_DOMAIN=alice.example
DNSID_GOVERNANCE_ID=alice.example
DNSID_LOG_REF=c2sp-tlog:public:https://log.dnsid.ai#...
DNSID_EK_URL=https://alice.example/.well-known/entity-jwks.json
DNSID_KU_URL=https://alice.example/.well-known/jwks.json
DNSID_STATUS_URL=https://alice.example/.well-known/dnsid-status.json
```

The `#...` above is a placeholder, not a stream ID. Use the registry-issued
bound log reference for managed issuance, or generate and persist a unique ID
with `generateC2spTlogStreamId()` for each self-managed identity instance.
Do not use the domain name as the stream ID.

## Low-level core usage

Use `@dnsid-ai/protocol` directly when you want only the protocol engine and interfaces, with no SDK/profile conveniences:

```ts
import { IdentityManager } from '@dnsid-ai/protocol';

const idm = new IdentityManager(
  { identity, verification, transport: {} },              // data only
  { keyProvider, entityKeyProvider, logRegistry, dnsResolver, cache, fetchJson }, // runtime objects
);
```

This is intended for advanced consumers that already have their own runtime wiring, storage, transport, or dependency-injection system.

## Opt-in signed responses

Request signing alone does not authenticate the responder. Set
`HttpSigningOptions.responseSignature` to require an RFC 9421 §5 signed response
from a locally expected DNSid agent. See
[the HTTP-signature package guide](packages/http-signatures/README.md#negotiated-response-authentication).

## Browser/runtime note

Browser-only verification uses the SDK's `createDohResolver`, `createBrowserJsonFetcher`, and `createBrowserC2spResourceFetcher` for independently trusted log origins. See the runnable [browser-verification example](examples/browser-verification/README.md), a single HTML file that verifies a live identity with no verification backend. Browser HTTPS does not expose certificates: `createBrowserJsonFetcher` returns `tlsCert: null`, which the verifier accepts only when created with `browserManagedTls: true`. This disables identity caching rather than inventing certificate metadata; without the option, a missing certificate fails verification. Verification results can therefore contain null TLS certificate fields. Browser fetch cannot supply an mTLS peer certificate or perform the Node transport's connection-time DNS pinning, so the browser JSON fetcher and log transport are rejected in server runtimes unless the caller passes `serverRuntime: 'no-private-network'` to assert that the platform's fetch cannot reach private networks (for example Cloudflare Workers). Do not put private signing keys in browser code.

## Documentation

- Guides and protocol documentation: [docs.dnsid.ai](https://docs.dnsid.ai/)
- Generated API reference (this repo, one page per package): [`docs/reference/index.md`](docs/reference/index.md)
- KMS-first operational key setup: [`docs/kms-first-setup.md`](docs/kms-first-setup.md)
- Security and production operations: [`docs/security.md`](docs/security.md)
- Examples: [`examples/`](https://github.com/dnsid-ai/dnsid-ts/tree/main/examples)
- Registry issuance with v1 and v2: [`examples/registry-issuance`](examples/registry-issuance/README.md)
- Operational key rotation and restart recovery: [`examples/key-rotation`](examples/key-rotation/README.md)
- Trust policy setup: [`examples/trust-policy`](examples/trust-policy/README.md) · [Full guide](https://docs.dnsid.ai/sdk-trust-policy/)
- Deployment configuration and existing-key signing: [`examples/deployment-signing`](examples/deployment-signing/README.md)

## Current limitations

- When a DNSid record advertises `fl=mtls`, verification requires the peer's TLS certificate: pass it as the second argument to `verifyDomain(domain, peerCert)`, and its SAN must match the agent FQDN. Without a certificate (or with a mismatched SAN), verification fails with `VerificationError`.
- The Node transport's system DNS resolver reports DNSSEC state `UNKNOWN`; supply a DNSSEC-validating resolver for production use. `createDohResolver(endpoint)` uses RFC 8484 DoH in any runtime with `fetch`; it reports `VALID` only when the configured resolver sets the AD bit, so DNSSEC trust rests on that resolver. The SDK has no default DoH endpoint; see [Choosing a DoH endpoint](docs/security.md#choosing-a-doh-endpoint) for suggested public resolvers.

## Stability

DNSid is pre-1.0. APIs may change between minor releases. Review the current limitations before production use.

## Security & trust

**Official sources.** Source: `github.com/dnsid-ai/dnsid-ts`. Package: `@dnsid-ai/*` on GitHub Packages (`npm.pkg.github.com`). Releases: GitHub Releases on
this repository, each with a CycloneDX SBOM attached. Forks, mirrors, and similarly named packages
are not maintained by us. Report vulnerabilities per [SECURITY.md](https://github.com/dnsid-ai/dnsid-ts/security/policy); never in a public issue.

**Software is not identity.** This SDK ships no private keys or credentials; the opt-in DNSid-managed log factory bundles public trust roots. A DNSid identity is proven
by control of a DNS zone, an agent private key, and the registry's published status. Possessing, forking,
or modifying this code grants none of those: an unofficial build cannot mint or inherit anyone's identity.

**What it does on the network.** Only when you call it, and only to hosts you or the domain being verified
chose:

- DNS TXT lookup of `_dnsid.<domain>` through your system resolver (no hardcoded resolver)
- HTTPS GET to the JWKS and status URLs published in that TXT record
- Opt-in only, never contacted unless you configure them: `https://api.dnsid.ai` (registry client), `https://log.dnsid.ai` / `https://log.dev.dnsid.ai` / `https://log.partners.dnsid.ai` / `https://log.stg.dnsid.ai` / `https://log.dev.knownsystems.ai` / `https://log.stg.knownsystems.ai` / `https://log.knownsystems.ai` (C2SP transparency log; bundled public trust roots require the separately selected managed factory), cloud KMS endpoints
- No telemetry, usage reporting, update checks, or crash reporting

**Logging.** None. Errors are thrown to the caller; the packages never write to `console` or a logger.

**Hosted endpoints.** `api.dnsid.ai` and `log.dnsid.ai` are operated separately from this SDK under their
own terms. Nothing in this repository is an availability, uptime, or support commitment for them.

**For your privacy notice.** Using this SDK causes your system to make DNS and HTTPS requests to the domains
you verify and to the JWKS/status hosts they publish. It sends them nothing about your users. If you enable
the registry or transparency-log clients, requests also go to DNSid-operated endpoints; disclose that where
your notice requires it.

## License

Licensed under the [Apache License 2.0](LICENSE).
