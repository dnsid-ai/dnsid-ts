# @dnsid-ai/sdk

Ergonomic aggregate package for DNSid TypeScript consumers.

The root `@dnsid-ai/sdk` entrypoint is runtime-neutral: callers inject DNS resolution, JSON fetching, key-provider, cache, and log implementations. Node.js defaults live behind the `@dnsid-ai/sdk/node` subpath and optional `@dnsid-ai/transport` peer.

## Package layout

- **Root export (`@dnsid-ai/sdk`)** — runtime-neutral. No Node built-ins, `Buffer`, filesystem, or `undici` imports; you inject `dnsResolver`, `fetchJson`, and key providers. Safe to bundle for browsers and other non-Node runtimes. Its managed C2SP workflows use the portable writer-only binding entrypoint.
- **`@dnsid-ai/sdk/node` subpath** — Node conveniences: `LocalKeyProvider`, configuration loaders (`loadEnvironment`, `loadFile`, `loadDocument`, `loadCliDirectory`, `mergeLoadedConfig`, `constructIdentityManager`), `createNodeIdentityManager`, and the one-call `createNodeIdentityManagerFromEnvironment` / `FromDnsid` / `FromFile`. Loads the optional `@dnsid-ai/transport` peer when HTTPS defaults are needed.
- **OIDC lives in `@dnsid-ai/oidc`** — deliberately not re-exported from the root because its default transport is Node-bound, and private-key token minting belongs server-side. Import it directly.

## Install

```sh
npm install @dnsid-ai/sdk
```

For Node defaults:

```sh
npm install @dnsid-ai/sdk @dnsid-ai/transport
```

## Runtime-neutral usage

```ts
import { createIdentityManager } from '@dnsid-ai/sdk';

const idm = createIdentityManager({ identity, verification }, {
  keyProvider,       // operational ku key
  entityKeyProvider, // accountable-entity ek key
  dnsResolver,
  fetchJson,
});
```

For verification-only use, no local identity configuration or key provider is needed:

```ts
import { createIdentityVerifier } from '@dnsid-ai/sdk';

const verifier = createIdentityVerifier(
  { verification: { trustedEntities: [{ governanceId: 'agent.example' }] } },
  { dnsResolver, fetchJson, logRegistry },
);
const verified = await verifier.verifyDomain('agent.example');
```

JOSE, HTTP Message Signature, and OIDC profiles may use this verifier as their
`identityResolver` while omitting `keyProvider`. Their signing or minting methods
then fail with `ArgumentError`.

### Registry management API selection

`RegistryClient` defaults to Identity Digital v1. Select Open DNSid Server
contract 0.3.0 with `api: 'v2'` and an explicit `baseUrl`, or set
`DNSID_REGISTRY_API=v2` and `DNSID_REGISTRY_URL` for
`createRegistryClientFromEnvironment()`. Deployment files accept `registry.api`.
Explicit client options override loaded values.

Managed issuance and rotation retain the existing `idempotencyKey` and exact
signed bytes on both APIs. Keep the key stable through retries and recovery.
V1 sends it as transport metadata; v2 uses it only as the local recovery
identifier and sends no idempotency header. Existing saved states need no
additional operation-identifier field or migration.

Managed issuance and rotation use the same common results for both APIs. For v2,
pass the original `registration` when starting an operation. Saved operations
retain the registry URL, API, immutable registration ID, stream and exact bytes.
Resume rejects a different saved registry URL or API before key access or network
requests. A missing saved `registryApi` means v1; new operations always store it.
Legacy v1 records may inherit a missing URL from the supplied v1 client.
v2 records require an explicit saved URL and API; they cannot use this fallback.

A matching v2 `logged` response is accepted directly. Queued and indeterminate
submissions are followed through status, not blindly resubmitted. v2 requires a
`confirmationReader` bound to the saved `logReference` on both start and resume.
The SDK builds a `SubmissionSearch` from its verified stream read and passes it
on every submission, including recovery. Issuance supplies its trusted entity
key; a rotation reader needs that trust configured or established by prior
bilateral verification. The SDK does not derive log trust from registry answers.
Without a history search or a verified exact-byte match, the result stays
`indeterminate` and signing stays paused. Do not resubmit or prepare a new event;
recovery requires an explicit application or operator decision. Search read or
verification failures return an indeterminate result with the original `cause`.
v2 appends a rotation before publishing the new key; activation still waits for
both verified publication and continuity.

Foundry requires v1 and rejects a v2 selection, including an injected client,
before onboarding or key provisioning. `UnsupportedRegistry` is shared by
Foundry, registry and SDK exports; it has `category: 'UnsupportedRegistry'` and
`resumable: false`, `transient: false`, and the selected `api` and `operation`.
It is not a subclass of `FoundryError`. Injected registry clients and wrappers must report their `registryUrl` and `api`.

### Registry-managed C2SP key rotation

`rotateManagedOperationalKey()` composes the registry client, C2SP prepared-event
binding, and operational `KeyProvider`. It validates and signs the registry's
prepared bytes, then activates the pending key only after the registry accepts
those exact bytes. This does not change the generic/self-managed
`IdentityManager.rotateOperationalKey()` workflow.

If the result is pending, or `ManagedKeyRotationSubmissionError` reports
`retryWithSameBytes`, persist its rotation state, pause new application signing,
and call `resumeManagedOperationalKeyRotation()` with that exact state. Do not
generate a replacement event or idempotency key.

If `ManagedKeyRotationActivationError` is raised, registry acceptance succeeded
but local key-state reconciliation is incomplete. Resume with the error's exact
rotation state; already-completed activation or supersession is not repeated.

Preparation errors now distinguish permanent failures from temporary availability:
non-busy 4xx responses are permanent; 408, 425, 429, and 5xx remain transient.
After acceptance, a verified `ku` still carrying the exact previous key is a
transient publication observation, not a permanent binding mismatch. Unexpected
keys or mismatched accepted-event bindings remain permanent errors. These
classifications also apply to callers using the managed SDK functions directly,
not just the Foundry handle.

Rotation requires `persistRotation`, `setApplicationSigningPaused`,
`setApplicationSigner`, and `identityManager`. The verifier must return
fresh protocol-verified signed TXT/ku evidence; evict old publication evidence
before verification. Acceptance is checked against the saved bytes/hash, new
key, and indexed log reference before publication and continuity checks.

Supply stable `previousProviderReference` and `newProviderReference` values;
`targetKeyProvider` optionally selects another provider. Recovery uses
`resolveKeyProvider(reference)` to restore the saved providers, not current
deployment settings. It restores the saved new signer before unpausing.
Old rotation records without saved provider references must not be resumed automatically.
Recovery rejects unrelated active source keys. A removed previous key is accepted
only with saved acceptance and the exact saved target key already active; for
cross-provider recovery, the source must have no active key. Provider lookup
errors, including a listed but unavailable previous key, fail recovery.
Resolvers must reopen the saved provider state, not create replacement state.

Set `targetAlgorithm` (`EdDSA` or `ES256`) when changing algorithms; omission
preserves the previous algorithm. The target's `validateKeyGeneration(algorithm)`
checks settings/support before generation, and rotation checks the generated key
before registry preparation. Providers without this hook must already have an
active key using the selected algorithm. Local generation accepts either
algorithm; AWS generation must match the configured KMS algorithm.

Custom providers that can retire their active key may implement
`activeSigningKey()` to return `null` when none exists. Without this hook,
recovery treats an empty `listKeyIds()` as no active key and otherwise calls
`signingKey()`; lookup errors are never treated as completed supersession.

Cross-provider transfer requires a previous provider that supports superseding
its active key after transfer. Built-in local and AWS providers currently reject
this operation. AWS and CLI/in-memory provider state also needs application-owned
durable recovery. These limits are declared in `SDK_CONFORMANCE.knownDeviations`.

## Node.js convenience usage

```ts
import { createNodeIdentityManagerFromEnvironment } from '@dnsid-ai/sdk/node';

// Loaders parse; constructors default. Identity from DNSID_*, keys from DNSID_CONFIG_DIR or
// DNSID_KEY_STORE, log trust from DNSID_LOG_POLICY_URL / _FILE / DNSID_LOG_TRUST_PROFILE_FILE.
// Without DNSID_DOMAIN the result is a verification-only manager.
const idm = await createNodeIdentityManagerFromEnvironment();
```

`createNodeIdentityManagerFromEnvironment(env?, overlay?, deps?)` is exactly
`constructIdentityManager(mergeLoadedConfig(await loadEnvironment(env), { dnsid: overlay }), deps)`;
`createNodeIdentityManagerFromDnsid(dir?)` and `createNodeIdentityManagerFromFile(path)` are the same
shape over `loadCliDirectory` and `loadFile`. Compose sources yourself with `mergeLoadedConfig`
(field-wise, presence wins, lists replace, `logTrust` atomic). Supplied `deps` always win over loaded
`logTrust` and `keySource`. The environment schema is in the repository README.

If you already decoded the deployment JSON, call `loadDocument(document, sourceLabel?)`
from `@dnsid-ai/sdk/node`. It validates the object synchronously without reading a file.
The label identifies the source in errors. Check for duplicate members during decoding.

```ts
import { createNodeIdentityManager, LocalKeyProvider } from '@dnsid-ai/sdk/node';

const keyProvider = await LocalKeyProvider.load('.dnsid/keys.json', true);
const entityKeyProvider = await LocalKeyProvider.load('.dnsid/entity.keys.json', true);
const idm = await createNodeIdentityManager({ identity, verification }, { keyProvider, entityKeyProvider });
```

`config.transport.dnsServer`/`caBundlePath` configure only the SDK-managed default resolver and
fetcher; a setting is rejected when every dependency it would configure is injected.

`LocalKeyProvider.load(path)` loads an existing store; pass `true` to create one when missing.
Use only one provider instance/process per store; mutations within that instance are serialized.
Persistence uses flushed, mode-0600 sibling files and atomic replacement, keeping the previous
successful generation at `<path>.bak`. Existing symlinks are resolved at load time; mutations and
backups use the resolved target path without replacing the link. The filesystem must support atomic rename, hard links,
and directory fsync. Protect and exclude the store, backup, and sibling `*.tmp` files from source
control; backups and crash-leftover temp files contain private keys. This is not an off-host backup.
If a mutation fails before replacement, the live store and in-memory keys are unchanged. A directory
fsync failure after replacement is reported, but memory follows the now-visible file; inspect it
before retrying. Recovery is manual: stop all users of the store, preserve both files, and validate
the backup against the registry/log state before restoring it. A backup can predate key activation
or contain a superseded key; it is never automatically loaded.
For `dnsid-draft-01` publishing, set `DNSID_EK_URL` to the accountable-entity JWKS URL and `DNSID_KU_URL` to the operational JWKS URL.
The Node helper uses the system or configured DNS resolver by default. It reports `UNKNOWN`, which the default `auto` policy permits and preserves. Inject a DNSSEC-aware resolver for `validated` or `required` policy.

If the registry CLI has already written `~/.dnsid/config.json` and `~/.dnsid/<fqdn>/private.jwk`:

```ts
import { createNodeIdentityManagerFromDnsid } from '@dnsid-ai/sdk/node';

const idm = await createNodeIdentityManagerFromDnsid(); // ~/.dnsid by default; never reads DNSID_CONFIG_DIR
```

The CLI loader maps persisted fields as written: a missing `status_url` or `log_ref` fails construction with `ArgumentError` unless the overlay supplies it.

DNSSEC modes are: `auto` (default), which rejects `FAILED` and permits `VALID`, `UNSIGNED`, or `UNKNOWN`; `validated`, which permits `VALID` or `UNSIGNED`; and `required`, which permits only `VALID`.

## Registration and provider groundwork

Deployment files support `registration.organizationId`, optional `governanceId`, and an
independently selected `entityKeyUrl`. These are setup expectations, not registry-root selectors
or counterparty acceptance defaults. `RegistryClient.getOrganizationOnboarding()` reads the
existing authenticated endpoint and exposes organization/GI proof and delegation readiness;
it does not supply an entity-JWKS URL or establish trust.

`keySource` selects a local file or an existing AWS KMS or Google Cloud KMS key.
For AWS KMS, set `provider` to `aws-kms` and `keyRef` to the key identifier. AWS `settings`
support `region` and `algorithm` (`EdDSA` or `ES256`). For Google Cloud KMS, install
`@dnsid-ai/key-gcp`, set `provider` to `google-kms`, and set `keyRef` to the full resource
name of an existing Ed25519 `CryptoKeyVersion`. The only supported Google Cloud KMS setting
is `algorithm: EdDSA`. Both cloud providers use ambient credentials.

Injected providers take precedence. The SDK loads only the selected factory. If the factory
is unavailable or the settings are invalid, the SDK fails without falling back to a file.
Ordinary manager construction opens existing keys only; generation requires workflow coordination.
Keys selected through `keySource` must match the current operational key of the verified published
identity, including key ID, algorithm, and public material. Missing publication or unavailable
verification fails construction. Initial setup supplies an injected provider and owns its binding
checks. Selecting local files emits a production-safety warning.
The SDK does not implement the Azure Key Vault factory.

This groundwork does not expose automatic managed registration or named recovery. Those require
a separate SDK workflow and verified permanent server replay/name claims; the existing expiring
store is insufficient. Existing low-level registration remains available without assuming those
server capabilities. Moving custody to another provider requires authorized, publicly verified
rotation, not configuration alone.

## Included surfaces

`@dnsid-ai/sdk` re-exports the common core and profile surfaces and namespaces:

- `@dnsid-ai/protocol`
- `@dnsid-ai/jose`
- `@dnsid-ai/http-signatures`
- `@dnsid-ai/registry`

Use DNSid OIDC token minting and verification through `@dnsid-ai/oidc`. It is intentionally not re-exported here because its default transport is Node-bound; private-key token minting belongs in server-side code, not browser/client code.

Use lower-level packages directly when you need narrower dependencies or custom composition.
