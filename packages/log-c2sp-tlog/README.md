# @dnsid-ai/log-c2sp-tlog

DNSid binding for C2SP tiled logs, including verified reads and split-signature
prepared writes.

## Breaking pre-1.0 logical-chain correction

This implementation follows DNSid method revision
`d5a65d06f76eff4db81e50f8767a600d2ca7fc2a` (exported as
`DNSID_C2SP_METHOD_REVISION`). The method, envelope `v:1`, and bundle `@v1`
labels are unchanged. Every scope requires signed binding context and a logical
predecessor chain. `C2spChain.previousEventId` replaces `previousIndex` and
`previousLeafHash`; the corresponding wire field is `prev_event_id`.
`prepared.eventId` is SHA-256 of `"dnsid-c2sp-event-v1"`, one zero byte, and
canonical signed payload bytes excluding top-level `sigs`. State hashing is
unchanged. Old index/leaf chain fields and signed `event_id` are prohibited.
The old `unchained` option no longer bypasses verification.

Deploy corrected readers, writers, monitors and bundle producers together.
Preserve conforming histories (including conforming public ISSUANCE-only streams)
and terminal state. Inventory nonconforming histories and outstanding submissions;
retain old evidence and use fresh streams where necessary. Never rewrite bytes
that may already have been submitted, even when the logical event ID is unchanged.
Historical cross-SDK matrix results are not corrected-contract release evidence.

The package root contains portable checkpoint, Merkle, and signed-note
verification. Node transport defaults remain available. Browser applications
must inject `createBrowserC2spResourceFetcher` with independently trusted HTTPS
log origins; browser builds do not load the Node transport. Consumers that only
prepare, inspect, sign, or serialize registry-provided events can import
`@dnsid-ai/log-c2sp-tlog/writer`. Immutable binding-version metadata is available
from `@dnsid-ai/log-c2sp-tlog/version`.

```ts
import {
  createBrowserC2spResourceFetcher,
  createC2spTlogVerificationRegistry,
} from '@dnsid-ai/log-c2sp-tlog';

const registry = await createC2spTlogVerificationRegistry({
  policyDocument: independentlyTrustedPolicyBytes,
  resourceFetcher: createBrowserC2spResourceFetcher(['https://log.example']),
  checkpointMaxAge: 5 * 60 * 1000,
});
```

Browser log transport rejects redirects, bounds responses during reading, omits
credentials, and uses finite request deadlines. It truthfully declares
`browserManagedNetwork`: the browser validates HTTPS and handles DNS, while the
fetcher restricts reads to the configured origins. It cannot provide Node's
private-address rejection or connection-time DNS pinning, so validation rejects
it in server runtimes (Node, Bun, Deno) unless the caller passes
`{ serverRuntime: 'no-private-network' }` to assert that the platform's fetch
cannot reach private networks, as on Cloudflare Workers. Do not derive the
origin allowlist from an unverified identity record. The endpoints must permit
CORS reads: the transport sends only CORS-safelisted request headers, so log
servers need `Access-Control-Allow-Origin` on GET responses but no preflight
handling. Revalidation uses the Fetch `no-store` cache mode, which makes the
browser send `Cache-Control: no-cache` itself. See the [browser-verification example](https://github.com/dnsid-ai/dnsid-ts/blob/main/examples/browser-verification/README.md).

```ts
import { createC2spTlogVerificationRegistry } from '@dnsid-ai/log-c2sp-tlog';

const registry = await createC2spTlogVerificationRegistry({
  // This URL is explicit, independently trusted application configuration.
  policyUrl: 'https://policy.example/dnsid-policy',
  // Local freshness policy used by verifyNonRevocation.
  checkpointMaxAge: 5 * 60 * 1000,
  allowedClockSkew: 30 * 1000,
});
```

The factory fetches the policy with SSRF-safe destination checks, rejects redirects, requires HTTP 200, bounds decoded responses during reading, and uses the same bounded resource fetcher for log evidence. The example above supplies no bundle keys, so it uses a complete-log scan. With independently distributed `trustProfiles` containing bundle keys, or `policyDocument`/`policyUrl` plus direct `bundleVerifierKeys`, set `maxBundleLifetimeMs` to enable bundle verification (and `checkpointMaxAge` for non-revocation); the default reader then prefers `{lr log-prefix}/streams/{fqdn}?format=bundle` and shares its verified lifecycle snapshot across binding, continuity, and key-age checks. A missing or temporarily unavailable endpoint falls back to the bounded complete-log scan. For growth from nonempty trusted state, the built-in reader verifies consistency from candidate-authenticated hash tiles. `requireStreamBundle` disables availability fallback, not tile reads. Tile or explicit proof-source failures never trigger a scan or another consistency source. Malformed, expired, invalid, rollback, or conflicting bundle evidence never falls back.

For an explicit application decision to trust DNSid-managed DNSid logs, use the separately named managed factory:

```ts
import { createDnsidManagedVerificationRegistry } from '@dnsid-ai/log-c2sp-tlog';

const registry = await createDnsidManagedVerificationRegistry();
```

It selects reviewed trust bundled with the SDK only for exact canonical `public` references to `https://log.dev.dnsid.ai`, `https://log.dnsid.ai`, `https://log.partners.dnsid.ai`, `https://log.stg.dnsid.ai`, `https://log.dev.knownsystems.ai`, `https://log.stg.knownsystems.ai`, or `https://log.knownsystems.ai`. Every one of them uses bundle-first verification with hash-tile checkpoint consistency and bounded raw-scan fallback only when bundle evidence is unavailable. Unknown scopes and prefixes fail closed. The generic factory never selects managed roots when trust is omitted.

In a browser, pass `createBrowserC2spResourceFetcher(DNSID_MANAGED_LOG_ORIGINS)` as `resourceFetcher`. `DNSID_MANAGED_LOG_ORIGINS` lists the catalog's log origins.

### Caller profiles and advertised logs

Pass a nonempty `trustProfiles` array to the generic factory, or `additionalProfiles` to the managed factory. Parse each document with `parseC2spTlogTrustProfile`. Selection requires an exact scope and canonical prefix. Two profiles cannot share a checkpoint origin, even across schemes or scopes. An empty `bundle_verifier_keys` array selects the bounded scanner. `requireStreamBundle` requires keys in each profile.

To let counterparties choose their own HTTPS logs:

```ts
const logRegistry = await createC2spTlogVerificationRegistry({
  discovery: true,
  checkpointMaxAge: 600_000,
  maxBundleLifetimeMs: 600_000,
});
```

Discovery is exclusive with configured trust. After authenticating the record, the manager fetches `{log-prefix}/dnsid-trust-profile` once per selector per uncached verification. The endpoint controls current log, witness and bundle keys. Compromise can misrepresent completeness. Public quorum checks still apply but cannot establish witness independence. Each refresh can change roots without resetting checkpoint continuity.

The manager admits new origins only after verification and any configured `trustedEntities` checks. An empty list denies all. Without a list, any verified counterparty can consume checkpoint capacity. Private-host allowances apply to counterparty-selected paths and ports before acceptance. Direct reader calls approve the selected log and verified migration chain on success, without checking manager acceptance. Do not use them to bypass that policy.

### Checkpoints and transport

Set `checkpointMaxAge` when using `verifyNonRevocation`; omitting it makes that operation fail closed. Non-revocation reuses the reader's verified lifecycle snapshot while its checkpoint is within `checkpointMaxAge` and fetches new evidence otherwise. `allowedClockSkew` defaults to zero. The factory installs an in-memory trusted-checkpoint store by default; that protects against rollback only for the process lifetime. Inject a durable `trustedCheckpointStore` when protection must survive restarts. A custom `resourceFetcher` must implement the bounded fetch contract and truthfully report its network security guarantees. The default requires DNS/connection checks; the explicit browser model requires a trusted HTTPS-origin allowlist instead.

Checkpoint-store `load`/`compareAndSwap` and consistency-source
`fetchConsistencyProof` receive the verification signal as their last argument.
Custom stores must check cancellation at the atomic commit boundary and prevent
pending writes after cancellation; racing an uncancelable write is insufficient.
Checkpoint advancement shares the caller's cancellation and has a 30-second
standalone default (`timeoutMs`/`signal` options).

See [checkpoint trust and recovery](https://github.com/dnsid-ai/dnsid-ts/blob/main/packages/log-c2sp-tlog/CHECKPOINTS.md) for typed diagnostics,
exact-state storage requirements, durable-adapter obligations, and the
independently authorized deployment recovery procedure. This SDK supplies no
built-in durable adapter or recovery authorization service. Storage errors never
substitute empty trust; failed publication acknowledgment requires reconciliation.

Never derive `policyUrl` from an unverified identity record, its `lr`, or a log prefix. Advanced deployments can compose `parseC2spPolicyFile`, `ScanStreamSource`, `registerC2spTlog`, and a custom checkpoint store directly for private transports, mirrors, archives, or portable bundles.

Public verification needs an accepted policy and complete stream evidence. A single inclusion proof proves historical inclusion only; it is not current lifecycle state or non-revocation evidence.

For self-managed new identity instances, generate and persist a stream ID with
`generateC2spTlogStreamId()` (128 random bits, 22 unpadded base64url characters).
For registry-managed issuance, call `parsePreparedC2spTlogIssuance(entryBytes,
context)` from `@dnsid-ai/log-c2sp-tlog/writer` (also exported at the package
root). Supply the locally expected FQDN, governance ID, entity key, and operational
key in `context`. It strictly parses the signed `lr`, verifies the genesis
ISSUANCE and existing signatures, and returns the validated prepared event with
its bound `reference`. Do not extract `lr` yourself, generate a second ID, or
reuse a bare FQDN as the stream ID. Later events must use
`parsePreparedC2spTlogEvent(entryBytes, verifiedReference, context)` with the
identity's already verified reference.

For writes, construct `C2spTlogBinding` with a bound reference, call
`prepareEvent`, and pass the prepared event between signer processes.
Each process calls `parsePreparedEvent` before `signPreparedEvent`; existing
signatures and the provider's public key are checked before another signature is
added. The operational side of split ISSUANCE supplies its locally expected
FQDN, governance ID, entity key, and operational key as verification context;
the SDK rejects missing or mismatched expectations before adding the operational
countersignature. `entryBytes` requires the same ISSUANCE context and verifies
every role signature.

`writePreparedEvent` passes the exact canonical entry bytes and optional
idempotency key to the deployment adapter. Events after genesis in every scope also
require a `validateChain` callback backed by authoritative prior stream state;
the SDK will not append them based only on caller-supplied chain hashes.

Draft-01 ISSUANCE entries contain the recorded entity and operational public keys and carry `sigs.ae` and `sigs.op`. KEY_ROTATION entries carry both the previous-key authorization in `sigs.prev_op` and the new-key proof of possession in `sigs.new_op`. Other supported lifecycle entries carry `sigs.ae`. The draft-01 behavior supports ISSUANCE, KEY_ROTATION, REVOCATION, RETIREMENT, MIGRATION, and DELEGATION.

Candidate selection deduplicates exact signed payloads, not complete entry bytes.
It accepts valid ES256 high-S/low-S variants and independently re-signed copies
without changing first-applied order, sequence or key age. Every role signature
must verify before a new payload can create a contradiction. Authority comes
from its verified predecessor, including superseded keys; signed forks and new
post-terminal events fail closed. Bundle summaries count logical events, but
every supplied inclusion proof verifies exact complete bytes, even for ignored
copies. `readEvent` independently authenticates every role of the requested
occurrence; an invalid-signature replay is not valid standalone evidence.

Inbound migration is verified recursively by both verification-registry factories
and `registerC2spTlog`. The generic registry resolves predecessors under its
configured trust policy; the managed registry selects the predecessor's own
managed or caller-supplied profile. Discovery fetches the predecessor profile under the same HTTPS rules and verifies the signed cutoff. A registry
restricted to one trust profile still rejects predecessors outside that profile.

For directly constructed readers, set `migrationReaderFactory(lr, options)` to
return the predecessor's `C2spTlogReader` with its independently trusted policy.
The SDK shares the original verification signal and migration budget across hops,
including when predecessor readers have different local limits. `migrationLimits`
defaults to `maxDepth: 8`, `maxHistoryEvents: 10_000`, and
`maxResponseBytes: 8 * 1024 * 1024`. Overrides must be positive safe integers.
Event and evidence-byte limits are cumulative across imported and destination
histories; copies consume response bytes even when they do not add logical events.

`reader.rebuildHistoryThrough(domain, finalRef)` exports verified ACTIVE state as
`MigrationVerificationResult`: entity key, active operational key, `priorHistory`,
and aligned `priorHistoryReferences`. It requires a trusted `entityKey` (or a prior
bilateral binding), verifies every logical event and authenticated conflict through
the exact cutoff, and checks every role signature on that occurrence. A valid
later copy is allowed. If a trusted bundle omitted that copy, the reader obtains
a bounded complete scan and authenticates the occurrence against the bundle's
checkpoint prefix. Source entries after the cutoff are not imported, including
later revocations.

`rebuildHistory` returns one stitched history with each migration applied once.
The imported state must be ACTIVE, and the migration entity signature must verify
with the imported entity key. Cycles, terminal sources, key mismatches, and invalid
cutoffs fail closed. Key age stays at the original ISSUANCE or KEY_ROTATION time;
non-revocation before the original genesis fails.

The existing `verifyMigration(event, { signal })` callback remains supported and
takes precedence over the factory, including for non-C2SP predecessors. It must
verify exact-cutoff proofs itself and return the prior history and keys. Aligned
`priorHistoryReferences` are required for logged-state evidence. Returned history,
depth, cycles, and encoded response size are bounded by the reader; custom callbacks
must also bound their own retrievals and propagate the supplied signal.

Read operations and standalone stream verifiers have a 30-second overall default.
Factory/reader `signal` settings and per-call stream-verifier options propagate
cancellation; injected sources must honor it. Raw scans default to one million
entries and 256 MiB aggregate entry bytes; lifecycle replay additionally caps
retained history at 10,000 logical events. Copies still consume input limits.
JSON parsing and canonicalization limit value depth to 64, matching Go: the root
is depth 0 and each object-member or array-element value adds 1, including scalars.
Empty containers at depth 64 are allowed. Excess depth throws
`C2spTlogResourceLimitError` (`INVALID_EVIDENCE`) and aborts verification in scans,
stream bundles, and `readEvent`; it is never ignored as candidate noise.
Reuse registries/transports/checkpoint stores, monitor fallback cost, and lower
scan limits or require bundles for predictable cost.

Lifecycle and non-revocation verification require a timestamped witness quorum. `checkpointMaxAge` is required for non-revocation; bundle reads also enforce checkpoint freshness (using `checkpointMaxAge` when set, otherwise `maxBundleLifetimeMs`). Raw-scan historical binding and key-continuity checks accept older authenticated checkpoints. Text policies in the C2SP `tlog-policy` format, including nested groups, can be loaded with `parseC2spPolicyFile`.

This package currently supports C2SP signed-note Ed25519 log signatures (type `0x01`) and timestamped Ed25519 witness cosignatures (type `0x04`).

`verifyC2spStreamBundle` verifies canonical
`dnsid-c2sp-stream-bundle@v1` bytes against exact independently accepted policy
bytes, a trusted bundle-signing key, C2SP inclusion proofs, lifecycle signatures,
checkpoint freshness, trusted-index completeness, and the origin-scoped checkpoint store. It does not resolve DNS or validate the identity record/status; callers must independently supply trusted policy, bundle keys, and entity key, plus a checkpoint store and positive bundle byte, event-count, and lifetime limits. The exported
`C2SP_TLOG_SPECIFICATIONS` object identifies the exact external C2SP revisions
implemented by this package.
