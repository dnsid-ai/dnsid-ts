# Upgrade the TypeScript SDK from 0.40.2 to 0.41.0

Check AWS key IDs and finish pending rotations before upgrading.
Do not create a new identity or signing key to clear an upgrade error.

## Before changing the dependency

1. Record the identity ID, domain, registry URL, current verified public JWK
   and its RFC 7638 SHA-256 thumbprint. Record the entity and operational
   keys separately. Confirm that the current deployment can sign and verify.
2. Stop new registrations and rotations. Finish pending work with 0.40.2.
   If the outcome is unknown, reconcile authenticated registry status and
   verified log history first. Do not start another operation.
3. Stop writers. Keep the previous build, configuration and dependency pins.
   Back up the private key store using its protected backup mechanism, the
   provider's active, pending and retained references, recovery documents,
   signed request bytes, idempotency keys and trusted checkpoints together.
   A public JWK or KMS reference cannot restore a deleted private key.
   Keep KMS keys accessible and check permissions for the rollout identity.

## AWS KMS: check identifiers before switching signers

The public JWK and signature `kid` now use the RFC 7638 SHA-256 thumbprint.
`create().kid`, `generateKey()` and `listKeyIds()` return thumbprints.
Keep `keyRef` and the IDs in `stateSnapshot()` as KMS references.
Do not substitute thumbprints in KMS calls or change the provider snapshot.
Regional replicas can have the same thumbprint but different resource IDs.

Compare the signing key from the saved KMS reference with the verified
publication and saved operations. Check both the public key material and
the exact `kid`.

- **Both match:** reuse the existing provider state. Check any application
  lookup tables that used a KMS ID as a public key identifier.
- **Same key, old ID or ARN as `kid`:** the new signer can fail publication
  or recovery checks. Keep 0.40.2 in service. Arrange an authorized publication
  update with the registry operator and coordinate the signer switch. Verify
  the new binding before serving traffic. Changing the publication alone does
  not migrate saved operations. There is no automatic conversion of signed
  bytes or old key bindings. If the registry or recovery workflow cannot
  support the transition, stay on 0.40.2.
- **Different key material or missing reference:** stop. Check the account,
  region, key reference and last confirmed rotation. Do not generate a
  replacement, edit a signed entry, purge a retained key or schedule deletion.

See [AWS provider operations](packages/key-aws/README.md).

## Update configuration and callers

### Log trust

In deployment JSON, replace the single `logTrust.profile` member with
`logTrust.profiles`, a nonempty array containing the same complete document.
`DNSID_LOG_TRUST_PROFILE_FILE` still points to one document.
Change `{ logTrust: { profile: p } }` to `{ logTrust: { profiles: [p] } }` in code. The low-level verification factory still accepts `trustProfile: p`; prefer `trustProfiles: [p]`. Use `additionalProfiles` for additions to managed trust.

Validate the catalog before deployment. Each selector and checkpoint origin
must be unique. Use witness cosignature keys (type `0x04`) from a trusted
source, distinct from log keys. Do not weaken the quorum to make a policy load.

Keep pinned or managed trust in its existing checkpoint namespace. Discovery
is opt-in and lets the advertised endpoint choose trust roots. Do not enable
it to bypass a configuration error. If you use discovery, isolate its store,
persist `discoveryScope`, and enforce a finite origin limit atomically.
For a store migration, stop all writers and copy every checkpoint, scope and
admission count. Recover missing discovery scope only from independent prior
configuration. If unavailable, stop. Never clear checkpoints to make verification
pass. See [checkpoint recovery](packages/log-c2sp-tlog/CHECKPOINTS.md).

### Registry and issuance

Remove uses of `submitChallengeSignature`, `submitLiveProof`, `reissueLiveProof` and the corresponding challenge/proof types.
An existing registered identity does not need another create call.

- For new Live registrations, call `registerLiveAgent` with a public Ed25519
  JWK (`alg: EdDSA`, thumbprint `kid`). Save the exact name, complete input
  and registration idempotency key before sending. A keyed 201/202 must
  echo the key. A named 200 can identify an existing agent without an echo.
  Check the name, key, ID and domain against local records. Never retry an
  uncertain unkeyed creation automatically.
- Read authenticated status. On hosted v1 Live, countersign ISSUANCE at
  `VERIFIED`; at `READY`, recover the accepted entry. On v2, countersign
  during `PROVISIONING`, before DNS publication.
- A creation response can include prepared bytes. Validate the entry,
  log reference and key bindings before signing. Keep the issuance
  idempotency key separate from the creation key. Retry only the same
  signed bytes with their original key. Confirm public DNS, HTTPS and
  logged `ACTIVE` state before signing application traffic.

### OIDC

`verifyOIDCToken` now rejects tokens with any `cnf` claim. For unbound
tokens, keep the Bearer flow. For DPoP-bound access tokens, opt in at the
HTTPS token endpoint and use a resource verifier that authenticates the
access token, checks the proof against `cnf.jkt` and rejects replay.
Do not strip `cnf` or accept a bound token as Bearer.

### Foundry

[Foundry](packages/foundry/README.md) is private and excluded from npm
releases.
For source checkouts, Foundry defaults to managed trust when neither a trust
selection nor a log registry is supplied. Keep the original explicit trust
or injected registry. Reopen with the same account, exact name, key source
and store. Old `proof-pending` operations continue without a nonce exchange.

If you passed `providerReference` to `create()`, pass the same non-secret
object values when reopening, even if you configured the provider without
injecting `keyProvider`. If you omitted it, continue to omit it. An interrupted
rotation uses the original reference. Do not replace it with a key thumbprint
or the new KMS key ID. For configured AWS, keep the original `keySource.keyRef`
and settings too. Foundry checks the AWS configuration separately and uses
saved lifecycle state to select the active and pending keys.

If a saved profile or key binding fails to reopen, keep the previous checkout
and original state. Do not edit the recovery document. Before using `rotate()`,
stop other signers and ensure the provider can restore pending and retained
keys after restart. After an interruption, reopen with `create()` using the original name and
call `rotate()` again. Do not generate another pending key.

For configured AWS, use a checkout that includes [the rotation recovery
fix](https://github.com/dnsid-ai/dnsid-ts/pull/205). It saves KMS references
for new rotations, but cannot reconstruct references already lost. Injected
providers must persist their own state. Do not rely on a configured Google
KMS version alone to recover a pending version after restart.

## Install and verify

After release, update a staging build first:

```sh
npm install --save-exact @dnsid-ai/sdk@0.41.0
```

Pin all directly installed `@dnsid-ai` packages to `0.41.0` together, including provider and profile packages. Review the lockfile, run your type check and rebuild.

Reopen an existing identity without registering or rotating. Check the ID,
domain, public key, `kid` and checkpoint continuity. Sign a test message
and verify it against the published key. Restart and repeat before rolling
out to the remaining signers.

If checks fail, stop the rollout. If no remote or durable state changed,
restore the previous build and matching configuration. If a publication,
rotation or checkpoint advanced, preserve the newest state and reconcile it
before resuming. Do not overwrite it with a stale backup or run old and new
writers together.
