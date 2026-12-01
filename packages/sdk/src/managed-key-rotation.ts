import {
  ArgumentError,
  normalizeFQDN,
  JWKS,
  VerificationCode,
  VerificationError,
  jwkThumbprint,
  type DnsIdJWK,
  type IdentityManager,
  type KeyProvider,
} from '@dnsid-ai/protocol';
import type {
  KeyRotationPreparationRequest,
  PreparedRegistryEvent,
  SubmissionResult,
} from '@dnsid-ai/registry';
import type { C2spSignatures } from '@dnsid-ai/log-c2sp-tlog';
import {
  c2spTlogEntryBytes,
  parsePreparedC2spTlogEvent,
  signPreparedC2spTlogEvent,
} from '@dnsid-ai/log-c2sp-tlog/writer';

import { managementBinding, validateManagementBinding, observeSubmission, type ManagedRegistryTarget, type ManagedRegistryOptions, type ManagedRegistryBinding } from './managed-registry.ts';

export interface ManagedKeyRotationRegistry extends ManagedRegistryTarget {
  prepareKeyRotation(
    domain: string,
    request: KeyRotationPreparationRequest,
    idempotencyKey: string,
  ): Promise<PreparedRegistryEvent>;
  submitPreparedEvent(
    domain: string,
    entryBytes: Uint8Array,
    idempotencyKey: string,
  ): Promise<SubmissionResult>;
}

export interface ManagedKeyRotationCoordination {
  /** Durably persists exact bytes and every subsequent reconciliation state. */
  persistRotation: (rotation: ManagedKeyRotationResult) => Promise<void>;
  /** Blocks new application signing and drains in-flight request/directory signing before resolving;
   * resumes signing only after durable activation. */
  setApplicationSigningPaused: (paused: boolean) => Promise<void>;
  /** Restores the application signer before signing is resumed. */
  setApplicationSigner: (provider: KeyProvider, kid: string) => Promise<void>;
  /**
   * The local identity's manager. Before activation the SDK verifies fresh evidence for the
   * manager's own publication, without counterparty acceptance.
   */
  identityManager: IdentityManager;
}

export interface RotateManagedOperationalKeyOptions extends ManagedKeyRotationCoordination, ManagedRegistryOptions {
  domain: string;
  /** Exact unindexed c2sp-tlog reference configured for this identity. */
  logReference: string;
  keyProvider: KeyProvider;
  previousProviderReference: string;
  /** Omit to rotate within the previous provider. */
  targetKeyProvider?: KeyProvider;
  /** Defaults to the previous key's algorithm. Required when changing algorithms. */
  targetAlgorithm?: 'EdDSA' | 'ES256';
  newProviderReference: string;
  registryClient: ManagedKeyRotationRegistry;
  idempotencyKey: string;
}

export interface ManagedKeyRotationResult extends ManagedRegistryBinding {
  readonly domain: string;
  readonly logReference: string;
  readonly previousKid: string;
  readonly newKid: string;
  readonly previousProviderReference: string;
  readonly newProviderReference: string;
  readonly previousKey: DnsIdJWK;
  readonly previousThumbprint: string;
  readonly newThumbprint: string;
  readonly entryHash: string;
  /**
   * Persist these exact bytes with idempotencyKey while activated is false.
   * Callers must pause new application signing until this rotation is accepted.
   */
  readonly entryBytes: Uint8Array;
  readonly idempotencyKey: string;
  readonly submission?: SubmissionResult;
  readonly activated: boolean;
  readonly applicationSigningPaused: boolean;
}

export interface ResumeManagedOperationalKeyRotationOptions extends ManagedKeyRotationCoordination, ManagedRegistryOptions {
  /** Resolves durable references, never the current deployment's selected provider. */
  resolveKeyProvider: (reference: string) => Promise<KeyProvider>;
  registryClient: Pick<ManagedKeyRotationRegistry, 'api' | 'baseUrl' | 'getRegistration' | 'submitPreparedEvent'>;
  rotation: ManagedKeyRotationResult;
}

/** Submission failed after the completed entry bytes were fixed. */
export class ManagedKeyRotationSubmissionError extends VerificationError {
  readonly rotation: ManagedKeyRotationResult;
  readonly retryWithSameBytes: boolean;

  constructor(message: string, rotation: ManagedKeyRotationResult, retryWithSameBytes: boolean, cause?: unknown) {
    super(message, { code: VerificationCode.LogError, transient: retryWithSameBytes, cause });
    this.name = 'ManagedKeyRotationSubmissionError';
    this.rotation = rotation;
    this.retryWithSameBytes = retryWithSameBytes;
  }
}

/** Registry acceptance succeeded, but local key-state reconciliation did not. */
export class ManagedKeyRotationActivationError extends VerificationError {
  readonly rotation: ManagedKeyRotationResult;

  constructor(message: string, rotation: ManagedKeyRotationResult, cause?: unknown) {
    super(message, { code: VerificationCode.LogError, transient: true, cause });
    this.name = 'ManagedKeyRotationActivationError';
    this.rotation = rotation;
  }
}

/**
 * Runs C2SP registry-managed rotation. The registry owns managed ku publication
 * and append reconciliation; local activation happens only after an accepted
 * result for the exact, durably persisted bytes while application signing is paused.
 */
export async function rotateManagedOperationalKey(
  options: RotateManagedOperationalKeyOptions,
): Promise<ManagedKeyRotationResult> {
  assertCoordination(options);
  const domain = normalizeFQDN(options.domain, true);
  const binding = managementBinding(options.registryClient, options, domain);
  if (binding.registration && binding.registration.publicationConfig?.logRef !== options.logReference) throw permanentRotationError('registration stream mismatch');
  assertOperationReferences(options.previousProviderReference, options.newProviderReference, options.idempotencyKey);
  const target = options.targetKeyProvider ?? options.keyProvider;
  if ((target === options.keyProvider) !== (options.previousProviderReference === options.newProviderReference)) {
    throw new ArgumentError('provider references must identify the selected previous and target providers');
  }
  const previousKey = await options.keyProvider.signingKey();
  new JWKS([previousKey]).validateOperational();
  const previousThumbprint = await jwkThumbprint(previousKey);
  const algorithm = options.targetAlgorithm ?? previousKey.alg!;
  if (algorithm !== 'EdDSA' && algorithm !== 'ES256') throw new ArgumentError('unsupported target algorithm');
  if (target.validateKeyGeneration) {
    await target.validateKeyGeneration(algorithm);
  } else {
    const active = await target.signingKey();
    new JWKS([active]).validateOperational();
    if (active.alg !== algorithm) throw new ArgumentError('target provider must validate support for the selected algorithm');
  }
  const newKid = await target.generateKey(algorithm);
  const newKey = await target.jwk(newKid);
  new JWKS([newKey]).validateOperational();
  if (newKey.alg !== algorithm) throw permanentRotationError('generated key does not use the selected algorithm');
  if (await jwkThumbprint(newKey) === previousThumbprint) {
    throw permanentRotationError('managed KEY_ROTATION requires a distinct pending operational key');
  }

  let raw: PreparedRegistryEvent;
  try {
    raw = await options.registryClient.prepareKeyRotation(domain, {
      previousKeyId: previousThumbprint,
      publicKey: newKey,
    }, options.idempotencyKey);
  } catch (cause) {
    throw new VerificationError('managed key rotation preparation is unavailable', {
      code: VerificationCode.LogError,
      transient: true,
      cause,
    });
  }
  const context = { expectedFqdn: domain, previousOperationalKey: previousKey };
  let prepared = await parsePreparedC2spTlogEvent(raw.entryBytes, options.logReference, context);
  if (prepared.envelope.type !== 'KEY_ROTATION') {
    throw permanentRotationError(`registry preparation returned ${String(prepared.envelope.type)} instead of KEY_ROTATION`);
  }
  if (prepared.envelope.fqdn !== domain) {
    throw permanentRotationError('registry KEY_ROTATION fqdn does not match the expected identity');
  }
  if (prepared.envelope.prev_thumb !== previousThumbprint) {
    throw permanentRotationError('registry KEY_ROTATION previous thumbprint does not match the active operational key');
  }
  await assertPreparedRotationKey(prepared.envelope.new_ku, prepared.envelope.new_thumb, newKey);

  prepared = await signPreparedC2spTlogEvent(prepared, 'PreviousOperational', options.keyProvider, context);
  prepared = await signPreparedC2spTlogEvent(prepared, 'NewOperational', target, context);
  const entryBytes = await c2spTlogEntryBytes(prepared, context);
  const rotation: ManagedKeyRotationResult = {
    ...binding,
    domain,
    logReference: options.logReference,
    previousKid: previousKey.kid,
    newKid,
    previousProviderReference: options.previousProviderReference,
    newProviderReference: options.newProviderReference,
    previousKey,
    previousThumbprint,
    newThumbprint: await jwkThumbprint(newKey),
    entryHash: await sha256Hex(entryBytes),
    entryBytes: entryBytes.slice(),
    idempotencyKey: options.idempotencyKey,
    activated: false,
    applicationSigningPaused: true,
  };
  try {
    await options.persistRotation(rotation);
    await options.setApplicationSigningPaused(true);
  } catch (cause) {
    throw new ManagedKeyRotationSubmissionError('managed rotation persistence or pause failed; resume this state', rotation, true, cause);
  }
  return submitManagedRotation(options, options.keyProvider, target, rotation);
}

/**
 * Continues a persisted rotation from its saved state:
 * - not accepted: pause signing and resubmit the exact saved bytes with the same idempotency key;
 * - accepted, not activated: pause signing, verify the new publication, activate, and resume signing;
 * - activated, signing paused: restore the signer and resume signing without network calls;
 * - activated, signing resumed: restore the signer only. This state is terminal: archive it, and
 *   start the next rotation with a new state.
 */
export async function resumeManagedOperationalKeyRotation(
  options: ResumeManagedOperationalKeyRotationOptions,
): Promise<ManagedKeyRotationResult> {
  assertCoordination(options);
  if (typeof options.resolveKeyProvider !== 'function') throw new ArgumentError('managed rotation recovery requires resolveKeyProvider');
  let rotation = options.rotation;
  try {
    validateManagementBinding(rotation, options.registryClient, options, rotation.domain, rotation.logReference);
    assertOperationReferences(rotation.previousProviderReference, rotation.newProviderReference, rotation.idempotencyKey);
    const previous = await options.resolveKeyProvider(rotation.previousProviderReference);
    const target = rotation.newProviderReference === rotation.previousProviderReference
      ? previous : await options.resolveKeyProvider(rotation.newProviderReference);
    await validateSavedRotation(rotation, previous, target);
    if (rotation.activated) {
      if (rotation.submission?.state !== 'accepted') throw permanentRotationError('activated rotation has no accepted submission');
      await assertSubmissionMatchesRotation(rotation, rotation.submission);
      return restoreActivatedRotation(options, previous, target, rotation);
    }
    if (rotation.submission?.state === 'rejected') {
      throw new ManagedKeyRotationSubmissionError('cannot resume a rejected managed key rotation', rotation, false);
    }
    rotation = { ...rotation, applicationSigningPaused: true };
    await options.setApplicationSigningPaused(true);
    await options.persistRotation(rotation);
    if (rotation.submission?.state === 'accepted') {
      await assertSubmissionMatchesRotation(rotation, rotation.submission);
      return activateRotation(options, previous, target, rotation);
    }
    return submitManagedRotation(options, previous, target, rotation);
  } catch (cause) {
    if (cause instanceof ManagedKeyRotationSubmissionError || cause instanceof ManagedKeyRotationActivationError) throw cause;
    throw new ManagedKeyRotationActivationError('managed rotation recovery failed; signing must remain paused', rotation, cause);
  }
}

async function submitManagedRotation(
  options: ManagedKeyRotationCoordination & ManagedRegistryOptions & { registryClient: Pick<ManagedKeyRotationRegistry, 'api' | 'baseUrl' | 'getRegistration' | 'submitPreparedEvent'> },
  previous: KeyProvider,
  target: KeyProvider,
  rotation: ManagedKeyRotationResult,
): Promise<ManagedKeyRotationResult> {
  let submission: SubmissionResult;
  if (rotation.confirmationMode === 'proof_observation') {
    validateManagementBinding(rotation, options.registryClient, options, rotation.domain, rotation.logReference);
    if (rotation.submission) {
      const observed = await observeSubmission(options.registryClient, options, rotation);
      if (observed.submission) {
        const accepted = { ...rotation, submission: observed.submission };
        await assertSubmissionMatchesRotation(rotation, observed.submission);
        await options.persistRotation(accepted);
        return activateRotation(options, previous, target, accepted);
      }
      if (rotation.submission.state === 'submitting' || !observed.canSubmit) return rotation;
    }
    rotation = { ...rotation, submission: { state: 'pending', entryHash: rotation.entryHash } };
    await options.persistRotation(rotation);
  }
  try {
    submission = await options.registryClient.submitPreparedEvent(rotation.domain, rotation.entryBytes, rotation.idempotencyKey);
  } catch (cause) {
    const code = cause && typeof cause === 'object' && 'code' in cause ? String(cause.code) : undefined;
    const retryWithSameBytes = structuredRetryWithSameBytes(cause) || rotation.registryApi === 'v2'
      && ['wrong_state', 'tlog_invalid_response'].includes(code?.toLowerCase() ?? '');
    if (rotation.registryApi === 'v2') {
      rotation = { ...rotation, submission: { state: retryWithSameBytes ? 'pending' : 'rejected', entryHash: rotation.entryHash, errorCode: code } };
      await options.persistRotation(rotation);
    }
    throw new ManagedKeyRotationSubmissionError(
      retryWithSameBytes
        ? 'managed key rotation submission is unresolved; retry the same bytes and idempotency key'
        : 'managed key rotation submission failed terminally',
      rotation,
      retryWithSameBytes,
      cause,
    );
  }

  if (rotation.confirmationMode === 'proof_observation' && submission.state === 'accepted') submission = { ...submission, state: 'submitting' };
  const next = { ...rotation, submission };
  try {
    await assertSubmissionMatchesRotation(rotation, submission);
    await options.persistRotation(next);
  } catch (cause) {
    throw new ManagedKeyRotationSubmissionError('managed rotation acceptance binding or persistence failed; resume this state', next, true, cause);
  }
  if (submission.state === 'rejected') {
    throw new ManagedKeyRotationSubmissionError(
      `registry rejected the prepared KEY_ROTATION: ${submission.errorCode ?? 'unknown error'}`,
      next,
      false,
    );
  }
  if (submission.state !== 'accepted') return next;

  return activateRotation(options, previous, target, next);
}

async function activateRotation(
  options: ManagedKeyRotationCoordination,
  previous: KeyProvider,
  target: KeyProvider,
  rotation: ManagedKeyRotationResult,
): Promise<ManagedKeyRotationResult> {
  let recoverable = rotation;
  try {
    await verifyAcceptedPublication(options, rotation);
    await reconcileAcceptedRotation(previous, target, rotation);
    if (previous !== target && await activeKey(previous, await previous.listKeyIds())) {
      throw permanentRotationError('superseded source provider still has an active signing key');
    }
    const activated = { ...rotation, activated: true, applicationSigningPaused: true };
    await options.persistRotation(activated);
    recoverable = activated;
    await assertKeyBinding(await target.signingKey(), rotation.newKid, rotation.newThumbprint);
    await options.setApplicationSigner(target, rotation.newKid);
    await options.setApplicationSigningPaused(false);
    const completed = { ...activated, applicationSigningPaused: false };
    await options.persistRotation(completed);
    return completed;
  } catch (cause) {
    throw new ManagedKeyRotationActivationError(
      'managed key rotation was accepted, but local key activation is incomplete; resume with this rotation state',
      recoverable,
      cause,
    );
  }
}

/** Publication was verified before activation was saved; only local signer state remains. */
async function restoreActivatedRotation(
  options: ManagedKeyRotationCoordination,
  previous: KeyProvider,
  target: KeyProvider,
  rotation: ManagedKeyRotationResult,
): Promise<ManagedKeyRotationResult> {
  try {
    if (previous !== target && await activeKey(previous, await previous.listKeyIds())) {
      throw permanentRotationError('superseded source provider still has an active signing key');
    }
    await assertKeyBinding(await target.signingKey(), rotation.newKid, rotation.newThumbprint);
    await options.setApplicationSigner(target, rotation.newKid);
    if (!rotation.applicationSigningPaused) return rotation;
    await options.setApplicationSigningPaused(false);
    const completed = { ...rotation, applicationSigningPaused: false };
    await options.persistRotation(completed);
    return completed;
  } catch (cause) {
    throw new ManagedKeyRotationActivationError(
      'managed key rotation is activated, but restoring the application signer failed; resume with this rotation state',
      rotation,
      cause,
    );
  }
}

async function reconcileAcceptedRotation(previous: KeyProvider, target: KeyProvider, rotation: ManagedKeyRotationResult): Promise<void> {
  const active = await target.signingKey();
  if (active.kid !== rotation.newKid) {
    if (previous === target) await assertKeyBinding(active, rotation.previousKid, rotation.previousThumbprint);
    await target.activate(rotation.newKid);
  }
  await assertKeyBinding(await target.signingKey(), rotation.newKid, rotation.newThumbprint);
  if ((await previous.listKeyIds()).includes(rotation.previousKid)) await previous.supersede(rotation.previousKid);
}

function assertCoordination(options: ManagedKeyRotationCoordination): void {
  for (const name of ['persistRotation', 'setApplicationSigningPaused', 'setApplicationSigner'] as const) {
    if (typeof options[name] !== 'function') throw new ArgumentError(`managed rotation requires ${name}`);
  }
  if (typeof options.identityManager?.verifyLocalPublication !== 'function') {
    throw new ArgumentError('managed rotation requires identityManager');
  }
}

function assertOperationReferences(previous: string, next: string, idempotencyKey: string): void {
  if (!previous?.trim() || !next?.trim() || !idempotencyKey
    || idempotencyKey.trim() !== idempotencyKey || idempotencyKey.length > 200) {
    throw permanentRotationError('managed rotation requires provider references and a valid idempotency key');
  }
}

async function assertKeyBinding(key: DnsIdJWK, kid: string, thumbprint: string): Promise<void> {
  new JWKS([key]).validateOperational();
  if (key.kid !== kid || await jwkThumbprint(key) !== thumbprint) {
    throw permanentRotationError('saved managed rotation key binding mismatch');
  }
}

async function activeKey(provider: KeyProvider, listedIds: string[]): Promise<DnsIdJWK | null> {
  if (provider.activeSigningKey) return provider.activeSigningKey();
  return listedIds.length ? provider.signingKey() : null;
}

async function validateSavedRotation(rotation: ManagedKeyRotationResult, previous: KeyProvider, target: KeyProvider): Promise<void> {
  assertOperationReferences(rotation.previousProviderReference, rotation.newProviderReference, rotation.idempotencyKey);
  if (typeof rotation.activated !== 'boolean' || typeof rotation.applicationSigningPaused !== 'boolean'
    || normalizeFQDN(rotation.domain, true) !== rotation.domain
    || await sha256Hex(rotation.entryBytes) !== rotation.entryHash) {
    throw permanentRotationError('saved managed rotation domain or entry hash mismatch');
  }
  await assertKeyBinding(rotation.previousKey, rotation.previousKid, rotation.previousThumbprint);
  const previousIds = await previous.listKeyIds();
  const sourceActive = await activeKey(previous, previousIds);
  if (previousIds.includes(rotation.previousKid)) {
    await assertKeyBinding(await previous.jwk(rotation.previousKid), rotation.previousKid, rotation.previousThumbprint);
    if (sourceActive) {
      const targetIsActive = previous === target && rotation.submission?.state === 'accepted'
        && sourceActive.kid === rotation.newKid;
      await assertKeyBinding(sourceActive,
        targetIsActive ? rotation.newKid : rotation.previousKid,
        targetIsActive ? rotation.newThumbprint : rotation.previousThumbprint);
    }
  } else {
    if (rotation.submission?.state !== 'accepted') throw permanentRotationError('saved previous key is unavailable without saved acceptance');
    await assertSubmissionMatchesRotation(rotation, rotation.submission);
    await assertKeyBinding(await target.signingKey(), rotation.newKid, rotation.newThumbprint);
    if (previous !== target && sourceActive) throw permanentRotationError('superseded source provider still has an active signing key');
  }
  const next = await target.jwk(rotation.newKid);
  await assertKeyBinding(next, rotation.newKid, rotation.newThumbprint);
  const context = { expectedFqdn: rotation.domain, previousOperationalKey: rotation.previousKey };
  const prepared = await parsePreparedC2spTlogEvent(rotation.entryBytes, rotation.logReference, context);
  if (prepared.envelope.type !== 'KEY_ROTATION' || prepared.envelope.fqdn !== rotation.domain
    || prepared.envelope.prev_thumb !== rotation.previousThumbprint) {
    throw permanentRotationError('saved managed rotation event binding mismatch');
  }
  await assertPreparedRotationKey(prepared.envelope.new_ku, prepared.envelope.new_thumb, next);
  await c2spTlogEntryBytes(prepared, context);
  if (rotation.submission) await assertSubmissionMatchesRotation(rotation, rotation.submission);
}

async function verifyAcceptedPublication(options: ManagedKeyRotationCoordination, rotation: ManagedKeyRotationResult): Promise<void> {
  const verified = await options.identityManager.verifyLocalPublication();
  if (verified.domain !== rotation.domain || verified.record.lr !== rotation.logReference) {
    throw permanentRotationError('current signed publication does not match managed rotation');
  }
  await assertKeyBinding(verified.jwks.currentOperationalSigningKey(), rotation.newKid, rotation.newThumbprint);
  const prepared = await parsePreparedC2spTlogEvent(rotation.entryBytes, rotation.logReference, {
    expectedFqdn: rotation.domain, previousOperationalKey: rotation.previousKey,
  });
  const signatures = prepared.envelope.sigs as C2spSignatures;
  // Verified inclusion and matching signatures bind continuity to the saved signed event.
  const event = await verified.logReader.readEvent(rotation.submission!.logRef!);
  if (event.type !== 'KEY_ROTATION' || event.domain !== rotation.domain
    || event.previousOperationalThumbprint !== rotation.previousThumbprint
    || event.newOperationalKid !== rotation.newKid || event.newOperationalThumbprint !== rotation.newThumbprint
    || event.signingKid !== signatures.prev_op!.kid || event.sig !== signatures.prev_op!.sig
    || event.newOperationalProof !== signatures.new_op!.sig
    || event.timestamp.getTime() !== (prepared.envelope.ts as number) * 1000) {
    throw permanentRotationError('accepted managed rotation continuity mismatch');
  }
}

async function assertPreparedRotationKey(value: unknown, thumbprint: unknown, expected: DnsIdJWK): Promise<void> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw permanentRotationError('registry KEY_ROTATION is missing new_ku');
  const actual = value as DnsIdJWK;
  const actualThumbprint = await jwkThumbprint(actual);
  const expectedThumbprint = await jwkThumbprint(expected);
  if (actual.kid !== expected.kid || actual.alg !== expected.alg || actualThumbprint !== expectedThumbprint) {
    throw permanentRotationError('registry KEY_ROTATION new key does not match the generated pending key');
  }
  if (thumbprint !== expectedThumbprint) throw permanentRotationError('registry KEY_ROTATION new thumbprint does not match the generated pending key');
}

async function assertSubmissionMatchesRotation(rotation: ManagedKeyRotationResult, submission: SubmissionResult): Promise<void> {
  if (rotation.submission?.entryHash && submission.entryHash && rotation.submission.entryHash !== submission.entryHash) {
    throw permanentRotationError('registry reconciled a different entry hash for this managed key rotation');
  }
  if (submission.entryHash !== undefined && submission.entryHash !== rotation.entryHash) {
    throw permanentRotationError('submission entry hash does not match the exact managed key rotation bytes');
  }
  if (submission.state !== 'accepted') return;
  const expectedHash = await sha256Hex(rotation.entryBytes);
  if (submission.entryHash !== expectedHash) {
    throw permanentRotationError('accepted submission entry hash does not match the exact managed key rotation bytes');
  }
  if (submission.logRef !== `${rotation.logReference}@${submission.index}` || !Number.isSafeInteger(submission.index) || submission.index! < 0) {
    throw permanentRotationError('accepted submission log reference does not match managed rotation');
  }
  if (submission.keyId !== rotation.newKid) {
    throw permanentRotationError('accepted submission key_id does not match the generated pending key');
  }
}

function structuredRetryWithSameBytes(cause: unknown): boolean {
  if (cause && typeof cause === 'object' && 'retryWithSameBytes' in cause
    && typeof (cause as { retryWithSameBytes?: unknown }).retryWithSameBytes === 'boolean') {
    return (cause as { retryWithSameBytes: boolean }).retryWithSameBytes;
  }
  return true;
}

function permanentRotationError(message: string, cause?: unknown): VerificationError {
  return new VerificationError(message, { code: VerificationCode.LogError, transient: false, cause });
}

async function sha256Hex(value: Uint8Array): Promise<string> {
  const bytes = value.slice();
  const digest = await crypto.subtle.digest('SHA-256', bytes.buffer as ArrayBuffer);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}
