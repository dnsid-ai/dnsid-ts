/** Known Foundry named Live creation. Requires the server gates documented at compliance 56d0e77. */
import { randomUUID } from 'node:crypto';
import {
  ArgumentError, IdentityManager, JWKS, VerificationCode, VerificationError,
  issueManagedIdentity, jwkThumbprint, normalizeFQDN, validateDnsidConfig, ValidationError,
  rotateManagedOperationalKey, resumeManagedOperationalKeyRotation,
  ManagedKeyRotationActivationError, ManagedKeyRotationSubmissionError, type ManagedKeyRotationResult,
  type AgentStatusState, type DnsIdJWK, type IdentityManagerDependencies,
  type KeyProvider, type LogEvent, type LogRegistry, type ManagedIssuanceState, type VerifiedDomain,
} from '@dnsid-ai/sdk';
import {
  loadEnvironment, logRegistryFromTrust, operationalKeyProvider, validateKeySource, validateLogTrust,
  type FoundryConfig, type LoadedConfig,
} from '@dnsid-ai/sdk/node';
import {
  DEFAULT_REGISTRY_URL, RegistryClient, RegistryRequestError, PreparedEventSubmissionError, assertRegistryBinding, validateRegistryApi,
  type AgentRegistration, type LiveAgentRegistrationInput,
  type PublicationConfig,
} from '@dnsid-ai/registry';
import { createDefaultDnsResolver, createDnsidFetch, createSsrfSafeFetch, fetchJson, type FetchLike } from '@dnsid-ai/transport';
import { canonicalBytes, canonicalJson, createDefaultC2spBoundedResourceFetcher, parseC2spTlogLr, parsePreparedC2spTlogIssuance, c2spTlogEntryBytes } from '@dnsid-ai/log-c2sp-tlog';
import { Deadline, FoundryError, SigningPaused, UnsupportedRegistry, type FoundryErrorCategory } from './errors.ts';
import {
  FileFoundryStore, decodeBytes, deriveIssuanceKey, deriveRegistrationKey,
  parseFoundryOperation, publicKey, validateName,
  type FoundryOperation, type FoundryStore, type FoundryTransaction,
} from './store.ts';

export { Deadline, FoundryError, SigningPaused, UnsupportedRegistry } from './errors.ts';
export type { FoundryErrorCategory, FoundryErrorFacts } from './errors.ts';
export { FileFoundryStore, deriveIssuanceKey, deriveRegistrationKey, parseFoundryOperation, validateName } from './store.ts';
export type { FoundryOperation, FoundryOperationKey, FoundryPhase, FoundryStore, FoundryTransaction } from './store.ts';

export type FoundryRegistry = Pick<RegistryClient, 'getOrganizationOnboarding' | 'registerLiveAgent' |
  'registryUrl' | 'api' | 'getRegistration' | 'prepareIssuance' | 'submitPreparedEvent'> & Partial<Pick<RegistryClient, 'prepareKeyRotation'>>;

export interface FoundryDependencies extends Pick<IdentityManagerDependencies, 'keyProvider' | 'logRegistry' | 'dnsResolver' | 'fetchJson'> {
  registryClient?: FoundryRegistry;
  store?: FoundryStore;
  /** Registry-only secret. Never included in loaded configuration or recovery data. */
  credential?: string;
  /** Stable non-secret reference for a configured or injected provider. Reuse it on reopen. */
  providerReference?: Record<string, unknown>;
}
export interface FoundryCallOptions {
  signal?: AbortSignal;
  /** Whole-call timeout in milliseconds. Defaults to 30 seconds for create and 10 minutes for active and rotate. */
  timeoutMs?: number;
}
export interface RotationResult {
  success: true;
  newKid: string;
  oldKid: string;
}
export interface CreateOptions extends FoundryCallOptions, FoundryDependencies {
  /** Explicit merged configuration. When supplied, no environment is read. */
  config?: LoadedConfig;
}

interface Context {
  config: LoadedConfig;
  registryUrl: string;
  registry: FoundryRegistry;
  store: FoundryStore;
  provider: KeyProvider;
  awsSnapshot?: () => unknown;
  awsSource?: LoadedConfig['keySource'];
  providerReference: Record<string, unknown>;
  logRegistry: LogRegistry;
  dnsResolver: NonNullable<IdentityManagerDependencies['dnsResolver']>;
  fetchJson: NonNullable<IdentityManagerDependencies['fetchJson']>;
  deadline: Deadline;
}

/** The configured facade and explicitly injected calls run the same implementation. */
export async function create(name: string, options: CreateOptions = {}): Promise<FoundryIdentity> {
  const deadline = new Deadline(options.timeoutMs, options.signal);
  let operation: FoundryOperation | undefined;
  try {
    deadline.check();
    validateName(name);
    const env = options.config === undefined ? { ...process.env } : undefined;
    const config = options.config ?? await deadline.call(() => loadEnvironment(env));
    const setup = await compose(config, { ...options, credential: options.credential ?? env?.DNSID_API_KEY?.trim() }, deadline);
    const account = await onboarding(setup);
    return await setup.store.withLock({ registryUrl: setup.registryUrl, organizationId: account.organizationId, name }, deadline, async transaction => {
      operation = await transaction.load();
      if (operation) {
        operation = parseFoundryOperation(canonicalBytes(operation));
        assertBindings(setup, operation, account.organizationId, account.governanceId!);
        await validateSavedOperation(operation);
        registryOutcome(operation);
      }
      const context = await openProvider(setup, operation);
      const key = await signingKey(context);
      if (operation) await assertReopenedKey(operation, key);
      else {
        operation = {
          schemaVersion: 1, phase: 'creation-pending', registryUrl: context.registryUrl, registryApi: 'v1',
          organizationId: account.organizationId, governanceId: account.governanceId!, name,
          keySource: context.providerReference, initialPublicKey: key,
          ...(context.awsSource ? { awsSource: context.awsSource } : {}),
          creationInput: { name, tier: 'live', managed: true, environment: 'production', public_key: key },
          ...(context.config.logTrust ? { logTrust: portable(context.config.logTrust) } : {}),
        };
        await transaction.save(operation);
      }
      if (operation.phase === 'complete') return FoundryIdentity.open(context, operation, key, operation.signingPaused !== true && !operation.rotation && !operation.rotationIntent);
      if (!operation.identityId || !operation.domain) {
        const registrationKey = await registrationId(operation);
        const frozen = operation.creationInput;
        const input: LiveAgentRegistrationInput = {
          name: frozen.name, publicKeyJwk: frozen.public_key,
          ...(frozen.environment ? { environment: frozen.environment } : {}),
          ...(typeof frozen.capabilities_url === 'string' ? { capabilitiesUrl: frozen.capabilities_url } : {}),
        };
        const response = await retry(context, () => context.registry.registerLiveAgent(input, registrationKey, { signal: deadline.signal }));
        if ((response.requestId !== undefined && response.requestId !== registrationKey) || !response.agentId || !response.status
          || (operation.identityId && operation.identityId !== response.agentId)
          || (operation.domain && operation.domain !== response.domain)) {
          throw failure('binding', operation, 'Live creation response does not match the frozen request');
        }
        operation.identityId = response.agentId;
        // Named convergence may not echo the key; recovery always uses the frozen local binding.
        operation.requestId = registrationKey;
        operation.registryStatus = response.status;
        if (response.domain) {
          operation.domain = normalizeFQDN(response.domain, true);
          operation.phase = 'identity-known';
        }
        await transaction.save(operation);
      } else if (operation.domain) {
        const observation = await retry(context, () => context.registry.getRegistration(operation!.domain!, { signal: deadline.signal }));
        observeRegistration(operation, observation);
        await transaction.save(operation);
      }
      registryOutcome(operation);
      if (!operation.domain) throw failure('resumable', operation, 'registry accepted creation but has not returned a domain; saved ID and status can be resumed', true);
      return FoundryIdentity.open(context, operation, key, false);
    });
  } catch (cause) { throw normalizeError(cause, operation, deadline); }
}

/** A stable identity handle. No background work is started by create or active. */
export class FoundryIdentity {
  readonly domain: string;
  state?: AgentStatusState;
  registryStatus?: string;
  private manager?: IdentityManager;
  private readonly signer: ApplicationSigner;
  /** @internal */
  static open(context: Context, operation: FoundryOperation, key: DnsIdJWK, enabled: boolean): FoundryIdentity {
    return new FoundryIdentity(context, operation, key, enabled);
  }
  private constructor(private readonly context: Context, private operation: FoundryOperation, key: DnsIdJWK, enabled: boolean) {
    this.domain = operation.domain!;
    this.registryStatus = operation.registryStatus;
    this.signer = new ApplicationSigner(context.provider, key, !enabled);
    if (operation.publicationConfig) this.identityManager();
  }

  /** Returns the same normally constructed manager after publication configuration is saved. */
  identityManager(): IdentityManager {
    if (this.manager) return this.manager;
    if (!this.operation.publicationConfig) throw new SigningPaused();
    this.manager = makeManager(this.context, this.operation, this.signer, false);
    return this.manager;
  }

  /** Signs raw bytes under the same pause controller used by profile helpers. */
  sign(data: Uint8Array): Promise<Uint8Array> { return this.signer.sign(data); }

  /** Rotate in the configured provider; keep the old key for operator-controlled disablement. */
  async rotate(options: FoundryCallOptions = {}): Promise<RotationResult> {
    const deadline = new Deadline(options.timeoutMs ?? 600_000, options.signal);
    const context = { ...this.context, deadline };
    try {
      return await context.store.withLock(this.operation, deadline, async transaction => {
        const saved = await transaction.load();
        if (!saved) throw failure('storage', this.operation, 'named recovery state is missing');
        const operation = this.operation = parseFoundryOperation(canonicalBytes(saved));
        if (operation.domain !== this.domain || operation.phase !== 'complete') throw failure('binding', operation, 'call active() before rotate()');
        const account = await onboarding(context);
        assertBindings(context, operation, account.organizationId, account.governanceId!);
        await validateSavedOperation(operation);
        registryOutcome(operation);
        if (operation.providerState !== undefined && (!context.awsSnapshot
          || canonicalJson(context.awsSnapshot()) !== canonicalJson(operation.providerState))) {
          throw failure('binding', operation, 'AWS provider state changed; reopen the identity before rotating');
        }
        if (!context.registry.prepareKeyRotation) throw failure('unsupported-contract', operation, 'registry does not support key rotation');
        let rotation = operation.rotation as Record<string, unknown> | undefined;
        if (!rotation) await assertKey(operation.currentPublicKey ?? operation.initialPublicKey, await signingKey(context), operation);
        // Older operations saved only the caller's providerReference in keySource.
        if (context.awsSource) operation.awsSource = context.awsSource;
        operation.signingPaused = true;
        await deadline.call(() => this.signer.pauseAndDrain());
        await transaction.save(operation);
        const provider = new Proxy(boundedProvider(context), { get: (target, property) => property === 'supersede'
          ? async () => {} // Retain old key material; the operator disables it after confirmation.
          : typeof Reflect.get(target, property) === 'function' ? Reflect.get(target, property).bind(target) : Reflect.get(target, property) });
        const reference = canonicalJson(context.providerReference);
        let selected: DnsIdJWK | undefined;
        const coordination = {
          identityManager: makeManager(context, operation, this.signer, true),
          registryClient: {
            registryUrl: context.registry.registryUrl, api: context.registry.api,
            prepareKeyRotation: (domain: string, request: Parameters<RegistryClient['prepareKeyRotation']>[1], id: string) =>
              deadline.call(() => context.registry.prepareKeyRotation!(domain, request, id, { signal: deadline.signal })),
            submitPreparedEvent: (domain: string, bytes: Uint8Array, id: string) =>
              deadline.call(() => context.registry.submitPreparedEvent(domain, bytes, id, { signal: deadline.signal })),
          },
          persistRotation: async (state: ManagedKeyRotationResult) => {
            operation.rotation = rotation = portable(state) as Record<string, unknown>;
            if (context.awsSnapshot) operation.providerState = context.awsSnapshot();
            await transaction.save(operation);
          },
          setApplicationSigner: async (_provider: KeyProvider, kid: string) => { selected = publicKey(await provider.jwk(kid)); },
          setApplicationSigningPaused: async (paused: boolean) => {
            operation.signingPaused = paused;
            if (!paused) operation.currentPublicKey = selected ?? publicKey(await provider.signingKey());
            await transaction.save(operation);
            if (paused) await deadline.call(() => this.signer.pauseAndDrain()); else this.signer.enable(operation.currentPublicKey!);
          },
        };
        // Persist the pending key before preparation so pre-submission retries never generate a replacement.
        const intent = operation.rotationIntent as { id: string; kid?: string } | undefined ?? { id: randomUUID() };
        operation.rotationIntent = intent;
        await transaction.save(operation);
        const generatingProvider = new Proxy(provider, { get: (target, property) => property === 'generateKey'
          ? async (algorithm: string) => {
            if (!intent.kid) {
              intent.kid = await target.generateKey(algorithm);
              if (context.awsSnapshot) operation.providerState = context.awsSnapshot();
              await transaction.save(operation);
            }
            return intent.kid;
          } : typeof Reflect.get(target, property) === 'function' ? Reflect.get(target, property).bind(target) : Reflect.get(target, property) });
        for (let delay = 1000; ; delay = Math.min(delay * 2, 15_000)) {
          deadline.check();
          try {
            const result = rotation
              ? await deadline.call(() => resumeManagedOperationalKeyRotation({ ...coordination,
                rotation: { ...rotation, entryBytes: decodeBytes(rotation!.entryBytes) } as unknown as ManagedKeyRotationResult,
                resolveKeyProvider: async savedReference => {
                  if (savedReference !== reference) throw failure('binding', operation, 'rotation provider changed');
                  return provider;
                } }))
              : await deadline.call(() => rotateManagedOperationalKey({ ...coordination, domain: this.domain,
                logReference: String(operation.publicationConfig!.logRef), keyProvider: generatingProvider,
                previousProviderReference: reference, newProviderReference: reference, idempotencyKey: intent.id }));
            if (result.activated && !result.applicationSigningPaused) {
              operation.currentPublicKey = publicKey(await provider.signingKey());
              operation.signingPaused = false;
              operation.lastRotation = portable(result);
              delete operation.rotation;
              delete operation.rotationIntent;
              await transaction.save(operation);
              this.signer.enable(operation.currentPublicKey);
              return { success: true, newKid: result.newKid, oldKid: result.previousKid };
            }
          } catch (cause) {
            deadline.check();
            const retryable = cause instanceof ManagedKeyRotationActivationError ? transient(cause.cause)
              : cause instanceof ManagedKeyRotationSubmissionError ? cause.retryWithSameBytes : transient(cause);
            if (!retryable) {
              if (rotation && cause instanceof ManagedKeyRotationSubmissionError
                && cause.cause instanceof PreparedEventSubmissionError && cause.cause.state === 'rejected'
                && serverRejected(cause.cause)) {
                rotation = { ...rotation, submission: { state: 'rejected', entryHash: rotation.entryHash, errorCode: cause.cause.code } };
                operation.rotation = rotation;
                await transaction.save(operation);
              }
              const submission = rotation?.submission as { state?: string } | undefined;
              // The coordinator persists completed bytes before it can submit anything.
              const neverSubmitted = !rotation;
              if (submission?.state === 'rejected' || neverSubmitted) {
                try {
                  const old = await signingKey(context);
                  await assertKey(operation.currentPublicKey ?? operation.initialPublicKey, old, operation);
                  const observed = await deadline.call(() => coordination.identityManager.verifyLocalPublication());
                  await verifyPublicBindings(operation, observed, old);
                  const evidence = await deadline.call(() => observed.verifyNonRevocation());
                  if (evidence.loggedState !== 'ACTIVE') throw failure('terminal', operation, 'public lifecycle is terminal');
                  const restored = structuredClone(operation);
                  if (restored.rotation) restored.lastRotation = restored.rotation;
                  restored.lastRotationIntent = restored.rotationIntent;
                  delete restored.rotation;
                  delete restored.rotationIntent;
                  restored.signingPaused = false;
                  await transaction.save(restored);
                  this.operation = restored;
                  this.signer.enable(old);
                } catch (restoreError) {
                  throw failure('resumable', operation, 'rotation failed; old signing binding could not be verified or restored', true,
                    new AggregateError([cause, restoreError]));
                }
              }
              if (cause instanceof ManagedKeyRotationActivationError && cause.cause instanceof FoundryError) throw cause.cause;
              throw cause;
            }
          }
          await deadline.wait(delay);
        }
      });
    } catch (cause) { throw normalizeError(cause, this.operation, deadline); }
  }

  async active(options: FoundryCallOptions = {}): Promise<this> {
    const deadline = new Deadline(options.timeoutMs ?? 600_000, options.signal);
    const context = { ...this.context, deadline };
    try {
      await context.store.withLock(this.operation, deadline, async transaction => {
        const saved = await transaction.load();
        if (!saved) throw failure('storage', this.operation, 'named recovery state is missing');
        this.operation = parseFoundryOperation(canonicalBytes(saved));
        const operation = this.operation;
        if (operation.rotation || operation.rotationIntent) throw failure('resumable', operation, 'rotation is pending; call rotate() to resume', true);
        try {
          assertRegistryBinding(operation, context.registry);
          const account = await onboarding(context);
          if (account.organizationId !== operation.organizationId) throw failure('binding', operation, 'credential belongs to a different organization');
          assertBindings(context, operation, account.organizationId, account.governanceId!);
          await validateSavedOperation(operation);
          if (operation.domain !== this.domain) throw failure('binding', operation, 'assigned domain changed');
          registryOutcome(operation);
          const key = await signingKey(context);
          await assertKey(operation.currentPublicKey ?? operation.initialPublicKey, key, operation);
          let registration = await this.waitForRegistry(context, transaction);
          if (!operation.publicationConfig) throw failure('unsupported-contract', operation, 'registry did not supply publication configuration');
          this.identityManager();
          if (!operation.entityPublicKey) {
            const publication = operation.publicationConfig as unknown as PublicationConfig;
            const result = await deadline.call(() => context.fetchJson(publication.ekUrl, { signal: deadline.signal, revalidate: true, maxResponseBytes: 256 * 1024 }));
            const document = result.data as { keys?: unknown } | null;
            if (!document || !Array.isArray(document.keys)) throw failure('binding', operation, 'entity endpoint did not return a JWKS');
            const keys = new JWKS(document.keys.map(publicKey));
            await keys.validateRecordSigningKeyset();
            operation.entityPublicKey = publicKey(keys.currentRecordSigningKey());
            await transaction.save(operation);
          }
          if (operation.phase !== 'complete') {
            await this.issue(context, transaction, key);
            registration = await this.waitForRegistry(context, transaction);
          }
          // Fresh, isolated public verification never changes application counterparty policy.
          for (let delay = 1000; ; delay = Math.min(delay * 2, 15_000)) {
            deadline.check();
            try {
              const verifier = makeManager(context, operation, this.signer, true);
              const verified = await deadline.call(() => verifier.verifyLocalPublication({ signal: deadline.signal, timeoutMs: Math.max(1, deadline.end - Date.now()) }));
              this.state = verified.registryStatus.state;
              operation.publicState = this.state;
              await verifyPublicBindings(operation, verified, key);
              await assertInitialIssuance(operation, (await deadline.call(() => verified.logReader.rebuildHistory(this.domain)))[0]);
              const evidence = await deadline.call(() => verified.verifyNonRevocation());
              if (evidence.loggedState !== 'ACTIVE') throw failure('terminal', operation, 'public lifecycle is terminal');
              operation.phase = 'complete';
              delete operation.signingPaused;
              await transaction.save(operation);
              this.signer.enable(key);
              this.registryStatus = registration.registryStatus;
              return;
            } catch (cause) {
              const error = normalizeError(cause, operation, deadline);
              if (['deadline', 'cancelled'].includes(error.category)) throw error;
              if (cause instanceof VerificationError && cause.agentState) {
                if (['PENDING', 'PROVISIONING', 'VERIFYING', 'ACTIVE', 'REVOKED', 'RETIRED'].includes(cause.agentState)) {
                  this.state = cause.agentState as AgentStatusState;
                  operation.publicState = this.state;
                }
                if (['REVOKED', 'RETIRED'].includes(cause.agentState)) {
                  throw failure('terminal', operation, 'public identity is terminal', false, cause);
                }
              }
              if (!publicPending(cause)) throw cause;
              await deadline.wait(delay);
              const next = await retry(context, () => context.registry.getRegistration(this.domain, { signal: deadline.signal }));
              observeRegistration(operation, next);
              this.registryStatus = operation.registryStatus;
              await transaction.save(operation);
              registryOutcome(operation);
            }
          }
        } catch (cause) {
          const error = normalizeError(cause, operation, deadline);
          if (['binding', 'KEY_MISMATCH', 'terminal'].includes(error.category)) {
            operation.signingPaused = true;
            await transaction.save(operation).finally(() => this.signer.pause());
          }
          throw error;
        }
      });
      return this;
    } catch (cause) {
      const error = normalizeError(cause, this.operation, deadline);
      throw error;
    }
  }

  private async waitForRegistry(context: Context, transaction: FoundryTransaction): Promise<AgentRegistration> {
    const operation = this.operation;
    for (let delay = 1000; ; delay = Math.min(delay * 2, 15_000)) {
      const registration = await retry(context, () => context.registry.getRegistration(this.domain, { signal: context.deadline.signal }));
      observeRegistration(operation, registration);
      this.registryStatus = operation.registryStatus;
      await transaction.save(operation);
      registryOutcome(operation);
      const status = operation.registryStatus!.toUpperCase();
      if (status === 'VERIFIED' || status === 'READY') {
        const publication = registration!.publicationConfig;
        validatePublication(operation, publication);
        if (!operation.publicationConfig) {
          operation.publicationConfig = portable(publication!) as Record<string, unknown>;
          if (registration!.oidcIssuerUrl) operation.oidcIssuerUrl = registration!.oidcIssuerUrl;
          await transaction.save(operation);
        } else if (canonicalJson(operation.publicationConfig) !== canonicalJson(portable(publication))) {
          throw failure('binding', operation, 'registry publication configuration changed');
        }
        return registration!;
      }
      await context.deadline.wait(delay);
    }
  }

  private async recoverIssuance(context: Context, transaction: FoundryTransaction, key: DnsIdJWK): Promise<void> {
    const operation = this.operation;
    const publication = operation.publicationConfig as unknown as PublicationConfig;
    const reader = context.logRegistry.newReader(publication.logRef, { signal: context.deadline.signal, revalidate: true });
    try {
      await context.deadline.call(() => reader.verifyBilateralBinding({ agentFQDN: this.domain, gi: operation.governanceId }, operation.entityPublicKey, key));
      const history = await context.deadline.call(() => reader.rebuildHistory(this.domain));
      const first = history.find(event => event.type === 'ISSUANCE');
      if (!first) throw failure('resumable', operation, 'accepted ISSUANCE is not visible in lifecycle history yet', true);
      const initial = first.initialOperationalPublicKey;
      if (!initial || await jwkThumbprint(initial) !== first.initialOperationalThumbprint) throw failure('binding', operation, 'accepted ISSUANCE has no matching operational public key');
      const creation = operation.creationInput.public_key;
      const creationThumbprint = await jwkThumbprint(creation);
      if (first.initialOperationalThumbprint !== creationThumbprint) {
        await context.deadline.call(() => reader.verifyOperationalContinuity(this.domain, first.initialOperationalThumbprint!, creationThumbprint));
      }
      const recovered = { ...operation, initialPublicKey: publicKey(initial) };
      await assertInitialIssuance(recovered, first);
      const evidence = await context.deadline.call(() => reader.verifyNonRevocation(this.domain, new Date()));
      operation.initialPublicKey = recovered.initialPublicKey;
      if (first.initialOperationalThumbprint !== creationThumbprint) operation.currentPublicKey = creation;
      operation.issuance = {
        ...operation.issuance,
        // This acceptance is independent of the losing replica's bytes and receipt.
        acceptance: { source: 'verified-history', logReference: evidence.historyStart,
          initialOperationalThumbprint: first.initialOperationalThumbprint,
          initialEntityThumbprint: first.initialEntityThumbprint, verifiedAt: new Date().toISOString() },
      };
      operation.phase = 'issuance-accepted';
      await transaction.save(operation);
    } catch (cause) {
      if (cause instanceof VerificationError && cause.errorCategory === 'GENESIS_REQUIRED') throw failure('resumable', operation, 'accepted ISSUANCE is not visible in lifecycle history yet', true, cause);
      throw cause;
    }
  }

  private async issue(context: Context, transaction: FoundryTransaction, key: DnsIdJWK): Promise<void> {
    const operation = this.operation;
    if ((operation.registryStatus?.toUpperCase() === 'READY' && !operation.issuance) || operation.issuance?.acceptance || (operation.issuance?.submission as { state?: string } | undefined)?.state === 'accepted' || operation.issuance?.rejection) {
      await this.recoverIssuance(context, transaction, key);
      return;
    }
    let requestFailure: unknown;
    for (let delay = 1000; ; delay = Math.min(delay * 2, 15_000)) {
      try {
        const publication = operation.publicationConfig as unknown as PublicationConfig;
        const initialProvider = boundedProvider(context);
        const state = await issueManagedIdentity({
          domain: this.domain, governanceId: operation.governanceId,
          entityKey: operation.entityPublicKey!, operationalKeyProvider: initialProvider,
          registryClient: {
            registryUrl: context.registry.registryUrl, api: context.registry.api,
            prepareIssuance: async (domain, idempotencyKey) => {
              if (operation.issuance?.preparedEntryBytes) return { entryBytes: decodeBytes(operation.issuance.preparedEntryBytes) };
              try {
                const prepared = await context.registry.prepareIssuance(domain, idempotencyKey, { signal: context.deadline.signal });
                operation.issuance = { ...operation.issuance, preparedEntryBytes: Buffer.from(prepared.entryBytes).toString('base64url') };
                await transaction.save(operation);
                return prepared;
              } catch (cause) { await recordRejection('preparation', cause); throw cause; }
            },
            submitPreparedEvent: async (domain, bytes, idempotencyKey) => {
              try {
                const result = await context.registry.submitPreparedEvent(domain, bytes, idempotencyKey, { signal: context.deadline.signal });
                if (result.state === 'rejected') await recordRejection('submission', { code: result.errorCode, state: result.state });
                return result;
              } catch (cause) { await recordRejection('submission', cause); throw cause; }
            },
          },
          idempotencyKey: deriveIssuanceKey(await registrationId(operation)), logReference: publication.logRef,
          // Older nested issuance records keep the URL only on their enclosing operation.
          loadIssuance: async () => operation.issuance?.domain ? issuanceState({ registryUrl: operation.registryUrl, ...operation.issuance }) : undefined,
          createIssuance: async intent => { await persist(intent); return undefined; },
          persistIssuance: persist,
          activateAcceptedIssuance: async () => {},
        });
        if (state.submission?.state === 'accepted') {
          operation.phase = 'issuance-accepted';
          await transaction.save(operation);
          return;
        }
      } catch (cause) {
        if (requestFailure) throw normalizeError(requestFailure, operation, context.deadline);
        if (operation.issuance?.rejection) {
          await this.recoverIssuance(context, transaction, key);
          return;
        }
        if (!transient(cause) && !(cause && typeof cause === 'object' && 'retryWithSameBytes' in cause && cause.retryWithSameBytes === true)) {
          throw normalizeError(cause, operation, context.deadline);
        }
      }
      await context.deadline.wait(delay);
    }
    async function recordRejection(stage: 'preparation' | 'submission', cause: unknown): Promise<void> {
      const error = cause as { code?: string; httpStatus?: number; state?: string } | null;
      if (!serverRejected(cause)) {
        if (error?.state === 'rejected' || error?.httpStatus !== undefined && error.httpStatus >= 400 && error.httpStatus < 500 && ![408, 425, 429].includes(error.httpStatus)) requestFailure = cause;
        return;
      }
      operation.issuance = { ...operation.issuance, rejection: portable({ stage, code: error!.code, httpStatus: error!.httpStatus }) };
      await transaction.save(operation);
    }
    async function persist(state: ManagedIssuanceState): Promise<void> {
      // Authentication and routing failures do not reject the durable issuance bytes.
      if (requestFailure) return;
      const saved = portable(state) as Record<string, unknown>;
      // A rejected byte string is not a final operation failure while log recovery is pending.
      if (operation.issuance?.rejection) delete saved.terminalFailure;
      operation.issuance = { ...operation.issuance, ...saved };
      await transaction.save(operation);
    }
  }
}

class ApplicationSigner implements KeyProvider {
  private readonly inFlight = new Set<Promise<Uint8Array>>();
  async pauseAndDrain(): Promise<void> { this.pause(); await Promise.allSettled(this.inFlight); }
  constructor(private readonly provider: KeyProvider, private key: DnsIdJWK, private paused: boolean) {}
  pause(): void { this.paused = true; }
  enable(key: DnsIdJWK): void { this.key = key; this.paused = false; }
  async signingKey(): Promise<DnsIdJWK> { return { ...this.key }; }
  async jwk(kid: string): Promise<DnsIdJWK> { if (kid !== this.key.kid) throw new SigningPaused(); return this.signingKey(); }
  async listKeyIds(): Promise<string[]> { return [this.key.kid]; }
  async sign(bytes: Uint8Array): Promise<Uint8Array> { return this.signKey(this.key.kid, bytes); }
  async signKey(kid: string, bytes: Uint8Array): Promise<Uint8Array> {
    if (this.paused || kid !== this.key.kid) throw new SigningPaused();
    const pending = this.provider.signKey(kid, bytes);
    this.inFlight.add(pending);
    try { return await pending; } finally { this.inFlight.delete(pending); }
  }
  async generateKey(): Promise<string> { throw new FoundryError('unsupported-contract', 'use rotate() on the identity handle to rotate keys', { resumable: false }); }
  async activate(): Promise<void> { this.pause(); throw new SigningPaused(); }
  async supersede(): Promise<void> { this.pause(); throw new SigningPaused(); }
}

type Setup = Omit<Context, 'provider'> & { provider?: KeyProvider };

async function openProvider(setup: Setup, operation?: FoundryOperation): Promise<Context> {
  const raw = operation?.providerState;
  if (setup.provider) {
    if (operation && raw !== undefined) throw failure('binding', operation, 'saved state requires the configured AWS provider');
    return { ...setup, provider: setup.provider };
  }
  // Open configured AWS under the store lock, using the saved active key rather than the original keyRef.
  let state: Parameters<typeof operationalKeyProvider>[2];
  if (operation && raw !== undefined) {
    const { activeKeyId, retainedKeyIds, pendingKeyIds } = (raw ?? {}) as Record<string, unknown>;
    const valid = (id: unknown): id is string => typeof id === 'string' && !!id.trim();
    if (!valid(activeKeyId) || !Array.isArray(retainedKeyIds) || !Array.isArray(pendingKeyIds)
      || !retainedKeyIds.every(valid) || !pendingKeyIds.every(valid) || Object.keys(raw ?? {}).length !== 3) {
      throw failure('storage', operation, 'invalid saved AWS provider state');
    }
    state = { activeKeyId, retainedKeyIds, pendingKeyIds };
  }
  const provider = await setup.deadline.call(() => operationalKeyProvider(setup.config.keySource!, '', state));
  if (!provider || !('stateSnapshot' in provider) || typeof provider.stateSnapshot !== 'function') {
    throw new ArgumentError('AWS KMS provider does not support lifecycle snapshots');
  }
  const awsSnapshot = provider.stateSnapshot.bind(provider);
  if (operation && state && canonicalJson(awsSnapshot()) !== canonicalJson(raw)) {
    throw failure('binding', operation, 'AWS key references changed on reopen');
  }
  return { ...setup, provider, awsSnapshot };
}

async function compose(config: LoadedConfig, deps: FoundryDependencies, deadline: Deadline): Promise<Setup> {
  const api = validateRegistryApi(config.registry?.api ?? 'v1');
  if (api === 'v2' || deps.registryClient?.api === 'v2') throw new UnsupportedRegistry({ api: 'v2', operation: 'Foundry' });
  const registryUrl = new URL(config.registry?.registryUrl ?? deps.registryClient?.registryUrl ?? DEFAULT_REGISTRY_URL).toString().replace(/\/$/, '');
  if (deps.registryClient) {
    validateRegistryApi(deps.registryClient.api);
    assertRegistryBinding({ registryUrl, registryApi: api }, deps.registryClient);
  }
  if (config.dnsid?.identity !== undefined) throw new ArgumentError('Foundry create does not accept ordinary identity selectors');
  const validated = validateDnsidConfig(config.dnsid ?? {});
  const foundry: FoundryConfig = config.foundry ?? {};
  for (const [field, value] of Object.entries(foundry)) {
    if (!['organizationId', 'governanceId'].includes(field) || typeof value !== 'string' || !value) throw new ArgumentError(`invalid foundry.${field}`);
  }
  if (foundry.governanceId) normalizeFQDN(foundry.governanceId);
  let effectiveConfig = config;
  if (deps.logRegistry) {
    const { logTrust: _ignored, ...rest } = config;
    effectiveConfig = rest;
  } else if (config.logTrust === undefined) {
    effectiveConfig = { ...config, logTrust: { managed: true } };
  } else {
    validateLogTrust(config.logTrust);
  }
  if (!deps.keyProvider) await deadline.call(() => validateKeySource(effectiveConfig.keySource));
  let provider = deps.keyProvider;
  const deferredAws = !provider && effectiveConfig.keySource?.provider === 'aws-kms';
  if (!provider && !deferredAws) {
    try { provider = await deadline.call(() => operationalKeyProvider(effectiveConfig.keySource ?? {}, '')); }
    catch (cause) {
      if ((cause as NodeJS.ErrnoException).code === 'ENOENT') throw new FoundryError('KEY_MISSING', 'configured signing key does not exist; create the key first, for example through explicit KMS-first creation', { resumable: true, cause });
      throw cause;
    }
  }
  if (!provider && !deferredAws) {
    console.warn('Local private-key files are unsuitable for production. Configure a cloud key provider.');
    throw new FoundryError('KEY_MISSING', 'no signing key provider is configured; create the key first and configure its provider', { resumable: true });
  }
  const transport = validated.transport ?? {};
  const registry = deps.registryClient ?? new RegistryClient({ baseUrl: registryUrl, token: deps.credential,
    fetch: registryFetch(registryUrl, transport, deadline) as typeof fetch });
  let trust = effectiveConfig.logTrust;
  if (!deps.logRegistry && trust?.policyUrl) {
    const policyDocument = await createDefaultC2spBoundedResourceFetcher(transport).fetchBounded(trust.policyUrl, 1024 * 1024,
      { signal: deadline.signal, timeoutMs: Math.max(1, deadline.end - Date.now()) });
    trust = { ...trust, policyUrl: undefined, policyDocument };
  }
  const logRegistry = deps.logRegistry ?? await deadline.call(() => logRegistryFromTrust(trust!, transport));
  return {
    config: effectiveConfig, registryUrl, registry, provider, logRegistry,
    store: deps.store ?? new FileFoundryStore(),
    awsSource: deferredAws ? portable(effectiveConfig.keySource) as LoadedConfig['keySource'] : undefined,
    providerReference: deps.providerReference ?? portable(deps.keyProvider ? { provider: 'injected' } : effectiveConfig.keySource ?? { provider: 'file' }) as Record<string, unknown>,
    dnsResolver: deps.dnsResolver ?? createDefaultDnsResolver(transport),
    fetchJson: deps.fetchJson ?? ((url, options) => fetchJson(url, { ...options, ...transport })),
    deadline,
  };
}

function registryFetch(base: string, transport: NonNullable<LoadedConfig['dnsid']>['transport'], initialDeadline: Deadline): FetchLike {
  const url = new URL(base);
  const local = url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  const send = local ? createDnsidFetch(transport ?? {}) : createSsrfSafeFetch(transport ?? {}, { privateAddressHosts: transport?.privateAddressHosts });
  return async (input, init) => {
    if (new URL(input instanceof Request ? input.url : input).origin !== url.origin) throw new Error('registry transport refuses other origins');
    const signal = init?.signal ?? initialDeadline.signal;
    const response = await send(input, { ...init, signal, redirect: 'manual' });
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      throw new FoundryError('unsupported-contract', 'authenticated registry redirects are forbidden', { resumable: false, httpStatus: response.status });
    }
    const reader = response.body?.getReader();
    const chunks: Uint8Array[] = [];
    let length = 0;
    if (reader) try {
      for (;;) {
        signal?.throwIfAborted();
        const { done, value } = await reader.read();
        if (done) break;
        length += value.length;
        if (length > 1024 * 1024) throw new Error('registry response exceeds 1 MiB');
        chunks.push(value);
      }
    } catch (cause) { await reader.cancel().catch(() => {}); throw cause; }
    finally { reader.releaseLock(); }
    const headers = new Headers(response.headers);
    headers.delete('content-encoding'); headers.delete('content-length');
    return new Response([204, 205, 304].includes(response.status) ? null : Buffer.concat(chunks), { status: response.status, statusText: response.statusText, headers });
  };
}

async function onboarding(context: Setup) {
  let account;
  try { account = await retry(context, () => context.registry.getOrganizationOnboarding({ signal: context.deadline.signal })); }
  catch (cause) {
    if (cause instanceof RegistryRequestError && [404, 405].includes(cause.httpStatus)) throw new UnsupportedRegistry({ api: context.registry.api, operation: 'getOrganizationOnboarding', httpStatus: cause.httpStatus, code: cause.code, cause });
    if (cause instanceof ArgumentError) throw new FoundryError('binding', 'invalid organization onboarding binding', { resumable: false, cause });
    if (cause instanceof SyntaxError || cause instanceof Error && cause.message.startsWith('invalid organization onboarding response:')) throw new UnsupportedRegistry({ api: context.registry.api, operation: 'getOrganizationOnboarding', cause });
    throw cause;
  }
  if (!account.organizationId || account.entityKeyStatus === undefined) throw new UnsupportedRegistry({ api: context.registry.api, operation: 'getOrganizationOnboarding' });
  if (account.gi && (account.gi.domain === undefined || account.gi.state === undefined || account.gi.gateAuthorized === undefined)) throw new UnsupportedRegistry({ api: context.registry.api, operation: 'getOrganizationOnboarding' });
  if (!account.governanceId || !account.gi) throw new FoundryError('workflow-outcome', 'organization onboarding is not ready', { resumable: true });
  const expected = context.config.foundry;
  if (expected?.organizationId !== undefined && expected.organizationId !== account.organizationId
    || expected?.governanceId !== undefined && normalizeFQDN(expected.governanceId) !== normalizeFQDN(account.governanceId)) throw new FoundryError('binding', 'configured Foundry account does not match onboarding', { resumable: false });
  if (!account.ready || account.gi.state !== 'verified' || account.gi.gateAuthorized !== true || account.entityKeyStatus !== 'verified') throw new FoundryError('workflow-outcome', 'organization onboarding is not ready', { resumable: true });
  return { ...account, governanceId: normalizeFQDN(account.governanceId) };
}

function assertBindings(context: Setup, operation: FoundryOperation, organizationId: string, governanceId: string): void {
  assertRegistryBinding(operation, context.registry);
  if (operation.registryUrl !== context.registryUrl || operation.organizationId !== organizationId || normalizeFQDN(operation.governanceId) !== governanceId) throw failure('binding', operation, 'saved account bindings do not match onboarding');
  const savedSource = operation.awsSource === undefined && operation.providerState !== undefined ? operation.keySource : operation.awsSource;
  if (savedSource !== undefined && (!context.awsSource || canonicalJson(savedSource) !== canonicalJson(context.awsSource))) {
    throw failure('binding', operation, 'AWS key source differs from the saved operation');
  }
  if (context.awsSource && canonicalJson(operation.keySource) !== canonicalJson(context.providerReference)) {
    throw failure('binding', operation, 'AWS provider reference differs from the saved operation');
  }
  const { logTrust } = context.config;
  if (logTrust === undefined) return;
  const saved = operation.logTrust === undefined ? undefined : canonicalJson(operation.logTrust);
  if (saved === canonicalJson(portable(logTrust))) return;
  if (logTrust.profiles?.length === 1 && !logTrust.managed
    && saved === canonicalJson({ profile: portable(logTrust.profiles[0]) })) return;
  // Older recovery documents stored Buffer.toJSON() before the base64url replacer ran.
  if (logTrust.policyDocument && saved === canonicalJson({ policyDocument: Buffer.from(logTrust.policyDocument).toJSON() })) return;
  throw failure('binding', operation, 'saved log trust does not match configuration');
}

async function signingKey(context: Context): Promise<DnsIdJWK> {
  if (!(await providerCall(context, 'listKeyIds')).length) throw new FoundryError('KEY_MISSING', 'provider has no signing key; create the key first, for example through explicit KMS-first creation', { resumable: true });
  const key = await providerCall(context, 'signingKey');
  if (key.kty !== 'OKP' || key.crv !== 'Ed25519' || key.alg !== 'EdDSA') throw new FoundryError('unsupported-algorithm', 'Foundry Live creation requires Ed25519 with EdDSA', { resumable: false });
  const result = publicKey(key);
  await context.deadline.call(() => new JWKS([result]).validateRecordSigningKeyset());
  return { ...result };
}

async function providerCall(context: Context, method: keyof KeyProvider, ...args: unknown[]): Promise<any> {
  return context.deadline.call(() => Reflect.apply(context.provider[method] as Function, context.provider, [...args, { signal: context.deadline.signal }]));
}
function boundedProvider(context: Context): KeyProvider {
  return new Proxy(context.provider, { get: (target, property) => typeof Reflect.get(target, property) === 'function'
    ? (...args: unknown[]) => providerCall(context, property as keyof KeyProvider, ...args) : Reflect.get(target, property) });
}
async function assertReopenedKey(operation: FoundryOperation, actual: DnsIdJWK): Promise<void> {
  const rotation = operation.rotation as Record<string, unknown> | undefined;
  const submission = rotation?.submission as { state?: string } | undefined;
  // A crash after provider activation must still permit a paused handle to resume.
  if (rotation && submission?.state === 'accepted' && rotation.domain === operation.domain
    && rotation.logReference === operation.publicationConfig?.logRef
    && actual.kid === rotation.newKid && await jwkThumbprint(actual) === rotation.newThumbprint) return;
  await assertKey(operation.currentPublicKey ?? operation.initialPublicKey, actual, operation);
}
async function assertKey(expected: DnsIdJWK, actual: DnsIdJWK, operation: FoundryOperation): Promise<void> {
  if (expected.kid !== actual.kid || expected.alg !== actual.alg || await jwkThumbprint(expected) !== await jwkThumbprint(actual)) throw failure('KEY_MISMATCH', operation, 'use the provider key this identity was created with; run one identity per cloud provider');
}
async function validateSavedOperation(operation: FoundryOperation): Promise<void> {
  if (operation.requestId !== undefined && operation.requestId !== await registrationId(operation)) throw failure('binding', operation, 'saved requestId does not match the creation binding');
  if (Object.keys(operation.creationInput).some(field => !['name', 'tier', 'managed', 'public_key', 'environment', 'capabilities_url'].includes(field))) throw failure('unsupported-contract', operation, 'frozen creation input contains unsupported fields');
  for (const member of ['preparedEntryBytes', 'entryBytes']) {
    if (!operation.issuance?.[member]) continue;
    if (!operation.entityPublicKey) throw failure('binding', operation, 'saved issuance has no entity key');
    const context = { expectedFqdn: operation.domain!, expectedGovernanceId: operation.governanceId, entityKey: operation.entityPublicKey, operationalKey: operation.initialPublicKey };
    const prepared = await parsePreparedC2spTlogIssuance(decodeBytes(operation.issuance[member]), context);
    if (prepared.reference.lr !== operation.publicationConfig?.logRef) throw failure('binding', operation, 'saved issuance log does not match publication configuration');
    if (member === 'entryBytes') await c2spTlogEntryBytes(prepared, context);
  }
}

async function assertInitialIssuance(operation: FoundryOperation, event: LogEvent | undefined): Promise<void> {
  if (!event || event.type !== 'ISSUANCE' || event.domain !== operation.domain
    || normalizeFQDN(event.governanceId) !== normalizeFQDN(operation.governanceId)
    || event.initialOperationalThumbprint !== await jwkThumbprint(operation.initialPublicKey)
    || event.initialEntityThumbprint !== await jwkThumbprint(operation.entityPublicKey!)) throw failure('binding', operation, 'accepted ISSUANCE has different identity or key bindings');
}

async function registrationId(operation: FoundryOperation): Promise<string> {
  return deriveRegistrationKey(operation.organizationId, operation.name, await jwkThumbprint(operation.creationInput.public_key));
}

function observeRegistration(operation: FoundryOperation, registration: AgentRegistration | undefined): void {
  if (!registration) throw failure('resumable', operation, 'authenticated registry read did not find the known identity', true);
  if (registration.id !== operation.identityId || normalizeFQDN(registration.domain, true) !== operation.domain || registration.publicationAuthority !== 'registry') throw failure('binding', operation, 'registry read changed identity, domain, or publication authority');
  operation.registryStatus = registration.registryStatus;
}
function registryOutcome(operation: FoundryOperation): void {
  const state = operation.registryStatus?.toUpperCase();
  if (state === 'REVOKED' || state === 'RETIRED' || operation.publicState === 'REVOKED' || operation.publicState === 'RETIRED') throw failure('terminal', operation, 'identity is terminal; same-name replacement is disabled');
  if (state === 'ERROR' || state === 'REJECTED' || state === 'CANCELLED') throw failure('workflow-outcome', operation, `registry workflow returned ${state}; the name remains owned`);
}
function validatePublication(operation: FoundryOperation, publication: PublicationConfig | undefined): void {
  if (!publication) throw failure('unsupported-contract', operation, 'registry publication configuration is missing');
  if (normalizeFQDN(publication.governanceId) !== normalizeFQDN(operation.governanceId)) throw failure('binding', operation, 'publication GI differs from onboarding');
  if (publication.publishProfile !== 'dnsid-draft-01') throw failure('unsupported-contract', operation, 'Foundry requires bilateral draft-01 publication');
  parseC2spTlogLr(publication.logRef);
  for (const field of ['ekUrl', 'kuUrl', 'statusUrl'] as const) {
    const url = new URL(publication[field]);
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw failure('binding', operation, `invalid publication ${field}`);
  }
}
function makeManager(context: Context, operation: FoundryOperation, signer: KeyProvider, isolated: boolean): IdentityManager {
  const publication = operation.publicationConfig as unknown as PublicationConfig;
  validatePublication(operation, publication);
  return new IdentityManager({ identity: { domain: operation.domain!, ...publication, governanceId: operation.governanceId },
    verification: isolated ? { dnssecMode: context.config.dnsid?.verification?.dnssecMode } : context.config.dnsid?.verification },
  { keyProvider: signer, logRegistry: context.logRegistry, dnsResolver: context.dnsResolver, fetchJson: context.fetchJson });
}
async function verifyPublicBindings(operation: FoundryOperation, verified: VerifiedDomain, key: DnsIdJWK): Promise<void> {
  const publication = operation.publicationConfig as unknown as PublicationConfig;
  if (verified.domain !== operation.domain || verified.record.v !== publication.publishProfile
    || verified.record.governanceId() !== operation.governanceId || verified.record.lr !== publication.logRef
    || verified.signingKeyThumbprint !== await jwkThumbprint(operation.entityPublicKey!)) throw failure('binding', operation, 'public identity has different domain, profile, GI, entity key, or log');
  const current = verified.jwks.currentOperationalSigningKey();
  await assertKey(key, current, operation);
  if (verified.registryStatus.state !== 'ACTIVE') throw failure('resumable', operation, 'public protocol state is not ACTIVE', true);
}
function portable(value: unknown): unknown {
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64url');
  return JSON.parse(JSON.stringify(value, function (this: Record<string, unknown>, key, item) {
    const raw = this[key];
    return raw instanceof Uint8Array ? Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString('base64url') : item;
  }));
}
function issuanceState(value: Record<string, unknown>): ManagedIssuanceState {
  return { ...value, ...(value.entryBytes !== undefined ? { entryBytes: decodeBytes(value.entryBytes) } : {}) } as unknown as ManagedIssuanceState;
}
function publicPending(cause: unknown): boolean {
  return cause instanceof VerificationError && (cause.transient || cause.code === VerificationCode.RecordNotFound || cause.code === VerificationCode.StatusNotActive && cause.agentState !== 'REVOKED' && cause.agentState !== 'RETIRED');
}
function serverRejected(cause: unknown): boolean {
  if (!cause || typeof cause !== 'object') return false;
  const error = cause as { httpStatus?: number; code?: string };
  return (error.httpStatus === undefined || error.httpStatus >= 400 && error.httpStatus < 500 && ![401, 403, 404, 408, 425, 429].includes(error.httpStatus))
    && ['IDEMPOTENCY_MISMATCH', 'TLOG_PREPARATION_MISMATCH', 'TLOG_INVALID_ENTRY'].includes(error.code ?? '');
}
function transient(cause: unknown): boolean {
  if (cause instanceof FoundryError) return cause.category === 'resumable';
  if (cause instanceof VerificationError) return cause.transient;
  if (cause instanceof RegistryRequestError) return [408, 425, 429].includes(cause.httpStatus) || cause.httpStatus >= 500;
  return cause instanceof Error && ('code' in cause && ['ECONNRESET', 'ETIMEDOUT', 'ECONNREFUSED'].includes(String(cause.code)) || cause instanceof TypeError && cause.cause !== undefined);
}
async function retry<T>(context: Setup, call: () => Promise<T>): Promise<T> {
  for (let delay = 1000; ; delay = Math.min(delay * 2, 15_000)) {
    try { return await context.deadline.call(call); }
    catch (cause) { context.deadline.check(); if (!transient(cause)) throw cause; await context.deadline.wait(delay); }
  }
}
function failure(category: FoundryErrorCategory, operation: FoundryOperation, message: string, resumable = false, cause?: unknown): FoundryError {
  const rejection = operation.issuance?.rejection as { code?: string; httpStatus?: number } | undefined;
  return new FoundryError(category, message, { phase: operation.phase, identityId: operation.identityId, domain: operation.domain, registryStatus: operation.registryStatus,
    code: rejection?.code, httpStatus: rejection?.httpStatus, resumable, cause });
}
function normalizeError(cause: unknown, operation: FoundryOperation | undefined, deadline: Deadline): FoundryError {
  if (!(cause instanceof FoundryError && ['busy', 'deadline', 'cancelled'].includes(cause.category))) {
    try { deadline.check(); } catch (error) { cause = error; }
  }
  if (cause instanceof UnsupportedRegistry) return cause;
  const raw = cause && typeof cause === 'object' ? cause as { httpStatus?: number; code?: string; category?: FoundryErrorCategory; resumable?: boolean; issuance?: ManagedIssuanceState } : {};
  let code = raw.issuance?.submission?.errorCode;
  let httpStatus = raw.httpStatus;
  const seen = new Set<unknown>();
  for (let current: unknown = cause; current && typeof current === 'object' && !seen.has(current);) {
    seen.add(current);
    const error = current as { code?: unknown; httpStatus?: unknown; cause?: unknown };
    if (typeof error.httpStatus === 'number') httpStatus = error.httpStatus;
    if (!(current instanceof VerificationError) && typeof error.code === 'string') code = error.code;
    current = error.cause;
  }
  code ??= raw.code;
  const category = ['KEY_MISSING', 'KEY_MISMATCH', 'KEY_REVOKED'].includes(code ?? '') ? code as FoundryErrorCategory
    : raw.category ?? (raw.issuance ? 'workflow-outcome' : cause instanceof VerificationError && !cause.transient || cause instanceof ValidationError ? 'binding'
      : cause instanceof ArgumentError || cause instanceof TypeError || cause instanceof RangeError ? 'unsupported-contract' : 'resumable');
  const message = category === 'KEY_MISMATCH' ? 'use the provider key this identity was created with; run one identity per cloud provider'
    : cause instanceof Error ? cause.message : 'Foundry setup failed';
  return new FoundryError(category, message, {
    phase: operation?.phase, identityId: operation?.identityId, domain: operation?.domain,
    registryStatus: operation?.registryStatus, httpStatus, code,
    resumable: raw.resumable ?? (raw.issuance !== undefined || category === 'resumable' || category === 'deadline' || category === 'busy' || category === 'cancelled'), cause,
  });
}
