import { ArgumentError, VerificationError, VerificationCode, withVerificationBudget, waitForVerification } from '@dnsid-ai/protocol';
import { validateRegistryApi, type AgentRegistration, type RegistryApi, type SubmissionResult } from '@dnsid-ai/registry';
import type { C2spTlogReader } from '@dnsid-ai/log-c2sp-tlog';

/** Required target information, including on injected registry wrappers. */
export interface ManagedRegistryTarget {
  readonly api: RegistryApi;
  readonly baseUrl: string;
  getRegistration?(domain: string, options?: { signal?: AbortSignal }): Promise<AgentRegistration | undefined>;
}

export type ManagedRegistrationContext = Pick<AgentRegistration, 'id' | 'domain' | 'registryUrl' | 'registryApi' | 'publicationAuthority' | 'publicationConfig'>;

export interface ManagedRegistryOptions {
  /** Cancellation or overall deadline for proof observation, including injected readers. */
  signal?: AbortSignal;
  /** Original registration, required for v2; never replace it with a same-name registration. */
  registration?: ManagedRegistrationContext;
  /** Independently trusted reader bound to the original stream. Required for v2. */
  confirmationReader?: Pick<C2spTlogReader, 'lr' | 'confirmSubmission'>;
}

export interface ManagedRegistryBinding {
  readonly registryUrl: string;
  readonly registryApi: RegistryApi;
  readonly confirmationMode: 'keyed_replay' | 'proof_observation';
  readonly registration?: ManagedRegistrationContext;
}

export function managementBinding(client: ManagedRegistryTarget, options: ManagedRegistryOptions, domain: string): ManagedRegistryBinding {
  const api = validateRegistryApi(client.api);
  if (!client.baseUrl) throw new ArgumentError('managed registry requires an explicit baseUrl');
  const registration = options.registration;
  if (registration && (registration.domain !== domain || registration.registryUrl !== client.baseUrl || registration.registryApi !== api)) {
    throw new ArgumentError('managed registration target mismatch');
  }
  if (api === 'v2' && (!registration?.publicationConfig?.logRef || registration.publicationAuthority !== 'registry'
    || !registration.id || typeof options.confirmationReader?.confirmSubmission !== 'function' || typeof client.getRegistration !== 'function')) {
    throw new ArgumentError('managed v2 requires the original registration, detail reader, and proof-backed confirmation');
  }
  if (options.confirmationReader && options.confirmationReader.lr !== registration?.publicationConfig?.logRef) {
    throw new ArgumentError('confirmation reader must bind the original registration stream');
  }
  return {
    registryUrl: client.baseUrl, registryApi: api,
    confirmationMode: api === 'v2' ? 'proof_observation' : 'keyed_replay',
    ...(registration && { registration: { id: registration.id, domain: registration.domain, registryUrl: registration.registryUrl,
      registryApi: registration.registryApi, publicationAuthority: registration.publicationAuthority,
      publicationConfig: structuredClone(registration.publicationConfig) } }),
  };
}

export function validateManagementBinding(saved: ManagedRegistryBinding, client: ManagedRegistryTarget, options: ManagedRegistryOptions, domain: string, logReference?: string): void {
  const current = managementBinding(client, { ...options, registration: saved.registration }, domain);
  if (saved.registryUrl !== current.registryUrl || saved.registryApi !== current.registryApi || saved.confirmationMode !== current.confirmationMode
    || logReference && saved.registration && saved.registration.publicationConfig?.logRef !== logReference) {
    throw new ArgumentError('saved managed registry target or stream mismatch');
  }
  if (options.registration && (options.registration.id !== saved.registration?.id
    || options.registration.domain !== saved.registration?.domain || options.registration.registryUrl !== saved.registryUrl
    || options.registration.registryApi !== saved.registryApi
    || Object.entries(saved.registration?.publicationConfig ?? {}).some(([key, value]) => options.registration!.publicationConfig?.[key as keyof NonNullable<AgentRegistration['publicationConfig']>] !== value))) {
    throw new ArgumentError('saved managed registration instance mismatch');
  }
}

/** One bounded observation; the caller owns polling and its overall deadline. */
export async function observeSubmission(
  client: ManagedRegistryTarget,
  options: ManagedRegistryOptions,
  saved: ManagedRegistryBinding & { domain: string; logReference?: string; entryBytes?: Uint8Array; entryHash?: string; newKid?: string },
): Promise<{ submission?: SubmissionResult; canSubmit: boolean }> {
  if (!options.confirmationReader || !saved.logReference || !saved.entryBytes || !saved.entryHash) {
    throw new ArgumentError('saved managed submission lacks confirmation inputs');
  }
  let detail: AgentRegistration | undefined;
  let managementError: unknown;
  try { detail = await withVerificationBudget(signal => waitForVerification(() => client.getRegistration!(saved.domain, { signal }), signal), { signal: options.signal }); } catch (cause) { managementError = cause; }
  const hint = detail?.chainHead;
  let occurrence;
  try {
    occurrence = await withVerificationBudget(signal => waitForVerification(() => options.confirmationReader!.confirmSubmission(saved.domain, saved.entryBytes!, {
      signal, index: hint && hint.logRef === `${saved.logReference}@${hint.index}` ? hint.index : undefined,
    }), signal), { signal: options.signal });
  } catch (cause) {
    throw new VerificationError('managed submission proof remains unresolved', { code: VerificationCode.LogError, transient: true,
      cause: managementError ? new AggregateError([managementError, cause]) : cause });
  }
  if (occurrence) return { submission: { state: 'accepted', entryHash: saved.entryHash, keyId: saved.newKid, ...occurrence }, canSubmit: false };
  if (managementError) throw new VerificationError('managed submission remains unresolved; management hint failed', { code: VerificationCode.LogError, transient: true, cause: managementError });
  return { canSubmit: detail?.id === saved.registration?.id
    && detail?.publicationConfig?.logRef === saved.logReference };
}
