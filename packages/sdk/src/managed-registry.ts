import { ArgumentError, VerificationCode, VerificationError, type DnsIdJWK } from '@dnsid-ai/protocol';
import { assertRegistryBinding, validateRegistryApi, type AgentRegistration, type RegistryApi, type SubmissionOptions } from '@dnsid-ai/registry';
import type { C2spTlogReader } from '@dnsid-ai/log-c2sp-tlog';

export interface ManagedRegistryTarget {
  readonly registryUrl: string;
  readonly api: RegistryApi;
}

export interface ManagedRegistryOptions {
  /** Original registration. Required for v2; do not substitute a replacement with the same name. */
  registration?: Pick<AgentRegistration, 'id' | 'domain' | 'registryUrl' | 'publicationConfig'> & { registryApi?: RegistryApi };
  /** Required for v2. The SDK builds SubmissionSearch from this original stream's verified read. */
  confirmationReader?: Pick<C2spTlogReader, 'lr' | 'confirmSubmission'>;
  signal?: AbortSignal;
}

export interface ManagedRegistryBinding {
  /** Legacy v1 records may inherit a missing URL from the supplied v1 client. */
  readonly registryUrl?: string;
  /** Missing on pre-v2 records; read as v1. New operations always store it. */
  readonly registryApi?: RegistryApi;
  readonly registrationId?: string;
}

export function validateManagedOperation(operation: { operationId: string; idempotencyKey?: string }, api: RegistryApi): void {
  if (typeof operation.operationId !== 'string' || !operation.operationId.trim()) {
    throw new VerificationError('managed operation requires a stable operationId', { code: VerificationCode.LogError });
  }
  const key = operation.idempotencyKey;
  if (api === 'v1' && (typeof key !== 'string' || !key || key.trim() !== key
    || /[\u0000-\u001f\u007f]/.test(key) || new TextEncoder().encode(key).byteLength > 200)) {
    throw new VerificationError('managed v1 idempotencyKey must contain 1 to 200 UTF-8 bytes without surrounding whitespace or control characters', { code: VerificationCode.LogError });
  }
}

export function managementBinding(client: ManagedRegistryTarget, options: ManagedRegistryOptions, domain: string, logReference?: string): ManagedRegistryBinding {
  validateRegistryApi(client.api);
  if (!client.registryUrl) throw new ArgumentError('managed registry client must report registryUrl');
  const registration = options.registration;
  if (client.api === 'v2' && !registration) throw new ArgumentError('managed v2 requires the original registration');
  if (registration) {
    assertRegistryBinding(registration, client);
    if (!registration.id || registration.domain !== domain || logReference && registration.publicationConfig?.logRef !== logReference) {
      throw new ArgumentError('managed registration instance or stream mismatch');
    }
  }
  if (client.api === 'v2' && !options.confirmationReader) throw new ArgumentError('managed v2 requires a bound confirmationReader');
  if (options.confirmationReader && options.confirmationReader.lr !== (logReference ?? registration?.publicationConfig?.logRef)) {
    throw new ArgumentError('confirmation reader must bind the original registration stream');
  }
  return { registryUrl: client.registryUrl, registryApi: client.api, registrationId: registration?.id };
}

export function validateManagementBinding(saved: ManagedRegistryBinding, client: ManagedRegistryTarget, options: ManagedRegistryOptions, domain: string, logReference?: string): ManagedRegistryBinding {
  validateRegistryApi(client.api);
  if (!client.registryUrl) throw new ArgumentError('managed registry client must report registryUrl');
  const api = saved.registryApi === undefined ? 'v1' : saved.registryApi;
  const registryUrl = api === 'v1' && (saved.registryUrl === undefined || saved.registryUrl === '') ? client.registryUrl : saved.registryUrl;
  assertRegistryBinding({ registryUrl, registryApi: api }, client);
  if (options.registration) {
    const current = managementBinding(client, options, domain, logReference);
    if (current.registrationId !== saved.registrationId) throw new ArgumentError('saved managed registration instance mismatch');
  }
  if (client.api === 'v2' && (!saved.registryUrl || !saved.registrationId || !logReference)) throw new ArgumentError('saved v2 registry binding is incomplete');
  if (client.api === 'v2' && !options.confirmationReader) throw new ArgumentError('managed v2 requires a bound confirmationReader');
  if (options.confirmationReader && options.confirmationReader.lr !== logReference) throw new ArgumentError('confirmation reader must bind the saved stream');
  return { registryUrl: client.registryUrl, registryApi: client.api, registrationId: saved.registrationId };
}

export function submissionOptions(saved: ManagedRegistryBinding & { domain: string }, options: ManagedRegistryOptions, entityKey?: DnsIdJWK): SubmissionOptions {
  const common = { registrationId: saved.registrationId, signal: options.signal };
  if (saved.registryApi === undefined || saved.registryApi === 'v1') return common;
  const reader = options.confirmationReader;
  if (!reader) throw new ArgumentError('managed v2 requires a bound confirmationReader');
  return { ...common, search: async bytes => {
    const entry = await reader.confirmSubmission(saved.domain, bytes, { signal: options.signal, entityKey });
    if (!entry) return undefined;
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes.slice().buffer));
    const entryHash = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
    return { state: 'accepted', entryHash, index: entry.index, logRef: entry.logRef };
  } };
}
