import { ArgumentError } from '@dnsid-ai/protocol';
import { assertRegistryBinding, validateRegistryApi, type AgentRegistration, type RegistryApi, type SubmissionOptions } from '@dnsid-ai/registry';
import type { C2spTlogReader } from '@dnsid-ai/log-c2sp-tlog';

export interface ManagedRegistryTarget {
  readonly registryUrl: string;
  readonly api: RegistryApi;
}

export interface ManagedRegistryOptions {
  /** Original registration. Required for v2; do not substitute a replacement with the same name. */
  registration?: Pick<AgentRegistration, 'id' | 'domain' | 'registryUrl' | 'registryApi' | 'publicationConfig'>;
  /** Trusted reader for the original stream, used only when status cannot resolve the saved bytes. */
  confirmationReader?: Pick<C2spTlogReader, 'lr' | 'confirmSubmission'>;
  signal?: AbortSignal;
}

export interface ManagedRegistryBinding {
  /** Absent only on operations saved before management API selection was supported. */
  readonly registryUrl?: string;
  readonly registryApi?: RegistryApi;
  readonly registrationId?: string;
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
  if (options.confirmationReader && options.confirmationReader.lr !== (logReference ?? registration?.publicationConfig?.logRef)) {
    throw new ArgumentError('confirmation reader must bind the original registration stream');
  }
  return { registryUrl: client.registryUrl, registryApi: client.api, registrationId: registration?.id };
}

export function validateManagementBinding(saved: ManagedRegistryBinding, client: ManagedRegistryTarget, options: ManagedRegistryOptions, domain: string, logReference?: string): void {
  validateRegistryApi(client.api);
  if (!client.registryUrl) throw new ArgumentError('managed registry client must report registryUrl');
  assertRegistryBinding(saved, client);
  if (options.registration) {
    const current = managementBinding(client, options, domain, logReference);
    if (current.registrationId !== saved.registrationId) throw new ArgumentError('saved managed registration instance mismatch');
  }
  if (client.api === 'v2' && (!saved.registryUrl || !saved.registrationId || !logReference)) throw new ArgumentError('saved v2 registry binding is incomplete');
  if (options.confirmationReader && options.confirmationReader.lr !== logReference) throw new ArgumentError('confirmation reader must bind the saved stream');
}

export function submissionOptions(saved: ManagedRegistryBinding, options: ManagedRegistryOptions): SubmissionOptions {
  return { registrationId: saved.registrationId, signal: options.signal,
    confirmSubmission: options.confirmationReader && ((domain, bytes, context) => options.confirmationReader!.confirmSubmission(domain, bytes, context)) };
}
