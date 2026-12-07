import { ArgumentError, DnsIdTxtRecord, normalizeFQDN, validateAgentStatus } from '@dnsid-ai/protocol';
import {
  RegistrationError, RegistryRequestError, PreparedEventSubmissionError, UnsupportedRegistry,
  validateAgentRegistrationInput,
  type AgentRegistration, type AgentRegistrationInput, type KeyRotationPreparationRequest,
  type LifecycleResult, type RegistryRevocationReason, type SubmissionOptions, type SubmissionResult,
} from './index.ts';

type Request = (path: string, init: RequestInit) => Promise<Response>;

/** Open DNSid Server management contract 0.3.0. Public URLs come only from record. */
export class OpenServerApi {
  constructor(private readonly registryUrl: string, private readonly request: Request) {}

  async registerAgent(input: AgentRegistrationInput, idempotencyKey?: string): Promise<AgentRegistration> {
    for (const field of ['governanceDomain', 'rootDomain', 'zoneId', 'tier', 'environment', 'metadata'] as const) {
      if (input[field as keyof AgentRegistrationInput] !== undefined) throw new UnsupportedRegistry({ api: 'v2', operation: `registration ${field}` });
    }
    if (idempotencyKey || input.idempotencyKey) throw new UnsupportedRegistry({ api: 'v2', operation: 'keyed creation' });
    const originalInput = structuredClone(input);
    input = { ...originalInput };
    if (!input.domain) throw new ArgumentError('registry v2 registration requires domain');
    validateAgentRegistrationInput(input);
    if (!input.publicKeyJwk) throw new ArgumentError('registry v2 registration requires publicKeyJwk');
    let creation: Record<string, unknown> | undefined;
    let domain: string | undefined;
    let httpStatus: number | undefined;
    try {
      const response = await this.json('/v2/agent', { fqdn: input.domain, display_name: input.name,
        public_key: input.publicKeyJwk, capabilities_url: input.capabilitiesUrl });
      httpStatus = response.status;
      creation = await object(response);
      domain = string(creation, 'fqdn');
      if (response.status !== 201 && response.status !== 200) throw new Error('registry v2 creation requires HTTP 201 or 200');
      const registration = this.registration(creation);
      if (input.domain && input.domain !== registration.domain) throw new Error('registry returned a different domain');
      return registration;
    } catch (cause) {
      throw new RegistrationError(undefined, domain, cause, originalInput, creation,
        cause instanceof RegistryRequestError ? cause.httpStatus : httpStatus,
        cause instanceof RegistryRequestError ? cause.code : undefined, this.registryUrl, 'v2');
    }
  }

  async getRegistration(domain: string, options: { signal?: AbortSignal } = {}): Promise<AgentRegistration | undefined> {
    const response = await this.request(this.path(domain, 'status'), { method: 'GET', signal: options.signal });
    try { await check(response); } catch (cause) {
      if (cause instanceof RegistryRequestError && cause.httpStatus === 404 && cause.code === 'not_found') return undefined;
      throw cause;
    }
    const registration = this.registration(await object(response));
    if (registration.domain !== normalizeFQDN(domain, true)) throw new Error('registry returned a different domain');
    return registration;
  }

  async prepareIssuance(domain: string, options: { signal?: AbortSignal }): Promise<{ entryBytes: Uint8Array }> {
    const response = await this.request(this.path(domain, 'prepare/issuance'), { method: 'GET', signal: options.signal });
    await check(response);
    return { entryBytes: new Uint8Array(await response.arrayBuffer()) };
  }

  async prepareKeyRotation(domain: string, request: KeyRotationPreparationRequest): Promise<{ entryBytes: Uint8Array }> {
    if (!request.previousKeyId) throw new ArgumentError('previousKeyId is required');
    validateAgentRegistrationInput({ publicKeyJwk: request.publicKey });
    const response = await this.json(this.path(domain, 'prepare/key-rotation'), {
      previous_key_id: request.previousKeyId, public_key: request.publicKey,
    });
    return { entryBytes: new Uint8Array(await response.arrayBuffer()) };
  }

  async submitPreparedEvent(domain: string, bytes: Uint8Array, options: SubmissionOptions): Promise<SubmissionResult> {
    bytes = bytes.slice();
    const entryHash = await hash(bytes);
    const unresolved = (errorCode?: string, cause?: unknown): SubmissionResult => ({ state: 'indeterminate', entryHash, errorCode,
      ...(cause === undefined ? {} : { cause }) });
    const envelope = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    const streamId = options.registrationId;
    if (!streamId || typeof envelope.lr !== 'string' || !envelope.lr.endsWith(`#${streamId}`) || !Number.isSafeInteger(envelope.seq) || envelope.seq < 0) {
      throw new ArgumentError('v2 submission requires the saved registrationId and an entry sequence');
    }
    const accepted = (raw: Record<string, unknown>, fromStatus = false): SubmissionResult => {
      if (!Number.isSafeInteger(raw.index) || (raw.index as number) < 0 || typeof raw.event_ref !== 'string'
        || raw.event_ref !== `${envelope.lr}@${raw.index}`) return unresolved('invalid_response');
      const keyId = fromStatus && envelope.type === 'KEY_ROTATION' ? envelope.new_ku?.kid : raw.key_id;
      if (envelope.type === 'KEY_ROTATION' && (typeof keyId !== 'string' || keyId !== envelope.new_ku?.kid)) return unresolved('invalid_response');
      return { state: 'accepted', entryHash, index: raw.index as number, logRef: raw.event_ref,
        keyId: typeof keyId === 'string' ? keyId : undefined, raw };
    };
    const resolve = async (errorCode?: string): Promise<SubmissionResult> => {
      try {
        const result = await options.search?.(bytes.slice());
        if (!result) return unresolved(errorCode);
        if (result.state !== 'accepted' || result.entryHash !== entryHash) return unresolved('invalid_response');
        return accepted({ index: result.index, event_ref: result.logRef }, true);
      } catch (cause) {
        // Unverified history cannot establish rejection of the submitted bytes.
        return unresolved(errorCode, cause);
      }
    };
    {
      // Read before sending even on the first call: a crash may have lost the submission result.
      let detail: AgentRegistration | undefined;
      try { detail = await this.getRegistration(domain, options); } catch (cause) {
        return unresolved(cause instanceof RegistryRequestError ? cause.code : undefined, cause);
      }
      // Only a registration with nothing submitted is deleted, by a cancel.
      if (!detail) return { state: 'rejected', entryHash, errorCode: 'not_found' };
      if (detail.id !== streamId) return resolve();
      const raw = detail.raw as Record<string, unknown>;
      const pending = raw.pending_entries as Record<string, unknown>[];
      if (pending.some(entry => entry.entry_hash === entryHash)) return { state: 'submitting', entryHash };
      const head = raw.chain_head as Record<string, unknown> | undefined;
      if (head?.entry_hash === entryHash) return accepted(head, true);
      if (head && (head.seq as number) >= envelope.seq || pending.some(entry => (entry.seq as number) >= envelope.seq)) return resolve();
    }
    let response: Response;
    try {
      response = await this.request(this.path(domain, 'events'), { method: 'POST',
        headers: { 'Content-Type': 'application/json' }, body: bytes.buffer as ArrayBuffer, signal: options.signal });
    } catch (cause) {
      return unresolved(cause instanceof RegistryRequestError ? cause.code : undefined, cause);
    }
    let raw: Record<string, unknown>;
    try { raw = await object(response); } catch (cause) { return unresolved('invalid_response', cause); }
    if (response.ok) {
      if (raw.entry_hash !== entryHash) return unresolved('invalid_response');
      if (response.status === 200 && raw.state === 'logged') return accepted(raw);
      if (response.status === 202 && raw.state === 'queued') return { state: 'submitting', entryHash, raw };
      return unresolved('invalid_response');
    }
    const code = typeof raw.error === 'string' ? raw.error : undefined;
    if (response.status === 422 && ['invalid_entry', 'preparation_mismatch', 'signature_invalid'].includes(code ?? '')) {
      let detail: AgentRegistration | undefined;
      try { detail = await this.getRegistration(domain, options); } catch (cause) { return unresolved(code, cause); }
      if (!detail) return { state: 'rejected', entryHash, errorCode: 'not_found' };
      if (detail.id !== streamId) return resolve(code);
      throw new PreparedEventSubmissionError({ code: code!, httpStatus: 422,
        message: typeof raw.message === 'string' ? raw.message : code!, state: 'rejected', retryable: false, retryWithSameBytes: false });
    }
    return unresolved(code);
  }

  async lifecycle(domain: string, id: string | undefined, operation: 'revoke' | 'retire' | 'cancel', reason?: RegistryRevocationReason): Promise<LifecycleResult> {
    if (!id || id.trim() !== id) throw new ArgumentError('v2 lifecycle requires the saved registration ID');
    const reasons = { owner_request: 'cessationOfOperation', key_compromise: 'keyCompromise', policy_violation: 'policyViolation', superseded: 'superseded' };
    if (reason !== undefined && !Object.hasOwn(reasons, reason)) throw new ArgumentError('revocation reason is invalid');
    try {
      const response = await this.json(`${this.path(domain, operation)}?${new URLSearchParams({ stream_id: id })}`,
        reason === undefined ? undefined : { reason: reasons[reason] });
      const registration = this.registration(await object(response));
      if (registration.id !== id || registration.domain !== normalizeFQDN(domain, true)) throw new Error('registry lifecycle binding changed');
      return { id, registryStatus: registration.registryStatus, raw: registration.raw };
    } catch (cause) {
      // A cancel deletes the registration, so a retried cancel of the saved stream is 404.
      if (operation === 'cancel' && cause instanceof RegistryRequestError && cause.httpStatus === 404 && cause.code === 'not_found') return { id, registryStatus: '' };
      if (cause instanceof RegistryRequestError && cause.httpStatus === 409 && cause.code === 'wrong_state') {
        // A failed read leaves the outcome unresolved; the caller still gets wrong_state.
        const current = await this.getRegistration(domain).catch(() => undefined);
        if (current) { cause.registration = current; cause.registrationReplaced = current.id !== id; }
      }
      throw cause;
    }
  }

  private registration(raw: Record<string, unknown>): AgentRegistration {
    const domain = string(raw, 'fqdn');
    if (normalizeFQDN(domain, true) !== domain) throw new Error('registry fqdn is not normalized');
    const state = string(raw, 'state');
    if (!['none', 'pending', 'published', 'withdrawn'].includes(raw.dns as string)
      || !Array.isArray(raw.pending_entries)) throw new Error('invalid registry v2 status');
    for (const entry of [...raw.pending_entries, ...(raw.chain_head === undefined ? [] : [raw.chain_head])]) {
      if (!entry || typeof entry !== 'object' || !Number.isSafeInteger(entry.seq) || entry.seq < 0
        || entry.entry_hash !== undefined && !/^[0-9a-f]{64}$/.test(entry.entry_hash)) throw new Error('invalid registry v2 entry status');
    }
    if (raw.pending_entries.some(entry => typeof entry.entry_hash !== 'string')) throw new Error('invalid registry v2 pending hash');
    const record = raw.record;
    if (!record || typeof record !== 'object' || Array.isArray(record)) throw new Error('registry v2 response requires record');
    const tags = record as Record<string, unknown>;
    const publicationConfig = { publishProfile: string(tags, 'v'), governanceId: string(tags, 'gi'),
      kuUrl: string(tags, 'ku'), ekUrl: string(tags, 'ek'), logRef: string(tags, 'lr'), statusUrl: string(tags, 'su'),
      capabilitiesUrl: typeof tags.cu === 'string' ? tags.cu : undefined };
    const unsigned = new DnsIdTxtRecord();
    Object.assign(unsigned, { v: publicationConfig.publishProfile, gi: publicationConfig.governanceId,
      ku: publicationConfig.kuUrl, ek: publicationConfig.ekUrl, lr: publicationConfig.logRef,
      su: publicationConfig.statusUrl, cu: publicationConfig.capabilitiesUrl, agentFQDN: domain });
    DnsIdTxtRecord.parseUnsignedCanonical(unsigned.canonical(), domain);
    const id = string(raw, 'stream_id');
    if (!publicationConfig.logRef.endsWith(`#${id}`)) throw new Error('registry stream_id does not match record.lr');
    return { id, domain, publicationAuthority: 'registry', registryStatus: state,
      dnsPublished: raw.dns === 'published', registryUrl: this.registryUrl, registryApi: 'v2', publicationConfig,
      protocolStatus: validateAgentStatus({ state,
        lastTransitionAt: string(raw, 'last_transition_at'), revocationReason: raw.revocation_reason }), raw };
  }

  private path(domain: string, operation: string): string { return `/v2/agent/${encodeURIComponent(domain)}/${operation}`; }
  private async json(path: string, body?: unknown): Promise<Response> {
    const response = await this.request(path, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body) });
    await check(response);
    return response;
  }
}

function string(raw: Record<string, unknown>, name: string): string {
  if (typeof raw[name] !== 'string' || !raw[name]) throw new Error(`invalid registry v2 response: ${name} must be a nonempty string`);
  return raw[name] as string;
}
async function object(response: Response): Promise<Record<string, unknown>> {
  const raw: unknown = await response.json();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('invalid registry v2 response');
  return raw as Record<string, unknown>;
}
async function check(response: Response): Promise<void> {
  if (response.ok) return;
  let raw: Record<string, unknown> = {};
  try { raw = await object(response); } catch { /* Keep the HTTP failure when a proxy returns non-JSON. */ }
  throw new RegistryRequestError(response.status, typeof raw.error === 'string' ? raw.error : undefined,
    typeof raw.message === 'string' ? raw.message : response.statusText);
}
async function hash(bytes: Uint8Array): Promise<string> {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes.slice().buffer)), byte => byte.toString(16).padStart(2, '0')).join('');
}
