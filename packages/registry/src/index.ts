/**
 * Registry control-plane client and TXT publishing helpers for DNSid.
 *
 * `@dnsid-ai/registry` owns the DNSid registry API surface:
 * `RegistryClient` (agent registration, verification, lifecycle, prepared C2SP
 * transparency-log events, record signing) plus publication workflows —
 * `publishClientControlledRecord` for client-controlled identity records signed with
 * the entity key, and `awaitRegistryManagedPublication` for registry-managed
 * publication verified against observed DNS. Registry workflow status is kept
 * separate from the protocol-strict agent status types in
 * `@dnsid-ai/protocol`.
 *
 * @packageDocumentation
 */
import {
  ArgumentError,
  DEFAULT_PUBLISH_PROFILE,
  SUPPORTED_PUBLISH_PROFILES,
  DnsIdTxtRecord,
  fromBase64Url,
  jwkThumbprint,
  JWKS,
  normalizeFQDN,
  ParseError,
  toBase64Url,
  validateAgentStatus,
  ValidationError,
  waitForVerification,
} from '@dnsid-ai/protocol';
import type {
  AgentStatus,
  IdentityConfig,
  IdentityManager,
  DnsIdJWK,
  KeyProvider,
} from '@dnsid-ai/protocol';

export type RegistryApi = 'v1' | 'v2';

export function validateRegistryApi(value: unknown): RegistryApi {
  if (value !== 'v1' && value !== 'v2') throw new ArgumentError('registry api must be "v1" or "v2"');
  return value;
}

export class UnsupportedRegistry extends ArgumentError {
  constructor(readonly api: RegistryApi, readonly operation: string) {
    super(`registry ${api} does not support ${operation}`);
    this.name = 'UnsupportedRegistry';
  }
}

export type PublicationAuthority = 'client' | 'registry';

export interface AgentRegistrationInput {
  domain?: string;
  /** Expected accountable GI; without a domain, selects an authorized root. */
  governanceDomain?: string;
  /** Caller-owned active delegated root for an assigned name, not a zone ID. */
  rootDomain?: string;
  /** Optional product display name. Not published in the DNSid record. */
  name?: string;
  /** @deprecated The product registry has no arbitrary registration metadata field. */
  metadata?: Record<string, unknown>;
  publicKeyJwk?: DnsIdJWK;
  /** Legacy registry selector; omitted for unified registration. */
  environment?: 'production' | 'sandbox';
  /** Legacy registry-managed selector; hosting is resolved by the registry. */
  managed?: boolean;
  zoneId?: string;
  capabilitiesUrl?: string;
  /** Persist before registration; reuse with the same input when reconciling a failed attempt. */
  idempotencyKey?: string;
}

/** Registration may have succeeded; reconcile rather than retrying with a new key. */
export class RegistrationError extends Error {
  constructor(
    readonly idempotencyKey: string | undefined,
    /** Assigned domain, when the creation response was successfully parsed. */
    readonly domain: string | undefined,
    cause: unknown,
    readonly input?: AgentRegistrationInput,
    /** Decoded creation response, retained even if validation failed; not trust evidence. */
    readonly creation?: Record<string, unknown>,
    readonly httpStatus?: number,
    readonly code?: string,
    readonly registryUrl?: string,
    readonly registryApi?: RegistryApi,
  ) {
    super(`registry registration failed; creation may have succeeded; retain the original input and any idempotency key for recovery: ${cause instanceof Error ? cause.message : String(cause)}`, { cause });
    this.name = 'RegistrationError';
  }
}

export class RegistryRequestError extends Error {
  constructor(readonly httpStatus: number, readonly code: string | undefined, message: string) {
    super(`registry request failed: HTTP ${httpStatus} ${code ?? ''} ${message}`);
    this.name = 'RegistryRequestError';
  }
}

export interface LiveAgentRegistrationInput {
  publicKeyJwk: DnsIdJWK;
  environment?: 'production';
  name?: string;
  capabilitiesUrl?: string;
}

export interface LiveChallengeTranscript {
  protocol: 'dnsid-live-provisioning-pop/v1';
  orgId: string;
  agentId: string;
  fqdn: string;
  keyId: string;
  nonce: string;
  expiresAt: Date;
}

export interface LiveProvisioningResponse {
  requestId: string;
  agentId: string;
  status: string;
  challenge: string;
  challengeMessage: string;
  /** Assigned domain from the validated challenge, or the replay response's domain member. */
  domain?: string;
  challengeTranscript?: LiveChallengeTranscript;
  raw?: unknown;
}

/**
 * Default registry base URL: the local registry started by `dnsid local up`.
 * Hosted use requires an explicit `baseUrl` (see `createRegistryClientFromEnvironment()` in
 * `@dnsid-ai/sdk/node`, which reads `DNSID_REGISTRY_URL`).
 */
export const DEFAULT_REGISTRY_URL = 'http://127.0.0.1:7755';

export interface RegistryClientOptions {
  /** Base URL without management prefix: HTTPS, or HTTP on loopback. v1 defaults to {@link DEFAULT_REGISTRY_URL}; v2 requires it. */
  baseUrl?: string;
  /** Management contract only; defaults to v1. v2 requires an explicit baseUrl. */
  api?: RegistryApi;
  /** Owner API key or session token, sent as `Authorization: Bearer`. */
  token?: string;
  headers?: HeadersInit;
  credentials?: RequestCredentials;
  fetch?: typeof fetch;
}

/** Validates and normalizes a request in place; setup may supply its public key later. */
export function validateAgentRegistrationInput(input: AgentRegistrationInput, requirePublicKey = true): void {
  if (input.environment !== undefined && input.environment !== 'production' && input.environment !== 'sandbox') {
    throw new ArgumentError('registration environment must be "production" or "sandbox"');
  }
  if (input.domain !== undefined && input.rootDomain !== undefined) throw new ArgumentError('domain and rootDomain cannot both be supplied');
  if (input.domain !== undefined && input.zoneId !== undefined) throw new ArgumentError('domain and zoneId cannot both be supplied');
  for (const field of ['domain', 'governanceDomain', 'rootDomain'] as const) {
    if (input[field] !== undefined) input[field] = normalizeFQDN(input[field], field === 'domain');
  }
  if (requirePublicKey && !input.domain && !input.publicKeyJwk) throw new ArgumentError('assigned-name registration requires publicKeyJwk');
  if (input.publicKeyJwk) assertPublicJwk(input.publicKeyJwk);
  if (input.capabilitiesUrl !== undefined) validateRegistrationUrl(input.capabilitiesUrl);
  if (input.name !== undefined) {
    if (typeof input.name !== 'string' || [...input.name.trim()].length > 255) throw new ArgumentError('registration name must be at most 255 characters after trimming');
    input.name = input.name.trim();
  }
}

function validateRegistrationUrl(value: string): void {
  let url: URL;
  try { url = new URL(value); } catch { throw new ArgumentError('capabilitiesUrl must be an HTTPS URL'); }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password) throw new ArgumentError('capabilitiesUrl must be an HTTPS URL without userinfo');
}

export type IdentitySignatureAlgorithm = 'EdDSA' | 'ES256';

export interface CanonicalRecordContentResponse {
  canonical: string;
  signingKid: string;
}

export interface IdentityRecordToSign {
  domain: string;
  canonicalContent: string;
  signingKid: string;
  tags?: Record<string, string>;
  expiresAt?: Date;
  raw?: unknown;
}

export interface SubmitIdentityRecordSignatureInput {
  signature: Uint8Array | string;
}

export interface ChallengeSignatureInput {
  nonce: string;
  signature: Uint8Array | string;
}

export interface LiveProofInput {
  requestId: string;
  challenge: string;
  publicKeyJwk: DnsIdJWK;
  signature: Uint8Array | string;
}

export interface LiveProofResponse {
  requestId: string;
  agentId: string;
  status: string;
  raw?: unknown;
}

export interface LiveProofReissueResponse extends LiveProofResponse {
  challenge: string;
  challengeMessage: string;
  domain: string;
  challengeTranscript: LiveChallengeTranscript;
}

export interface LifecycleResult {
  id: string;
  registryStatus: string;
  statusNote?: string;
  raw?: unknown;
}

/** Authenticated organization onboarding; readiness is validated by managed setup. */
export interface OrganizationOnboardingResponse {
  organizationId: string;
  governanceId?: string;
  gi?: { domain?: string; state?: string; gateAuthorized?: boolean };
  entityKeyStatus?: string;
  /** Both proofs are verified and authorized; pending or absent proofs remain false. */
  ready: boolean;
}

export interface AgentRegistration {
  id: string;
  domain: string;
  publicationAuthority: PublicationAuthority;
  registryStatus: string;
  dnsPublished?: boolean;
  protocolStatus?: AgentStatus;
  registryUrl: string;
  registryApi: RegistryApi;
  /** Untrusted lookup hint; never acceptance evidence. */
  chainHead?: { type: string; index: number; logRef: string; eventId?: string };
  oidcIssuerUrl?: string;
  publicationConfig?: PublicationConfig;
  raw?: unknown;
}

/** Authoritative profile-known values used by the registry to prepare an identity record. */
export interface PublicationConfig {
  publishProfile: string;
  governanceId: string;
  kuUrl: string;
  ekUrl: string;
  logRef: string;
  statusUrl: string;
  capabilitiesUrl?: string;
  maxKeyAge?: IdentityConfig['maxKeyAge'];
}

export interface PublishedRecord {
  domain: string;
  ownerName: string;
  txtRecord: string;
  ttl: number;
  publicationStatus: string;
  protocolStatus?: AgentStatus;
  raw?: unknown;
}

/** Untrusted exact response bytes; the log binding must validate them before signing. */
export interface PreparedRegistryEvent {
  entryBytes: Uint8Array;
}

export interface KeyRotationPreparationRequest {
  previousKeyId: string;
  publicKey: DnsIdJWK;
}

/**
 * Owner-authorized reason codes accepted by the registry revoke API. The registry
 * publishes them as the protocol reasons cessationOfOperation, keyCompromise and
 * policyViolation. `policy_violation` permanently blocks re-registration of the
 * domain and needs an org admin.
 */
export type RegistryRevocationReason = 'owner_request' | 'key_compromise' | 'policy_violation';
const registryRevocationReasons: ReadonlySet<string> = new Set<RegistryRevocationReason>([
  'owner_request',
  'key_compromise',
  'policy_violation',
]);

export interface SubmissionResult {
  state: 'pending' | 'submitting' | 'accepted' | 'rejected';
  entryHash: string;
  index?: number;
  logRef?: string;
  errorCode?: string;
  keyId?: string;
  raw?: unknown;
}

export type PreparedEventSubmissionErrorState = 'pending' | 'rejected' | 'indeterminate';

/**
 * Structured registry error from exact-byte C2SP submission.
 *
 * `retryWithSameBytes` is deliberately true only when retrying the same
 * idempotency key and byte sequence is safe and required for reconciliation:
 * code `TLOG_SUBMISSION_BUSY` (state `pending`), code
 * `TLOG_SUBMISSION_INDETERMINATE`, or HTTP 408, 425, 429 or any 5xx whatever
 * the code (state `indeterminate`). Code matching ignores case. Every other
 * failure is `rejected`.
 */
export class PreparedEventSubmissionError extends Error {
  readonly code: string;
  readonly httpStatus: number;
  readonly state: PreparedEventSubmissionErrorState;
  readonly retryable: boolean;
  readonly retryWithSameBytes: boolean;

  constructor(options: {
    code: string;
    httpStatus: number;
    message: string;
    state: PreparedEventSubmissionErrorState;
    retryable: boolean;
    retryWithSameBytes: boolean;
  }) {
    super(options.message);
    this.name = 'PreparedEventSubmissionError';
    this.code = options.code;
    this.httpStatus = options.httpStatus;
    this.state = options.state;
    this.retryable = options.retryable;
    this.retryWithSameBytes = options.retryWithSameBytes;
  }
}

export interface PublishTxtRecordValidationOptions {
  expectedCanonicalContent: string;
  agentFQDN?: string;
  signingKid: string;
}

export class RegistryClient {
  readonly baseUrl: string;
  readonly api: RegistryApi;
  private readonly prefix: string;
  private readonly fetchImpl: typeof fetch;
  private readonly headers?: HeadersInit;
  private readonly token?: string;
  private readonly credentials?: RequestCredentials;

  constructor(options: RegistryClientOptions = {}) {
    this.api = options.api === undefined ? 'v1' : validateRegistryApi(options.api);
    if (this.api === 'v2' && !options.baseUrl) throw new ArgumentError('registry v2 requires an explicit baseUrl');
    this.baseUrl = validateRegistryBaseUrl(options.baseUrl ?? DEFAULT_REGISTRY_URL);
    this.prefix = this.api === 'v1' ? '/api/v1' : '/v2';
    this.fetchImpl = options.fetch ?? fetch;
    this.headers = options.headers;
    this.token = options.token;
    this.credentials = options.credentials;
    if (this.api === 'v2' && !isLoopbackUrl(new URL(this.baseUrl))
      && !this.token && !new Headers(this.headers).get('Authorization') && this.credentials !== 'include') {
      throw new ArgumentError('registry v2 requires credentials outside loopback');
    }
  }

  /**
   * Unified creation. Persist input and an optional replay key before calling; no automatic retries.
   * Automatic managed recovery requires the server to permanently and atomically bind each
   * organization-scoped key to the complete request and immutable registration. Named setup
   * derives keys from organization/name/key thumbprint; the server must validate that binding
   * before allocation. Retirement and deletion must not release claims.
   */
  async registerAgent(input: AgentRegistrationInput, idempotencyKey = input.idempotencyKey): Promise<AgentRegistration> {
    if (this.api === 'v2') {
      if (idempotencyKey !== undefined) throw new UnsupportedRegistry(this.api, 'keyed creation');
      for (const field of ['governanceDomain', 'rootDomain', 'zoneId', 'tier', 'environment'] as const) {
        if (input[field as keyof AgentRegistrationInput] !== undefined) throw new UnsupportedRegistry(this.api, `registration ${field}`);
      }
      if (input.metadata && Object.keys(input.metadata).length) throw new UnsupportedRegistry(this.api, 'registration metadata');
      if (input.managed === false) throw new UnsupportedRegistry(this.api, 'client publication');
      if (!input.publicKeyJwk) throw new ArgumentError('registry v2 registration requires publicKeyJwk');
    }
    if ('tier' in input) throw new ArgumentError('use registerLiveAgent for Live registration');
    if (input.idempotencyKey !== undefined && input.idempotencyKey !== idempotencyKey) throw new ArgumentError('conflicting idempotencyKey values');
    const originalInput = structuredClone(input);
    input = { ...originalInput };
    validateAgentRegistrationInput(input);
    if (idempotencyKey !== undefined) validateIdempotencyKey(idempotencyKey);
    let domain: string | undefined;
    let creation: Record<string, unknown> | undefined;
    let httpStatus: number | undefined;
    let code: string | undefined;
    try {
      const resp = await this.postRawResponse(`${this.prefix}/agent`, JSON.stringify({
        domain: input.domain,
        governance_domain: input.governanceDomain,
        root_domain: input.rootDomain,
        name: input.name,
        public_key: input.publicKeyJwk,
        environment: input.environment,
        managed: input.zoneId ? true : input.managed,
        zone_id: input.zoneId,
        capabilities_url: input.capabilitiesUrl,
      }), idempotencyKey);
      httpStatus = resp.status;
      if (!resp.ok) {
        const error = await readErrorResponse(resp);
        code = error.code;
        throw new Error(`registry registration failed: HTTP ${resp.status} ${code ?? ''} ${error.message ?? ''}`);
      }
      creation = await readJsonObject(resp, 'registry register response');
      domain = optionalString(creation, 'domain');
      if (resp.status !== 201) throw new Error(`invalid registry registration response: expected HTTP 201, received ${resp.status}`);
      domain = requiredString(creation, 'domain', 'registry register response');
      const id = requiredString(creation, 'id', 'registry register response');
      const normalizedDomain = normalizeFQDN(domain, true);
      if (domain !== normalizedDomain || (input.domain && domain !== input.domain) || (input.rootDomain && !domain.endsWith(`.${input.rootDomain}`))) {
        throw new Error('registry returned a domain that does not match the requested domain/rootDomain');
      }
      const publicationConfig = publicationConfigFromResponse(creation['publication_config']);
      if (!publicationConfig) throw new Error('registry register response requires publication_config');
      validatePublicationConfig(publicationConfig, domain);
      if (input.governanceDomain && publicationConfig.governanceId !== input.governanceDomain) throw new Error('registry returned a different governanceDomain');
      const registration = await this.getRegistration(domain);
      if (!registration) throw new Error(`registry did not return the newly registered agent ${domain}`);
      if (registration.id !== id || registration.domain !== domain || this.api === 'v2' && registration.publicationConfig?.logRef !== publicationConfig.logRef) throw new Error('registry detail does not match the created identity');
      return { ...registration, id, domain, publicationConfig, oidcIssuerUrl: optionalString(creation, 'oidc_issuer_url') };
    } catch (cause) {
      throw new RegistrationError(idempotencyKey, domain, cause, originalInput, creation,
        cause instanceof RegistryRequestError ? cause.httpStatus : httpStatus,
        cause instanceof RegistryRequestError ? cause.code : code, this.baseUrl, this.api);
    }
  }

  async registerLiveAgent(input: LiveAgentRegistrationInput, idempotencyKey: string, options: { signal?: AbortSignal } = {}): Promise<LiveProvisioningResponse> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'registerLiveAgent');
    for (const field of ['domain', 'zoneId', 'governanceDomain', 'rootDomain', 'tier', 'managed']) {
      if (field in input) throw new ArgumentError(`Live registration forbids ${field}`);
    }
    if (input.capabilitiesUrl !== undefined) validateRegistrationUrl(input.capabilitiesUrl);
    if (!input.publicKeyJwk) throw new ArgumentError('live registration requires publicKeyJwk');
    if (input.environment !== undefined && input.environment !== 'production') throw new ArgumentError('live registration environment must be "production" or omitted');
    validateIdempotencyKey(idempotencyKey);
    assertManagedLivePublicJwk(input.publicKeyJwk);
    const publicKeyJwk = { ...input.publicKeyJwk };
    const expectedKeyId = await jwkThumbprint(publicKeyJwk);
    const resp = await this.post(`${this.prefix}/agent`, {
      name: input.name,
      public_key: publicKeyJwk,
      tier: 'live',
      environment: input.environment ?? 'production',
      managed: true,
      capabilities_url: input.capabilitiesUrl,
    }, idempotencyKey, options);
    if (resp.status !== 202) throw new Error(`invalid registry live registration response: expected HTTP 202, received ${resp.status}`);
    const raw = await readJsonObject(resp, 'registry live registration response');
    const requestId = requiredString(raw, 'request_id', 'registry live registration response');
    if (requestId !== idempotencyKey) throw new Error('invalid registry live registration response: request_id does not match Idempotency-Key');
    const agentId = requiredString(raw, 'agent_id', 'registry live registration response');
    const status = requiredString(raw, 'status', 'registry live registration response');
    const challenge = wireString(raw, 'challenge', 'registry live registration response');
    const challengeMessage = wireString(raw, 'challenge_message', 'registry live registration response');
    if (raw.domain !== undefined && raw.domain !== null && typeof raw.domain !== 'string') throw new Error('invalid registry live registration response: domain must be a string');
    const wireDomain = optionalString(raw, 'domain');
    const domain = wireDomain === undefined ? undefined : normalizeFQDN(wireDomain, true);
    const response: LiveProvisioningResponse = { requestId, agentId, status, challenge, challengeMessage, ...(domain === undefined ? {} : { domain }), raw };
    if (normalizeRegistryStatus(status) !== 'CHALLENGE_PENDING') return response;
    const parsed = parseLiveChallenge(challenge, challengeMessage, agentId, expectedKeyId);
    if (domain !== undefined && domain !== parsed.domain) throw new Error('invalid registry live registration response: domain does not match challenge');
    return { ...response, ...parsed };
  }

  async registerSelfManagedAgent(input: Omit<AgentRegistrationInput, 'managed' | 'zoneId'> & { domain: string }): Promise<AgentRegistration> {
    return this.registerAgent({ ...input, environment: input.environment ?? 'production', managed: false });
  }

  async registerInZone(input: Omit<AgentRegistrationInput, 'domain' | 'managed'> & { zoneId: string }): Promise<AgentRegistration> {
    return this.registerAgent({ ...input, environment: input.environment ?? 'production', managed: true });
  }

  async verifyAgent(domain: string): Promise<AgentRegistration> {
    return this.triggerVerification(domain);
  }

  async triggerVerification(domain: string): Promise<AgentRegistration> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'triggerVerification');
    await this.post(`${this.prefix}/agent/${encodeURIComponent(domain)}/verify`);
    const registration = await this.getRegistration(domain);
    if (!registration) throw new Error(`registry did not return the verified agent ${domain}`);
    return registration;
  }

  async submitChallengeSignature(domain: string, input: ChallengeSignatureInput): Promise<LifecycleResult> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'submitChallengeSignature');
    const resp = await this.post(`${this.prefix}/agent/${encodeURIComponent(domain)}/challenge`, {
      nonce: input.nonce,
      signature: signatureText(input.signature),
    });
    return lifecycleResultFromResponse(await readJsonObject(resp, 'registry challenge response'));
  }

  async submitLiveProof(domain: string, input: LiveProofInput, options: { signal?: AbortSignal } = {}): Promise<LiveProofResponse> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'submitLiveProof');
    validateIdempotencyKey(input.requestId);
    assertManagedLivePublicJwk(input.publicKeyJwk);
    const resp = await this.post(`${this.prefix}/agent/${encodeURIComponent(domain)}/proof`, {
      request_id: input.requestId,
      challenge: input.challenge,
      public_key: input.publicKeyJwk,
      signature: signatureText(input.signature),
    }, input.requestId, options);
    if (resp.status !== 202) throw new Error(`invalid registry live proof response: expected HTTP 202, received ${resp.status}`);
    const raw = await readJsonObject(resp, 'registry live proof response');
    const requestId = requiredString(raw, 'request_id', 'registry live proof response');
    if (requestId !== input.requestId) throw new Error('invalid registry live proof response: request_id does not match Idempotency-Key');
    return {
      requestId,
      agentId: requiredString(raw, 'agent_id', 'registry live proof response'),
      status: requiredString(raw, 'status', 'registry live proof response'),
      raw,
    };
  }

  async reissueLiveProof(domain: string, requestId: string, publicKeyJwk: DnsIdJWK, options: { signal?: AbortSignal } = {}): Promise<LiveProofReissueResponse> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'reissueLiveProof');
    validateIdempotencyKey(requestId);
    assertManagedLivePublicJwk(publicKeyJwk);
    const expectedKeyId = await jwkThumbprint({ ...publicKeyJwk });
    const resp = await this.post(`${this.prefix}/agent/${encodeURIComponent(domain)}/proof/reissue`, {
      request_id: requestId,
    }, requestId, options);
    if (resp.status !== 202) throw new Error(`invalid registry live proof reissue response: expected HTTP 202, received ${resp.status}`);
    const raw = await readJsonObject(resp, 'registry live proof reissue response');
    const responseRequestId = requiredString(raw, 'request_id', 'registry live proof reissue response');
    if (responseRequestId !== requestId) throw new Error('invalid registry live proof reissue response: request_id does not match Idempotency-Key');
    const agentId = requiredString(raw, 'agent_id', 'registry live proof reissue response');
    const challenge = requiredString(raw, 'challenge', 'registry live proof reissue response');
    const challengeMessage = requiredString(raw, 'challenge_message', 'registry live proof reissue response');
    return {
      requestId: responseRequestId,
      agentId,
      status: requiredString(raw, 'status', 'registry live proof reissue response'),
      challenge,
      challengeMessage,
      ...parseLiveChallenge(challenge, challengeMessage, agentId, expectedKeyId, domain),
      raw,
    };
  }

  async getAgent(domain: string): Promise<AgentRegistration | undefined> {
    return this.getRegistration(domain);
  }

  async waitForStatus(
    domain: string,
    predicate: (status: AgentRegistration) => boolean,
    options: { intervalMs?: number; timeoutMs?: number } = {},
  ): Promise<AgentRegistration> {
    const intervalMs = options.intervalMs ?? 1000;
    const deadline = Date.now() + (options.timeoutMs ?? 60_000);
    while (Date.now() <= deadline) {
      const status = await this.getRegistration(domain);
      if (status && isFailedRegistryStatus(status.registryStatus)) {
        throw new RegistryWorkflowError(`registry reached terminal status ${status.registryStatus} for ${domain}`, status);
      }
      if (status && predicate(status)) return status;
      await delay(intervalMs);
    }
    throw new Error(`timed out waiting for registry status for ${domain}`);
  }

  async publishTxtRecordWithSigner(
    domain: string,
    sign: (canonical: Uint8Array) => Promise<Uint8Array | string>,
    validation: PublishTxtRecordValidationOptions,
  ): Promise<PublishedRecord> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'publishTxtRecordWithSigner');
    const record = await this.getIdentityRecordToSign(domain, validation.agentFQDN, validation.signingKid);
    if (record.signingKid !== validation.signingKid) {
      throw new Error('registry canonicalContent targets a different active signing kid');
    }
    assertKnownTagsCanonicalMatch(record.canonicalContent, validation.expectedCanonicalContent, validation.agentFQDN ?? domain);

    const signature = await sign(new TextEncoder().encode(record.canonicalContent));
    return this.submitIdentityRecordSignature(domain, { signature });
  }

  async getIdentityRecordToSign(domain: string, agentFQDN = domain, signingKid?: string): Promise<IdentityRecordToSign> {
    const recordResp = await this.post(
      `${this.prefix}/agent/${encodeURIComponent(domain)}/record`,
      signingKid === undefined ? (this.api === 'v2' ? {} : undefined) : { signingKid },
    );
    const recordRaw = await readJsonObject(recordResp, 'registry record response');
    const registryCanonical = requiredString(recordRaw, 'canonicalContent', 'registry record response');
    try {
      DnsIdTxtRecord.parseUnsignedCanonical(registryCanonical, agentFQDN);
    } catch (e) {
      if (e instanceof ParseError || e instanceof ValidationError) {
        throw new Error(`registry canonicalContent is invalid: ${e.message}`);
      }
      throw e;
    }
    const tags = recordRaw['tags'];
    const responseSigningKid = optionalString(recordRaw, 'signingKid') ?? optionalString(recordRaw, 'signing_kid');
    if (responseSigningKid === undefined) {
      throw new Error('invalid registry record response: signingKid must be a non-empty string');
    }
    return {
      domain: optionalString(recordRaw, 'fqdn') ?? domain,
      canonicalContent: registryCanonical,
      signingKid: responseSigningKid,
      tags: isStringRecord(tags) ? tags : undefined,
      expiresAt: optionalDate(recordRaw, 'expiresAt'),
      raw: recordRaw,
    };
  }

  async canonicalRecordContent(domain: string, signingKid: string): Promise<CanonicalRecordContentResponse> {
    const record = await this.getIdentityRecordToSign(domain, domain, signingKid);
    return { canonical: record.canonicalContent, signingKid: record.signingKid };
  }

  async submitIdentityRecordSignature(domain: string, input: SubmitIdentityRecordSignatureInput): Promise<PublishedRecord> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'submitIdentityRecordSignature');
    const sigResp = await this.post(`${this.prefix}/agent/${encodeURIComponent(domain)}/signature`, {
      signature: signatureText(input.signature),
    });
    const sigRaw = await readJsonObject(sigResp, 'registry signature response');
    return publishedRecordFromSignatureResponse(domain, sigRaw);
  }

  /** Reads existing authenticated onboarding without creating identities or retrying anonymously. */
  async getOrganizationOnboarding(options: { signal?: AbortSignal; organizationId?: string; governanceId?: string } = {}): Promise<OrganizationOnboardingResponse> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'getOrganizationOnboarding');
    const response = await this.request(`${this.prefix}/org/onboarding`, { method: 'GET', signal: options.signal });
    if (!response.ok) {
      const error = await readErrorResponse(response);
      throw new RegistryRequestError(response.status, error.code, error.message ?? response.statusText);
    }
    const raw = await readJsonObject(response, 'organization onboarding response');
    const gi = raw.gi;
    const ek = raw.ek;
    if (gi !== undefined && (!gi || typeof gi !== 'object' || Array.isArray(gi))
      || ek !== undefined && (!ek || typeof ek !== 'object' || Array.isArray(ek))) throw new ArgumentError('invalid organization onboarding proof');
    const proof = gi as Record<string, unknown> | undefined;
    const organizationId = requiredString(raw, 'org_id', 'organization onboarding response');
    if (!organizationId.trim() || organizationId.trim() !== organizationId || options.organizationId !== undefined && options.organizationId !== organizationId) {
      throw new ArgumentError('organization onboarding account binding mismatch');
    }
    const governance = optionalString(raw, 'governance_domain');
    const governanceId = governance === undefined ? undefined : normalizeFQDN(governance);
    const proofDomain = proof && optionalString(proof, 'domain');
    const domain = proofDomain === undefined ? undefined : normalizeFQDN(proofDomain);
    if (options.governanceId !== undefined && governanceId !== normalizeFQDN(options.governanceId)
      || domain !== undefined && governanceId !== undefined && domain !== governanceId) {
      throw new ArgumentError('organization onboarding governance binding mismatch');
    }
    const entityKeyStatus = ek && optionalString(ek as Record<string, unknown>, 'status');
    return {
      organizationId,
      governanceId,
      ready: governanceId !== undefined && domain === governanceId
        && proof?.state === 'verified' && proof.gate_authorized === true && entityKeyStatus === 'verified',
      gi: proof && {
        domain, state: optionalString(proof, 'state'),
        gateAuthorized: typeof proof.gate_authorized === 'boolean' ? proof.gate_authorized : undefined,
      },
      entityKeyStatus,
    };
  }

  /** Reads one page; the cursor is opaque and is never interpreted as ownership. */
  async listAgents(options: { limit?: number; cursor?: string; signal?: AbortSignal } = {}): Promise<{
    agents: Array<Pick<AgentRegistration, 'id' | 'domain' | 'registryStatus'> & { name?: string }>;
    nextCursor?: string;
  }> {
    if (options.limit !== undefined && (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 200)) {
      throw new ArgumentError('registry list limit must be an integer from 1 to 200');
    }
    const query = new URLSearchParams();
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.cursor !== undefined) query.set('cursor', options.cursor);
    const response = await this.request(`${this.prefix}/agent${query.size ? `?${query}` : ''}`, { method: 'GET', signal: options.signal });
    if (!response.ok) {
      const error = await readErrorResponse(response);
      throw new RegistryRequestError(response.status, error.code, error.message ?? response.statusText);
    }
    const raw = await readJsonObject(response, 'registry list response');
    if (!Array.isArray(raw.agents)) throw new Error('invalid registry list response: agents must be an array');
    const agents = raw.agents.map((agent: unknown) => {
      if (!agent || typeof agent !== 'object' || Array.isArray(agent)) throw new Error('invalid registry list agent');
      const item = agent as Record<string, unknown>;
      return { id: requiredString(item, 'id', 'registry list agent'), domain: requiredString(item, 'domain', 'registry list agent'),
        registryStatus: requiredString(item, 'status', 'registry list agent'), name: optionalString(item, 'name') };
    });
    return { agents, nextCursor: optionalString(raw, 'next_cursor') };
  }

  async getRegistration(domain: string, options: { signal?: AbortSignal } = {}): Promise<AgentRegistration | undefined> {
    const resp = await this.request(`${this.prefix}/agent/${encodeURIComponent(domain)}/status`, { method: 'GET', signal: options.signal });
    if (resp.status === 404) return undefined;
    if (!resp.ok) {
      const error = await readErrorResponse(resp);
      throw new RegistryRequestError(resp.status, error.code, error.message ?? resp.statusText);
    }
    const raw = await readJsonObject(resp, 'registry status response');
    const managed = requiredString(raw, 'managed', 'registry status response');
    const publicationAuthority = managed === 'dnsid' ? 'registry' : managed === 'self' ? 'client' : undefined;
    if (!publicationAuthority) throw new Error(`unsupported registry managed mode: ${managed}`);
    const protocolStatusRaw = raw['protocolStatus'];
    return {
      id: requiredString(raw, 'id', 'registry status response'),
      domain: optionalString(raw, 'domain') ?? domain,
      publicationAuthority,
      registryStatus: requiredString(raw, 'status', 'registry status response'),
      dnsPublished: typeof raw.dns_published === 'boolean' ? raw.dns_published : undefined,
      protocolStatus: protocolStatusRaw === undefined ? undefined : validateAgentStatus(protocolStatusRaw),
      registryUrl: this.baseUrl,
      registryApi: this.api,
      chainHead: parseChainHead(raw.chain_head),
      publicationConfig: publicationConfigFromResponse(raw['publication_config']),
      oidcIssuerUrl: optionalString(raw, 'oidc_issuer_url'),
      raw,
    };
  }

  /** @deprecated Use getRegistration(). */
  async getAgentStatus(domain: string): Promise<AgentRegistration | undefined> {
    return this.getRegistration(domain);
  }

  async prepareIssuance(domain: string, idempotencyKey: string, options: { signal?: AbortSignal } = {}): Promise<PreparedRegistryEvent> {
    if (!domain || domain.trim() !== domain) throw new Error('domain is required');
    validateIdempotencyKey(idempotencyKey);
    const resp = await this.request(
      `${this.prefix}/agent/${encodeURIComponent(domain)}/tlog/issuance/prepare`,
      { method: 'GET', headers: { 'Idempotency-Key': idempotencyKey }, signal: options.signal },
    );
    if (!resp.ok) {
      const error = await readErrorResponse(resp);
      throw new RegistryRequestError(resp.status, error.code, error.message ?? resp.statusText);
    }
    return { entryBytes: new Uint8Array(await resp.arrayBuffer()) };
  }

  /** Requires owner credentials (session or API key); an agent bearer token is not accepted. */
  async prepareKeyRotation(
    domain: string,
    request: KeyRotationPreparationRequest,
    idempotencyKey: string,
  ): Promise<PreparedRegistryEvent> {
    if (!request.previousKeyId) throw new Error('previousKeyId is required');
    validateIdempotencyKey(idempotencyKey);
    assertPublicJwk(request.publicKey);
    const resp = await this.postRaw(`${this.prefix}/agent/${encodeURIComponent(domain)}/tlog/key-rotation/prepare`, JSON.stringify({
      previous_key_id: request.previousKeyId,
      public_key: request.publicKey,
    }), idempotencyKey);
    return { entryBytes: new Uint8Array(await resp.arrayBuffer()) };
  }

  async submitPreparedEvent(domain: string, entryBytes: Uint8Array, idempotencyKey: string, options: { signal?: AbortSignal } = {}): Promise<SubmissionResult> {
    if (entryBytes.length === 0) throw new Error('entryBytes must not be empty');
    validateIdempotencyKey(idempotencyKey);
    // Snapshot once so the bytes hashed below are exactly the bytes passed to
    // fetch even if the caller mutates its Uint8Array while the request runs.
    const submittedEntry = entryBytes.slice();
    const resp = await this.postRawResponse(
      `${this.prefix}/agent/${encodeURIComponent(domain)}/tlog/events`,
      submittedEntry.buffer.slice(submittedEntry.byteOffset, submittedEntry.byteOffset + submittedEntry.byteLength) as ArrayBuffer,
      idempotencyKey,
      options,
    );
    if (!resp.ok) throw await preparedEventSubmissionError(resp);
    try {
      const raw = await readJsonObject(resp, 'registry tlog submission response');
      const state = requiredString(raw, 'state', 'registry tlog submission response');
      if (state !== 'pending' && state !== 'submitting' && state !== 'accepted' && state !== 'rejected') {
        throw new Error(`invalid registry tlog submission response: unsupported state ${state}`);
      }
      if (this.api === 'v2' && !(resp.status === 202 && state === 'submitting' || resp.status === 200 && state === 'accepted')) {
        throw new Error('invalid registry v2 journal response');
      }
      const index = typeof raw['index'] === 'number' ? raw['index'] : undefined;
      if (index !== undefined && (!Number.isSafeInteger(index) || index < 0)) {
        throw new Error('invalid registry tlog submission response: index must be a non-negative safe integer');
      }
      const entryHash = requiredString(raw, 'entry_hash', 'registry tlog submission response');
      if (state === 'accepted' || this.api === 'v2') {
        if (!/^[0-9a-f]{64}$/.test(entryHash)) {
          throw new Error('invalid registry tlog submission response: entry_hash must be lowercase SHA-256 hex');
        }
        const expectedEntryHash = await sha256Hex(submittedEntry);
        if (entryHash !== expectedEntryHash) {
          throw new Error('registry returned a different prepared-event entry_hash than the exact submitted bytes');
        }
      }
      return {
        state,
        entryHash,
        index,
        logRef: optionalString(raw, 'lr'),
        errorCode: optionalString(raw, 'error_code'),
        keyId: optionalString(raw, 'key_id'),
        raw,
      };
    } catch (cause) {
      throw new PreparedEventSubmissionError({
        code: 'TLOG_INVALID_RESPONSE', httpStatus: resp.status,
        message: cause instanceof Error ? cause.message : 'invalid registry submission response',
        state: 'indeterminate', retryable: false, retryWithSameBytes: false,
      });
    }
  }

  async revokeAgent(
    domain: string,
    agentId: string,
    reason: RegistryRevocationReason,
  ): Promise<LifecycleResult> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'revokeAgent');
    if (!agentId || agentId.trim() !== agentId) throw new Error('agentId must be a non-empty string without surrounding whitespace');
    if (!registryRevocationReasons.has(reason)) throw new Error('revocation reason is invalid');
    const resp = await this.post(`${this.prefix}/agent/${encodeURIComponent(domain)}/revoke`, {
      agent_id: agentId,
      reason,
    });
    return lifecycleResultFromResponse(await readJsonObject(resp, 'registry revoke response'));
  }

  async retireAgent(domain: string, agentId: string): Promise<LifecycleResult> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'retireAgent');
    if (!agentId || agentId.trim() !== agentId) throw new Error('agentId must be a non-empty string without surrounding whitespace');
    const resp = await this.post(`${this.prefix}/agent/${encodeURIComponent(domain)}/retire`, { agent_id: agentId });
    return lifecycleResultFromResponse(await readJsonObject(resp, 'registry retire response'));
  }

  async cancelAgent(domain: string): Promise<LifecycleResult> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'cancelAgent');
    const resp = await this.post(`${this.prefix}/agent/${encodeURIComponent(domain)}/cancel`);
    return lifecycleResultFromResponse(await readJsonObject(resp, 'registry cancel response'));
  }

  /** Best-effort unregister; unsupported and already-absent agents are successful no-ops. */
  async unregisterAgent(domain: string): Promise<void> {
    if (this.api === 'v2') throw new UnsupportedRegistry(this.api, 'unregisterAgent');
    const resp = await this.request(`${this.prefix}/agent/${encodeURIComponent(domain)}`, { method: 'DELETE' });
    if (!resp.ok && resp.status !== 404 && resp.status !== 405) {
      throw new Error(`registry unregister failed: HTTP ${await responseDetail(resp)}`);
    }
  }

  private async post(path: string, body?: unknown, idempotencyKey?: string, options: { signal?: AbortSignal } = {}): Promise<Response> {
    return this.postRaw(path, body === undefined ? undefined : JSON.stringify(body), idempotencyKey, options);
  }

  private async postRaw(path: string, body?: BodyInit, idempotencyKey?: string, options: { signal?: AbortSignal } = {}): Promise<Response> {
    const resp = await this.postRawResponse(path, body, idempotencyKey, options);
    if (!resp.ok) {
      const error = await readErrorResponse(resp);
      throw new RegistryRequestError(resp.status, error.code, error.message ?? resp.statusText);
    }
    return resp;
  }

  private async postRawResponse(path: string, body?: BodyInit, idempotencyKey?: string, options: { signal?: AbortSignal } = {}): Promise<Response> {
    const headers = new Headers(this.headers);
    headers.set('Content-Type', 'application/json');
    if (idempotencyKey) headers.set('Idempotency-Key', idempotencyKey);
    return this.request(path, { method: 'POST', headers, body, signal: options.signal });
  }

  private async request(path: string, init: RequestInit): Promise<Response> {
    const headers = new Headers(this.headers);
    new Headers(init.headers).forEach((value, key) => headers.set(key, value));
    if (this.token) headers.set('Authorization', `Bearer ${this.token}`);
    try {
      const response = await this.fetchImpl(`${this.baseUrl}${path}`, { ...init, headers, redirect: 'manual', credentials: init.credentials ?? this.credentials });
      if (response.redirected || response.status >= 300 && response.status < 400) {
        await response.body?.cancel();
        throw new RegistryRequestError(response.status, 'REDIRECT_REJECTED', 'registry redirects are not allowed');
      }
      return response;
    } catch (cause) {
      const url = new URL(this.baseUrl);
      if (isLoopbackUrl(url) && isConnectionRefused(cause)) {
        throw new Error(`no registry at ${url.host}; run \`dnsid local up\` or set DNSID_REGISTRY_URL`, { cause });
      }
      throw cause;
    }
  }
}

function parseChainHead(value: unknown): AgentRegistration['chainHead'] {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid registry chain_head');
  const raw = value as Record<string, unknown>;
  if (!Number.isSafeInteger(raw.index) || (raw.index as number) < 0) throw new Error('invalid registry chain_head index');
  return { type: requiredString(raw, 'type', 'chain_head'), index: raw.index as number,
    logRef: requiredString(raw, 'lr', 'chain_head'), eventId: optionalString(raw, 'event_id') };
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

function isLoopbackUrl(url: URL): boolean {
  return LOOPBACK_HOSTS.has(url.hostname);
}

function validateRegistryBaseUrl(raw: string): string {
  const message = 'registry baseUrl must be an HTTPS URL, or HTTP on loopback';
  let url: URL;
  try { url = new URL(raw); } catch { throw new ArgumentError(message); }
  if (!url.hostname || !(url.protocol === 'https:' || (url.protocol === 'http:' && isLoopbackUrl(url)))) {
    throw new ArgumentError(message);
  }
  if (url.username || url.password) throw new ArgumentError('registry baseUrl must not include userinfo');
  if (url.search || url.hash) throw new ArgumentError('registry baseUrl must not include query or fragment');
  return url.toString().replace(/\/$/, '');
}

function isConnectionRefused(error: unknown): boolean {
  for (let e: unknown = error; e instanceof Error; e = e.cause) {
    if ((e as { code?: unknown }).code === 'ECONNREFUSED') return true;
  }
  return false;
}

function validateIdempotencyKey(value: string): void {
  if (typeof value !== 'string' || !value) throw new Error('idempotencyKey is required');
  if (value.trim() !== value) throw new Error('idempotencyKey must not contain surrounding whitespace');
  if (/[\u0000-\u001f\u007f]/.test(value)) throw new Error('idempotencyKey must not contain control characters');
  if (new TextEncoder().encode(value).byteLength > 200) {
    throw new Error('idempotencyKey must not exceed 200 UTF-8 bytes');
  }
}

export interface PublishClientControlledRecordOptions {
  config: IdentityConfig;
  entityKeyProvider: KeyProvider;
  registryClient: RegistryClient;
  /** Explicit legacy `ka` override. No value is inferred when the authoritative config omits `maxKeyAge`. */
  effectiveMaxKeyAge?: IdentityConfig['maxKeyAge'] | null;
}

/** @deprecated Use PublishClientControlledRecordOptions. */
export type PublishToRegistryOptions = PublishClientControlledRecordOptions;

/**
 * Non-exported view of `IdentityManager.verifyPublicationEvidence`, which is stripped from the
 * published typings (`@internal`): it runs every protocol check but not counterparty acceptance,
 * and only for the manager's own `config.identity.domain`. Confirming our own publication is a
 * control-plane operation, not an acceptance decision, and never a public API.
 */
interface RegistryPublicationVerifier {
  verifyPublicationEvidence(domain: string, options?: { signal?: AbortSignal; timeoutMs?: number }): Promise<{
    record: { v: string; lr?: string; serialize(): string };
    dnsTTL: number;
    registryStatus: AgentStatus;
  }>;
}

export interface AwaitRegistryManagedPublicationOptions {
  domain: string;
  registryClient: RegistryClient;
  /** The local identity's manager; its protocol evidence (not acceptance) confirms publication. */
  identityManager: IdentityManager;
  publishProfile?: string;
  intervalMs?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  /** Immutable creation facts to check on every authenticated observation. */
  expectedRegistration?: AgentRegistration;
  /** Progress observer shares the deadline. Callers must settle outstanding writes before releasing storage locks. */
  onObservation?: (registration: AgentRegistration, signal: AbortSignal) => Promise<void>;
}

export class RegistryWorkflowError extends Error {
  readonly registration: AgentRegistration;

  constructor(message: string, registration: AgentRegistration) {
    super(message);
    this.name = 'RegistryWorkflowError';
    this.registration = registration;
  }
}

export async function publishClientControlledRecord(
  opts: PublishClientControlledRecordOptions,
): Promise<PublishedRecord> {
  if (opts.registryClient.api === 'v2') throw new UnsupportedRegistry('v2', 'client signature publication');
  const profile = opts.config.publishProfile ?? DEFAULT_PUBLISH_PROFILE;
  if (!SUPPORTED_PUBLISH_PROFILES.includes(profile as typeof SUPPORTED_PUBLISH_PROFILES[number])) {
    throw new Error(`unsupported DNSid publish profile: ${profile}`);
  }
  const registration = await opts.registryClient.getRegistration(opts.config.domain);
  if (!registration) throw new Error(`registry has no registration for ${opts.config.domain}`);
  if (registration.publicationAuthority !== 'client') {
    throw new Error('registry controls accountable-entity publication');
  }
  const signingKey = await opts.entityKeyProvider.signingKey();
  new JWKS([signingKey]).validateRecordSigning();
  const effectiveMaxKeyAge = opts.config.maxKeyAge
    ?? (opts.effectiveMaxKeyAge === null ? undefined : opts.effectiveMaxKeyAge);
  const effectiveConfig = {
    ...opts.config,
    maxKeyAge: effectiveMaxKeyAge,
  };
  const expected = buildUnsignedDnsIdTxtRecord(effectiveConfig);
  return opts.registryClient.publishTxtRecordWithSigner(opts.config.domain, async canonical => {
    const sigBytes = await opts.entityKeyProvider.sign(canonical);
    return toBase64Url(sigBytes);
  }, {
    expectedCanonicalContent: expected.canonical(),
    agentFQDN: opts.config.domain,
    signingKid: signingKey.kid,
  });
}

/** @deprecated Use publishClientControlledRecord(). */
export function publishToRegistry(opts: PublishToRegistryOptions): Promise<PublishedRecord> {
  return publishClientControlledRecord(opts);
}

export async function awaitRegistryManagedPublication(
  options: AwaitRegistryManagedPublicationOptions,
): Promise<PublishedRecord> {
  if (options.registryClient.api === 'v2' && (!options.expectedRegistration?.publicationConfig?.logRef
    || options.expectedRegistration.registryUrl !== options.registryClient.baseUrl || options.expectedRegistration.registryApi !== 'v2')) {
    throw new ArgumentError('v2 publication requires the original registration target and stream');
  }
  const expectedProfile = options.publishProfile ?? DEFAULT_PUBLISH_PROFILE;
  if (!SUPPORTED_PUBLISH_PROFILES.includes(expectedProfile as typeof SUPPORTED_PUBLISH_PROFILES[number])) {
    throw new Error(`unsupported DNSid publish profile: ${expectedProfile}`);
  }
  const intervalMs = options.intervalMs ?? 1000;
  const timeoutMs = options.timeoutMs ?? 60_000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || !Number.isFinite(intervalMs) || intervalMs < 0) throw new ArgumentError('publication timeout must be positive and interval non-negative');
  const signal = AbortSignal.any([AbortSignal.timeout(Math.ceil(timeoutMs)), ...(options.signal ? [options.signal] : [])]);
  const deadline = Date.now() + timeoutMs;
  signal.throwIfAborted();
  let registration = await options.registryClient.getRegistration(options.domain, { signal });
  if (!registration) throw new Error(`registry has no registration for ${options.domain}`);
  if (registration.publicationAuthority !== 'registry') {
    throw new Error('client controls accountable-entity publication');
  }

  const expected = options.expectedRegistration ?? registration;
  const checkSnapshot = (value: AgentRegistration) => {
    if (value.registryUrl !== expected.registryUrl || value.registryApi !== expected.registryApi || value.id !== expected.id || value.domain !== expected.domain || value.publicationAuthority !== expected.publicationAuthority
      || value.oidcIssuerUrl !== expected.oidcIssuerUrl
      || Object.keys(expected.publicationConfig ?? {}).some(key => value.publicationConfig?.[key as keyof PublicationConfig] !== expected.publicationConfig?.[key as keyof PublicationConfig])) {
      throw new RegistryWorkflowError('registry publication binding changed', value);
    }
  };
  checkSnapshot(registration);
  if (options.onObservation) await waitForVerification(() => options.onObservation!(registration!, signal), signal);
  while (normalizeRegistryStatus(registration.registryStatus) !== 'READY' || registration.dnsPublished !== true) {
    if (isFailedRegistryStatus(registration.registryStatus)) {
      throw new RegistryWorkflowError(`registry publication failed with status ${registration.registryStatus}`, registration);
    }
    if (Date.now() >= deadline) throw new RegistryWorkflowError(`timed out waiting for registry publication for ${options.domain}`, registration);
    await delay(intervalMs, signal);
    signal.throwIfAborted();
    const next = await options.registryClient.getRegistration(options.domain, { signal });
    if (!next) throw new RegistryWorkflowError(`registry registration disappeared for ${options.domain}`, registration);
    checkSnapshot(next);
    registration = next;
    if (options.onObservation) await waitForVerification(() => options.onObservation!(registration!, signal), signal);
  }

  signal.throwIfAborted();
  const verified = await (options.identityManager as unknown as RegistryPublicationVerifier).verifyPublicationEvidence(options.domain, { signal, timeoutMs: Math.max(1, deadline - Date.now()) });
  if (options.registryClient.api === 'v2' && verified.record.lr !== expected.publicationConfig?.logRef) throw new Error('published record belongs to another registration stream');
  if (verified.record.v !== expectedProfile) {
    throw new Error(`published DNSid record uses unexpected profile ${verified.record.v}; expected ${expectedProfile}`);
  }
  return {
    domain: options.domain,
    ownerName: `_dnsid.${options.domain}`,
    txtRecord: verified.record.serialize(),
    ttl: verified.dnsTTL,
    publicationStatus: registration.registryStatus,
    protocolStatus: verified.registryStatus,
    raw: registration.raw,
  };
}

function buildUnsignedDnsIdTxtRecord(config: IdentityConfig): DnsIdTxtRecord {
  const record = new DnsIdTxtRecord();
  record.v = config.publishProfile ?? DEFAULT_PUBLISH_PROFILE;
  record.gi = config.governanceId;
  record.ek = config.ekUrl ?? '';
  record.ku = config.kuUrl ?? '';
  record.lr = config.logRef;
  record.su = config.statusUrl;
  record.agentFQDN = config.domain;
  if (config.policyFlags)     record.fl = config.policyFlags;
  if (config.maxKeyAge)       record.ka = config.maxKeyAge;
  if (config.capabilitiesUrl) record.cu = config.capabilitiesUrl;
  try {
    record.validate();
  } catch (e) {
    throw new Error(`invalid local TXT record configuration: ${(e as Error).message}`);
  }
  return record;
}

function assertKnownTagsCanonicalMatch(registryCanonical: string, expectedCanonical: string, agentFQDN: string): void {
  let registryRecord: DnsIdTxtRecord;
  let expectedRecord: DnsIdTxtRecord;
  try {
    registryRecord = DnsIdTxtRecord.parseUnsignedCanonical(registryCanonical, agentFQDN);
    expectedRecord = DnsIdTxtRecord.parseUnsignedCanonical(expectedCanonical, agentFQDN);
  } catch (e) {
    if (e instanceof ParseError || e instanceof ValidationError) {
      throw new Error(`canonicalContent comparison failed: ${e.message}`);
    }
    throw e;
  }
  if (!SUPPORTED_PUBLISH_PROFILES.includes(expectedRecord.v as typeof SUPPORTED_PUBLISH_PROFILES[number])) {
    throw new Error(`unsupported DNSid publish profile: ${expectedRecord.v}`);
  }
  if (knownTagsCanonicalForRegistryCompare(registryRecord) !== knownTagsCanonicalForRegistryCompare(expectedRecord)) {
    const differingTags = differingKnownTags(registryRecord, expectedRecord);
    throw new Error(`registry canonicalContent does not match effective publication config; differing known tags: ${differingTags.join(', ')}`);
  }
}

function knownTagsCanonicalForRegistryCompare(record: DnsIdTxtRecord): string {
  return record.knownTagsCanonical();
}

function differingKnownTags(registry: DnsIdTxtRecord, expected: DnsIdTxtRecord): string[] {
  const tags = ['v', 'gi', 'ek', 'ku', 'lr', 'su', 'fl', 'ka', 'cu'] as const;
  return tags.filter(tag => registry[tag] !== expected[tag]);
}

async function preparedEventSubmissionError(resp: Response): Promise<PreparedEventSubmissionError> {
  const raw = await readErrorResponse(resp);
  const code = raw.code ?? `HTTP_${resp.status}`;
  const normalizedCode = code.toUpperCase();
  const busy = normalizedCode === 'TLOG_SUBMISSION_BUSY' || normalizedCode === 'SUBMISSION_BUSY';
  // The entry may already be in the log when the registry, or a proxy in
  // front of it, fails the request, so a 5xx or transient status is retried
  // with the same bytes whatever the code.
  const indeterminate = !busy && (
    normalizedCode === 'TLOG_SUBMISSION_INDETERMINATE' || isIndeterminateSubmissionStatus(resp.status)
  );
  return new PreparedEventSubmissionError({
    code,
    httpStatus: resp.status,
    message: raw.message ?? `prepared-event submission failed: HTTP ${resp.status} ${resp.statusText}`,
    state: indeterminate ? 'indeterminate' : busy ? 'pending' : 'rejected',
    retryable: indeterminate || busy,
    retryWithSameBytes: indeterminate || busy,
  });
}

function isIndeterminateSubmissionStatus(status: number): boolean {
  return status === 408 || status === 425 || status === 429 || (status >= 500 && status <= 599);
}

async function readErrorResponse(resp: Response): Promise<{ code?: string; message?: string }> {
  let value: unknown;
  try {
    value = await resp.json();
  } catch {
    return {};
  }
  if (!isObject(value)) return {};
  return {
    code: optionalString(value, 'error') ?? optionalString(value, 'code'),
    message: optionalString(value, 'message'),
  };
}

async function sha256Hex(value: Uint8Array): Promise<string> {
  const input = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) as ArrayBuffer;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
  return Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
}

function normalizeRegistryStatus(value: unknown): string { return String(value ?? '').toUpperCase(); }
function isFailedRegistryStatus(status: string): boolean {
  return ['ERROR', 'REJECTED', 'CANCELLED', 'REVOKED', 'RETIRED'].includes(normalizeRegistryStatus(status));
}

function publishedRecordFromSignatureResponse(domain: string, raw: Record<string, unknown>): PublishedRecord {
  const fqdn = requiredString(raw, 'fqdn', 'registry signature response');
  const status = requiredString(raw, 'status', 'registry signature response');
  const records = raw['records'];
  if (!Array.isArray(records) || records.length === 0) throw new Error('invalid registry signature response: records must be a non-empty array');
  const first = records[0];
  if (!isObject(first)) throw new Error('invalid registry signature response: records[0] must be an object');
  const protocolStatusRaw = raw['protocolStatus'];
  return {
    domain: fqdn || domain,
    ownerName: requiredString(first, 'name', 'registry signature response records[0]'),
    txtRecord: requiredString(first, 'value', 'registry signature response records[0]'),
    ttl: requiredNumber(first, 'ttl', 'registry signature response records[0]'),
    publicationStatus: status,
    protocolStatus: protocolStatusRaw === undefined ? undefined : validateAgentStatus(protocolStatusRaw),
    raw,
  };
}

async function readJsonObject(resp: Response, label: string): Promise<Record<string, unknown>> {
  const value = await resp.json() as unknown;
  if (!isObject(value)) throw new Error(`invalid ${label}: expected JSON object`);
  return value;
}
function isObject(value: unknown): value is Record<string, unknown> { return typeof value === 'object' && value !== null && !Array.isArray(value); }
function requiredString(raw: Record<string, unknown>, field: string, label: string): string {
  const value = raw[field];
  if (typeof value !== 'string' || value.length === 0) throw new Error(`invalid ${label}: ${field} must be a non-empty string`);
  return value;
}
function wireString(raw: Record<string, unknown>, field: string, label: string): string {
  const value = raw[field];
  if (typeof value !== 'string') throw new Error(`invalid ${label}: ${field} must be a string`);
  return value;
}
function optionalString(raw: Record<string, unknown>, field: string): string | undefined {
  const value = raw[field];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}
/** Decodes the registry's profile-known publication snapshot, including retained creation errors. */
export function publicationConfigFromResponse(value: unknown): PublicationConfig | undefined {
  if (value === undefined) return undefined;
  if (!isObject(value)) throw new Error('invalid registry status response: publication_config must be an object');
  for (const field of ['capabilities_url', 'max_key_age']) {
    if (value[field] !== undefined) requiredString(value, field, 'registry publication_config');
  }
  const maxKeyAge = optionalString(value, 'max_key_age');
  if (maxKeyAge !== undefined && !['24h', '7d', '30d', '90d'].includes(maxKeyAge)) {
    throw new Error('invalid registry status response: publication_config.max_key_age is unsupported');
  }
  return {
    publishProfile: requiredString(value, 'publish_profile', 'registry status response publication_config'),
    governanceId: requiredString(value, 'governance_id', 'registry status response publication_config'),
    kuUrl: requiredString(value, 'ku_url', 'registry status response publication_config'),
    ekUrl: requiredString(value, 'ek_url', 'registry status response publication_config'),
    logRef: requiredString(value, 'log_ref', 'registry status response publication_config'),
    statusUrl: requiredString(value, 'status_url', 'registry status response publication_config'),
    capabilitiesUrl: optionalString(value, 'capabilities_url'),
    maxKeyAge: maxKeyAge as IdentityConfig['maxKeyAge'],
  };
}
function validatePublicationConfig(config: PublicationConfig, domain: string): void {
  if (!SUPPORTED_PUBLISH_PROFILES.includes(config.publishProfile as typeof SUPPORTED_PUBLISH_PROFILES[number])) throw new Error(`unsupported DNSid publish profile: ${config.publishProfile}`);
  const record = new DnsIdTxtRecord();
  Object.assign(record, {
    agentFQDN: domain, v: config.publishProfile, gi: config.governanceId,
    ku: config.kuUrl, ek: config.ekUrl, lr: config.logRef, su: config.statusUrl,
    cu: config.capabilitiesUrl, ka: config.maxKeyAge,
  });
  DnsIdTxtRecord.parseUnsignedCanonical(record.canonical(), domain);
}

function requiredNumber(raw: Record<string, unknown>, field: string, label: string): number {
  const value = raw[field];
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new Error(`invalid ${label}: ${field} must be a finite number`);
  return value;
}
export function required(name: string, values: Record<string, string | undefined>): string {
  const value = values[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}
export function requiredInt(name: string, values: Record<string, string | undefined>): number {
  const raw = required(name, values);
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`);
  return value;
}
function optionalDate(raw: Record<string, unknown>, field: string): Date | undefined {
  const value = raw[field];
  if (typeof value !== 'string' || !value) return undefined;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) throw new Error(`invalid registry response: ${field} must be an ISO date`);
  return date;
}
function isStringRecord(value: unknown): value is Record<string, string> {
  return isObject(value) && Object.values(value).every(item => typeof item === 'string');
}
function signatureText(signature: Uint8Array | string): string {
  return typeof signature === 'string' ? signature : toBase64Url(signature);
}
function lifecycleResultFromResponse(raw: Record<string, unknown>): LifecycleResult {
  return {
    id: requiredString(raw, 'id', 'registry lifecycle response'),
    registryStatus: requiredString(raw, 'status', 'registry lifecycle response'),
    statusNote: optionalString(raw, 'status_note'),
    raw,
  };
}

function parseLiveChallenge(
  challenge: string,
  challengeMessage: string,
  agentId: string,
  expectedKeyId: string,
  expectedDomain?: string,
): { domain: string; challengeTranscript: LiveChallengeTranscript } {
  const label = 'registry Live challenge transcript';
  // Each anchored character-class match is linear in its input length.
  // nosemgrep: ajinabraham.njsscan.dos.regex_dos.regex_dos
  if (!/^[A-Za-z0-9_-]+$/.test(challenge) || !/^[A-Za-z0-9_-]+$/.test(challengeMessage)) {
    throw new Error(`invalid ${label}: challenge and challenge_message must be non-empty unpadded base64url strings`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(fromBase64Url(challengeMessage)));
  } catch {
    throw new Error(`invalid ${label}: challenge_message must encode a UTF-8 JSON object`);
  }
  if (!isObject(raw)) throw new Error(`invalid ${label}: expected JSON object`);
  const protocol = requiredString(raw, 'protocol', label);
  const orgId = requiredString(raw, 'org_id', label);
  const transcriptAgentId = requiredString(raw, 'agent_id', label);
  const fqdn = requiredString(raw, 'fqdn', label);
  const keyId = requiredString(raw, 'key_id', label);
  const nonce = requiredString(raw, 'nonce', label);
  const expires = requiredString(raw, 'expires_at', label);
  if (protocol !== 'dnsid-live-provisioning-pop/v1') throw new Error(`invalid ${label}: unsupported protocol`);
  if (transcriptAgentId !== agentId || nonce !== challenge) throw new Error(`invalid ${label}: outer response binding mismatch`);
  if (keyId !== expectedKeyId) throw new Error(`invalid ${label}: public key binding mismatch`);
  let domain: string;
  try {
    domain = normalizeFQDN(fqdn, true);
    if (expectedDomain && domain !== normalizeFQDN(expectedDomain, true)) throw new Error('mismatch');
  } catch {
    throw new Error(`invalid ${label}: fqdn is invalid or does not match the proof route`);
  }
  const expiresAt = new Date(expires);
  if (Number.isNaN(expiresAt.getTime())) throw new Error(`invalid ${label}: expires_at must be a timestamp`);
  return {
    domain,
    challengeTranscript: {
      protocol: 'dnsid-live-provisioning-pop/v1', orgId, agentId: transcriptAgentId,
      fqdn: domain, keyId, nonce, expiresAt,
    },
  };
}

function assertPublicJwk(jwk: DnsIdJWK): void {
  if ('keys' in jwk) throw new Error('publicKey must be a single JWK, not a JWKS');
  new JWKS([jwk]).validateOperational();
  for (const member of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']) {
    if (jwk[member] !== undefined) throw new Error(`publicKey must not contain private JWK member ${member}`);
  }
}
function assertManagedLivePublicJwk(jwk: DnsIdJWK): void {
  assertPublicJwk(jwk);
  let keyLength = 0;
  try { keyLength = typeof jwk.x === 'string' ? fromBase64Url(jwk.x).length : 0; } catch { /* invalid below */ }
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || jwk.alg !== 'EdDSA' || keyLength !== 32) {
    throw new ArgumentError('managed Live publicKeyJwk must be an OKP/Ed25519 key with alg="EdDSA"');
  }
}
function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const abort = () => { clearTimeout(timer); reject(signal!.reason); };
    const timer = setTimeout(() => { signal?.removeEventListener('abort', abort); resolve(); }, ms);
    signal?.addEventListener('abort', abort, { once: true });
  });
}
async function responseDetail(resp: Response): Promise<string> {
  let detail = `${resp.status} ${resp.statusText}`;
  try { const text = await resp.text(); if (text) detail += ` ${text}`; } catch { /* ignore */ }
  return detail;
}
