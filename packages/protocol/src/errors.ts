/** Machine-readable classification of a DNSid verification failure, carried on {@link VerificationError}. */
export enum VerificationCode {
  /** DNS lookup failed due to a timeout, network error, or ordinary SERVFAIL. Transient. */
  DNSResolution = 'DNSResolution',
  /** DNSSEC validation failed, or the zone is unsigned when the configured DNSSEC mode requires signing. */
  DNSSECFailed = 'DNSSECFailed',
  /** No `_dnsid` TXT record exists (NXDOMAIN or NOERROR/NODATA). Non-transient; later verification may succeed after publication. */
  RecordNotFound = 'RecordNotFound',
  /** The identity record, fetched JWKS/status, JSON, or decoded response size fails validation. */
  RecordInvalid = 'RecordInvalid',
  /** The identity record signature (or a bilateral binding signature) does not verify against the entity key. */
  SignatureInvalid = 'SignatureInvalid',
  /** An application signature's key ID is absent from the signer's verified operational JWKS. Permanent. */
  KeyNotFound = 'KeyNotFound',
  /** TLS certificate validation, HTTPS-only policy, or redirect host policy failed. Non-transient. */
  TLSError = 'TLSError',
  /** Destination-address policy, URL credentials/fragments, or redirect-count limit denied the fetch. Non-transient. */
  FetchPolicyDenied = 'FetchPolicyDenied',
  /** Unexpected HTTP status, carried in `httpStatus`. Only 408, 429, and 500–599 are transient. */
  HTTPError = 'HTTPError',
  /** A required JWKS could not be reached or completely read due to a transport failure. Transient. */
  JWKSUnavailable = 'JWKSUnavailable',
  /** The operational key is older than the identity record's `ka` maximum key age. */
  KeyAgeExceeded = 'KeyAgeExceeded',
  /** The status endpoint could not be reached or completely read due to a transport failure. Transient. */
  StatusUnavailable = 'StatusUnavailable',
  /** The agent status document reports a state other than active (e.g. revoked or retired). */
  StatusNotActive = 'StatusNotActive',
  /** A transparency log read, entry check, or consistency verification failed. */
  LogError = 'LogError',
  /** Configured `trustedEntities` policy denied a protocol-valid counterparty. Always permanent. */
  CounterpartyNotAccepted = 'CounterpartyNotAccepted',
}

/** Stable, language-neutral categories used by lifecycle conformance vectors. */
export type LifecycleErrorCategory =
  | 'GENESIS_REQUIRED'
  | 'DUPLICATE_ISSUANCE'
  | 'INVALID_ISSUANCE'
  | 'TERMINAL_STATE'
  | 'DOMAIN_MISMATCH'
  | 'KEY_CONTINUITY'
  | 'INVALID_REVOCATION_REASON'
  | 'INVALID_MIGRATION'
  | 'SNAPSHOT_EMPTY'
  | 'SNAPSHOT_NON_PREFIX'
  | 'UNSUPPORTED_EVENT'
  | 'CHAIN_CONTINUITY'
  | 'INVALID_EVIDENCE'
  | 'INCOMPLETE_STREAM'
  | 'LOG_ROLLBACK'
  | 'LOG_FORK'
  | 'LOG_INCONSISTENT'
  | 'CHECKPOINT_STORE_ERROR';

/** Thrown when raw input (e.g. a TXT record or duration string) cannot be parsed into its structured form. */
export class ParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ParseError';
  }
}

/** Thrown when parsed data is structurally sound but violates a DNSid protocol constraint. */
export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ValidationError';
  }
}

/** Initialization options for {@link VerificationError}. */
export interface VerificationErrorInit {
  /** Classification of the failure. */
  code: VerificationCode;
  /** Lifecycle conformance category, when the failure maps to a lifecycle state-machine rule. */
  errorCategory?: LifecycleErrorCategory;
  /** Retry eligibility. Inferred from `httpStatus` for `HTTPError`; otherwise defaults to false. */
  transient?: boolean;
  /** Validated non-ACTIVE state for `StatusNotActive` only; never inferred from HTTP status. */
  agentState?: string;
  /** Required for `HTTPError` only: the unexpected response status. Absent for all other codes. */
  httpStatus?: number;
  /** Observed verified governance ID; set only for `CounterpartyNotAccepted`. */
  verifiedGovernanceId?: string;
  /** Observed verified record-signing key RFC 7638 thumbprint; set only for `CounterpartyNotAccepted`. */
  verifiedEntityKeyThumbprint?: string;
  /** Underlying error, propagated as `Error.cause`. */
  cause?: unknown;
}

/**
 * Thrown when DNSid identity verification fails.
 *
 * Carries a {@link VerificationCode} for programmatic handling and a `transient`
 * flag indicating whether a retry may succeed (see `retryTransientVerification`).
 */
export class VerificationError extends Error {
  /** Classification of the failure. */
  readonly code: VerificationCode;
  /** True when retrying the verification may succeed. */
  readonly transient: boolean;
  /** Validated non-ACTIVE state for `StatusNotActive` only; never inferred from HTTP status. */
  readonly agentState?: string;
  /** Unexpected response status for `HTTPError`; never implies an agent lifecycle state. */
  readonly httpStatus?: number;
  /** Lifecycle conformance category, when the failure maps to a lifecycle state-machine rule. */
  readonly errorCategory?: LifecycleErrorCategory;
  /** Observed verified governance ID (`CounterpartyNotAccepted` only). Never echoes configured policy. */
  readonly verifiedGovernanceId?: string;
  /** Observed verified record-signing key thumbprint (`CounterpartyNotAccepted` only). Never echoes configured pins. */
  readonly verifiedEntityKeyThumbprint?: string;

  constructor(message: string, init: VerificationErrorInit) {
    super(message, { cause: init.cause });
    this.name = 'VerificationError';
    this.code = init.code;
    this.transient = init.code === VerificationCode.HTTPError && init.httpStatus !== undefined
      ? init.httpStatus === 408 || init.httpStatus === 429 || (init.httpStatus >= 500 && init.httpStatus <= 599)
      : init.transient ?? false;
    this.agentState = init.agentState;
    this.httpStatus = init.code === VerificationCode.HTTPError ? init.httpStatus : undefined;
    this.errorCategory = init.errorCategory;
    this.verifiedGovernanceId = init.verifiedGovernanceId;
    this.verifiedEntityKeyThumbprint = init.verifiedEntityKeyThumbprint;
  }
}

/** Thrown when a caller passes an invalid or unusable argument to a DNSid API. */
export class ArgumentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ArgumentError';
  }
}
