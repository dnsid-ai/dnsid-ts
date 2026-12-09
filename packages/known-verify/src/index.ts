/**
 * Known Systems AI, Inc. verifier extension built over the open-source DNSid
 * verifier.
 *
 * This package is a verify-only product profile and is not part of the open
 * DNSid protocol. It leaves the open-source verifier untouched and adds:
 * - An `UNREGISTERED` classification for callers with no DNSid identity
 *   (`VerificationCode.RecordNotFound` on domain lookup, or completely
 *   unsigned inbound HTTP requests carrying neither `Signature` nor
 *   `Signature-Input` headers).
 * - A permanent, compiled-in registration URL (`REGISTRATION_URL`).
 * - Configurable gate modes (`strict` default fail-closed via
 *   {@link UnregisteredError}; `optional` observe-and-allow for `UNREGISTERED`
 *   only while still rejecting all DNS, DNSSEC, malformed-header, signature,
 *   status, and transparency-log errors).
 *
 * @packageDocumentation
 */

import {
  ArgumentError,
  VerificationCode,
  VerificationError,
  normalizeFQDN,
  type IdentityResolver,
  type TLSCertificate,
  type VerificationOptions,
  type VerifiedDomain,
} from '@dnsid-ai/protocol';
import {
  parseSignatureInput,
  type HttpVerificationOptions,
} from '@dnsid-ai/http-signatures';

/**
 * Permanent Known Systems onboarding URL returned for `UNREGISTERED` callers.
 *
 * Compiled in as an immutable constant and never derived from DNS, HTTP
 * headers, or caller-supplied untrusted input.
 */
export const REGISTRATION_URL = 'https://knownsystems.ai/register' as const;

/** Controls how {@link KnownVerifier} handles `UNREGISTERED` callers. */
export type GateMode = 'strict' | 'optional';

/** Classification of a non-error verification result returned by {@link KnownVerifier}. */
export type VerifierStatus = 'VERIFIED' | 'UNREGISTERED';

/** Identifies why a caller was classified as `UNREGISTERED`. */
export type UnregisteredReason = 'RECORD_NOT_FOUND' | 'MISSING_HTTP_SIGNATURE';

/**
 * Inbound HTTP request verifier interface satisfied by `HttpSignaturesProfile`
 * from `@dnsid-ai/http-signatures`.
 */
export interface HttpRequestVerifier {
  /** Verify a signed inbound HTTP request and return its verified DNSid identity. */
  verifySignedHttpRequest(req: Request, opts?: HttpVerificationOptions): Promise<VerifiedDomain>;
}

/** Metadata delivered to {@link KnownVerifierConfig.onUnregistered} for `UNREGISTERED` callers. */
export interface UnregisteredEvent {
  /** Normalized domain when known; absent for completely unsigned HTTP requests. */
  readonly subject?: string;
  /** Reason the caller was classified as `UNREGISTERED`. */
  readonly reason: UnregisteredReason;
  /** Always {@link REGISTRATION_URL}. */
  readonly registrationUrl: string;
  /** The verifier's configured {@link GateMode}. */
  readonly mode: GateMode;
}

/** Configuration options for {@link KnownVerifier} and {@link createKnownVerifier}. */
export interface KnownVerifierConfig {
  /** Gate mode for `UNREGISTERED` callers. Defaults to `'strict'`. */
  mode?: GateMode;
  /** Optional inbound HTTP request verifier enabling {@link KnownVerifier.verifyHttpRequest}. */
  httpVerifier?: HttpRequestVerifier;
  /** Optional synchronous observer hook called whenever a caller is `UNREGISTERED`. */
  onUnregistered?: (event: UnregisteredEvent) => void;
}

/** Structured outcome returned when verification succeeds or passes under `'optional'` mode. */
export interface VerificationOutcome {
  /** `'VERIFIED'` when open-source verification succeeded; `'UNREGISTERED'` under `'optional'` mode. */
  readonly status: VerifierStatus;
  /** Verified identity when `status === 'VERIFIED'`; absent otherwise. */
  readonly verifiedDomain?: VerifiedDomain;
  /** Permanent registration URL ({@link REGISTRATION_URL}) when `status === 'UNREGISTERED'`. */
  readonly registrationUrl?: string;
  /** Reason when `status === 'UNREGISTERED'`. */
  readonly reason?: UnregisteredReason;
  /** Normalized domain when known for `status === 'UNREGISTERED'`. */
  readonly subject?: string;
  /** `true` when verified, or when `UNREGISTERED` under `'optional'` mode. */
  readonly allowed: boolean;
}

/** Initialization options for {@link UnregisteredError}. */
export interface UnregisteredErrorOptions {
  /** Normalized domain when known. */
  subject?: string;
  /** Reason the caller was classified as `UNREGISTERED`. */
  reason: UnregisteredReason;
  /** Underlying open-source error, if any. */
  cause?: unknown;
}

/**
 * Thrown by {@link KnownVerifier} in `'strict'` mode when a caller has no DNSid identity.
 *
 * Always non-transient (`transient === false`) and carries the permanent
 * {@link REGISTRATION_URL}.
 */
export class UnregisteredError extends Error {
  /** Normalized domain when known; absent for unsigned HTTP requests. */
  readonly subject?: string;
  /** Reason the caller was classified as `UNREGISTERED`. */
  readonly reason: UnregisteredReason;
  /** Permanent registration URL ({@link REGISTRATION_URL}). */
  readonly registrationUrl: string = REGISTRATION_URL;
  /** Always `false`: later registration and publication may permit verification. */
  readonly transient = false as const;

  /** Create a new {@link UnregisteredError}. */
  constructor(options: UnregisteredErrorOptions) {
    const message = options.subject
      ? `known-verify: domain "${options.subject}" is UNREGISTERED (${options.reason}); register at ${REGISTRATION_URL}`
      : `known-verify: caller is UNREGISTERED (${options.reason}); register at ${REGISTRATION_URL}`;
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'UnregisteredError';
    if (options.subject !== undefined && options.subject !== '') {
      this.subject = options.subject;
    }
    this.reason = options.reason;
  }
}

function isRecordNotFound(error: unknown): error is VerificationError {
  return error instanceof VerificationError && error.code === VerificationCode.RecordNotFound;
}

function normalizeSubject(domain: string): string | undefined {
  const trimmed = domain.trim();
  if (!trimmed) return undefined;
  try {
    return normalizeFQDN(trimmed);
  } catch {
    return trimmed;
  }
}

function hasNonBlankHeader(headers: Headers, name: string): boolean {
  const value = headers.get(name);
  if (value === null) return false;
  return value.replace(/^[ \t]+|[ \t]+$/g, '').length > 0;
}

function extractClaimedDomain(headers: Headers): string | undefined {
  const raw = headers.get('Signature-Input');
  if (!raw) return undefined;
  try {
    const inputs = parseSignatureInput(raw);
    if (inputs.size !== 1) return undefined;
    const [params] = inputs.values();
    if (!params?.keyId) return undefined;
    const hashIndex = params.keyId.indexOf('#');
    if (hashIndex <= 0 || hashIndex === params.keyId.length - 1) return undefined;
    const domainPart = params.keyId.slice(0, hashIndex);
    return normalizeFQDN(domainPart);
  } catch {
    return undefined;
  }
}

/**
 * Wraps an open-source DNSid {@link IdentityResolver} (and optional
 * {@link HttpRequestVerifier}) with Known's `UNREGISTERED` outcome, permanent
 * {@link REGISTRATION_URL}, and configurable {@link GateMode}.
 *
 * Introduces no negative caching and snapshots configuration at construction so
 * later caller mutations cannot alter an existing verifier's gate policy.
 */
export class KnownVerifier {
  private readonly resolver: IdentityResolver;
  private readonly httpVerifier?: HttpRequestVerifier;
  private readonly gateMode: GateMode;
  private readonly onUnregistered?: (event: UnregisteredEvent) => void;

  /**
   * Construct a {@link KnownVerifier} wrapping `resolver`.
   *
   * Throws {@link ArgumentError} if `resolver` is missing or `config.mode` is
   * unrecognized.
   */
  constructor(resolver: IdentityResolver, config: KnownVerifierConfig = {}) {
    if (!resolver || typeof resolver.verifyDomain !== 'function') {
      throw new ArgumentError('known-verify: resolver with verifyDomain() is required');
    }
    if (config !== null && typeof config !== 'object') {
      throw new ArgumentError('known-verify: config must be an object');
    }
    const mode: GateMode = config.mode ?? 'strict';
    if (mode !== 'strict' && mode !== 'optional') {
      throw new ArgumentError(`known-verify: invalid gate mode "${String(mode)}"`);
    }
    if (config.onUnregistered !== undefined && typeof config.onUnregistered !== 'function') {
      throw new ArgumentError('known-verify: onUnregistered must be a function');
    }
    if (
      config.httpVerifier !== undefined &&
      (!config.httpVerifier || typeof config.httpVerifier.verifySignedHttpRequest !== 'function')
    ) {
      throw new ArgumentError('known-verify: httpVerifier must implement verifySignedHttpRequest()');
    }
    this.resolver = resolver;
    this.httpVerifier = config.httpVerifier;
    this.gateMode = mode;
    this.onUnregistered = config.onUnregistered;
  }

  /** Return the verifier's snapshotted {@link GateMode}. */
  get mode(): GateMode {
    return this.gateMode;
  }

  /**
   * Verify `domain` through the underlying open-source resolver.
   *
   * Only `VerificationCode.RecordNotFound` is classified as `UNREGISTERED`; all
   * other errors (`DNSResolution`, `DNSSECFailed`, `RecordInvalid`,
   * `SignatureInvalid`, `StatusNotActive`, `TerminalState`, `LogError`,
   * `CounterpartyNotAccepted`, `ArgumentError`, etc.) propagate unchanged.
   */
  async verifyDomain(
    domain: string,
    peerCert?: TLSCertificate,
    options?: VerificationOptions,
  ): Promise<VerificationOutcome> {
    try {
      const verifiedDomain = await this.resolver.verifyDomain(domain, peerCert, options);
      return {
        status: 'VERIFIED',
        verifiedDomain,
        allowed: true,
      };
    } catch (error) {
      if (isRecordNotFound(error)) {
        return this.handleUnregistered(normalizeSubject(domain), 'RECORD_NOT_FOUND', error);
      }
      throw error;
    }
  }

  /**
   * Verify an inbound HTTP {@link Request} through the configured
   * {@link HttpRequestVerifier}.
   *
   * Requests carrying neither `Signature` nor `Signature-Input` headers (or
   * only HTTP linear whitespace in both) are classified as `UNREGISTERED` with
   * reason `'MISSING_HTTP_SIGNATURE'` without invoking `httpVerifier`. Requests
   * carrying only one of the two headers delegate to `httpVerifier` and remain
   * hard errors even under `'optional'` mode. Signed requests whose claimed
   * domain returns `VerificationCode.RecordNotFound` become `UNREGISTERED` with
   * reason `'RECORD_NOT_FOUND'`; all other errors propagate unchanged.
   */
  async verifyHttpRequest(
    req: Request,
    options?: HttpVerificationOptions,
  ): Promise<VerificationOutcome> {
    if (!this.httpVerifier) {
      throw new ArgumentError('known-verify: httpVerifier is not configured');
    }
    if (!req || !(req.headers instanceof Headers)) {
      throw new ArgumentError('known-verify: Request with Headers is required');
    }

    const hasSig = hasNonBlankHeader(req.headers, 'Signature');
    const hasSigInput = hasNonBlankHeader(req.headers, 'Signature-Input');
    if (!hasSig && !hasSigInput) {
      return this.handleUnregistered(undefined, 'MISSING_HTTP_SIGNATURE', undefined);
    }
    if (!hasSig || !hasSigInput) {
      const verifiedDomain = await this.httpVerifier.verifySignedHttpRequest(req, options);
      return {
        status: 'VERIFIED',
        verifiedDomain,
        allowed: true,
      };
    }

    try {
      const verifiedDomain = await this.httpVerifier.verifySignedHttpRequest(req, options);
      return {
        status: 'VERIFIED',
        verifiedDomain,
        allowed: true,
      };
    } catch (error) {
      if (isRecordNotFound(error)) {
        const subject = extractClaimedDomain(req.headers);
        return this.handleUnregistered(subject, 'RECORD_NOT_FOUND', error);
      }
      throw error;
    }
  }

  private handleUnregistered(
    subject: string | undefined,
    reason: UnregisteredReason,
    cause: unknown,
  ): VerificationOutcome {
    const event: UnregisteredEvent = {
      ...(subject !== undefined ? { subject } : {}),
      reason,
      registrationUrl: REGISTRATION_URL,
      mode: this.gateMode,
    };
    if (this.onUnregistered) {
      this.onUnregistered(event);
    }
    if (this.gateMode === 'optional') {
      return {
        status: 'UNREGISTERED',
        registrationUrl: REGISTRATION_URL,
        reason,
        ...(subject !== undefined ? { subject } : {}),
        allowed: true,
      };
    }
    throw new UnregisteredError({
      ...(subject !== undefined ? { subject } : {}),
      reason,
      cause,
    });
  }
}

/**
 * Convenience factory constructing a {@link KnownVerifier} wrapping `resolver`.
 */
export function createKnownVerifier(
  resolver: IdentityResolver,
  config?: KnownVerifierConfig,
): KnownVerifier {
  return new KnownVerifier(resolver, config);
}
