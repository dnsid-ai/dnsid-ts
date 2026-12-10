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
  parseKeyId,
  withVerificationBudget,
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

/**
 * Upper bound on pre-inspected inbound `Signature` / `Signature-Input` header
 * length (16 KiB, matching RFC 9421 bounds in `@dnsid-ai/http-signatures`).
 */
const MAX_HEADER_INSPECT_BYTES = 16 * 1024;

const ALLOWED_CONFIG_KEYS = new Set(['mode', 'httpVerifier', 'onUnregistered']);

/** Controls how {@link KnownVerifier} handles `UNREGISTERED` callers. */
export type GateMode = 'strict' | 'optional';

/** Classification of a non-error verification result returned by {@link KnownVerifier}. */
export type VerifierStatus = 'VERIFIED' | 'UNREGISTERED';

/** Identifies why a caller was classified as `UNREGISTERED`. */
export type UnregisteredReason = 'RECORD_NOT_FOUND' | 'MISSING_HTTP_SIGNATURE';

/**
 * Headers container accepted by {@link KnownVerifier.verifyHttpRequest}.
 *
 * Supports Web standard `Headers`, cross-realm / `undici` `Headers`, and plain
 * header maps (`Record<string, string | readonly string[] | undefined>`).
 */
export type HeadersLike =
  | { get(name: string): string | null }
  | Readonly<Record<string, string | readonly string[] | undefined>>;

/**
 * Minimal inbound HTTP request shape accepted by {@link KnownVerifier.verifyHttpRequest}.
 *
 * Plain-record requests carrying `url` (and optional `method`/`body`) are
 * normalized to a standard Fetch `Request` before delegating to
 * `httpVerifier.verifySignedHttpRequest`, so they work seamlessly with
 * `HttpSignaturesProfile`.
 */
export interface HttpRequestLike {
  /** HTTP headers container (Fetch `Headers`, `undici` `Headers`, or plain map). */
  readonly headers: HeadersLike;
  /** Request URL (required when delegating signed plain-record requests to `HttpSignaturesProfile`). */
  readonly url?: string;
  /** HTTP method (defaults to `'GET'` when normalizing a plain-record request with `url`). */
  readonly method?: string;
  /** Optional request body when normalizing a plain-record request with `url`. */
  readonly body?: BodyInit | null;
}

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
  /**
   * Unauthenticated caller claim (from the requested domain or `Signature-Input`
   * `keyid`), normalized to a 246-octet FQDN for log hygiene; absent for unsigned
   * HTTP requests or invalid inputs. MUST NOT be treated as a verified identity.
   */
  readonly subject?: string;
  /** Reason the caller was classified as `UNREGISTERED`. */
  readonly reason: UnregisteredReason;
  /** Always {@link REGISTRATION_URL}. */
  readonly registrationUrl: typeof REGISTRATION_URL;
  /** The verifier's configured {@link GateMode}. */
  readonly mode: GateMode;
}

/** Configuration options for {@link KnownVerifier} and {@link createKnownVerifier}. */
export interface KnownVerifierConfig {
  /** Gate mode for `UNREGISTERED` callers. Defaults to `'strict'`. */
  mode?: GateMode;
  /** Optional inbound HTTP request verifier enabling {@link KnownVerifier.verifyHttpRequest}. */
  httpVerifier?: HttpRequestVerifier;
  /**
   * Optional observer hook invoked whenever a caller is `UNREGISTERED`.
   *
   * Awaited before returning or throwing so both synchronous throws and async
   * rejections propagate deterministically and never leak unhandled rejections.
   */
  onUnregistered?: (event: UnregisteredEvent) => void | Promise<void>;
}

/** Verified outcome returned when open-source DNSid verification succeeds. */
export interface VerifiedOutcome {
  /** Always `'VERIFIED'`. */
  readonly status: 'VERIFIED';
  /** Verified DNSid identity returned by the underlying verifier. */
  readonly verifiedDomain: VerifiedDomain;
  /** Always `true`. */
  readonly allowed: true;
  /** Absent on verified outcomes. */
  readonly registrationUrl?: undefined;
  /** Absent on verified outcomes. */
  readonly reason?: undefined;
  /** Absent on verified outcomes. */
  readonly subject?: undefined;
}

/** Unregistered outcome returned under `'optional'` mode only. */
export interface UnregisteredOutcome {
  /** Always `'UNREGISTERED'`. */
  readonly status: 'UNREGISTERED';
  /** Absent on unregistered outcomes. */
  readonly verifiedDomain?: undefined;
  /** Permanent registration URL ({@link REGISTRATION_URL}). */
  readonly registrationUrl: typeof REGISTRATION_URL;
  /** Reason the caller was classified as `UNREGISTERED`. */
  readonly reason: UnregisteredReason;
  /**
   * Unauthenticated caller claim (from the requested domain or `Signature-Input`
   * `keyid`), normalized to a 246-octet FQDN for log hygiene; absent otherwise.
   * MUST NOT be treated as a verified identity.
   */
  readonly subject?: string;
  /** Always `true` (strict mode rejects via {@link UnregisteredError}). */
  readonly allowed: true;
}

/**
 * Discriminated union returned when verification succeeds (`'VERIFIED'`) or
 * passes under `'optional'` mode (`'UNREGISTERED'`).
 */
export type VerificationOutcome = VerifiedOutcome | UnregisteredOutcome;

/** Initialization options for {@link UnregisteredError}. */
export interface UnregisteredErrorOptions {
  /** Unauthenticated caller claim normalized to a 246-octet FQDN (not a verified identity). */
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
  /**
   * Unauthenticated caller claim (from the requested domain or `Signature-Input`
   * `keyid`), normalized to a 246-octet FQDN for log hygiene; absent for unsigned
   * HTTP requests or invalid inputs. MUST NOT be treated as a verified identity.
   */
  readonly subject?: string;
  /** Reason the caller was classified as `UNREGISTERED`. */
  readonly reason: UnregisteredReason;
  /** Permanent registration URL ({@link REGISTRATION_URL}). */
  readonly registrationUrl: typeof REGISTRATION_URL = REGISTRATION_URL;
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

function normalizeSubject(domain: unknown): string | undefined {
  if (typeof domain !== 'string' || domain.length === 0) return undefined;
  try {
    return normalizeFQDN(domain, true);
  } catch {
    return undefined;
  }
}

/** Linear-time RFC 9110 §5.6.3 OWS check (`SP` 0x20 and `HTAB` 0x09 ONLY). */
function isOWSBlank(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const ch = value.charCodeAt(i);
    if (ch !== 0x20 && ch !== 0x09) return false;
  }
  return true;
}

function isHeadersGetter(headers: unknown): headers is { get(name: string): string | null } {
  return (
    headers !== null &&
    typeof headers === 'object' &&
    typeof (headers as { get?: unknown }).get === 'function'
  );
}

function isPlainHeadersRecord(
  headers: unknown,
): headers is Readonly<Record<string, string | readonly string[] | undefined>> {
  return headers !== null && typeof headers === 'object' && !Array.isArray(headers);
}

function getHeaderValues(headers: HeadersLike, name: string): readonly string[] | null {
  if (isHeadersGetter(headers)) {
    const value = headers.get(name);
    return value === null ? null : [value];
  }
  const target = name.toLowerCase();
  const matched: string[] = [];
  let found = false;
  for (const [k, raw] of Object.entries(headers)) {
    if (k.toLowerCase() !== target) continue;
    if (raw === undefined || raw === null) continue;
    found = true;
    if (Array.isArray(raw)) {
      for (const item of raw) {
        if (typeof item === 'string') {
          matched.push(item);
        } else if (item !== undefined && item !== null) {
          matched.push(String(item));
        }
      }
    } else if (typeof raw === 'string') {
      matched.push(raw);
    } else {
      matched.push(String(raw));
    }
  }
  return found ? matched : null;
}

function hasNonBlankHeader(headers: HeadersLike, name: string): boolean {
  const values = getHeaderValues(headers, name);
  if (values === null) return false;
  let total = 0;
  for (const value of values) {
    total += value.length;
    if (total > MAX_HEADER_INSPECT_BYTES) return true;
    if (!isOWSBlank(value)) return true;
  }
  return false;
}

/**
 * Convert a plain header map or cross-realm `Headers`-like object into a Fetch
 * `Headers` instance so downstream verifiers such as `HttpSignaturesProfile`
 * can call `req.headers.get(...)` reliably.
 */
function toFetchHeaders(headers: HeadersLike): Headers {
  if (headers instanceof Headers) return headers;
  const out = new Headers();
  if (isHeadersGetter(headers)) {
    const iterable = headers as {
      forEach?: (cb: (value: string, key: string) => void) => void;
      entries?: () => IterableIterator<[string, string]>;
      [Symbol.iterator]?: () => IterableIterator<[string, string]>;
    };
    if (typeof iterable.forEach === 'function') {
      iterable.forEach((value, key) => {
        out.append(key, value);
      });
      return out;
    }
    if (typeof iterable.entries === 'function') {
      for (const [key, value] of iterable.entries()) {
        out.append(key, value);
      }
      return out;
    }
    const symIter = iterable[Symbol.iterator];
    if (typeof symIter === 'function') {
      for (const [key, value] of symIter.call(iterable)) {
        out.append(key, value);
      }
      return out;
    }
    const sig = headers.get('Signature');
    if (sig !== null) out.set('Signature', sig);
    const sigInput = headers.get('Signature-Input');
    if (sigInput !== null) out.set('Signature-Input', sigInput);
    const contentDigest = headers.get('Content-Digest');
    if (contentDigest !== null) out.set('Content-Digest', contentDigest);
    const contentType = headers.get('Content-Type');
    if (contentType !== null) out.set('Content-Type', contentType);
    return out;
  }
  for (const [key, value] of Object.entries(headers)) {
    if (typeof value === 'string') {
      out.append(key, value);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === 'string') {
          out.append(key, item);
        }
      }
    }
  }
  return out;
}

function isReadableStreamBody(body: unknown): boolean {
  return (
    typeof body === 'object' &&
    body !== null &&
    typeof (body as { getReader?: unknown }).getReader === 'function'
  );
}

/**
 * Normalize an inbound `Request | HttpRequestLike` for delegation to
 * `httpVerifier.verifySignedHttpRequest`.
 *
 * - Native global `Request` instances are passed through unchanged.
 * - Cross-realm requests (`undici.Request`) or plain-record `HttpRequestLike`
 *   objects carrying `url` are wrapped in a global `Request` with Fetch
 *   `Headers` (setting `duplex: 'half'` when `body` is a `ReadableStream`) so
 *   `HttpSignaturesProfile` (`instanceof Request` + `headers.get`) verifies
 *   them — including signed POST/PUT bodies — without throwing a `TypeError`.
 * - Minimal `{ headers }` objects without `url` have plain header records
 *   wrapped in a `Headers` instance so `headers.get` is always defined.
 */
function toDelegateRequest(req: Request | HttpRequestLike): Request {
  if (req instanceof Request) return req;
  let headers: Headers;
  try {
    headers = toFetchHeaders(req.headers);
  } catch (err) {
    throw new VerificationError('known-verify: invalid HTTP headers', {
      code: VerificationCode.SignatureInvalid,
      transient: false,
      cause: err,
    });
  }
  if (typeof req.url === 'string' && req.url.length > 0) {
    const method = typeof req.method === 'string' && req.method.length > 0 ? req.method : 'GET';
    const upper = method.toUpperCase();
    const init: RequestInit & { duplex?: 'half' } = { method, headers };
    if (req.body !== undefined && req.body !== null && upper !== 'GET' && upper !== 'HEAD') {
      init.body = req.body;
      if (isReadableStreamBody(req.body)) {
        init.duplex = 'half';
      }
    }
    try {
      return new Request(req.url, init);
    } catch (err) {
      throw new VerificationError('known-verify: invalid HTTP request', {
        code: VerificationCode.SignatureInvalid,
        transient: false,
        cause: err,
      });
    }
  }
  if (isHeadersGetter(req.headers)) {
    return req as Request;
  }
  return { ...req, body: req.body ?? null, headers } as unknown as Request;
}

/**
 * Inspect `Signature-Input` after a `RecordNotFound` error.
 *
 * Returns `{ singleCandidate: true }` ONLY when `Signature-Input` is within the
 * 16 KiB inspection bound, parses as a valid RFC 8941 dictionary, and contains
 * exactly one signature member. Missing, oversized, unparseable, or
 * multi-signature headers return `{ singleCandidate: false }` so another
 * candidate's forged/revoked/DNSSEC error cannot be masked into an
 * `'optional'`-mode allow.
 */
function inspectSignatureInputForUnregistered(
  headers: HeadersLike,
): { subject: string | undefined; singleCandidate: boolean } {
  const values = getHeaderValues(headers, 'Signature-Input');
  if (!values || values.length === 0) {
    return { subject: undefined, singleCandidate: false };
  }
  let total = 0;
  for (let i = 0; i < values.length; i++) {
    if (i > 0) total += 2;
    total += values[i]!.length;
    if (total > MAX_HEADER_INSPECT_BYTES) {
      return { subject: undefined, singleCandidate: false };
    }
  }
  const raw = values.join(', ');
  let inputs: ReturnType<typeof parseSignatureInput>;
  try {
    inputs = parseSignatureInput(raw);
  } catch {
    return { subject: undefined, singleCandidate: false };
  }
  if (inputs.size !== 1) {
    return { subject: undefined, singleCandidate: false };
  }
  const [params] = inputs.values();
  if (!params?.keyId) {
    return { subject: undefined, singleCandidate: true };
  }
  try {
    const { domain } = parseKeyId(params.keyId);
    return { subject: normalizeFQDN(domain, true), singleCandidate: true };
  } catch {
    return { subject: undefined, singleCandidate: true };
  }
}

function verifiedOutcome(verifiedDomain: VerifiedDomain): VerifiedOutcome {
  if (!verifiedDomain || typeof verifiedDomain !== 'object') {
    throw new VerificationError(
      'known-verify: underlying verifier returned empty VerifiedDomain without error',
      { code: VerificationCode.RecordInvalid, transient: false },
    );
  }
  return {
    status: 'VERIFIED',
    verifiedDomain,
    allowed: true,
  };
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
  private readonly onUnregistered?: (event: UnregisteredEvent) => void | Promise<void>;

  /**
   * Construct a {@link KnownVerifier} wrapping `resolver`.
   *
   * Throws {@link ArgumentError} if `resolver` is missing, `config` is not a
   * plain object, `config` contains unknown keys, or `config.mode` is
   * unrecognized.
   */
  constructor(resolver: IdentityResolver, config: KnownVerifierConfig = {}) {
    if (!resolver || typeof resolver.verifyDomain !== 'function') {
      throw new ArgumentError('known-verify: resolver with verifyDomain() is required');
    }
    if (config === null || typeof config !== 'object' || Array.isArray(config)) {
      throw new ArgumentError('known-verify: config must be a plain object');
    }
    for (const key of Object.keys(config)) {
      if (!ALLOWED_CONFIG_KEYS.has(key)) {
        throw new ArgumentError(`known-verify: unknown config field "${key}"`);
      }
    }
    const mode: unknown = config.mode === undefined ? 'strict' : config.mode;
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
   * `SignatureInvalid`, `StatusNotActive`, `LogError`,
   * `CounterpartyNotAccepted`, `ArgumentError`, `ValidationError`, etc.)
   * propagate unchanged.
   */
  async verifyDomain(
    domain: string,
    peerCert?: TLSCertificate,
    options?: VerificationOptions,
  ): Promise<VerificationOutcome> {
    try {
      const verifiedDomain = await this.resolver.verifyDomain(domain, peerCert, options);
      return verifiedOutcome(verifiedDomain);
    } catch (error) {
      if (isRecordNotFound(error)) {
        return this.handleUnregistered(normalizeSubject(domain), 'RECORD_NOT_FOUND', error);
      }
      throw error;
    }
  }

  /**
   * Verify an inbound HTTP request through the configured
   * {@link HttpRequestVerifier}.
   *
   * If `options.signal` is already aborted, verification fails immediately
   * with the SDK cancellation error without returning `UNREGISTERED`. Requests
   * carrying neither `Signature` nor `Signature-Input` headers (or only RFC
   * 9110 OWS SP/HTAB in both) are classified as `UNREGISTERED` with reason
   * `'MISSING_HTTP_SIGNATURE'` without invoking `httpVerifier`. Requests
   * carrying only one of the two headers delegate to `httpVerifier` and fail
   * closed even under `'optional'` mode. Signed requests whose claimed domain
   * returns `VerificationCode.RecordNotFound` become `UNREGISTERED` with
   * reason `'RECORD_NOT_FOUND'` only when `Signature-Input` has at most one
   * signature member; multi-signature requests fail closed.
   */
  async verifyHttpRequest(
    req: Request | HttpRequestLike,
    options?: HttpVerificationOptions,
  ): Promise<VerificationOutcome> {
    if (!this.httpVerifier) {
      throw new ArgumentError('known-verify: httpVerifier is not configured');
    }
    if (!req || (!isHeadersGetter(req.headers) && !isPlainHeadersRecord(req.headers))) {
      throw new ArgumentError('known-verify: Request with Headers is required');
    }
    if (options?.signal?.aborted) {
      await withVerificationBudget(async () => undefined, {
        signal: options.signal,
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      });
    }

    const hasSig = hasNonBlankHeader(req.headers, 'Signature');
    const hasSigInput = hasNonBlankHeader(req.headers, 'Signature-Input');
    if (!hasSig && !hasSigInput) {
      return this.handleUnregistered(undefined, 'MISSING_HTTP_SIGNATURE', undefined);
    }
    if (!hasSig || !hasSigInput) {
      await this.httpVerifier.verifySignedHttpRequest(toDelegateRequest(req), options);
      throw new VerificationError(
        'known-verify: partial HTTP signature headers must fail verification',
        { code: VerificationCode.SignatureInvalid, transient: false },
      );
    }

    try {
      const verifiedDomain = await this.httpVerifier.verifySignedHttpRequest(toDelegateRequest(req), options);
      return verifiedOutcome(verifiedDomain);
    } catch (error) {
      if (isRecordNotFound(error)) {
        const { subject, singleCandidate } = inspectSignatureInputForUnregistered(req.headers);
        if (!singleCandidate) {
          throw error;
        }
        return this.handleUnregistered(subject, 'RECORD_NOT_FOUND', error);
      }
      throw error;
    }
  }

  private async handleUnregistered(
    subject: string | undefined,
    reason: UnregisteredReason,
    cause: unknown,
  ): Promise<UnregisteredOutcome> {
    const event: UnregisteredEvent = Object.freeze({
      ...(subject !== undefined ? { subject } : {}),
      reason,
      registrationUrl: REGISTRATION_URL,
      mode: this.gateMode,
    });
    if (this.onUnregistered) {
      await this.onUnregistered(event);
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
