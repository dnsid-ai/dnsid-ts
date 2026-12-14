import {
  type KeyProvider, type VerificationOptions, VerificationCode, VerificationError,
  fromBase64Url, jwkThumbprint, normalizeHttpTarget, parseCompactJws, parseJoseObject, toBase64Url,
  verifyWithKey, withVerificationBudget,
} from '@dnsid-ai/protocol';

/** @inline */
type Fields = Readonly<Record<string, unknown>>;
/** @inline */
type Algorithm = 'ES256' | 'EdDSA';
/** @inline */
type Purpose = 'standalone' | 'token-endpoint' | 'protected-resource';

/** Return true on success, or supply an exclusive Unix-seconds evidence deadline. */
export type DPoPCheckResult = boolean | { validUntil: number };

export interface DPoPProof {
  readonly header: Fields;
  readonly claims: Fields & Readonly<{ jti: string; iat: number; htm: string; htu: string }>;
  readonly jwk: Fields;
}

export interface VerifiedDPoPProof extends DPoPProof {
  readonly jkt: string;
}

/** @inline */
interface RequestProof extends VerifiedDPoPProof {
  readonly method: string;
  readonly uri: string;
  readonly purpose: Purpose;
  readonly headers: readonly (readonly [string, string])[];
}

export interface DPoPPolicy {
  algorithms?: readonly Algorithm[];
  maxAgeSeconds?: number;
  futureSkewSeconds?: number;
  replayGraceSeconds?: number;
  maxProofBytes?: number;
  maxJtiBytes?: number;
  /** Preserve original path bytes, including dot segments and escape case. */
  rawPath?: boolean;
  allowedHeaders?: readonly string[];
  allowedClaims?: readonly string[];
  beforeSignature?: (proof: DPoPProof, signal: AbortSignal) => DPoPCheckResult | Promise<DPoPCheckResult>;
  afterSignature?: (proof: RequestProof, signal: AbortSignal) => DPoPCheckResult | Promise<DPoPCheckResult>;
  /** Default: [jkt, jti]. Scope the store to this verifier's protection space. */
  replayKey?: (proof: RequestProof) => string | Promise<string>;
}

/** @inline */
interface RequestOptions extends VerificationOptions {
  method: string;
  /** Trusted external HTTPS URI including the original request path. */
  uri: string;
  policy?: DPoPPolicy;
}

export interface DPoPSigner {
  keyProvider: Pick<KeyProvider, 'signingKey' | 'sign'>;
  /** Pin to the thumbprint persisted alongside a bound credential. */
  expectedJkt?: string;
  nonce?: string;
  /** Advertised by this recipient. Can only narrow the local policy. */
  advertisedAlgorithms?: readonly string[];
  extraHeaders?: Fields;
  extraClaims?: Fields;
}

export type CreateDPoPProofOptions = RequestOptions & DPoPSigner & (
  | { purpose: 'protected-resource'; accessToken: string }
  | { purpose: 'standalone' | 'token-endpoint'; accessToken?: never }
);

export interface DPoPTokenEvidence {
  /** Return only after validating issuer, audience, activity and permissions for this exact token. */
  jkt: string;
  /** Exclusive Unix-seconds expiration. */
  validUntil: number;
}

export type VerifyDPoPProofOptions = RequestOptions & {
  /** Supply uncombined field lines, not a map that discards duplicates. */
  headers: Iterable<readonly [string, string]>;
  /** Supply once a nonce has been issued. Rejects unsolicited nonces by default. */
  expectedNonce?: string | ((nonce: string, signal: AbortSignal) => DPoPCheckResult | Promise<DPoPCheckResult>);
  /** Atomically insert if absent until the Unix-seconds deadline. Return false on conflict or capacity. */
  checkAndRecord: (key: string, retainUntil: number, signal: AbortSignal) => boolean | Promise<boolean>;
} & (
  | { purpose: 'protected-resource'; validateToken: (token: string, signal: AbortSignal) => DPoPTokenEvidence | Promise<DPoPTokenEvidence> }
  | { purpose: 'standalone' | 'token-endpoint'; validateToken?: never }
);

const encoder = new TextEncoder();
const token68 = /^[a-zA-Z0-9._~+/-]+=*$/;
const now = () => Date.now() / 1000;

function requireProof(ok: unknown, reason: string): asserts ok {
  if (!ok) throw new VerificationError(`DPoP: ${reason}`, { code: VerificationCode.RecordInvalid });
}

function freeze<T>(value: T, depth = 0): T {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    requireProof(depth < 64, 'excessive JSON nesting');
    Object.freeze(value);
    for (const child of Object.values(value)) freeze(child, depth + 1);
  }
  return value;
}

function configuration({ method, uri, policy = {} }: RequestOptions, purpose: Purpose) {
  requireProof(policy && typeof policy === 'object' && !Array.isArray(policy), 'invalid policy');
  requireProof(['standalone', 'token-endpoint', 'protected-resource'].includes(purpose), 'invalid purpose');
  requireProof(typeof method === 'string' && /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(method), 'invalid method');
  const {
    algorithms = ['EdDSA', 'ES256'], maxAgeSeconds = 120, futureSkewSeconds = 30,
    replayGraceSeconds = 5, maxProofBytes = 8192, maxJtiBytes = 128, rawPath = false,
    allowedHeaders = [], allowedClaims = [], beforeSignature, afterSignature, replayKey,
  } = policy;
  requireProof(Array.isArray(algorithms) && algorithms.length && algorithms.every(a => a === 'EdDSA' || a === 'ES256'), 'invalid algorithms');
  requireProof(Number.isFinite(maxAgeSeconds) && maxAgeSeconds > 0 && Number.isFinite(futureSkewSeconds) && futureSkewSeconds >= 0
    && Number.isFinite(replayGraceSeconds) && replayGraceSeconds >= 0, 'invalid time limits');
  requireProof(Number.isSafeInteger(maxProofBytes) && maxProofBytes > 0 && maxProofBytes <= 1048576
    && Number.isSafeInteger(maxJtiBytes) && maxJtiBytes > 0, 'invalid size limits');
  requireProof(typeof rawPath === 'boolean' && [allowedHeaders, allowedClaims].every(names => Array.isArray(names)
    && names.every(n => typeof n === 'string' && n) && new Set(names).size === names.length)
    && [beforeSignature, afterSignature, replayKey].every(fn => fn === undefined || typeof fn === 'function'), 'invalid policy');
  const htu = target(uri, rawPath);
  return Object.freeze({ algorithms: new Set(algorithms), maxAgeSeconds, futureSkewSeconds, replayGraceSeconds,
    maxProofBytes, maxJtiBytes, rawPath, htu, allowedHeaders: new Set(allowedHeaders), allowedClaims: new Set(allowedClaims),
    beforeSignature, afterSignature, replayKey });
}

type Config = ReturnType<typeof configuration>;

function target(uri: string, raw: boolean): string {
  // A single character class scans the URI in linear time without backtracking.
  // nosemgrep: ajinabraham.njsscan.dos.regex_dos.regex_dos
  requireProof(typeof uri === 'string' && !/[\x00-\x20\x7f\\]/.test(uri), 'invalid URI');
  const scheme = 'https://';
  requireProof(uri.slice(0, scheme.length).toLowerCase() === scheme, 'expected absolute HTTPS URI');
  // Separate the path before URL parsing can normalize dot segments.
  const authorityAndPath = uri.slice(scheme.length).split(/[?#]/, 1)[0]!;
  const slash = authorityAndPath.indexOf('/');
  const authority = slash < 0 ? authorityAndPath : authorityAndPath.slice(0, slash);
  requireProof(authority && !authority.includes('@'), 'invalid authority');
  const path = slash < 0 ? '/' : authorityAndPath.slice(slash);
  requireProof(!/[^\w.!$&'()*+,;=:@%~/-]/.test(path) && !/%(?![0-9a-f]{2})/i.test(path), 'invalid URI path');
  try {
    return raw ? new URL(scheme + authority).origin + path : normalizeHttpTarget(scheme + authorityAndPath);
  } catch {
    throw new VerificationError('DPoP: invalid authority', { code: VerificationCode.RecordInvalid });
  }
}

function nonceValue(value: unknown): asserts value is string {
  requireProof(typeof value === 'string' && value.length <= 1024 && /^[\x21\x23-\x2b\x2d-\x5b\x5d-\x7e]+$/.test(value), 'invalid nonce');
}

/** Read a single challenge or success nonce. Fetch combines repeated fields with a comma. */
export function readDPoPNonce(headers: Headers): string | undefined {
  const value = headers.get('DPoP-Nonce');
  if (value === null) return undefined;
  nonceValue(value);
  return value;
}

async function tokenHash(token: string): Promise<string> {
  requireProof(typeof token === 'string' && token.length <= 1048576 && token68.test(token), 'invalid access token');
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(token))));
}

function coordinate(value: unknown): asserts value is string {
  requireProof(typeof value === 'string' && /^[\w-]{43}$/.test(value) && toBase64Url(fromBase64Url(value)) === value, 'invalid coordinate');
}

function publicKey(value: unknown, config: Config) {
  requireProof(value && typeof value === 'object' && !Array.isArray(value), 'missing public key');
  const key = value as Fields;
  const { kty, crv, x, y, key_ops: ops } = key;
  requireProof(!['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'n', 'e'].some(k => k in key), 'invalid public key material');
  requireProof((kty === 'EC' && crv === 'P-256') || (kty === 'OKP' && crv === 'Ed25519' && !('y' in key)), 'unsupported key');
  const alg: Algorithm = kty === 'EC' ? 'ES256' : 'EdDSA';
  requireProof(config.algorithms.has(alg) && (key.alg === undefined || key.alg === alg)
    && (key.kid === undefined || typeof key.kid === 'string') && (key.use === undefined || key.use === 'sig')
    && (ops === undefined || (Array.isArray(ops) && ops.length === 1 && ops[0] === 'verify')), 'incompatible key');
  coordinate(x);
  if (kty === 'EC') coordinate(y);
  const jwk = { kty, crv, x, ...(typeof y === 'string' ? { y } : {}) };
  return { alg, jwk, verificationKey: { ...jwk, kid: '', alg } };
}

function inspect(header: Fields, claims: Fields, config: Config, purpose: Purpose) {
  const key = publicKey(header.jwk, config);
  requireProof(header.typ === 'dpop+jwt' && header.alg === key.alg && !('crit' in header || 'b64' in header)
    && (!('kid' in header) || typeof header.kid === 'string'), 'invalid protected header');
  const { jti, htm, htu, iat } = claims;
  requireProof(typeof jti === 'string' && jti && encoder.encode(jti).length <= config.maxJtiBytes
    && typeof htm === 'string' && htm && typeof htu === 'string' && htu && typeof iat === 'number' && Number.isFinite(iat), 'invalid claims');
  requireProof(purpose === 'protected-resource' ? typeof claims.ath === 'string' : !('ath' in claims), 'unexpected or missing ath');
  if ('nonce' in claims) nonceValue(claims.nonce);
  const proof: DPoPProof = freeze({ header, claims: { ...claims, jti, htm, htu, iat }, jwk: header.jwk as Fields });
  return { key, proof };
}

function deadline(result: DPoPCheckResult): number {
  if (result === true) return Infinity;
  requireProof(result && Number.isFinite(result.validUntil) && result.validUntil > now(), 'check failed or expired');
  return result.validUntil;
}

function extensions(values: Fields = {}, allowed: Set<string>, reserved: string[]) {
  for (const name of Object.keys(values)) {
    requireProof(allowed.has(name) && !reserved.includes(name) && name !== 'toJSON', 'disallowed extension');
  }
  return values;
}

/** Create a fresh RFC 9449 compact proof with an explicitly selected signing provider. */
export async function createDPoPProof(options: CreateDPoPProofOptions): Promise<string> {
  const { purpose, method, keyProvider, nonce, accessToken, expectedJkt, advertisedAlgorithms } = options;
  requireProof(advertisedAlgorithms === undefined || (Array.isArray(advertisedAlgorithms)
    && advertisedAlgorithms.every(alg => typeof alg === 'string')), 'invalid advertised algorithms');
  const advertised = advertisedAlgorithms && new Set(advertisedAlgorithms);
  const config = configuration(options, purpose);
  requireProof(purpose === 'protected-resource' ? !!accessToken : accessToken === undefined, 'incorrect token input');
  if (nonce !== undefined) nonceValue(nonce);
  const headers = { ...extensions(options.extraHeaders, config.allowedHeaders, ['typ', 'alg', 'jwk', 'crit', 'b64', 'jku', 'x5u', 'kid']) };
  const extras = { ...extensions(options.extraClaims, config.allowedClaims, ['jti', 'htm', 'htu', 'iat', 'ath', 'nonce']) };
  return withVerificationBudget(async signal => {
    const { alg, jwk, verificationKey } = publicKey(await keyProvider.signingKey(), config);
    requireProof(!advertised || advertised.has(alg), 'algorithm not accepted by recipient');
    if (expectedJkt !== undefined) requireProof(await jwkThumbprint(verificationKey) === expectedJkt, 'credential key mismatch');
    const header = encoder.encode(JSON.stringify({ ...headers, typ: 'dpop+jwt', alg, jwk }));
    const payload = encoder.encode(JSON.stringify({ ...extras, jti: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
      htm: method, htu: config.htu, iat: Math.floor(now()), nonce, ath: accessToken ? await tokenHash(accessToken) : undefined }));
    const input = `${toBase64Url(header)}.${toBase64Url(payload)}`;
    // A 64-byte raw signature encodes to 86 characters, plus the separator.
    requireProof(input.length + 87 <= config.maxProofBytes && header.length <= 12 * 1024, 'proof too large');
    const { proof } = inspect(parseJoseObject(header), parseJoseObject(payload), config, purpose);
    const until = config.beforeSignature ? deadline(await config.beforeSignature(proof, signal)) : Infinity;
    signal.throwIfAborted();
    const signature = new Uint8Array(await keyProvider.sign(encoder.encode(input)));
    requireProof(signature.length === 64 && await verifyWithKey(input, signature, verificationKey, alg), 'signing key mismatch');
    const time = now();
    requireProof(time < until && time <= proof.claims.iat + config.maxAgeSeconds
      && proof.claims.iat <= time + config.futureSkewSeconds, 'expired during signing');
    return `${input}.${toBase64Url(signature)}`;
  }, options);
}

/** Keep one state per resource server. Only the caller decides whether to retry. */
export interface DPoPResourceState {
  readonly origin: string;
  readonly nonce?: string;
  readonly algorithms?: readonly string[];
  readonly error?: string;
}

/** Parse the DPoP challenge separately from any Bearer or other challenges. */
export function readDPoPResourceResponse(request: Request, response: Response, previous?: DPoPResourceState): DPoPResourceState {
  const { origin } = new URL(request.url);
  requireProof(!response.redirected && (!response.url || new URL(response.url).origin === origin)
    && (!previous || previous.origin === origin), 'resource origin mismatch');
  const nonce = readDPoPNonce(response.headers);
  let algorithms = previous?.algorithms;
  let error: string | undefined;
  if (response.status === 401) {
    const authenticate = response.headers.get('WWW-Authenticate') ?? '';
    requireProof(authenticate.length <= 16384, 'challenge too large');
    let dpop = false;
    const params = new Map<string, string>();
    // Commas inside quoted auth-params do not separate challenges.
    for (const [part] of authenticate.matchAll(/(?:[^",]|"(?:[^"\\]|\\.)*")+/g)) {
      const field = part.trim();
      const scheme = /^([^\s=]+)(?:\s+(?!\s|=)|$)/.exec(field);
      if (scheme) dpop = scheme[1]!.toLowerCase() === 'dpop';
      if (!dpop) continue;
      const param = /^([\w-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s"]+))$/.exec(field.slice(scheme?.[0].length ?? 0));
      if (!param) continue;
      const name = param[1]!.toLowerCase();
      requireProof(!params.has(name), 'duplicate challenge parameter');
      params.set(name, param[2]?.replace(/\\(.)/g, '$1') ?? param[3]!);
    }
    error = params.get('error');
    if (error === 'use_dpop_nonce') requireProof(nonce, 'missing challenge nonce');
    const algs = params.get('algs');
    if (algs !== undefined) algorithms = Object.freeze(algs.split(/ +/));
  }
  return Object.freeze({ origin, nonce: nonce ?? previous?.nonce, algorithms, error });
}

/** Attach one resource proof to a request after client defaults have been applied. */
export async function attachDPoPProof(request: Request, options: Omit<DPoPSigner, 'nonce' | 'advertisedAlgorithms'> & VerificationOptions & {
  state?: DPoPResourceState;
  accessToken: string;
  expectedJkt: string;
  policy?: DPoPPolicy;
}): Promise<Request> {
  const headers = new Headers(request.headers);
  requireProof(!headers.has('Authorization') && !headers.has('DPoP'), 'conflicting credentials');
  requireProof(request.mode !== 'no-cors' && options.expectedJkt, 'missing binding or unsupported request mode');
  const { accessToken, state } = options;
  requireProof(!state || state.origin === new URL(request.url).origin, 'resource origin mismatch');
  const signal = options.signal ? AbortSignal.any([request.signal, options.signal]) : request.signal;
  const proof = await createDPoPProof({
    ...options, purpose: 'protected-resource', method: request.method, uri: request.url, accessToken,
    nonce: state?.nonce, advertisedAlgorithms: state?.algorithms, signal,
  });
  headers.set('Authorization', `DPoP ${accessToken}`);
  headers.set('DPoP', proof);
  return new Request(request, { headers, redirect: 'error', signal });
}

/** Verify possession and commit replay state only after local and caller checks succeed. */
export async function verifyDPoPProof(options: VerifyDPoPProofOptions): Promise<VerifiedDPoPProof> {
  const { purpose, method, uri, expectedNonce, checkAndRecord, validateToken } = options;
  const end = performance.now() + (options.timeoutMs ?? 30000);
  const config = configuration(options, purpose);
  requireProof(typeof checkAndRecord === 'function' && !('accessToken' in options)
    && (purpose === 'protected-resource' ? typeof validateToken === 'function' : validateToken === undefined), 'invalid verifier dependencies');
  const headers: [string, string][] = [];
  let compact: string | undefined;
  let authorization: string | undefined;
  let fieldSize = 0;
  for (const [name, value] of options.headers) {
    requireProof(typeof name === 'string' && typeof value === 'string', 'invalid field');
    fieldSize += name.length + value.length;
    requireProof(headers.length < 1024 && fieldSize <= 2 * 1024 * 1024, 'request fields too large');
    headers.push([name, value]);
    if (name.toLowerCase() === 'dpop') {
      requireProof(compact === undefined && value.length <= config.maxProofBytes, 'duplicate or oversized proof');
      compact = value;
    } else if (name.toLowerCase() === 'authorization') {
      requireProof(authorization === undefined && purpose !== 'standalone', 'unexpected authorization');
      authorization = value;
    }
  }
  requireProof(compact, 'missing proof');
  const token = purpose === 'protected-resource' ? /^DPoP +([^ ]+)$/i.exec(authorization ?? '')?.[1] : undefined;
  if (purpose === 'protected-resource') requireProof(token && token68.test(token), 'invalid authorization');
  if (purpose === 'token-endpoint') requireProof(!/^\s*(bearer|dpop)\b/i.test(authorization ?? ''), 'unexpected access token');
  return withVerificationBudget(async signal => {
    const { parts, header, payload, signature } = parseCompactJws(compact);
    const { key, proof } = inspect(header, parseJoseObject(payload), config, purpose);
    const { claims } = proof;
    let until = config.beforeSignature ? deadline(await config.beforeSignature(proof, signal)) : Infinity;
    requireProof(signature.length === 64 && await verifyWithKey(`${parts[0]}.${parts[1]}`, signature, key.verificationKey, key.alg), 'invalid signature');
    requireProof(claims.htm === method && !/[?#]/.test(claims.htu)
      && (config.rawPath ? claims.htu : target(claims.htu, false)) === config.htu, 'request mismatch');
    if (token) requireProof(claims.ath === await tokenHash(token), 'token hash mismatch');
    const expires = claims.iat + config.maxAgeSeconds;
    function fresh() {
      signal.throwIfAborted();
      requireProof(performance.now() < end, 'verification deadline exceeded');
      const time = now();
      requireProof(time <= expires && claims.iat <= time + config.futureSkewSeconds && time < until, 'stale proof or evidence');
    }
    fresh();
    if (typeof expectedNonce === 'function') {
      nonceValue(claims.nonce);
      until = Math.min(until, deadline(await expectedNonce(claims.nonce, signal)));
    } else requireProof(claims.nonce === expectedNonce, 'nonce mismatch');
    const jkt = await jwkThumbprint(key.verificationKey);
    if (validateToken && token) {
      fresh();
      const evidence = await validateToken(token, signal);
      requireProof(evidence?.jkt === jkt, 'token key mismatch');
      until = Math.min(until, deadline(evidence));
    }
    const verified = freeze({ ...proof, method, uri, purpose, headers, jkt });
    fresh();
    if (config.afterSignature) {
      until = Math.min(until, deadline(await config.afterSignature(verified, signal)));
      fresh();
    }
    const id = config.replayKey ? await config.replayKey(verified) : JSON.stringify([jkt, claims.jti]);
    const retainUntil = expires + config.replayGraceSeconds;
    requireProof(typeof id === 'string' && id && id.length <= 8192 && Number.isFinite(retainUntil), 'invalid replay entry');
    fresh();
    requireProof(await checkAndRecord(id, retainUntil, signal) === true, 'replayed proof or store unavailable');
    fresh();
    return Object.freeze({ ...proof, jkt });
  }, options);
}
