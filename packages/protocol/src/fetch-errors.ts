import { ParseError, ValidationError, VerificationCode, VerificationError } from './errors.ts';

/**
 * Classifies a JSON verification fetch failure, preserving its cause.
 * Fetchers must report HTTP failures as `VerificationError` with `HTTPError` and `httpStatus`,
 * TLS/HTTPS/redirect-host failures as non-transient `TLSError`, and other fetch-policy rejections as
 * non-transient `FetchPolicyDenied`. Pass invocation cancellation through separately.
 * Untyped failures are transport failures unless they identify TLS or malformed JSON/document data.
 */
export function classifyVerificationFetchError(cause: unknown, resourceType: 'jwks' | 'status' = 'jwks'): VerificationError {
  if (cause instanceof VerificationError &&
      cause.code !== VerificationCode.JWKSUnavailable && cause.code !== VerificationCode.StatusUnavailable &&
      !(cause.code === VerificationCode.TLSError && cause.transient)) return cause;

  // Native fetch commonly nests the actual TLS error in Error.cause.
  const seen = new Set<unknown>();
  for (let error = cause; error && typeof error === 'object' && !seen.has(error); error = (error as Error).cause) {
    seen.add(error);
    if (error instanceof VerificationError && (error.code === VerificationCode.FetchPolicyDenied
      || error.code === VerificationCode.TLSError && !error.transient)) {
      return new VerificationError(error.message, { code: error.code, cause });
    }
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string' && code !== 'ERR_TLS_HANDSHAKE_TIMEOUT' && /TLS|SSL|CERT|UNABLE_TO_VERIFY_LEAF_SIGNATURE/.test(code)) {
      return new VerificationError('HTTPS certificate or TLS failure', { code: VerificationCode.TLSError, cause });
    }
  }
  if (cause instanceof SyntaxError || cause instanceof ParseError || cause instanceof ValidationError) {
    return new VerificationError('invalid JSON verification response', { code: VerificationCode.RecordInvalid, cause });
  }
  return new VerificationError(`verification ${resourceType} fetch failed: ${cause instanceof Error ? cause.message : String(cause)}`, {
    code: resourceType === 'status' ? VerificationCode.StatusUnavailable : VerificationCode.JWKSUnavailable,
    transient: true, cause,
  });
}
