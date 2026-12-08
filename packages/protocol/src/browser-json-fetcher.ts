import { readBounded } from './doh-resolver.ts';
import { ArgumentError, VerificationCode, VerificationError } from './errors.ts';
import { classifyVerificationFetchError } from './fetch-errors.ts';
import type { JsonFetcher } from './identity-manager.ts';
import { normalizeFQDN } from './utils.ts';

const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;

/**
 * `fetchJson` for browsers: protocol JSON (JWKS, entity keys, status) over browser-validated HTTPS.
 *
 * Mirrors the Node transport's policy: HTTPS only, `allowedHost` (with `domainBoundary`) enforced on
 * the final URL after any redirects, HTTP 200 required, bounded body, 10-second deadline, and the
 * same error codes, including endpoint-specific unavailable errors via `resourceType` (default `jwks`).
 * Unexpected statuses carry `httpStatus`; only 408, 429, and 500–599 are transient.
 * It omits credentials and bypasses the HTTP cache. Browsers do not expose the
 * peer certificate, so results carry `tlsCert: null`: create the verifier with
 * `browserManagedTls: true`. Responses must allow CORS reads.
 *
 * It has none of the Node transport's private-address checks, so it throws in server runtimes
 * unless `serverRuntime: 'no-private-network'` asserts that the platform's fetch cannot reach
 * private networks (for example Cloudflare Workers). Workers need `compatibility_date` 2024-11-11
 * or later, which accepts the `cache` request option.
 */
export function createBrowserJsonFetcher(options: { serverRuntime?: 'no-private-network' } = {}): JsonFetcher {
  if (options.serverRuntime !== 'no-private-network'
    && typeof (globalThis as { process?: { versions?: { node?: unknown } } }).process?.versions?.node === 'string') {
    throw new ArgumentError("createBrowserJsonFetcher in a server runtime requires serverRuntime: 'no-private-network'; otherwise use the Node transport's fetchJson");
  }
  return async (rawUrl, opts) => {
    const allowed = (url: URL) => url.protocol === 'https:'
      && (!opts?.allowedHost || hostAllowed(url.hostname, opts.allowedHost, opts.domainBoundary));
    let url: URL;
    try { url = new URL(rawUrl); } catch { throw new VerificationError(`invalid URL: ${rawUrl}`, { code: VerificationCode.TLSError }); }
    if (!allowed(url)) {
      throw new VerificationError(`URL not permitted: ${rawUrl}`, { code: VerificationCode.TLSError });
    }
    if (url.username || url.password || rawUrl.includes('#')) {
      throw new VerificationError('URL credentials and fragments are not permitted', { code: VerificationCode.FetchPolicyDenied });
    }
    const signal = AbortSignal.any([...(opts?.signal ? [opts.signal] : []), AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);
    let response: Response;
    try {
      response = await fetch(url, { signal, credentials: 'omit', cache: 'no-store' });
    } catch (cause) {
      if (opts?.signal?.aborted) throw cause;
      throw classifyVerificationFetchError(cause, opts?.resourceType);
    }
    // Browsers hide intermediate redirect hops; the data's origin is the final URL.
    const finalUrl = new URL(response.url || url);
    if (!allowed(finalUrl)) {
      void response.body?.cancel().catch(() => {});
      throw new VerificationError(`redirect left the permitted host: ${response.url}`, { code: VerificationCode.TLSError });
    }
    if (finalUrl.username || finalUrl.password || (response.url || rawUrl).includes('#')) {
      void response.body?.cancel().catch(() => {});
      throw new VerificationError('redirect URL credentials and fragments are not permitted', { code: VerificationCode.FetchPolicyDenied });
    }
    if (response.status !== 200) {
      void response.body?.cancel().catch(() => {});
      throw new VerificationError(`unexpected HTTP status ${response.status}`, {
        code: VerificationCode.HTTPError, httpStatus: response.status,
      });
    }
    const maximum = opts?.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    let bytes: Uint8Array;
    try {
      bytes = await readBounded(response, maximum);
    } catch (cause) {
      if (opts?.signal?.aborted) throw cause;
      if ((cause as Error)?.message === `response exceeds ${maximum} bytes`) {
        throw new VerificationError(`response body exceeds ${maximum} byte limit`, { code: VerificationCode.RecordInvalid, cause });
      }
      throw classifyVerificationFetchError(cause, opts?.resourceType);
    }
    try {
      return { data: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), tlsCert: null };
    } catch (cause) {
      throw new VerificationError('response body is not valid JSON', { code: VerificationCode.RecordInvalid, cause });
    }
  };
}

/** Same rule as the Node transport: canonical names, label boundary, IP literals by exact match. */
function hostAllowed(host: string, allowedHost: string, domainBoundary = false): boolean {
  // Bounded quantifiers on a URL-parsed hostname; matching is linear.
  // nosemgrep: ajinabraham.njsscan.dos.regex_dos.regex_dos
  if (host.startsWith('[') || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return host === allowedHost;
  if (host.endsWith('.') !== allowedHost.endsWith('.')) return false;
  try {
    const canonicalHost = normalizeFQDN(host);
    const canonicalAllowed = normalizeFQDN(allowedHost);
    return canonicalHost === canonicalAllowed || (domainBoundary === true && canonicalHost.endsWith(`.${canonicalAllowed}`));
  } catch {
    return false;
  }
}
