import { VerificationCode, VerificationError, type JsonFetcher } from '@dnsid-ai/sdk';

/** Browser HTTPS authenticates the server; certificates are deliberately not fabricated. */
export const fetchJson: JsonFetcher = async (rawUrl, options) => {
  const url = new URL(rawUrl);
  const host = options?.allowedHost?.toLowerCase();
  const allowed = !host || url.hostname === host || (options?.domainBoundary && url.hostname.endsWith(`.${host}`));
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || !allowed) {
    throw new VerificationError('HTTPS destination is not allowed', { code: VerificationCode.TLSError });
  }
  const bytes = await fetchBytes(url, options?.maxResponseBytes ?? 256 * 1024, {
    signal: options?.signal,
    headers: { Accept: 'application/json' },
  });
  return { data: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), tlsCert: null };
};

export async function fetchBytes(url: URL, maximum: number, init: RequestInit = {}): Promise<Uint8Array> {
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw new Error('Expected an HTTPS URL');
  const signal = AbortSignal.any([...(init.signal ? [init.signal] : []), AbortSignal.timeout(10_000)]);
  const response = await fetch(url, { ...init, signal, redirect: 'error', credentials: 'omit', cache: 'no-store' });
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new VerificationError(`HTTP ${response.status}: ${url}`, {
      code: VerificationCode.HTTPError,
      transient: response.status === 429 || response.status >= 500,
    });
  }
  if (!response.body) throw new Error('Empty response body');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > maximum) {
        await reader.cancel();
        throw new Error(`Response exceeds ${maximum} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return bytes;
}
