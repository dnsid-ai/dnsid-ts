import assert from 'node:assert/strict';
import { request } from 'node:http';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';
import {
  C2spTlogError, createFetchBackedC2spResourceFetcher, requiredC2spResourceFetchGuarantees,
} from '@dnsid-ai/log-c2sp-tlog';

export function createLocalPublicFetcher(registryUrl: string) {
  const base = new URL(registryUrl);
  const host = base.hostname.replace(/^\[|\]$/g, '');
  assert(base.protocol === 'http:' && isIP(host)
    && (host.startsWith('127.') || host === '::1')
    && base.pathname === '/' && !base.search && !base.hash && !base.username && !base.password,
  'this development example requires an HTTP loopback IP URL, e.g. http://127.0.0.1:8080');

  // Development only: pin public HTTPS reads to this HTTP loopback listener, preserving Host.
  // No DNS lookup, redirects, cookies, or authorization headers reach the advertised host.
  return createFetchBackedC2spResourceFetcher(async (input, init) => {
    assert(!init?.method || init.method === 'GET', 'local public transport accepts only GET');
    const advertised = new URL(input instanceof Request ? input.url : input);
    const target = new URL(base);
    target.pathname = advertised.pathname;
    target.search = advertised.search;
    return new Promise<Response>((resolve, reject) => {
      const req = request(target, {
        method: 'GET', signal: init?.signal ?? undefined,
        headers: { Host: advertised.host, 'Cache-Control': 'no-cache' },
      }, response => {
        const status = response.statusCode!;
        if (status !== 200) {
          response.resume();
          reject(new C2spTlogError(`local public read failed: HTTP ${status}`, {
            status, transient: status === 408 || status === 429 || status >= 500,
          }));
          return;
        }
        resolve(new Response(Readable.toWeb(response) as ReadableStream<Uint8Array>));
      });
      req.on('error', reject);
      req.end();
    });
  }, requiredC2spResourceFetchGuarantees());
}
