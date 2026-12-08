/**
 * Node.js DNS and HTTPS transport for the DNSid protocol.
 *
 * Provides the concrete network layer consumed by `@dnsid-ai/core`:
 * DNS TXT resolvers for fetching identity records, SSRF-safe HTTPS JSON fetching
 * that captures the peer TLS certificate, and `fetch` factories that route
 * requests through a custom DNS server and/or CA bundle. Built on Node
 * built-ins (`node:dns`, `node:https`, `node:tls`, `node:net`) plus undici;
 * this package is Node-only and not usable in browsers.
 *
 * IMPORTANT limitation: these resolvers cannot determine DNSSEC validation
 * state. TXT lookups report `DNSSECState.UNKNOWN`; this package is not a
 * production DNSSEC validator. This package does not implement DNS-over-HTTPS;
 * see `createDohResolver` in `@dnsid-ai/protocol` (re-exported by `@dnsid-ai/sdk`).
 *
 * @packageDocumentation
 */
import * as dnsPromises from 'node:dns/promises';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as net from 'node:net';
import * as tls from 'node:tls';
import { Readable } from 'node:stream';
import { Agent, fetch as undiciFetch } from 'undici';
import type { Dispatcher } from 'undici';

import type { DNSResolver, TLSCertificate, TransportConfig, TXTRecord } from '@dnsid-ai/protocol';
import { ArgumentError, DNSSECState, VerificationCode, VerificationError, classifyVerificationFetchError, normalizeFQDN, normalizePrivateAddressHost } from '@dnsid-ai/protocol';
import { resolveTxtWithTtl } from './txt-wire.ts';

/** Minimal WHATWG-fetch-compatible function signature returned by the fetch factories. */
export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

/** Result of {@link fetchJson}: the parsed body plus the TLS certificate presented by the peer. */
export interface FetchResult {
  /** JSON-decoded response body. */
  data: unknown;
  /** Peer certificate details (expiry and DNS SANs) captured from the TLS session. */
  tlsCert: TLSCertificate;
}

/** Options controlling {@link fetchJson}. */
export interface HTTPSFetchOptions {
  /** Endpoint context for transport failures. Defaults to `jwks`; use `status` for status documents. */
  resourceType?: 'jwks' | 'status';
  /** Bypass local caches and revalidate upstream evidence. */
  revalidate?: boolean;
  /** Shared verification deadline/cancellation, including redirects. */
  signal?: AbortSignal;
  /** If set, the URL host (and every redirect host) must match this host exactly. */
  allowedHost?: string;
  /** With `allowedHost`, also accept subdomains of the allowed host (`*.allowedHost`). */
  domainBoundary?: boolean;
  /** Request timeout in milliseconds. Defaults to 10 000. */
  timeoutMs?: number;
  /** Path to a PEM CA bundle appended to the system root certificates. */
  caBundlePath?: string;
  /** Custom DNS server (`host`, `host:port`, or `[ipv6]:port`) used to resolve the target. */
  dnsServer?: string;
  /** Maximum accepted response body size in bytes. Defaults to 1 MiB. */
  maxResponseBytes?: number;
  /** Same as `TransportConfig.privateAddressHosts`: hostnames or `.suffix` entries that may resolve to loopback/private addresses. */
  privateAddressHosts?: readonly string[];
}

const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RESPONSE_BYTES = 1 * 1024 * 1024;
// Public HTTP User-Agent identifier, not an authentication username.
// nosemgrep: ajinabraham.njsscan.generic.hardcoded_secrets.node_username
const DNSID_USER_AGENT = 'dnsid-ts';

function httpsTransportError(cause: unknown): VerificationError {
  const err = cause as NodeJS.ErrnoException;
  const isTls = err.code === 'DEPTH_ZERO_SELF_SIGNED_CERT'
    || err.code === 'CERT_HAS_EXPIRED'
    || err.code === 'ERR_TLS_CERT_ALTNAME_INVALID'
    || err.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE';
  return new VerificationError(`HTTPS fetch failed: ${err.message}`, {
    code: VerificationCode.TLSError, transient: !isTls, cause,
  });
}

type RequestInitWithDuplex = RequestInit & { duplex?: 'half' };
type RequestInitWithDispatcher = RequestInitWithDuplex & { dispatcher: Dispatcher };

/** Shared configuration for the fetch and DNS resolver factories; the same type as `DnsidConfig.transport`. */
export type { TransportConfig };

/** Explicit exceptions for trusted test/private deployments using {@link createSsrfSafeFetch}. */
export interface SsrfSafeFetchOptions {
  /** Set false to preserve encoded response bytes and Content-Encoding, for signed-directory verification. Default: true. */
  decompress?: boolean;
  /**
   * Hostnames, or leading-dot suffixes such as `.test`, whose resolved RFC 1918/ULA private or
   * loopback addresses may be contacted. Link-local and other unsafe ranges remain blocked, IP-literal
   * URLs are never exempted, and nothing is allowed by default. Same semantics as
   * `TransportConfig.privateAddressHosts`.
   */
  privateAddressHosts?: readonly string[];
}

/**
 * Creates a fetch function honoring the transport configuration.
 *
 * With no custom DNS server or CA bundle this returns the global `fetch`
 * unchanged. Otherwise it returns an undici-backed fetch whose connections
 * resolve hostnames via the configured DNS server and/or trust the extra CA
 * bundle in addition to the system roots. Unlike {@link createSsrfSafeFetch},
 * the returned fetch applies no private-address filtering.
 *
 * @param config - DNS server and/or CA bundle overrides.
 * @returns A {@link FetchLike} suitable for passing to core verification APIs.
 *
 * @example
 * ```ts
 * import { createDnsidFetch, createDefaultDnsResolver } from '@dnsid-ai/transport';
 *
 * const config = { dnsServer: '1.1.1.1' };
 * const fetchImpl = createDnsidFetch(config);
 * const dnsResolver = createDefaultDnsResolver(config);
 *
 * const res = await fetchImpl('https://agent.example/.well-known/jwks.json');
 * const [records, dnssec] = await dnsResolver.fetchTXT('_dnsid.agent.example');
 * ```
 */
export function createDnsidFetch(config: TransportConfig): FetchLike {
  if (!config.dnsServer && !config.caBundlePath) {
    return globalThis.fetch.bind(globalThis);
  }

  const connect: Record<string, unknown> = {};
  if (config.dnsServer) connect.lookup = createLookup(config.dnsServer);
  if (config.caBundlePath) connect.ca = [...tls.rootCertificates, fs.readFileSync(config.caBundlePath, 'utf8')];

  return createFetchWithDispatcher(new Agent({ connect }) as Dispatcher);
}

/**
 * Creates the single-send transport consumed by HTTP signatures' responseTransport option.
 * Sends HTTPS once per call, without redirects, retries, caches, or content decoding, and
 * reuses keep-alive connections across calls. Returns the certificate of the connection
 * that carried this response. Request bodies are buffered and sent with Content-Length.
 * The signed client bounds body reads to 8 MiB; standalone consumers must also bound reads
 * and cancel rejected responses. DNS and additional CA settings follow createDnsidFetch;
 * private addresses are not filtered and proxy environment variables are not used.
 */
export function createResponseSignatureTransport(config: TransportConfig = {}): (request: Request) => Promise<{
  response: Response;
  peerCert: TLSCertificate;
}> {
  const lookup = config.dnsServer ? createLookup(config.dnsServer) : undefined;
  const ca = config.caBundlePath ? [...tls.rootCertificates, fs.readFileSync(config.caBundlePath, 'utf8')] : undefined;
  const agent = new https.Agent({ keepAlive: true, lookup, ca, rejectUnauthorized: true });
  return async request => {
    const url = new URL(request.url);
    if (url.protocol !== 'https:') throw new ArgumentError('response authentication requires HTTPS');
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS * 3)]);
    // Signed requests are already buffered for their digest; send a fixed length, not chunks.
    const content = request.body ? Buffer.from(await request.arrayBuffer()) : null;
    const headers = Object.fromEntries(request.headers);
    if (content) headers['content-length'] = String(content.length);
    return new Promise((resolve, reject) => {
      const outgoing = https.request(url, {
        agent, signal, method: request.method, headers,
      }, incoming => {
        const cert = (incoming.socket as tls.TLSSocket).getPeerCertificate();
        const peerCert: TLSCertificate = {
          notAfter: new Date(cert.valid_to),
          san: (cert.subjectaltname ?? '').split(', ').filter(s => s.startsWith('DNS:')).map(s => s.slice(4)),
        };
        const headers = new Headers();
        for (let i = 0; i < incoming.rawHeaders.length; i += 2) headers.append(incoming.rawHeaders[i]!, incoming.rawHeaders[i + 1]!);
        const status = incoming.statusCode!;
        if (status < 200 || status > 599) { incoming.destroy(); reject(new VerificationError('not a final HTTP response', { code: VerificationCode.SignatureInvalid })); return; }
        const noBody = request.method === 'HEAD' || [204, 205, 304].includes(status);
        const iterator = incoming[Symbol.asyncIterator]();
        let canceled = false;
        incoming.on('error', () => {});
        const body = noBody ? null : new ReadableStream<Uint8Array>({
          async pull(controller) {
            try {
              const { value, done } = await iterator.next();
              if (canceled) return;
              if (done) controller.close();
              else controller.enqueue(new Uint8Array(value));
            } catch (error) { if (!canceled) controller.error(error); }
          },
          cancel() { canceled = true; incoming.destroy(); outgoing.destroy(); },
        });
        if (noBody) incoming.resume();
        resolve({ response: new Response(body, { status, statusText: incoming.statusMessage, headers }), peerCert });
      });
      const fail = (cause: unknown) => reject(cause instanceof VerificationError ? cause : httpsTransportError(cause));
      outgoing.on('error', fail);
      outgoing.on('upgrade', (_response, socket) => { socket.destroy(); fail(new VerificationError('protocol upgrades are unsupported', { code: VerificationCode.SignatureInvalid })); });
      outgoing.on('connect', (_response, socket) => { socket.destroy(); fail(new VerificationError('tunnels are unsupported', { code: VerificationCode.SignatureInvalid })); });
      outgoing.end(content ?? undefined);
    });
  };
}

/**
 * Creates a fetch function that rejects connections to private, loopback,
 * link-local, and other non-routable addresses (SSRF protection).
 *
 * Every hostname is resolved (via the configured DNS server, or the system
 * resolver otherwise) and each resulting address is checked with
 * {@link isUnsafeIp} before connecting; requests resolving to an unsafe
 * address fail with a VerificationError (FetchPolicyDenied, surfaced through the
 * fetch rejection). Redirects are returned to the caller instead of followed
 * automatically so each destination can be explicitly policy-checked.
 *
 * @param config - Optional DNS server and/or CA bundle overrides.
 * @param options - Explicit hostname-scoped private-address exceptions for trusted test/private deployments.
 * @returns A {@link FetchLike} with address filtering applied on every lookup.
 */
export function createSsrfSafeFetch(config: TransportConfig = {}, options: SsrfSafeFetchOptions = {}): FetchLike {
  const privateAddressHosts = (options.privateAddressHosts ?? []).map(normalizePrivateAddressHost);
  const connect: Record<string, unknown> = { lookup: createSsrfSafeLookup(config.dnsServer, privateAddressHosts) };
  if (config.caBundlePath) connect.ca = [...tls.rootCertificates, fs.readFileSync(config.caBundlePath, 'utf8')];
  const dispatcher = new Agent({ connect });
  const fetchWithSafeLookup = createFetchWithDispatcher(dispatcher);
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (isUnsafeIp(url.hostname)) {
      throw new VerificationError(`unsafe target IP address: ${url.hostname}`, {
        code: VerificationCode.FetchPolicyDenied,
      });
    }
    if (options.decompress === false) {
      const { url: target, init: normalized } = normalizeFetchArgs(input, { ...init, redirect: 'manual' });
      const request = new Request(target, normalized);
      const targetUrl = new URL(request.url);
      const response = await dispatcher.request({
        origin: targetUrl.origin,
        path: targetUrl.pathname + targetUrl.search,
        method: request.method as Dispatcher.HttpMethod,
        headers: Object.fromEntries(request.headers),
        body: request.body ? Readable.fromWeb(request.body as unknown as import('node:stream/web').ReadableStream) : undefined,
        signal: request.signal,
      });
      const headers = new Headers();
      for (const [name, value] of Object.entries(response.headers)) {
        for (const item of Array.isArray(value) ? value : value === undefined ? [] : [value]) headers.append(name, item);
      }
      const noBody = request.method === 'HEAD' || [204, 205, 304].includes(response.statusCode);
      let body: ReadableStream<Uint8Array> | null = null;
      if (noBody) await response.body.dump();
      else {
        // Node's toWeb adapter can enqueue buffered data after cancellation closes its controller.
        const iterator = response.body[Symbol.asyncIterator]();
        let canceled = false;
        response.body.on('error', () => {});
        body = new ReadableStream<Uint8Array>({
          async pull(controller) {
            try {
              const { value, done } = await iterator.next();
              if (canceled) return;
              if (done) controller.close();
              else controller.enqueue(new Uint8Array(value));
            } catch (error) { if (!canceled) controller.error(error); }
          },
          cancel() {
            canceled = true;
            response.body.destroy();
          },
        });
      }
      return new Response(body, { status: response.statusCode, statusText: response.statusText, headers });
    }
    return fetchWithSafeLookup(input, { ...init, redirect: 'manual' });
  };
}

/** Wraps undici fetch so every request uses the given dispatcher (normalizing Request inputs). */
function createFetchWithDispatcher(dispatcher: Dispatcher): FetchLike {
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const { url, init: normalizedInit } = normalizeFetchArgs(input, init);
    const fetchInit: RequestInitWithDispatcher = { ...normalizedInit, dispatcher };
    const fetchWithDispatcher = undiciFetch as unknown as typeof globalThis.fetch;
    return fetchWithDispatcher(url, fetchInit as RequestInit);
  };
}

/**
 * Creates the DNS resolver used to fetch DNSid identity records (TXT).
 *
 * Uses the configured server, or queries Node's system DNS server list in order.
 * Wire replies supply remaining TXT TTLs; if those servers cannot answer, the
 * system TXT API is the fallback (TTL 0). DNSSEC state is always `UNKNOWN`.
 */
export function createDefaultDnsResolver(config: Pick<TransportConfig, 'dnsServer'>): DNSResolver {
  if (config.dnsServer) return createDnsResolverFromServer(config.dnsServer);
  const system = createSystemDnsResolver();
  return {
    async fetchTXT(name, options) {
      for (const server of dnsPromises.getServers()) {
        options?.signal?.throwIfAborted();
        try {
          const result = await createDnsResolverFromServer(server).fetchTXT(name, options);
          if (result[0].length) return result;
          break; // NXDOMAIN/NODATA: let the native resolver check scoped DNS routes.
        } catch (error) {
          if (options?.signal?.aborted) throw error;
        }
      }
      options?.signal?.throwIfAborted();
      // ponytail: getServers() can omit scoped/split DNS; use native TXT with TTL 0 when wire lookup fails.
      return system.fetchTXT(name, options);
    },
  };
}

/**
 * Creates a {@link DNSResolver} that queries a specific DNS server.
 *
 * Accepts `host`, `host:port`, or `[ipv6]:port`. A hostname (rather than an
 * IP literal) is resolved once via the system resolver on first use, then
 * cached for the resolver's lifetime. TXT answers carry the remaining TTL
 * (capped at one day) and `DNSSECState.UNKNOWN`; NXDOMAIN/NODATA yield an empty
 * record set, and other errors (including SERVFAIL) reject.
 *
 * @param server - DNS server address, optionally with port.
 */
export function createDnsResolverFromServer(server: string): DNSResolver {
  const parsed = parseDnsServer(server);
  if (!parsed) throw new ArgumentError('invalid DNS server');
  const port = Number(parsed.port ?? 53);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new ArgumentError(`invalid DNS server port: ${parsed.port}`);
  let hostPromise: Promise<string> | undefined;
  return {
    async fetchTXT(name: string, options?: { signal?: AbortSignal }): Promise<[TXTRecord[], DNSSECState]> {
      hostPromise ??= net.isIP(parsed.host) ? Promise.resolve(parsed.host) : dnsPromises.lookup(parsed.host).then(({ address }) => address).catch(cause => {
        // A missing resolver host is a transport failure, not an absent identity record.
        throw new VerificationError('DNS server hostname lookup failed', { code: VerificationCode.DNSResolution, transient: true, cause });
      });
      return resolveTxtWithTtl(name, await hostPromise, port, options?.signal);
    },
  };
}

/**
 * Fetches a JSON document over HTTPS with strict transport checks, returning
 * the parsed body together with the peer TLS certificate.
 *
 * Enforces: HTTPS-only URLs, optional host pinning via `allowedHost` (with
 * optional subdomain boundary), SSRF-safe address resolution, at most 5
 * same-policy HTTPS redirects, an expected 200 status, and a bounded response
 * body size. All lookups route through `opts.dnsServer` when provided.
 *
 * @param url - Absolute HTTPS URL to fetch.
 * @param opts - Transport constraints; see {@link HTTPSFetchOptions}.
 * @returns The parsed JSON body and captured TLS certificate.
 * @throws VerificationError with non-transient `TLSError` for TLS/HTTPS/redirect-host failures;
 *   non-transient `FetchPolicyDenied` for destination-address, credentials, fragment, or redirect-count denials;
 *   transient `JWKSUnavailable` (or `StatusUnavailable` with `resourceType: 'status'`) for
 *   DNS/connect/timeouts or interrupted reads; `HTTPError` with `httpStatus` for unexpected
 *   responses (only 408, 429, and 500–599 are transient); non-transient `RecordInvalid` for
 *   malformed JSON or a response-size violation. Underlying failures are retained as causes.
 *   Invocation cancellation is passed through separately from per-request timeouts.
 */
export function fetchJson(url: string, opts?: HTTPSFetchOptions): Promise<FetchResult> {
  return fetchWithRedirects(url, opts ?? {}, 0).catch(cause => {
    if (opts?.signal?.aborted || cause instanceof ArgumentError) throw cause;
    throw classifyVerificationFetchError(cause, opts?.resourceType);
  });
}

/**
 * Splits a DNS server string into host and optional port.
 *
 * Supports `host`, `host:port`, and `[ipv6]:port`. Unbracketed strings
 * containing multiple colons (bare IPv6 literals) are returned whole as
 * `host`, which callers pass through to Node unchanged.
 */
export function parseDnsServer(server: string): { host: string; port?: string } | null {
  const bracket = server.match(/^\[([^\]]+)](?::(\d+))?$/);
  if (bracket) return { host: bracket[1]!, port: bracket[2] };
  const idx = server.lastIndexOf(':');
  if (idx > -1 && server.indexOf(':') === idx) {
    return { host: server.slice(0, idx), port: server.slice(idx + 1) };
  }
  return { host: server };
}

/** Formats a resolved address (bracketing IPv6) with an optional port for `Resolver.setServers`. */
export function formatDnsServer(address: string, port?: string): string {
  const host = net.isIP(address) === 6 ? `[${address}]` : address;
  return port ? `${host}:${port}` : host;
}

/**
 * Creates a Node `lookup` function that resolves A/AAAA records via the given
 * DNS server instead of the system resolver.
 *
 * A hostname-form server is itself resolved once via the system resolver and
 * cached. Suitable for `https.RequestOptions.lookup` or an undici connect
 * option. The callback receives an `Error` when no A/AAAA records exist.
 *
 * @param dnsServer - DNS server address (`host`, `host:port`, or `[ipv6]:port`).
 */
export function createLookup(dnsServer: string): NonNullable<https.RequestOptions['lookup']> {
  let resolverPromise: Promise<dnsPromises.Resolver> | null = null;
  async function resolver(): Promise<dnsPromises.Resolver> {
    resolverPromise ??= (async () => {
      const parsed = parseDnsServer(dnsServer);
      const server = parsed && !net.isIP(parsed.host)
        ? formatDnsServer((await dnsPromises.lookup(parsed.host)).address, parsed.port)
        : dnsServer;
      const r = new dnsPromises.Resolver();
      r.setServers([server]);
      return r;
    })();
    return resolverPromise;
  }

  return (hostname, opts, cb) => {
    const family = typeof opts === 'object' ? opts.family : opts;
    const all = typeof opts === 'object' && opts.all;
    void (async () => {
      const r = await resolver();
      const addresses = family === 6
        ? (await r.resolve6(hostname)).map(address => ({ address, family: 6 as const }))
        : family === 4
          ? (await r.resolve4(hostname)).map(address => ({ address, family: 4 as const }))
          : [
              ...(await r.resolve4(hostname).catch(() => [])).map(address => ({ address, family: 4 as const })),
              ...(await r.resolve6(hostname).catch(() => [])).map(address => ({ address, family: 6 as const })),
            ];
      if (addresses.length === 0) throw new Error(`no A/AAAA records for ${hostname}`);
      if (all) cb(null, addresses);
      else {
        const first = addresses[0]!;
        cb(null, first.address, first.family);
      }
    })().catch(err => cb(err as NodeJS.ErrnoException, '', 0));
  };
}

/**
 * Like {@link createLookup} but rejects any resolved address that
 * {@link isUnsafeIp} flags, surfacing a VerificationError (FetchPolicyDenied) through
 * the lookup callback. Falls back to the system resolver when no DNS server
 * is configured.
 */
function createSsrfSafeLookup(
  dnsServer?: string,
  privateAddressHosts: readonly string[] = [],
): NonNullable<https.RequestOptions['lookup']> {
  let resolverPromise: Promise<dnsPromises.Resolver> | null = null;
  async function customResolver(): Promise<dnsPromises.Resolver> {
    if (!dnsServer) throw new Error('no custom DNS server configured');
    resolverPromise ??= (async () => {
      const parsed = parseDnsServer(dnsServer);
      const server = parsed && !net.isIP(parsed.host)
        ? formatDnsServer((await dnsPromises.lookup(parsed.host)).address, parsed.port)
        : dnsServer;
      const r = new dnsPromises.Resolver();
      r.setServers([server]);
      return r;
    })();
    return resolverPromise;
  }

  return (hostname, opts, cb) => {
    const rawFamily = typeof opts === 'object' ? opts.family : opts;
    const family = rawFamily === 'IPv4' ? 4 : rawFamily === 'IPv6' ? 6 : rawFamily;
    const all = typeof opts === 'object' && opts.all;
    void (async () => {
      const addresses = await resolveAddresses(hostname, family, dnsServer ? await customResolver() : undefined);
      const unsafe = addresses.find(({ address }) => isUnsafeIp(address));
      if (unsafe && !(privateAddressHostMatches(hostname, privateAddressHosts) && addresses.every(({ address }) => isPrivateOrLoopbackIp(address)))) {
        throw new VerificationError(`unsafe resolved IP address for ${hostname}: ${unsafe.address}`, {
          code: VerificationCode.FetchPolicyDenied,
        });
      }
      if (all) cb(null, addresses);
      else {
        const first = addresses[0]!;
        cb(null, first.address, first.family);
      }
    })().catch(err => cb(err as NodeJS.ErrnoException, '', 0));
  };
}

/**
 * True when `hostname` matches a normalized `privateAddressHosts` entry: exactly, or on a
 * DNS-label boundary under a leading-dot suffix (`.test` matches `test` and `a.test`, not
 * `evil-test` or `a.test.example`). Case-insensitive; ignores a trailing dot.
 */
function privateAddressHostMatches(hostname: string, privateAddressHosts: readonly string[]): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  return privateAddressHosts.some(entry => entry.startsWith('.')
    ? host === entry.slice(1) || host.endsWith(entry)
    : host === entry);
}

/** Resolves a hostname to A/AAAA addresses (passing IP literals through), throwing when none exist. */
async function resolveAddresses(
  hostname: string,
  family: number | undefined,
  resolver?: dnsPromises.Resolver,
): Promise<Array<{ address: string; family: 4 | 6 }>> {
  const ipFamily = net.isIP(hostname);
  if (ipFamily === 4 || ipFamily === 6) return [{ address: hostname, family: ipFamily }];

  if (!resolver) {
    const records = await dnsPromises.lookup(hostname, { all: true, family: family === 4 || family === 6 ? family : 0 });
    if (records.length === 0) throw new Error(`no A/AAAA records for ${hostname}`);
    return records.map(({ address, family: recordFamily }) => ({ address, family: recordFamily as 4 | 6 }));
  }

  const addresses = family === 6
    ? (await resolver.resolve6(hostname)).map(address => ({ address, family: 6 as const }))
    : family === 4
      ? (await resolver.resolve4(hostname)).map(address => ({ address, family: 4 as const }))
      : [
          ...(await resolver.resolve4(hostname).catch(() => [])).map(address => ({ address, family: 4 as const })),
          ...(await resolver.resolve6(hostname).catch(() => [])).map(address => ({ address, family: 6 as const })),
        ];
  if (addresses.length === 0) throw new Error(`no A/AAAA records for ${hostname}`);
  return addresses;
}

/**
 * True if an IP address must not be contacted by SSRF-safe transports:
 * private, loopback, link-local, CGN, documentation, multicast, reserved,
 * 6to4/Teredo, and IPv4-mapped/compatible or well-known NAT64 (64:ff9b::/96)
 * IPv6 forms of any of these. The rest of 64:ff9b::/32, including the RFC 8215
 * local-use prefix 64:ff9b:1::/48, is always unsafe.
 * Malformed IP-shaped input is treated as unsafe; non-IP strings return false.
 */
export function isUnsafeIp(address: string): boolean {
  let host = address;
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const zoneIndex = host.indexOf('%');
  const normalized = zoneIndex === -1 ? host : host.slice(0, zoneIndex);
  const family = net.isIP(normalized);
  if (family === 4) return isUnsafeIpv4(normalized);
  if (family === 6) return isUnsafeIpv6(normalized);
  return false;
}

function isPrivateOrLoopbackIp(address: string): boolean {
  let host = address;
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const zoneIndex = host.indexOf('%');
  const normalized = zoneIndex === -1 ? host : host.slice(0, zoneIndex);
  const family = net.isIP(normalized);
  if (family === 4) {
    const [a, b] = normalized.split('.').map(Number) as [number, number, number, number];
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  if (family !== 6) return false;
  const bytes = ipv6ToBytes(normalized);
  if (!bytes) return false;
  const mapped = ipv4FromMappedIpv6(bytes) ?? ipv4FromCompatibleIpv6(bytes);
  if (mapped) return isPrivateOrLoopbackIp(mapped);
  const loopback = bytes.slice(0, 15).every(byte => byte === 0) && bytes[15] === 1;
  return loopback || (bytes[0]! & 0xfe) === 0xfc;
}

/** True if a dotted-quad IPv4 address is malformed or in a non-routable/reserved range. */
function isUnsafeIpv4(address: string): boolean {
  const octets = address.split('.').map(part => Number(part));
  if (octets.length !== 4 || octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) return true;
  const [a, b, c] = octets as [number, number, number, number];
  return a === 0
    || a === 10
    || a === 127
    || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168)
    || (a === 100 && b >= 64 && b <= 127)
    || (a === 192 && b === 0 && c === 0)
    || (a === 192 && b === 0 && c === 2)
    || (a === 198 && (b === 18 || b === 19))
    || (a === 198 && b === 51 && c === 100)
    || (a === 203 && b === 0 && c === 113)
    || (a >= 224 && a <= 239)
    || a >= 240;
}

/** True if an IPv6 address is malformed, non-routable, or wraps an unsafe IPv4 address. */
function isUnsafeIpv6(address: string): boolean {
  const bytes = ipv6ToBytes(address);
  if (!bytes) return true;

  const mapped = ipv4FromMappedIpv6(bytes);
  if (mapped) return isUnsafeIpv4(mapped);
  const compatible = ipv4FromCompatibleIpv6(bytes);
  if (compatible) return isUnsafeIpv4(compatible);
  // RFC 6052 well-known NAT64 prefix: a NAT64 gateway connects to the embedded
  // IPv4 address, so that address gets the IPv4 policy. RFC 6052 section 3.1
  // forbids the prefix for non-global IPv4, but an attacker can still publish
  // such AAAA records. Other 64:ff9b::/32 space maps network-specific or
  // unassigned addresses and is rejected.
  if (bytes[0] === 0x00 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b) {
    const nat64 = bytes.slice(4, 12).every(byte => byte === 0);
    return nat64 ? isUnsafeIpv4(bytes.slice(12, 16).join('.')) : true;
  }

  const first = bytes[0]!;
  const second = bytes[1]!;
  const allZero = bytes.every(byte => byte === 0);
  const loopback = bytes.slice(0, 15).every(byte => byte === 0) && bytes[15] === 1;
  return allZero
    || loopback
    || (first & 0xfe) === 0xfc // unique local fc00::/7
    || (first === 0xfe && (second & 0xc0) === 0x80) // link-local fe80::/10
    || first === 0xff // multicast ff00::/8
    || (first === 0x20 && second === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) // documentation
    || (first === 0x20 && second === 0x02) // 6to4
    || (first === 0x20 && second === 0x01 && bytes[2] === 0x00 && bytes[3] === 0x00); // Teredo
}

/** Extracts the embedded IPv4 address from an IPv4-mapped IPv6 address (::ffff:a.b.c.d), if any. */
function ipv4FromMappedIpv6(bytes: number[]): string | null {
  const isMapped = bytes.slice(0, 10).every(byte => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  if (!isMapped) return null;
  return bytes.slice(12, 16).join('.');
}

/** Extracts the embedded IPv4 address from an IPv4-compatible IPv6 address (::a.b.c.d), if any. */
function ipv4FromCompatibleIpv6(bytes: number[]): string | null {
  const isCompatible = bytes.slice(0, 12).every(byte => byte === 0);
  if (!isCompatible) return null;
  return bytes.slice(12, 16).join('.');
}

/** Parses an IPv6 literal (including `::` compression and embedded IPv4) into 16 bytes, or null. */
function ipv6ToBytes(address: string): number[] | null {
  let normalized = address;
  const embeddedIpv4Start = address.lastIndexOf(':');
  if (embeddedIpv4Start !== -1) {
    const embeddedIpv4 = address.slice(embeddedIpv4Start + 1);
    if (embeddedIpv4.includes('.')) {
      const octets = embeddedIpv4.split('.').map(part => Number(part));
      if (octets.length !== 4 || octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) return null;
      normalized = `${address.slice(0, embeddedIpv4Start + 1)}${((octets[0]! << 8) | octets[1]!).toString(16)}:${((octets[2]! << 8) | octets[3]!).toString(16)}`;
    }
  }

  const halves = normalized.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = halves.length === 2 ? 8 - left.length - right.length : 0;
  const groups = halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (missing < 0 || groups.length !== 8) return null;

  const bytes: number[] = [];
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    const value = Number.parseInt(group, 16);
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }
  return bytes;
}

/** Flattens a Request input into url + init (setting duplex for bodies) so undici accepts it. */
function normalizeFetchArgs(input: RequestInfo | URL, init?: RequestInit): { url: string | URL; init: RequestInitWithDuplex } {
  if (input instanceof Request) {
    const normalized: RequestInitWithDuplex = {
      method: input.method,
      headers: input.headers,
      body: input.body,
      cache: input.cache,
      credentials: input.credentials,
      integrity: input.integrity,
      keepalive: input.keepalive,
      mode: input.mode,
      redirect: input.redirect,
      referrer: input.referrer,
      referrerPolicy: input.referrerPolicy,
      signal: input.signal,
      ...init,
    };
    if (normalized.body) normalized.duplex = 'half';
    return { url: input.url, init: normalized };
  }
  return { url: input, init: init ?? {} };
}

/** Wraps a `resolveTxt`-capable resolver (system by default) as a {@link DNSResolver}. */
function createSystemDnsResolver(resolver: Pick<typeof dnsPromises, 'resolveTxt'> = dnsPromises): DNSResolver {
  return {
    async fetchTXT(name: string): Promise<[TXTRecord[], DNSSECState]> {
      return fetchTxtViaSystem(name, resolver);
    },
  };
}

/**
 * Fetches TXT records for a name without inventing a cache lifetime.
 *
 * The system DNS API exposes no DNSSEC information, so the state is always
 * `UNKNOWN`. Missing names/records (`ENODATA`/`ENOTFOUND`) yield an empty
 * set; other DNS errors (including SERVFAIL) are rethrown.
 */
async function fetchTxtViaSystem(
  name: string,
  resolver: Pick<typeof dnsPromises, 'resolveTxt'>,
): Promise<[TXTRecord[], DNSSECState]> {
  try {
    const records = await resolver.resolveTxt(name);
    // ponytail: resolveTxt omits remaining TTLs; use a TTL-aware resolver to enable SDK caching.
    return [records.map(strings => ({ strings, ttl: 0 })), DNSSECState.UNKNOWN];
  } catch (err) {
    const nodeErr = err as NodeJS.ErrnoException;
    switch (nodeErr.code) {
      case 'ENODATA':
      case 'ENOTFOUND':
        return [[], DNSSECState.UNKNOWN];
      default:
        throw err;
    }
  }
}

/**
 * True if a fetch, or a redirect hop, to `host` stays on `allowedHost`: equal to it or, when
 * `domainBoundary` is set, at or under it on a DNS-label boundary.
 *
 * Both names are compared in the canonical form produced by `normalizeFQDN` (UTS 46 mapping,
 * A-label encoding, ASCII lowercase), the name that is resolved and presented as TLS SNI, so
 * the boundary is enforced on exactly the name that will be dialed regardless of how a caller
 * spelled `allowedHost`. A trailing dot is not canonicalized away: both sides must agree on it.
 * An IP literal host matches only an `allowedHost` spelled exactly as the URL parser serializes
 * it (dotted-quad IPv4, bracketed compressed lowercase IPv6), and never on a domain boundary:
 * an address has no parent domain, so "4.3.2.1" is not "under" "3.2.1". A host that is
 * neither a valid DNS name nor an IP literal is never allowed.
 */
function hostAllowed(host: string, allowedHost: string, domainBoundary = false): boolean {
  if (isIpLiteral(host)) return host === allowedHost;
  if (host.endsWith('.') !== allowedHost.endsWith('.')) return false;
  let canonicalHost: string;
  let canonicalAllowed: string;
  try {
    canonicalHost = normalizeFQDN(host);
    canonicalAllowed = normalizeFQDN(allowedHost);
  } catch {
    return false;
  }
  return canonicalHost === canonicalAllowed || (domainBoundary && canonicalHost.endsWith(`.${canonicalAllowed}`));
}

/** True for an IPv4 literal or a bracketed IPv6 literal, as WHATWG `URL.hostname` yields them. */
function isIpLiteral(host: string): boolean {
  if (host.startsWith('[') && host.endsWith(']')) return net.isIPv6(host.slice(1, -1));
  return net.isIPv4(host);
}

/**
 * Agent for protocol fetches (JWKS, entity key set, status). It never caches
 * TLS sessions: on a resumed TLS 1.3 session the server sends no Certificate
 * message and Node's `getPeerCertificate()` returns `{}`, so a verifier that
 * reconnects after an idle keep-alive socket closes (typical of a process
 * that verifies every few seconds) would record an empty certificate and
 * treat the identity evidence as expired. A full handshake on each new
 * connection is the price of always seeing the peer certificate.
 */
const protocolAgent = new https.Agent({ keepAlive: true, maxCachedSessions: 0 });

/**
 * Recursive worker behind {@link fetchJson}: validates the URL against the
 * transport policy, performs the HTTPS GET with an SSRF-safe lookup, follows
 * up to 5 policy-checked HTTPS redirects, enforces the body size limit, and
 * captures the peer certificate. All failures reject with VerificationError.
 */

function fetchWithRedirects(url: string, opts: HTTPSFetchOptions, depth: number): Promise<FetchResult> {
  if (depth > 5) {
    return Promise.reject(new VerificationError('too many redirects', { code: VerificationCode.FetchPolicyDenied }));
  }

  let urlObj: URL;
  try {
    urlObj = new URL(url);
  } catch {
    return Promise.reject(new VerificationError(`invalid URL: ${url}`, { code: VerificationCode.TLSError }));
  }

  if (urlObj.protocol !== 'https:') {
    return Promise.reject(new VerificationError('only HTTPS URLs are permitted', { code: VerificationCode.TLSError }));
  }
  if (urlObj.username || urlObj.password || url.includes('#')) {
    return Promise.reject(new VerificationError('URL credentials and fragments are not permitted', { code: VerificationCode.FetchPolicyDenied }));
  }
  if (opts.allowedHost && !hostAllowed(urlObj.hostname, opts.allowedHost, opts.domainBoundary)) {
    return Promise.reject(new VerificationError(
      `URL host not permitted: expected ${opts.allowedHost}, got ${urlObj.hostname}`,
      { code: VerificationCode.TLSError },
    ));
  }
  if (isUnsafeIp(urlObj.hostname)) {
    return Promise.reject(new VerificationError(`unsafe HTTPS target IP address: ${urlObj.hostname}`, {
      code: VerificationCode.FetchPolicyDenied,
    }));
  }

  return new Promise<FetchResult>((resolve, reject) => {
    const requestOptions: https.RequestOptions = {
      agent: protocolAgent,
      signal: opts.signal,
      rejectUnauthorized: true,
      headers: {
        'User-Agent': DNSID_USER_AGENT,
        ...(opts.revalidate ? { 'Cache-Control': 'no-cache' } : {}),
      },
      lookup: createSsrfSafeLookup(opts.dnsServer, (opts.privateAddressHosts ?? []).map(normalizePrivateAddressHost)),
    };
    if (opts.caBundlePath) requestOptions.ca = [...tls.rootCertificates, fs.readFileSync(opts.caBundlePath, 'utf8')];

    const req = https.get(url, requestOptions, (res) => {
      if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        const location = res.headers.location;
        let redirectUrl: URL;
        try {
          redirectUrl = new URL(location, url);
        } catch {
          res.resume();
          return reject(new VerificationError(`invalid redirect URL: ${location}`, { code: VerificationCode.TLSError }));
        }
        if (redirectUrl.protocol !== 'https:') {
          res.resume();
          return reject(new VerificationError('redirect to non-HTTPS URL', { code: VerificationCode.TLSError }));
        }
        if (opts.allowedHost && !hostAllowed(redirectUrl.hostname, opts.allowedHost, opts.domainBoundary)) {
          res.resume();
          return reject(new VerificationError(
            `redirect changes host: expected ${opts.allowedHost}, got ${redirectUrl.hostname}`,
            { code: VerificationCode.TLSError },
          ));
        }
        res.resume();
        return fetchWithRedirects(redirectUrl.toString(), opts, depth + 1).then(resolve, reject);
      }

      if (res.statusCode !== 200) {
        res.resume();
        return reject(new VerificationError(
          `unexpected HTTP status ${res.statusCode}`,
          { code: VerificationCode.HTTPError, httpStatus: res.statusCode },
        ));
      }

      const socket = res.socket as tls.TLSSocket;
      const peerCert = socket.getPeerCertificate();
      const san: string[] = [];
      if (peerCert.subjectaltname) {
        for (const part of peerCert.subjectaltname.split(', ')) {
          if (part.startsWith('DNS:')) san.push(part.slice(4));
        }
      }
      const tlsCert: TLSCertificate = { notAfter: new Date(peerCert.valid_to), san };

      const maxBodyBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
      const contentLength = Number(res.headers['content-length']);
      if (Number.isFinite(contentLength) && contentLength > maxBodyBytes) {
        res.resume();
        return reject(new VerificationError(
          `response body exceeds ${maxBodyBytes} byte limit`,
          { code: VerificationCode.RecordInvalid, cause: new RangeError('Content-Length exceeds response limit') },
        ));
      }

      let body = '';
      let bodyBytes = 0;
      let tooLarge = false;
      res.setEncoding('utf8');
      res.on('data', (chunk: string) => {
        if (tooLarge) return;
        bodyBytes += Buffer.byteLength(chunk, 'utf8');
        if (bodyBytes > maxBodyBytes) {
          tooLarge = true;
          req.destroy();
          return reject(new VerificationError(
            `response body exceeds ${maxBodyBytes} byte limit`,
            { code: VerificationCode.RecordInvalid, cause: new RangeError('decoded response exceeds limit') },
          ));
        }
        body += chunk;
      });
      res.on('end', () => {
        try {
          resolve({ data: JSON.parse(body), tlsCert });
        } catch (cause) {
          reject(new VerificationError('response body is not valid JSON', { code: VerificationCode.RecordInvalid, cause }));
        }
      });
      res.on('error', reject);
    });

    const timeoutMs = opts.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    req.setTimeout(timeoutMs, () => {
      req.destroy();
      reject(Object.assign(new Error(`request timed out after ${timeoutMs}ms`), { code: 'ETIMEDOUT' }));
    });

    req.on('error', reject);
  });
}
