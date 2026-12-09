import { generateKeyPairSync } from 'node:crypto';
import packet from 'dns-packet';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ArgumentError, createBrowserJsonFetcher, createDohResolver, DNSSECState, IdentityManager, VerificationError, type DnsIdJWK } from '@dnsid-ai/protocol';
import { createBrowserC2spResourceFetcher, validateC2spResourceFetcher } from '@dnsid-ai/log-c2sp-tlog';
import { currentProfileFixture } from './helpers/current-profile.ts';

const name = '_dnsid.agent.example';
const endpoint = 'https://doh.example/dns-query';
type Reply = (query: packet.Packet) => Uint8Array | Response;
const txt = (owner: string, ttl: number, ...strings: string[]): packet.TxtAnswer =>
  ({ type: 'TXT', name: owner, class: 'IN', ttl, data: strings.map(s => Buffer.from(s)) });
const cname = (owner: string, target: string, ttl = 300): packet.StringAnswer =>
  ({ type: 'CNAME', name: owner, class: 'IN', ttl, data: target });
const reply = (query: packet.Packet, answers: packet.Answer[] = [], flags = 0) =>
  packet.encode({ type: 'response', id: query.id, flags, questions: query.questions, answers });

function stubDoh(...replies: Reply[]) {
  const fetch = vi.fn(async (url: URL, init: RequestInit) => {
    expect(init).toMatchObject({ redirect: 'manual', credentials: 'omit', cache: 'no-store' });
    const query = packet.decode(Buffer.from(url.searchParams.get('dns')!, 'base64url'));
    const body = replies.shift()!(query);
    return body instanceof Response ? body : new Response(new Uint8Array(body));
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

/** One TXT answer whose owner is a compression pointer (dns-packet never compresses). */
function pointerAnswer(query: packet.Packet, target: number | 'forward'): Buffer {
  const head = reply(query);
  head.writeUInt16BE(1, 6);
  const rr = [0xc0, target === 'forward' ? head.length + 2 : target, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, 0x78];
  return Buffer.concat([head, Buffer.from(rr)]);
}

afterEach(() => { vi.unstubAllGlobals(); });

describe('createDohResolver', () => {
  it('requires an HTTPS endpoint without credentials or fragment', () => {
    for (const bad of ['http://doh.example/q', 'https://u:p@doh.example/q', 'https://doh.example/q#x', 'not a url']) {
      expect(() => createDohResolver(bad)).toThrow(ArgumentError);
    }
  });

  it('returns TXT chunks with capped TTLs and maps AD to VALID', async () => {
    const fetch = stubDoh(q => reply(q, [txt(name, 90000, 'v=a', 'b')], packet.AUTHENTIC_DATA));
    const [records, state] = await createDohResolver(endpoint).fetchTXT(name);
    expect(records).toEqual([{ strings: ['v=a', 'b'], ttl: 86400 }]);
    expect(state).toBe(DNSSECState.VALID);
    const query = packet.decode(Buffer.from(fetch.mock.calls[0]![0].searchParams.get('dns')!, 'base64url'));
    expect(query.questions).toEqual([{ name, type: 'TXT', class: 'IN' }]);
  });

  it('reports UNKNOWN without AD and empty answers for NXDOMAIN and NODATA', async () => {
    stubDoh(q => reply(q, [txt(name, 60, 'x')]), q => reply(q, [], 3), q => reply(q));
    const resolver = createDohResolver(endpoint);
    expect(await resolver.fetchTXT(name)).toEqual([[{ strings: ['x'], ttl: 60 }], DNSSECState.UNKNOWN]);
    expect(await resolver.fetchTXT(name)).toEqual([[], DNSSECState.UNKNOWN]);
    expect(await resolver.fetchTXT(name)).toEqual([[], DNSSECState.UNKNOWN]);
  });

  it('follows CNAME chains, re-queries uncovered targets, and requires AD on every hop', async () => {
    stubDoh(
      q => reply(q, [cname(name, 'b.example', 30)], packet.AUTHENTIC_DATA),
      q => { expect(q.questions![0]!.name).toBe('b.example'); return reply(q, [txt('b.example', 600, 'y')]); },
    );
    expect(await createDohResolver(endpoint).fetchTXT(name)).toEqual([[{ strings: ['y'], ttl: 30 }], DNSSECState.UNKNOWN]);
  });

  it('rejects CNAME loops and chains longer than eight hops', async () => {
    stubDoh(q => reply(q, [cname(name, 'a.example'), cname('a.example', name)]));
    await expect(createDohResolver(endpoint).fetchTXT(name)).rejects.toThrow('invalid DNS TXT response');
    const chain = Array.from({ length: 9 }, (_, i) => cname(i ? `h${i}.example` : name, `h${i + 1}.example`));
    stubDoh(q => reply(q, chain));
    await expect(createDohResolver(endpoint).fetchTXT(name)).rejects.toThrow('invalid DNS TXT response');
  });

  it('rejects SERVFAIL, HTTP errors, and oversized responses', async () => {
    stubDoh(q => reply(q, [], 2), () => new Response('no', { status: 503 }), () => new Response(null, { status: 302 }), () => new Uint8Array(70_000));
    const resolver = createDohResolver(endpoint);
    await expect(resolver.fetchTXT(name)).rejects.toThrow('RCODE 2');
    await expect(resolver.fetchTXT(name)).rejects.toThrow('HTTP 503');
    await expect(resolver.fetchTXT(name)).rejects.toThrow('HTTP 302');
    await expect(resolver.fetchTXT(name)).rejects.toThrow('exceeds');
  });

  it.each([
    ['mismatched ID', (q: packet.Packet) => reply({ ...q, id: (q.id! + 1) & 0xffff })],
    ['mismatched question', (q: packet.Packet) => packet.encode({ type: 'response', id: q.id, questions: [{ name: 'other.example', type: 'TXT' }] })],
    ['truncation', (q: packet.Packet) => reply(q, [], packet.TRUNCATED_RESPONSE)],
    ['trailing data', (q: packet.Packet) => Buffer.concat([reply(q), Buffer.from([0])])],
    ['a forward compression pointer', (q: packet.Packet) => pointerAnswer(q, 'forward')],
    ['invalid UTF-8 TXT data', (q: packet.Packet) => reply(q, [{ ...txt(name, 60), data: [Buffer.from([0xff])] }])],
  ])('rejects %s', async (_, build) => {
    stubDoh(build);
    await expect(createDohResolver(endpoint).fetchTXT(name)).rejects.toThrow();
  });

  it('accepts a backward compression pointer to the question name', async () => {
    stubDoh(q => pointerAnswer(q, 0x0c));
    expect(await createDohResolver(endpoint).fetchTXT(name)).toEqual([[{ strings: ['x'], ttl: 60 }], DNSSECState.UNKNOWN]);
  });

  it('does not treat a single label containing a dot as multiple labels', async () => {
    const lookalike = name.replaceAll('.', '-');
    stubDoh(q => {
      const body = reply(q, [txt(lookalike, 60, 'forged')]);
      const at = body.lastIndexOf(Buffer.from(lookalike));
      body.write(name, at, 'latin1');
      return body;
    });
    expect(await createDohResolver(endpoint).fetchTXT(name)).toEqual([[], DNSSECState.UNKNOWN]);
  });

  it('rejects owner names it cannot encode', async () => {
    stubDoh();
    await expect(createDohResolver(endpoint).fetchTXT('bad label.example')).rejects.toThrow('invalid DNS owner name');
  });
});

describe('createBrowserJsonFetcher', () => {
  const fetcher = () => createBrowserJsonFetcher({ serverRuntime: 'no-private-network' });
  const respond = (body: BodyInit, status = 200, url = '') => {
    const response = new Response(body, { status });
    Object.defineProperty(response, 'url', { value: url });
    return response;
  };
  const code = (promise: Promise<unknown>) => promise.then(() => 'ok', (e: VerificationError) => `${e.code}${e.transient ? '/transient' : ''}`);

  it('is rejected in server runtimes unless private networks are unreachable', () => {
    expect(() => createBrowserJsonFetcher()).toThrow(ArgumentError);
    expect(() => fetcher()).not.toThrow();
  });

  it('returns parsed JSON with tlsCert null, without credentials or HTTP caching', async () => {
    const fetch = vi.fn(async (_url: URL, _init: RequestInit) => respond('{"keys":[]}'));
    vi.stubGlobal('fetch', fetch);
    expect(await fetcher()('https://agent.example/.well-known/jwks.json', { allowedHost: 'agent.example' }))
      .toEqual({ data: { keys: [] }, tlsCert: null });
    expect(fetch.mock.calls[0]![1]).toMatchObject({ credentials: 'omit', cache: 'no-store' });
  });

  it('enforces allowedHost on the request and on the final URL after redirects', async () => {
    vi.stubGlobal('fetch', async () => respond('{}', 200, 'https://elsewhere.example/jwks.json'));
    const fetchJson = fetcher();
    expect(await code(fetchJson('http://agent.example/x'))).toBe('TLSError');
    expect(await code(fetchJson('https://evil.example/x', { allowedHost: 'agent.example' }))).toBe('TLSError');
    expect(await code(fetchJson('https://agent.example.evil/x', { allowedHost: 'agent.example', domainBoundary: true }))).toBe('TLSError');
    expect(await code(fetchJson('https://agent.example/x', { allowedHost: 'agent.example' }))).toBe('TLSError');
    vi.stubGlobal('fetch', async () => respond('{}', 200, 'https://keys.agent.example/jwks.json'));
    expect(await code(fetchJson('https://keys.agent.example/x', { allowedHost: 'agent.example', domainBoundary: true }))).toBe('ok');
  });

  it('maps failures to the Node transport error codes', async () => {
    const fetchJson = fetcher();
    const cases: Array<[() => Response | Promise<Response>, string]> = [
      [() => respond('gone', 410), 'HTTPError'],
      [() => respond('down', 503), 'HTTPError/transient'],
      [() => respond('x'.repeat(2048)), 'RecordInvalid'],
      [() => respond('not json'), 'RecordInvalid'],
      [() => { throw new TypeError('Failed to fetch'); }, 'JWKSUnavailable/transient'],
    ];
    for (const [reply, expected] of cases) {
      vi.stubGlobal('fetch', async () => reply());
      expect(await code(fetchJson('https://agent.example/x', { maxResponseBytes: 1024 }))).toBe(expected);
    }
  });
});

describe('browser-managed transports outside browsers', () => {
  it('rejects the browser C2SP fetcher in server runtimes unless private networks are unreachable', () => {
    expect(() => validateC2spResourceFetcher(createBrowserC2spResourceFetcher(['https://log.example'])))
      .toThrow("serverRuntime: 'no-private-network'");
    expect(() => validateC2spResourceFetcher(createBrowserC2spResourceFetcher(['https://log.example'], { serverRuntime: 'no-private-network' })))
      .not.toThrow();
  });

  it('revalidates browser log reads without a script-set header that forces a CORS preflight', async () => {
    const fetch = vi.fn(async (_url: URL, _init: RequestInit) => new Response('ok'));
    vi.stubGlobal('fetch', fetch);
    const fetcher = createBrowserC2spResourceFetcher(['https://log.example']);
    await fetcher.fetchBounded('https://log.example/checkpoint', 100, { timeoutMs: 1000, revalidate: true });
    const init = fetch.mock.calls[0]![1];
    expect(init).toMatchObject({ cache: 'no-store', credentials: 'omit', redirect: 'manual' });
    expect([...new Headers(init.headers).keys()]).toEqual([]);
    await expect(fetcher.fetchBounded('https://other.example/checkpoint', 100, { timeoutMs: 1000 })).rejects.toThrow();
  });

  it('accepts tlsCert: null only with browserManagedTls', async () => {
    const pair = generateKeyPairSync('ed25519');
    const key = { ...pair.publicKey.export({ format: 'jwk' }), kid: 'op', alg: 'EdDSA' } as DnsIdJWK;
    const fixture = await currentProfileFixture('agent.example.com', key);
    const deps = {
      logRegistry: fixture.logRegistry, dnsResolver: fixture.dnsResolver,
      fetchJson: async (url: string, options?: object) => ({ ...await fixture.fetchJson(url, options), tlsCert: null }),
    };
    await expect(new IdentityManager({}, deps).verifyDomain('agent.example.com')).rejects.toMatchObject({ code: 'TLSError' });
    const verified = await new IdentityManager({}, { ...deps, browserManagedTls: true }).verifyDomain('agent.example.com');
    expect(verified.tlsCert).toBeNull();
    expect(verified.expiry().getTime()).toBe(verified.verifiedAt.getTime());
  });
});
