import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_REGISTRY_URL,
  PreparedEventSubmissionError,
  RegistryClient,
  RegistryRequestError,
  awaitRegistryManagedPublication,
  publishClientControlledRecord,
  publishToRegistry,
} from '@dnsid-ai/registry';
import { ArgumentError, jwkThumbprint, toBase64Url } from '@dnsid-ai/protocol';
import type { IdentityConfig, IdentityManager, DnsIdJWK, KeyProvider } from '@dnsid-ai/protocol';
import { DRAFT01_UNSIGNED_CANONICAL } from './fixtures/draft01-record-vectors.ts';

import { creation } from './helpers/registration.ts';

const VALID_CANONICAL = DRAFT01_UNSIGNED_CANONICAL;
const PRODUCT_CANONICAL = VALID_CANONICAL.replace(
  'gi=example.com;',
  'gi=example.com;ka=90d;',
);

async function sha256Hex(value: Uint8Array): Promise<string> {
  const input = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) as ArrayBuffer;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
  return Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
}

function client(fetchMock: typeof fetch = fetch): RegistryClient {
  const withRegistration = (async (url: string, init?: RequestInit) => {
    const response = await fetchMock(url, init);
    if (url.endsWith('/api/v1/agent') && response.status === 201) {
      const raw = await response.json();
      return new Response(JSON.stringify({ ...creation(raw.domain), ...raw }), { status: 201 });
    }
    if (!url.endsWith('/status')) return response;
    if (response.status === 404) {
      return new Response(JSON.stringify({ id: 'agent-1', domain: 'agent.example.com', status: 'READY', managed: 'self', dns_published: false }));
    }
    const raw = await response.clone().json() as Record<string, unknown>;
    return new Response(JSON.stringify({ id: 'agent-1', domain: 'agent.example.com', managed: 'self', ...raw }), {
      status: response.status,
      headers: response.headers,
    });
  }) as typeof fetch;
  return new RegistryClient({ baseUrl: 'https://registry.example', fetch: withRegistration });
}

const TEST_JWK: DnsIdJWK = {
  kty: 'OKP',
  kid: 'test-key-1',
  alg: 'EdDSA',
  use: 'sig',
  crv: 'Ed25519',
  x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
};
const OTHER_TEST_JWK: DnsIdJWK = {
  ...TEST_JWK,
  kid: 'test-key-2',
  x: toBase64Url(new Uint8Array(32).fill(1)),
};
const LIVE_TEST_JWK: DnsIdJWK = {
  ...TEST_JWK,
  kid: await jwkThumbprint(TEST_JWK),
};
const OTHER_LIVE_TEST_JWK: DnsIdJWK = {
  ...OTHER_TEST_JWK,
  kid: await jwkThumbprint(OTHER_TEST_JWK),
};
const JWKS_SHAPED_JWK = {
  ...TEST_JWK,
  keys: [{ ...TEST_JWK, d: 'private' }],
} as DnsIdJWK;

const BASE_CONFIG: IdentityConfig = {
  domain: 'agent.example.com',
  governanceId: 'example.com',
  logRef: 'microledger:abc123',
  statusUrl: 'https://agent.example.com/status',
  ekUrl: 'https://example.com/entity-jwks.json',
  kuUrl: 'https://agent.example.com/jwks.json',
};

function keyProvider(jwk: DnsIdJWK = TEST_JWK, sig = new Uint8Array([1, 2, 3])): KeyProvider {
  return {
    signingKey: vi.fn().mockResolvedValue(jwk),
    jwk: vi.fn().mockResolvedValue(jwk),
    listKeyIds: vi.fn().mockResolvedValue([jwk.kid]),
    sign: vi.fn().mockResolvedValue(sig),
    signKey: vi.fn().mockResolvedValue(sig),
    generateKey: vi.fn(),
    activate: vi.fn(),
    supersede: vi.fn(),
    purge: vi.fn(),
  };
}

describe('RegistryClient', () => {
  describe('Live and issuance request options', () => {
    const requests: Array<[string, (registry: RegistryClient, options: { signal: AbortSignal }) => Promise<unknown>]> = [
      ['Live registration', (registry, options) => registry.registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK }, 'live-1', options)],
      ['ISSUANCE preparation', (registry, options) => registry.prepareIssuance('live.example', 'issuance-1', options)],
      ['prepared submission', (registry, options) => registry.submitPreparedEvent('live.example', new Uint8Array([1]), 'issuance-1', options)],
    ];

    it.each(requests)('forwards the caller signal and preserves cancellation for %s', async (_name, call) => {
      const controller = new AbortController();
      const reason = new DOMException('caller cancelled', 'AbortError');
      const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
        expect(init?.signal).toBe(controller.signal);
        controller.abort(reason);
        throw reason;
      }) as unknown as typeof fetch;
      const result = call(client(fetchMock), { signal: controller.signal });
      await expect(result).rejects.toBe(reason);
      expect(fetchMock).toHaveBeenCalledOnce();
    });

    for (const httpStatus of [401, 422]) {
      it.each(requests)(`preserves the structured HTTP ${httpStatus} error for %s`, async (name, call) => {
        const body = { error: httpStatus === 401 ? 'UNAUTHORIZED' : 'TLOG_PREPARATION_MISMATCH', message: 'server explanation' };
        const fetchMock = vi.fn(async () => Response.json(body, { status: httpStatus })) as unknown as typeof fetch;
        const result = call(client(fetchMock), { signal: new AbortController().signal });
        await expect(result).rejects.toBeInstanceOf(name === 'prepared submission' ? PreparedEventSubmissionError : RegistryRequestError);
        await expect(result).rejects.toMatchObject({ httpStatus, code: body.error, message: expect.stringContaining(body.message) });
        expect(fetchMock).toHaveBeenCalledOnce();
      });
    }

    it('keeps an HTTP failure structured when the response body is not JSON', async () => {
      const fetchMock = vi.fn(async () => new Response('upstream unavailable', { status: 503, statusText: 'Service Unavailable' })) as unknown as typeof fetch;
      const result = client(fetchMock).prepareIssuance('live.example', 'issuance-1');
      await expect(result).rejects.toBeInstanceOf(RegistryRequestError);
      await expect(result).rejects.toMatchObject({ httpStatus: 503, code: undefined, message: expect.stringContaining('Service Unavailable') });
    });
  });
  it.each([
    [{}, false],
    [{ gi: { domain: 'example.com', state: 'pending', gate_authorized: true }, ek: { status: 'verified' } }, false],
    [{ gi: { domain: 'example.com', state: 'verified', gate_authorized: false }, ek: { status: 'verified' } }, false],
    [{ gi: { domain: 'example.com', state: 'verified', gate_authorized: true }, ek: { status: 'pending' } }, false],
    [{ gi: { domain: 'example.com', state: 'verified', gate_authorized: true }, ek: { status: 'verified' } }, true],
  ])('reports proof readiness without granting trust to pending proofs', async (proofs, ready) => {
    const fetch = vi.fn().mockResolvedValue(Response.json({ org_id: 'org-1', governance_domain: 'example.com', ...proofs }));
    const registry = new RegistryClient({ baseUrl: 'https://registry.example', fetch });
    await expect(registry.getOrganizationOnboarding({ organizationId: 'org-1', governanceId: 'EXAMPLE.COM.' }))
      .resolves.toMatchObject({ organizationId: 'org-1', governanceId: 'example.com', ready });
  });

  it('returns not-ready for absent governance_domain without weakening explicit expected-GI checks', async () => {
    const fetch = vi.fn(async () => Response.json({ org_id: 'org-1',
      gi: { domain: 'example.com', state: 'verified', gate_authorized: true }, ek: { status: 'verified' } }));
    const registry = new RegistryClient({ baseUrl: 'https://registry.example', fetch });
    await expect(registry.getOrganizationOnboarding()).resolves.toMatchObject({ governanceId: undefined, ready: false });
    await expect(registry.getOrganizationOnboarding({ governanceId: 'example.com' })).rejects.toThrow('governance binding mismatch');
  });

  it('preserves an absent gate_authorized as undefined rather than false', async () => {
    const fetch = vi.fn().mockResolvedValue(Response.json({ org_id: 'org-1', governance_domain: 'example.com',
      gi: { domain: 'example.com', state: 'verified' }, ek: { status: 'verified' } }));
    const registry = new RegistryClient({ baseUrl: 'https://registry.example', fetch });
    await expect(registry.getOrganizationOnboarding()).resolves.toMatchObject({ ready: false, gi: { gateAuthorized: undefined } });
  });

  // gi is a registrant domain, not an agent FQDN, so the onboarding proof takes the 253-octet
  // DNS limit rather than the 246-octet agent-FQDN limit. governance_domain, gi.domain and the
  // caller's expected gi all use the same name, so only the length limit can reject it.
  it('accepts an onboarding gi up to the 253-octet DNS limit', async () => {
    const labels = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.`;
    const onboarding = (gi: string) => vi.fn().mockResolvedValue(Response.json({ org_id: 'org-1', governance_domain: gi,
      gi: { domain: gi.toUpperCase(), state: 'verified', gate_authorized: true }, ek: { status: 'verified' } }));
    const gi = `${labels}${'d'.repeat(50)}.example`;
    expect(gi).toHaveLength(250);
    await expect(new RegistryClient({ baseUrl: 'https://registry.example', fetch: onboarding(gi) })
      .getOrganizationOnboarding({ organizationId: 'org-1', governanceId: `${gi.toUpperCase()}.` }))
      .resolves.toMatchObject({ governanceId: gi, ready: true });
    const gi254 = `${labels}${'d'.repeat(54)}.example`;
    await expect(new RegistryClient({ baseUrl: 'https://registry.example', fetch: onboarding(gi254) })
      .getOrganizationOnboarding()).rejects.toThrow(/253-octet/);
  });

  it.each([
    { org_id: 'other', governance_domain: 'example.com' },
    { org_id: 'org-1', governance_domain: 'other.example' },
    { org_id: 'org-1', governance_domain: 'example.com', gi: { domain: 'other.example', state: 'verified', gate_authorized: true } },
    { org_id: 'org-1', governance_domain: 'not a domain' },
    { org_id: '  ', governance_domain: 'example.com' },
  ])('rejects invalid or mismatched account bindings', async response => {
    const fetch = vi.fn().mockResolvedValue(Response.json(response));
    const registry = new RegistryClient({ baseUrl: 'https://registry.example', fetch });
    await expect(registry.getOrganizationOnboarding({ organizationId: 'org-1', governanceId: 'example.com' })).rejects.toThrow();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it.each([401, 403, 503])('preserves onboarding HTTP %s without granting readiness', async status => {
    const fetch = vi.fn().mockResolvedValue(Response.json({ code: 'ONBOARDING_UNAVAILABLE' }, { status }));
    const registry = new RegistryClient({ baseUrl: 'https://registry.example', fetch });
    await expect(registry.getOrganizationOnboarding()).rejects.toMatchObject({ httpStatus: status });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('reads authenticated onboarding, preserving readiness and structured errors without anonymous fallback', async () => {
    const fetch = vi.fn().mockResolvedValue(Response.json({ org_id: 'org-1', governance_domain: 'example.com',
      gi: { domain: 'example.com', state: 'verified', gate_authorized: true }, ek: { status: 'pending' } }));
    const registry = new RegistryClient({ baseUrl: 'https://registry.example', token: 'owner-secret', fetch });
    await expect(registry.getOrganizationOnboarding()).resolves.toEqual({ organizationId: 'org-1', governanceId: 'example.com',
      gi: { domain: 'example.com', state: 'verified', gateAuthorized: true }, entityKeyStatus: 'pending', ready: false });
    expect(fetch.mock.calls[0][0]).toBe('https://registry.example/api/v1/org/onboarding');
    expect(new Headers(fetch.mock.calls[0][1].headers).get('Authorization')).toBe('Bearer owner-secret');
    fetch.mockResolvedValueOnce(Response.json({ error: 'FORBIDDEN' }, { status: 403 }));
    await expect(registry.getOrganizationOnboarding()).rejects.toMatchObject({ httpStatus: 403, code: 'FORBIDDEN' });
    expect(fetch).toHaveBeenCalledTimes(2);
    fetch.mockResolvedValueOnce(Response.json({ org_id: '', gi: false }));
    await expect(registry.getOrganizationOnboarding()).rejects.toThrow();
  });

  it.each([
    'http://registry.example',
    'https://user:secret@registry.example',
    'https://registry.example?token=secret',
    'https://registry.example#fragment',
  ])('rejects unsafe registry base URL %s', (baseUrl) => {
    expect(() => new RegistryClient({ baseUrl })).toThrow(ArgumentError);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('uses the local registry as the default base URL when none is provided', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ id: 'agent-1', status: 'PENDING', managed: 'self' }))) as unknown as typeof fetch;

    const registry = new RegistryClient({ fetch: fetchMock });
    await registry.getAgentStatus('agent.example.com');
    expect(fetchMock).toHaveBeenCalledWith(
      'http://127.0.0.1:7755/api/v1/agent/agent.example.com/status',
      expect.anything(),
    );
  });

  it('exports DEFAULT_REGISTRY_URL constant matching the default', () => {
    expect(DEFAULT_REGISTRY_URL).toBe('http://127.0.0.1:7755');
  });

  it.each(['http://localhost:7755', 'http://127.0.0.1:7755/', 'http://[::1]:7755'])('accepts loopback HTTP base URL %s', (baseUrl) => {
    expect(() => new RegistryClient({ baseUrl })).not.toThrow();
  });

  it('explains a refused connection to a loopback registry', async () => {
    const refused = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }) });
    const registry = new RegistryClient({ fetch: vi.fn(async () => { throw refused; }) as unknown as typeof fetch });
    await expect(registry.getAgentStatus('agent.example.com')).rejects.toThrow('no registry at 127.0.0.1:7755; run `dnsid local up` or set DNSID_REGISTRY_URL');

    const hosted = new RegistryClient({ baseUrl: 'https://registry.example', fetch: vi.fn(async () => { throw refused; }) as unknown as typeof fetch });
    await expect(hosted.getAgentStatus('agent.example.com')).rejects.toBe(refused);
  });

  it('validates server canonical content and submits a bare draft-01 signature during publication', async () => {
    const sign = vi.fn(async () => 'test-signature');
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/record')) {
        expect(JSON.parse(String(init?.body))).toEqual({ signingKid: 'test-key-1' });
        return new Response(JSON.stringify({
          fqdn: 'agent.example.com',
          canonicalContent: VALID_CANONICAL,
          signingKid: 'test-key-1',
          tags: { v: 'dnsid-draft-01' },
          expiresAt: '2026-05-15T00:00:00.000Z',
        }));
      }
      if (url.endsWith('/signature')) {
        expect(JSON.parse(String(init?.body))).toEqual({ signature: 'test-signature' });
        return new Response(JSON.stringify({
          fqdn: 'agent.example.com',
          status: 'ACTIVE',
          records: [{ name: '_dnsid.agent.example.com', value: 'v=dnsid-draft-01;...', ttl: 300 }],
        }));
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    const published = await client(fetchMock).publishTxtRecordWithSigner(
      'agent.example.com',
      sign,
      {
        expectedCanonicalContent: VALID_CANONICAL,
        agentFQDN: 'agent.example.com',
        signingKid: 'test-key-1',
      },
    );

    expect(sign).toHaveBeenCalledOnce();
    const signedBytes = (sign as unknown as { mock: { calls: [Uint8Array][] } }).mock.calls[0]![0];
    expect(new TextDecoder().decode(signedBytes)).toBe(VALID_CANONICAL);
    expect(published.domain).toBe('agent.example.com');
  });

  it('accepts registry-managed unknown canonical tags when comparing expected known tags', async () => {
    const sign = vi.fn(async () => 'test-signature');
    const registryCanonical = `${VALID_CANONICAL};zz=registry-managed`;
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/record')) {
        return new Response(JSON.stringify({ canonicalContent: registryCanonical, signingKid: 'test-key-1' }));
      }
      if (url.endsWith('/signature')) {
        expect(JSON.parse(String(init?.body))).toEqual({ signature: 'test-signature' });
        return new Response(JSON.stringify({
          fqdn: 'agent.example.com',
          status: 'ACTIVE',
          records: [{ name: '_dnsid.agent.example.com', value: 'v=dnsid-draft-01;...', ttl: 300 }],
        }));
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).publishTxtRecordWithSigner(
      'agent.example.com',
      sign,
      {
        expectedCanonicalContent: VALID_CANONICAL,
        agentFQDN: 'agent.example.com',
        signingKid: 'test-key-1',
      },
    )).resolves.toMatchObject({ domain: 'agent.example.com' });
    const signedBytes = (sign as unknown as { mock: { calls: [Uint8Array][] } }).mock.calls[0]![0];
    expect(new TextDecoder().decode(signedBytes)).toBe(registryCanonical);
  });

  it('accepts registry-managed exp canonical tags when comparing expected known tags', async () => {
    const sign = vi.fn(async () => 'test-signature');
    const registryCanonical = `ek=https://example.com/entity-jwks.json;exp=2026-05-15T00:00:00Z;gi=example.com;ku=https://agent.example.com/jwks.json;lr=microledger:abc123;su=https://agent.example.com/status;v=dnsid-draft-01`;
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/record')) return new Response(JSON.stringify({ canonicalContent: registryCanonical, signingKid: 'test-key-1' }));
      if (url.endsWith('/signature')) {
        return new Response(JSON.stringify({
          fqdn: 'agent.example.com',
          status: 'ACTIVE',
          records: [{ name: '_dnsid.agent.example.com', value: 'v=dnsid-draft-01;...', ttl: 300 }],
        }));
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).publishTxtRecordWithSigner(
      'agent.example.com',
      sign,
      { expectedCanonicalContent: VALID_CANONICAL, agentFQDN: 'agent.example.com', signingKid: 'test-key-1' },
    )).resolves.toMatchObject({ domain: 'agent.example.com' });
  });

  it('rejects verification-only profiles before invoking the signer', async () => {
    const sign = vi.fn(async () => 'test-signature');
    const dnsid1Canonical = VALID_CANONICAL.replace('v=dnsid-draft-01', 'v=DNSid1');
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      canonicalContent: dnsid1Canonical,
      signingKid: 'test-key-1',
    }))) as unknown as typeof fetch;

    await expect(client(fetchMock).publishTxtRecordWithSigner(
      'agent.example.com', sign,
      { expectedCanonicalContent: dnsid1Canonical, agentFQDN: 'agent.example.com', signingKid: 'test-key-1' },
    )).rejects.toThrow(/unsupported DNSid publish profile/);
    expect(sign).not.toHaveBeenCalled();
  });

  it('rejects registry canonicalContent mismatch when an expected canonical record is supplied', async () => {
    const sign = vi.fn(async () => 'test-signature');
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      canonicalContent: VALID_CANONICAL.replace('/status', '/other-status'),
      signingKid: 'test-key-1',
    }))) as unknown as typeof fetch;

    await expect(client(fetchMock).publishTxtRecordWithSigner(
      'agent.example.com',
      sign,
      {
        expectedCanonicalContent: VALID_CANONICAL,
        agentFQDN: 'agent.example.com',
        signingKid: 'test-key-1',
      },
    )).rejects.toThrow(/does not match/);
    expect(sign).not.toHaveBeenCalled();
  });

  it('publishToRegistry compares registry content against local known tags and signs registry bytes', async () => {
    const kp = keyProvider();
    const registryCanonical = `${VALID_CANONICAL};zz=registry-managed`;
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/record')) return new Response(JSON.stringify({ canonicalContent: registryCanonical, signingKid: 'test-key-1' }));
      if (url.endsWith('/signature')) {
        expect(JSON.parse(String(init?.body))).toEqual({ signature: 'AQID' });
        return new Response(JSON.stringify({
          fqdn: 'agent.example.com',
          status: 'ACTIVE',
          records: [{ name: '_dnsid.agent.example.com', value: 'v=dnsid-draft-01;...', ttl: 300 }],
        }));
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(publishToRegistry({
      config: BASE_CONFIG,
      entityKeyProvider: kp,
      registryClient: client(fetchMock),
    })).resolves.toMatchObject({ domain: 'agent.example.com' });
    const signedBytes = (kp.sign as ReturnType<typeof vi.fn>).mock.calls[0]![0] as Uint8Array;
    expect(new TextDecoder().decode(signedBytes)).toBe(registryCanonical);
  });

  it('publishToRegistry rejects when the registry omits signingKid', async () => {
    const kp = keyProvider();
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/record')) return new Response(JSON.stringify({ canonicalContent: VALID_CANONICAL }));
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(publishToRegistry({
      config: BASE_CONFIG,
      entityKeyProvider: kp,
      registryClient: client(fetchMock),
    })).rejects.toThrow(/signingKid must be a non-empty string/);
    expect(kp.sign).not.toHaveBeenCalled();
  });

  it('publishToRegistry rejects a registry signingKid that differs from the active entity key', async () => {
    const kp = keyProvider();
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/record')) {
        return new Response(JSON.stringify({ canonicalContent: VALID_CANONICAL, signingKid: 'other-key' }));
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(publishToRegistry({
      config: BASE_CONFIG,
      entityKeyProvider: kp,
      registryClient: client(fetchMock),
    })).rejects.toThrow(/different active signing kid/);
    expect(kp.sign).not.toHaveBeenCalled();
  });

  it('publishToRegistry uses the entity key provider for kid validation and signing', async () => {
    const entityJwk = { ...TEST_JWK, kid: 'entity-key-1' };
    const entityProvider = keyProvider(entityJwk, new Uint8Array([4, 5, 6]));
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/record')) return new Response(JSON.stringify({ canonicalContent: VALID_CANONICAL, signingKid: 'entity-key-1' }));
      if (url.endsWith('/signature')) {
        expect(JSON.parse(String(init?.body))).toEqual({ signature: 'BAUG' });
        return new Response(JSON.stringify({
          fqdn: 'agent.example.com',
          status: 'ACTIVE',
          records: [{ name: '_dnsid.agent.example.com', value: 'v=dnsid-draft-01;...', ttl: 300 }],
        }));
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(publishToRegistry({
      config: BASE_CONFIG,
      entityKeyProvider: entityProvider,
      registryClient: client(fetchMock),
    })).resolves.toMatchObject({ domain: 'agent.example.com' });
  });

  it('publishToRegistry accepts draft-01 canonical content from the registry and signs registry bytes', async () => {
    const kp = keyProvider();
    const registryCanonical = VALID_CANONICAL;
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/record')) return new Response(JSON.stringify({ canonicalContent: registryCanonical, signingKid: 'test-key-1' }));
      if (url.endsWith('/signature')) {
        expect(JSON.parse(String(init?.body))).toEqual({ signature: 'AQID' });
        return new Response(JSON.stringify({
          fqdn: 'agent.example.com',
          status: 'ACTIVE',
          records: [{ name: '_dnsid.agent.example.com', value: 'v=dnsid-draft-01;...', ttl: 300 }],
        }));
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(publishToRegistry({
      config: BASE_CONFIG,
      entityKeyProvider: kp,
      registryClient: client(fetchMock),
    })).resolves.toMatchObject({ domain: 'agent.example.com' });
    const signedBytes = (kp.sign as ReturnType<typeof vi.fn>).mock.calls[0]![0] as Uint8Array;
    expect(new TextDecoder().decode(signedBytes)).toBe(registryCanonical);
  });

  it('allows a custom registry publication config to explicitly omit ka', async () => {
    const kp = keyProvider();
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/record')) return new Response(JSON.stringify({ canonicalContent: VALID_CANONICAL, signingKid: 'test-key-1' }));
      if (url.endsWith('/signature')) return new Response(JSON.stringify({
        fqdn: 'agent.example.com',
        status: 'ready_for_publication',
        records: [{ name: '_dnsid.agent.example.com', value: 'v=dnsid-draft-01;...', ttl: 300 }],
      }));
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(publishClientControlledRecord({
      config: BASE_CONFIG,
      entityKeyProvider: kp,
      registryClient: client(fetchMock),
      effectiveMaxKeyAge: null,
    })).resolves.toMatchObject({ domain: 'agent.example.com' });
  });

  it('includes ka only when supplied by authoritative publication config', async () => {
    const kp = keyProvider();
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/record')) return new Response(JSON.stringify({ canonicalContent: PRODUCT_CANONICAL, signingKid: 'test-key-1' }));
      if (url.endsWith('/signature')) return new Response(JSON.stringify({
        fqdn: 'agent.example.com',
        status: 'ready_for_publication',
        records: [{ name: '_dnsid.agent.example.com', value: 'v=dnsid-draft-01;...', ttl: 300 }],
      }));
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(publishClientControlledRecord({
      config: { ...BASE_CONFIG, maxKeyAge: '90d' },
      entityKeyProvider: kp,
      registryClient: client(fetchMock),
    })).resolves.toMatchObject({ domain: 'agent.example.com' });
  });

  it('publishToRegistry rejects entity signing keys missing draft-01 alg before signing', async () => {
    const missingAlgJwk: DnsIdJWK = {
      kty: 'OKP',
      kid: 'test-key-1',
      use: 'sig',
      crv: 'Ed25519',
      x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    };
    const kp = keyProvider(missingAlgJwk);
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      domain: 'agent.example.com', status: 'READY', managed: 'self',
    }))) as unknown as typeof fetch;

    await expect(publishToRegistry({
      config: BASE_CONFIG,
      entityKeyProvider: kp,
      registryClient: client(fetchMock),
    })).rejects.toThrow(/missing alg/);
    expect(kp.sign).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('publishToRegistry rejects unsupported publish profiles before signing', async () => {
    const kp = keyProvider();
    await expect(publishToRegistry({
      config: { ...BASE_CONFIG, publishProfile: 'DNSid1' },
      entityKeyProvider: kp,
      registryClient: client(),
    })).rejects.toThrow(/unsupported DNSid publish profile/);
    expect(kp.sign).not.toHaveBeenCalled();
  });

  it('rejects non-canonical registry canonicalContent before signing', async () => {
    const sign = vi.fn(async () => 'test-signature');
    const nonCanonical = VALID_CANONICAL.replace(
      'gi=example.com;ku=https://agent.example.com/jwks.json',
      'ku=https://agent.example.com/jwks.json;gi=example.com',
    );
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      canonicalContent: nonCanonical,
      signingKid: 'test-key-1',
    }))) as unknown as typeof fetch;

    await expect(client(fetchMock).publishTxtRecordWithSigner(
      'agent.example.com',
      sign,
      { expectedCanonicalContent: VALID_CANONICAL, agentFQDN: 'agent.example.com', signingKid: 'test-key-1' },
    )).rejects.toThrow(/invalid/);
    expect(sign).not.toHaveBeenCalled();
  });

  it('sends capabilities_url during registration', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/status')) {
        return new Response(JSON.stringify({ domain: 'agent.example.com', status: 'PENDING', managed: 'self' }));
      }
      expect(JSON.parse(String(init?.body))).toMatchObject({
        domain: 'agent.example.com',
        capabilities_url: 'https://agent.example.com/.well-known/agent-card.json',
      });
      expect(JSON.parse(String(init?.body))).not.toHaveProperty('capabilitiesUrl');
      return new Response(JSON.stringify({
        domain: 'agent.example.com',
        status: 'PENDING',
        oidc_issuer_url: 'https://issuer.example.com/live',
      }), { status: 201 });
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).registerAgent({
      domain: 'agent.example.com',
      environment: 'production',
      capabilitiesUrl: 'https://agent.example.com/.well-known/agent-card.json',
      idempotencyKey: 'registration-1',
    })).resolves.toMatchObject({
      domain: 'agent.example.com',
      registryStatus: 'PENDING',
      publicationAuthority: 'client',
      oidcIssuerUrl: 'https://issuer.example.com/live',
    });
  });

  it('uses the product name field and does not send unsupported arbitrary metadata', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/status')) {
        return new Response(JSON.stringify({ domain: 'agent.example.com', status: 'PENDING', managed: 'self' }));
      }
      const body = JSON.parse(String(init?.body));
      expect(body).toMatchObject({ domain: 'agent.example.com', name: 'Procurement Bot' });
      expect(body).not.toHaveProperty('metadata');
      return new Response(JSON.stringify({ domain: 'agent.example.com', status: 'PENDING' }), { status: 201 });
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).registerAgent({
      domain: 'agent.example.com',
      environment: 'production',
      name: 'Procurement Bot',
      metadata: { ignored: true },
      idempotencyKey: 'registration-1',
    })).resolves.toMatchObject({ domain: 'agent.example.com' });
  });

  it('rejects a non-201 ordinary registration response', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ domain: 'agent.example.com' }), { status: 202 })) as unknown as typeof fetch;
    await expect(client(fetchMock).registerAgent({ domain: 'agent.example.com', environment: 'production', idempotencyKey: 'registration-1' }))
      .rejects.toThrow('expected HTTP 201');
  });

  it('unregisters an agent and treats unsupported or absent agents as no-ops', async () => {
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      expect(init?.method).toBe('DELETE');
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).unregisterAgent('agent.example.com')).resolves.toBeUndefined();
    expect(fetchMock).toHaveBeenCalledWith(
      'https://registry.example/api/v1/agent/agent.example.com',
      expect.objectContaining({ method: 'DELETE' }),
    );
  });

  it('revokes the immutable agent identity through the registry-owned lifecycle flow', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe('https://registry.example/api/v1/agent/agent.example.com/revoke');
      expect(init?.method).toBe('POST');
      expect(JSON.parse(String(init?.body))).toEqual({
        agent_id: 'agent-immutable-1',
        reason: 'owner_request',
      });
      return new Response(JSON.stringify({ id: 'agent-immutable-1', status: 'REVOKED' }));
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).revokeAgent(
      'agent.example.com',
      'agent-immutable-1',
      'owner_request',
    )).resolves.toMatchObject({ id: 'agent-immutable-1', registryStatus: 'REVOKED' });
  });

  it('revokes with policy_violation', async () => {
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      expect(JSON.parse(String(init?.body))).toEqual({
        agent_id: 'agent-immutable-1',
        reason: 'policy_violation',
      });
      return new Response(JSON.stringify({ id: 'agent-immutable-1', status: 'REVOKED' }));
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).revokeAgent(
      'agent.example.com',
      'agent-immutable-1',
      'policy_violation',
    )).resolves.toMatchObject({ registryStatus: 'REVOKED' });
  });

  it.each([
    ['', 'owner_request'],
    [' agent-immutable-1 ', 'owner_request'],
    ['agent-immutable-1', 'invalid_reason'],
  ])('rejects invalid revocation input before posting', async (agentId, reason) => {
    const fetchMock = vi.fn() as unknown as typeof fetch;

    await expect(client(fetchMock).revokeAgent(
      'agent.example.com',
      agentId,
      reason as 'owner_request',
    )).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('returns the assigned identity from a 202 Live response and ignores the deprecated nonce transcript', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe('https://registry.example/api/v1/agent');
      expect(new Headers(init?.headers).get('Idempotency-Key')).toBe('live-1');
      expect(JSON.parse(String(init?.body))).toMatchObject({
        tier: 'live',
        managed: true,
        environment: 'production',
        public_key: LIVE_TEST_JWK,
      });
      return new Response(JSON.stringify({
        request_id: 'live-1', agent_id: 'agent-live-1', id: 'agent-live-1', status: 'challenge_pending', domain: 'Live.Example.',
        challenge: 'challenge-1', challenge_message: 'ignored',
      }), { status: 202, headers: { 'Idempotency-Key': 'live-1' } });
    }) as unknown as typeof fetch;

    const response = await client(fetchMock).registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK }, 'live-1');
    expect(response).toMatchObject({ requestId: 'live-1', agentId: 'agent-live-1', status: 'challenge_pending', domain: 'live.example' });
    expect(response).not.toHaveProperty('challenge');
    expect(response).not.toHaveProperty('challengeTranscript');
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('creates Live once without a key and preserves exact preparation bytes and the separate submission key', async () => {
    const fetchMock = vi.fn(async (_url, init) => {
      expect(new Headers(init.headers).has('Idempotency-Key')).toBe(false);
      return Response.json({ ...creation('live.example'), status: 'VERIFIED', oidc_issuer_url: 'https://issuer.example',
        issuance_entry: '+/8=', issuance_idempotency_key: 'submit-1' }, { status: 201 });
    });
    const result = await new RegistryClient({ fetch: fetchMock }).registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK });
    expect(result.requestId).toBeUndefined();
    expect(result).toMatchObject({ domain: 'live.example', oidcIssuerUrl: 'https://issuer.example',
      issuanceEntry: Uint8Array.of(251, 255), issuanceIdempotencyKey: 'submit-1' });
    expect(result.publicationConfig).toBeDefined();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it.each([{ issuance_entry: '%%%' }, { issuance_entry: 1 }, { issuance_idempotency_key: ' ' }])('rejects malformed Live preparation: %j', async fields => {
    const fetchMock = vi.fn(async () => Response.json({
      id: 'agent-1', status: 'VERIFIED', ...fields,
    }, { status: 201 })) as unknown as typeof fetch;
    const registry = new RegistryClient({ fetch: fetchMock });
    await expect(registry.registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK })).rejects.toThrow();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it.each([201, 202])('requires a matching header on keyed HTTP %s even with a matching request_id', async status => {
    for (const echo of [undefined, 'other']) {
      const registry = new RegistryClient({ fetch: async () => Response.json({
        request_id: 'live-1', id: 'agent-1', status: 'VERIFIED',
      }, { status, headers: echo ? { 'Idempotency-Key': echo } : {} }) });
      await expect(registry.registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK }, 'live-1')).rejects.toThrow('Idempotency-Key');
    }
  });

  const existing = { id: 'agent-1', name: 'agent', domain: 'Live.Example.', status: 'READY', public_key: LIVE_TEST_JWK };
  it.each([LIVE_TEST_JWK, { keys: [{ ...LIVE_TEST_JWK, kid: 'renamed' }] }])('matches named HTTP 200 by key thumbprint without claiming replay', async public_key => {
    const registry = new RegistryClient({ fetch: async () => Response.json({ ...existing, public_key }) });
    const result = await registry.registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK, name: 'agent' }, 'live-1');
    expect(result).toMatchObject({ agentId: 'agent-1', domain: 'live.example', status: 'READY' });
    expect(result.requestId).toBeUndefined();
  });

  it.each([
    { name: 'Agent' }, { domain: undefined }, { id: undefined }, { status: '' }, { request_id: 'wrong' },
    { public_key: OTHER_LIVE_TEST_JWK }, { public_key: undefined }, { public_key: { keys: [LIVE_TEST_JWK, OTHER_LIVE_TEST_JWK] } },
  ])('rejects conflicting or missing HTTP 200 fields: %j', async fields => {
    const fetchMock = vi.fn(async () => Response.json({ ...existing, ...fields })) as unknown as typeof fetch;
    const registry = new RegistryClient({ fetch: fetchMock });
    await expect(registry.registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK, name: 'agent' }, 'live-1')).rejects.toThrow();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('rejects unnamed convergence, conflicting echoes and unsupported success statuses', async () => {
    for (const [name, status, headers] of [[undefined, 200, {}], ['agent', 200, { 'Idempotency-Key': 'other' }], ['agent', 203, {}]] as const) {
      const fetchMock = vi.fn(async () => Response.json(existing, { status, headers })) as unknown as typeof fetch;
      const registry = new RegistryClient({ fetch: fetchMock });
      await expect(registry.registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK, name }, 'live-1')).rejects.toThrow();
      expect(fetchMock).toHaveBeenCalledOnce();
    }
  });

  it('accepts a transcript-free 201 Live response bound by the Idempotency-Key header', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      id: 'agent-live-1', domain: 'live.example', status: 'PROVISIONING',
    }), { status: 201, headers: { 'Idempotency-Key': 'live-1' } })) as unknown as typeof fetch;

    await expect(new RegistryClient({ fetch: fetchMock }).registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK }, 'live-1')).resolves.toMatchObject({
      requestId: 'live-1', agentId: 'agent-live-1', status: 'PROVISIONING', domain: 'live.example',
    });
  });

  it('accepts a pending Live replay before a domain is assigned', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      request_id: 'live-1', agent_id: 'agent-live-1', status: 'provider_deferred',
    }), { status: 202, headers: { 'Idempotency-Key': 'live-1' } })) as unknown as typeof fetch;

    const response = await client(fetchMock).registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK }, 'live-1');
    expect(response).toMatchObject({ status: 'provider_deferred' });
    expect(response).not.toHaveProperty('domain');
  });

  it.each([
    ['a different request ID', { request_id: 'live-2', agent_id: 'agent-live-1', status: 'PROVISIONING' }, 'request_id does not match'],
    ['conflicting agent IDs', { request_id: 'live-1', agent_id: 'agent-live-1', id: 'agent-live-2', status: 'PROVISIONING' }, 'id does not match agent_id'],
  ])('rejects a Live response with %s', async (_label, body, message) => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status: 202, headers: { 'Idempotency-Key': 'live-1' } })) as unknown as typeof fetch;
    await expect(client(fetchMock).registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK }, 'live-1')).rejects.toThrow(message);
  });

  it('rejects invalid Live inputs before making a request', async () => {
    const fetchMock = vi.fn() as unknown as typeof fetch;
    const registry = client(fetchMock);
    await expect(registry.registerLiveAgent({ publicKeyJwk: LIVE_TEST_JWK }, ''))
      .rejects.toThrow('idempotencyKey is required');
    await expect(registry.registerLiveAgent({ publicKeyJwk: {
      kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig', kid: 'ec-1', x: 'AQ', y: 'Ag',
    } }, 'live-1')).rejects.toThrow('OKP/Ed25519');
    await expect(registry.registerLiveAgent({ publicKeyJwk: { ...LIVE_TEST_JWK, d: 'private' } as DnsIdJWK }, 'live-1'))
      .rejects.toThrow('private JWK member d');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ['AWS KMS ARN kid', 'arn:aws:kms:us-east-1:123456789012:key/11111111-1111-4111-8111-111111111111'],
    ['synthetic kid', 'test-key-1'],
    ['mismatched thumbprint kid', OTHER_LIVE_TEST_JWK.kid],
    ['whitespace-padded thumbprint kid', `${LIVE_TEST_JWK.kid} `],
  ])('rejects a Live publicKeyJwk with %s before making any fetch call', async (_label, kid) => {
    const fetchMock = vi.fn() as unknown as typeof fetch;
    const registry = new RegistryClient({ baseUrl: 'https://registry.example', fetch: fetchMock });
    let caught: unknown;
    try {
      await registry.registerLiveAgent({ publicKeyJwk: { ...LIVE_TEST_JWK, kid } }, 'live-1');
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ArgumentError);
    expect((caught as Error).message).toBe('managed Live publicKeyJwk kid must equal its RFC 7638 thumbprint');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('retires an immutable agent identity', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe('https://registry.example/api/v1/agent/agent.example.com/retire');
      expect(init?.method).toBe('POST');
      expect(JSON.parse(String(init?.body))).toEqual({ agent_id: 'agent-1' });
      return new Response(JSON.stringify({ id: 'agent-1', status: 'RETIRED', status_note: 'agent retired' }));
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).retireAgent('agent.example.com', 'agent-1'))
      .resolves.toMatchObject({ id: 'agent-1', registryStatus: 'RETIRED' });
  });

  it('cannot condition v1 cancellation on a saved registration ID', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe('https://registry.example/api/v1/agent/agent.example.com/cancel');
      expect(init?.method).toBe('POST');
      expect(init?.body).toBeUndefined();
      return new Response(JSON.stringify({ id: 'current-agent', status: 'CANCELLED' }));
    }) as unknown as typeof fetch;
    await expect(client(fetchMock).cancelAgent('agent.example.com', 'saved-agent'))
      .resolves.toMatchObject({ id: 'current-agent', registryStatus: 'CANCELLED' });
  });

  it('rejects client signing when the registry controls publication', async () => {
    const kp = keyProvider();
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      domain: 'agent.example.com', status: 'READY', managed: 'dnsid', dns_published: true,
    }))) as unknown as typeof fetch;

    await expect(publishClientControlledRecord({
      config: BASE_CONFIG,
      entityKeyProvider: kp,
      registryClient: client(fetchMock),
    })).rejects.toThrow('registry controls accountable-entity publication');
    expect(kp.signingKey).not.toHaveBeenCalled();
  });

  it('waits for registry-managed DNS publication and verifies the observed record', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      domain: 'agent.example.com', status: 'READY', managed: 'dnsid', dns_published: true,
    }))) as unknown as typeof fetch;
    const identityManager = {
      verifyPublicationEvidence: vi.fn(async () => ({
        record: { v: 'dnsid-draft-01', serialize: () => 'v=dnsid-draft-01;...' },
        dnsTTL: 300,
        registryStatus: { state: 'ACTIVE' as const, lastTransitionAt: new Date('2026-05-15T00:00:00Z') },
      })),
    };

    await expect(awaitRegistryManagedPublication({
      domain: 'agent.example.com',
      registryClient: client(fetchMock),
      identityManager: identityManager as unknown as IdentityManager,
    })).resolves.toMatchObject({
      ownerName: '_dnsid.agent.example.com',
      txtRecord: 'v=dnsid-draft-01;...',
      ttl: 300,
      publicationStatus: 'READY',
      protocolStatus: { state: 'ACTIVE' },
    });
    expect(identityManager.verifyPublicationEvidence).toHaveBeenCalledWith('agent.example.com', {
      signal: expect.any(AbortSignal), timeoutMs: expect.any(Number),
    });
  });

  it.each(['initial', 'poll'] as const)('rejects a missing saved issuer on the %s observation', async stage => {
    const expected = { id: 'agent-1', domain: 'agent.example.com', publicationAuthority: 'registry' as const,
      registryStatus: 'PENDING', dnsPublished: false, oidcIssuerUrl: 'https://issuer.example', registryUrl: 'https://registry.example', registryApi: 'v1' as const };
    const observed = { ...expected, registryStatus: 'READY', dnsPublished: true, oidcIssuerUrl: undefined };
    const getRegistration = vi.fn().mockResolvedValue(observed);
    if (stage === 'poll') getRegistration.mockResolvedValueOnce(expected);
    const verifyPublicationEvidence = vi.fn();
    await expect(awaitRegistryManagedPublication({
      domain: expected.domain, expectedRegistration: expected, intervalMs: 0,
      registryClient: { registryUrl: expected.registryUrl, api: 'v1', getRegistration } as unknown as RegistryClient,
      identityManager: { verifyPublicationEvidence } as unknown as IdentityManager,
    })).rejects.toThrow('registry publication binding changed');
    expect(verifyPublicationEvidence).not.toHaveBeenCalled();
  });

  it.each(['initial', 'poll'] as const)('bounds a stalled %s observer by the publication deadline', async stage => {
    const pending = { id: 'agent-1', domain: 'agent.example.com', publicationAuthority: 'registry' as const,
      registryUrl: 'https://registry.example', registryApi: 'v1' as const, registryStatus: 'PENDING', dnsPublished: false };
    const getRegistration = vi.fn().mockResolvedValue(pending);
    const onObservation = vi.fn((_registration: unknown, _signal: AbortSignal) => new Promise<void>(() => {}));
    if (stage === 'poll') onObservation.mockResolvedValueOnce(undefined);
    const verifyPublicationEvidence = vi.fn();
    await expect(awaitRegistryManagedPublication({
      domain: pending.domain, intervalMs: 0, timeoutMs: 30, onObservation,
      registryClient: { registryUrl: pending.registryUrl, api: pending.registryApi, getRegistration } as unknown as RegistryClient,
      identityManager: { verifyPublicationEvidence } as unknown as IdentityManager,
    })).rejects.toThrow(/deadline exceeded or canceled/);
    expect(onObservation.mock.calls[stage === 'initial' ? 0 : 1][1].aborted).toBe(true);
    expect(verifyPublicationEvidence).not.toHaveBeenCalled();
  });

  it('cancels a stalled observer with the caller signal', async () => {
    const controller = new AbortController();
    const registration = { id: 'agent-1', domain: 'agent.example.com', publicationAuthority: 'registry' as const,
      registryUrl: 'https://registry.example', registryApi: 'v1' as const, registryStatus: 'READY', dnsPublished: true };
    await expect(awaitRegistryManagedPublication({
      domain: registration.domain, signal: controller.signal,
      registryClient: { registryUrl: registration.registryUrl, api: registration.registryApi, getRegistration: async () => registration } as unknown as RegistryClient,
      identityManager: { verifyPublicationEvidence: vi.fn() } as unknown as IdentityManager,
      onObservation: async (_registration, signal) => {
        expect(signal.aborted).toBe(false);
        controller.abort();
        return new Promise<void>(() => {});
      },
    })).rejects.toThrow(/deadline exceeded or canceled/);
  });

  it('rejects a verified registry-managed record with a verification-only selector', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      domain: 'agent.example.com', status: 'READY', managed: 'dnsid', dns_published: true,
    }))) as unknown as typeof fetch;
    const identityManager = {
      verifyPublicationEvidence: vi.fn(async () => ({
        record: { v: 'DNSid1', serialize: () => 'v=DNSid1;...' },
        dnsTTL: 300,
        registryStatus: { state: 'ACTIVE' as const, lastTransitionAt: new Date('2026-05-15T00:00:00Z') },
      })),
    };

    await expect(awaitRegistryManagedPublication({
      domain: 'agent.example.com', registryClient: client(fetchMock), identityManager: identityManager as unknown as IdentityManager,
    })).rejects.toThrow(/unexpected profile DNSid1/);
  });

  it.each([undefined, 'c2sp-tlog:public:https://other.example#other'])('prepares and submits exact C2SP key-rotation bytes regardless of the header (%s)', async logReferenceHeader => {
    const preparedBytes = new TextEncoder().encode('{"type":"KEY_ROTATION"}');
    const completedBytes = new TextEncoder().encode('{"type":"KEY_ROTATION","sigs":{}}');
    const completedHash = await sha256Hex(completedBytes);
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      expect(headers.get('Idempotency-Key')).toBe('rotation-1');
      if (url.endsWith('/prepare')) {
        expect(JSON.parse(String(init?.body))).toMatchObject({
          previous_key_id: 'old-key',
          public_key: TEST_JWK,
        });
        return new Response(preparedBytes, {
          headers: logReferenceHeader ? { 'DNSID-Log-Reference': logReferenceHeader } : undefined,
        });
      }
      expect(url).toBe('https://registry.example/api/v1/agent/agent.example.com/tlog/events');
      expect(new Uint8Array(init?.body as ArrayBuffer)).toEqual(completedBytes);
      return new Response(JSON.stringify({
        state: 'accepted', entry_hash: completedHash, index: 7,
        lr: 'c2sp-tlog:public:https://log.example#agent.example.com@7', key_id: 'new-key',
      }));
    }) as unknown as typeof fetch;
    const registry = client(fetchMock);

    await expect(registry.prepareKeyRotation('agent.example.com', {
      previousKeyId: 'old-key', publicKey: TEST_JWK,
    }, 'rotation-1')).resolves.toEqual({
      entryBytes: preparedBytes,
    });
    await expect(registry.submitPreparedEvent('agent.example.com', completedBytes, 'rotation-1')).resolves.toMatchObject({
      state: 'accepted', entryHash: completedHash, index: 7,
      logRef: 'c2sp-tlog:public:https://log.example#agent.example.com@7', keyId: 'new-key',
    });
  });

  it('hashes the exact submitted Uint8Array slice before accepting the response', async () => {
    const backing = new TextEncoder().encode('prefix:{"type":"ISSUANCE"}:suffix');
    const entryBytes = backing.subarray(7, backing.length - 7);
    const entryHash = await sha256Hex(entryBytes);
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      expect(new Uint8Array(init?.body as ArrayBuffer)).toEqual(entryBytes);
      return new Response(JSON.stringify({
        state: 'accepted',
        entry_hash: entryHash,
        index: 0,
        lr: 'c2sp-tlog:public:https://log.example#agent.example.com@0',
      }));
    }) as unknown as typeof fetch;

    await expect(client(fetchMock).submitPreparedEvent('agent.example.com', entryBytes, 'issuance-1'))
      .resolves.toMatchObject({ state: 'accepted', entryHash, index: 0 });
  });

  it.each([
    ['0'.repeat(64), 'different prepared-event entry_hash'],
    ['sha256:abc', 'accepted entry_hash must be lowercase SHA-256 hex'],
    ['A'.repeat(64), 'accepted entry_hash must be lowercase SHA-256 hex'],
  ])('rejects an accepted response whose entry_hash is not the exact submitted SHA-256 (%s)', async (entryHash, message) => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      state: 'accepted',
      entry_hash: entryHash,
      index: 0,
      lr: 'c2sp-tlog:public:https://log.example#agent.example.com@0',
    }))) as unknown as typeof fetch;

    await expect(client(fetchMock).submitPreparedEvent('agent.example.com', new Uint8Array([1]), 'issuance-1'))
      .rejects.toThrow(message);
  });

  it.each([undefined, 'c2sp-tlog:testnet:https://other.example#other'])('preserves ISSUANCE response bytes regardless of the header (%s)', async logReferenceHeader => {
    const preparedBytes = new TextEncoder().encode('{"v":1, "signed_extension":"preserve whitespace"}\n');
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe('https://registry.example/api/v1/agent/agent.example.com/tlog/issuance/prepare');
      expect(init?.method).toBe('GET');
      expect(init?.body).toBeUndefined();
      expect(new Headers(init?.headers).get('Idempotency-Key')).toBe('issuance-1');
      expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer agent-token');
      return new Response(preparedBytes, {
        headers: logReferenceHeader ? { 'DNSID-Log-Reference': logReferenceHeader } : undefined,
      });
    }) as unknown as typeof fetch;
    const registry = new RegistryClient({
      baseUrl: 'https://registry.example',
      token: 'agent-token',
      fetch: fetchMock,
    });

    await expect(registry.prepareIssuance('agent.example.com', 'issuance-1')).resolves.toEqual({
      entryBytes: preparedBytes,
    });
  });

  it.each([
    ['', 'issuance-1', 'domain is required'],
    [' agent.example.com', 'issuance-1', 'domain is required'],
    ['agent.example.com', '', 'idempotencyKey is required'],
    ['agent.example.com', ' issuance-1', 'surrounding whitespace'],
    ['agent.example.com', 'issuance-1\n', 'surrounding whitespace'],
    ['agent.example.com', 'x'.repeat(201), 'must not exceed 200 UTF-8 bytes'],
    ['agent.example.com', 'é'.repeat(101), 'must not exceed 200 UTF-8 bytes'],
  ])('rejects invalid ISSUANCE preparation input', async (domain, idempotencyKey, message) => {
    const fetchMock = vi.fn() as unknown as typeof fetch;
    await expect(new RegistryClient({ fetch: fetchMock }).prepareIssuance(domain, idempotencyKey)).rejects.toThrow(message);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ['key rotation', (registry: RegistryClient, key: string) => registry.prepareKeyRotation('agent.example.com', {
      previousKeyId: 'old-key', publicKey: TEST_JWK,
    }, key)],
    ['prepared submission', (registry: RegistryClient, key: string) => registry.submitPreparedEvent(
      'agent.example.com', new Uint8Array([1]), key,
    )],
  ])('applies the shared idempotency-key validation to %s', async (_name, call) => {
    const fetchMock = vi.fn() as unknown as typeof fetch;
    const registry = new RegistryClient({ fetch: fetchMock });
    await expect(call(registry, ' idempotency-key')).rejects.toThrow('surrounding whitespace');
    await expect(call(registry, 'é'.repeat(101))).rejects.toThrow('200 UTF-8 bytes');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    [{ state: 'pending', entry_hash: 'sha256:pending' }, { state: 'pending', entryHash: 'sha256:pending' }],
    [{ state: 'rejected', entry_hash: 'sha256:rejected', error_code: 'stale_preparation' }, { state: 'rejected', entryHash: 'sha256:rejected', errorCode: 'stale_preparation' }],
  ])('accepts non-terminal prepared-event submission result %j', async (body, expected) => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(body))) as unknown as typeof fetch;
    const result = await client(fetchMock).submitPreparedEvent('agent.example.com', new Uint8Array([1]), 'rotation-1');
    expect(result).toMatchObject(expected);
    expect(result.index).toBeUndefined();
    expect(result.logRef).toBeUndefined();
  });

  it('rejects unknown prepared-event submission states', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ state: 'indeterminate', entry_hash: 'sha256:abc' }))) as unknown as typeof fetch;
    await expect(client(fetchMock).submitPreparedEvent('agent.example.com', new Uint8Array([1]), 'rotation-1'))
      .rejects.toThrow('unsupported state');
  });

  it.each([
    [
      409,
      { error: 'TLOG_SUBMISSION_BUSY', message: 'submission is in progress; retry with the same bytes' },
      { state: 'pending', retryable: true, retryWithSameBytes: true },
    ],
    [
      503,
      { error: 'TLOG_SUBMISSION_INDETERMINATE', message: 'retry with the same idempotency key and exact entry bytes' },
      { state: 'indeterminate', retryable: true, retryWithSameBytes: true },
    ],
    [
      422,
      { error: 'TLOG_PREPARATION_MISMATCH', message: 'completed entry differs from preparation' },
      { state: 'rejected', retryable: false, retryWithSameBytes: false },
    ],
  ])('preserves structured prepared-event submission error semantics for HTTP %i', async (status, body, expected) => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;
    const result = client(fetchMock).submitPreparedEvent('agent.example.com', new Uint8Array([1]), 'rotation-1');
    await expect(result).rejects.toMatchObject({
      name: 'PreparedEventSubmissionError',
      code: body.error,
      httpStatus: status,
      message: body.message,
      ...expected,
    });
    await expect(result).rejects.toBeInstanceOf(PreparedEventSubmissionError);
  });

  it.each([
    [503, JSON.stringify({ error: 'submission_indeterminate', message: 'retry later' }), 'submission_indeterminate', 'indeterminate'],
    [409, JSON.stringify({ error: 'tlog_submission_busy' }), 'tlog_submission_busy', 'pending'],
    [502, null, 'HTTP_502', 'indeterminate'],
    [500, JSON.stringify({ error: 'SOMETHING_NEW' }), 'SOMETHING_NEW', 'indeterminate'],
    [429, JSON.stringify({ error: 'rate_limited' }), 'rate_limited', 'indeterminate'],
  ])('retries HTTP %i prepared-event submission failures with the same bytes', async (status, body, code, state) => {
    const fetchMock = vi.fn(async () => new Response(body, { status })) as unknown as typeof fetch;
    await expect(client(fetchMock).submitPreparedEvent('agent.example.com', new Uint8Array([1]), 'rotation-1'))
      .rejects.toMatchObject({ code, httpStatus: status, state, retryable: true, retryWithSameBytes: true });
  });

  it('rejects 4xx prepared-event submission failures with an unknown code', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ error: 'SOMETHING_NEW' }), { status: 400 })) as unknown as typeof fetch;
    await expect(client(fetchMock).submitPreparedEvent('agent.example.com', new Uint8Array([1]), 'rotation-1'))
      .rejects.toMatchObject({ code: 'SOMETHING_NEW', httpStatus: 400, state: 'rejected', retryable: false, retryWithSameBytes: false });
  });

  it('applies token, custom headers, credentials, and idempotency key', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      expect(headers.get('Authorization')).toBe('Bearer test-token');
      expect(headers.get('X-Test')).toBe('yes');
      expect(init?.credentials).toBe('include');
      if (url.endsWith('/status')) {
        return new Response(JSON.stringify({ id: 'agent-1', domain: 'agent.example.com', status: 'PENDING', managed: 'self' }));
      }
      expect(headers.get('Idempotency-Key')).toBe('idem-1');
      expect(JSON.parse(String(init?.body))).toMatchObject({
        domain: 'agent.example.com',
        managed: false,
        environment: 'production',
      });
      return new Response(JSON.stringify({ ...creation('agent.example.com'), status: 'PENDING' }), { status: 201 });
    }) as unknown as typeof fetch;

    const registry = new RegistryClient({
      baseUrl: 'https://registry.example/',
      token: 'test-token',
      headers: { 'X-Test': 'yes' },
      credentials: 'include',
      fetch: fetchMock,
    });

    await expect(registry.registerSelfManagedAgent({
      domain: 'agent.example.com',
      environment: 'production',
      idempotencyKey: 'idem-1',
    }))
      .resolves.toMatchObject({ domain: 'agent.example.com', registryStatus: 'PENDING', publicationAuthority: 'client' });
  });

  it('rejects an unknown environment before making a request', async () => {
    const fetchMock = vi.fn() as unknown as typeof fetch;
    const registry = new RegistryClient({ fetch: fetchMock });
    await expect(registry.registerSelfManagedAgent({
      domain: 'agent.example.com',
      environment: 'staging' as never,
      idempotencyKey: 'registration-1',
    })).rejects.toThrow('must be "production" or "sandbox"');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('accepts an explicit sandbox environment', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/status')) {
        return new Response(JSON.stringify({ domain: 'agent.example.com', status: 'PENDING', managed: 'self' }));
      }
      expect(JSON.parse(String(init?.body))).toMatchObject({ environment: 'sandbox', domain: 'agent.example.com' });
      return new Response(JSON.stringify({ domain: 'agent.example.com', status: 'PENDING' }), { status: 201 });
    }) as unknown as typeof fetch;
    await expect(client(fetchMock).registerSelfManagedAgent({ domain: 'agent.example.com', environment: 'sandbox', idempotencyKey: 'registration-1' }))
      .resolves.toMatchObject({ publicationAuthority: 'client' });
  });

  it('defaults self-managed registration to production', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/status')) {
        return new Response(JSON.stringify({ domain: 'agent.example.com', status: 'PENDING', managed: 'self' }));
      }
      expect(JSON.parse(String(init?.body))).toMatchObject({ environment: 'production', domain: 'agent.example.com' });
      return new Response(JSON.stringify({ domain: 'agent.example.com', status: 'PENDING' }), { status: 201 });
    }) as unknown as typeof fetch;
    await expect(client(fetchMock).registerSelfManagedAgent({ domain: 'agent.example.com', idempotencyKey: 'registration-1' }))
      .resolves.toMatchObject({ publicationAuthority: 'client' });
  });

  it.each([
    [{ domain: 'agent.example.com', zoneId: 'zone-1', environment: 'production' as const }, 'domain and zoneId'],
    [{ managed: true }, 'requires publicKeyJwk'],
    [{ managed: true, environment: 'production' as const }, 'requires publicKeyJwk'],
    [{}, 'requires publicKeyJwk'],
    [{ environment: 'production' as const }, 'requires publicKeyJwk'],
    [{ managed: false, environment: 'production' as const }, 'requires publicKeyJwk'],
    [{ tier: 'live' as never }, 'use registerLiveAgent'],
    [{ environment: 'staging' as never }, 'must be "production"'],
    [{ environment: 'development' as never }, 'must be "production"'],
  ])('rejects contradictory generic registration %#', async (input, message) => {
    const fetchMock = vi.fn() as unknown as typeof fetch;
    const registry = new RegistryClient({ fetch: fetchMock });
    await expect(registry.registerAgent(input as never)).rejects.toThrow(message);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('treats zone registrations as managed even when managed is false', async () => {
    const requests: Record<string, unknown>[] = [];
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/status')) {
        return new Response(JSON.stringify({ domain: 'assigned.zone.example', status: 'PENDING', managed: 'dnsid' }));
      }
      requests.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return new Response(JSON.stringify({ domain: 'assigned.zone.example', status: 'PENDING' }), { status: 201 });
    }) as unknown as typeof fetch;
    const registry = client(fetchMock);

    await expect(registry.registerAgent({ managed: false, environment: 'production', zoneId: 'zone-1', publicKeyJwk: TEST_JWK, idempotencyKey: 'registration-2' }))
      .resolves.toMatchObject({ publicationAuthority: 'registry' });
    expect(requests).toEqual([
      expect.objectContaining({ environment: 'production', managed: true, zone_id: 'zone-1' }),
    ]);
  });

  it('rejects private registration key material before making a request', async () => {
    const fetchMock = vi.fn() as unknown as typeof fetch;
    const registry = new RegistryClient({ fetch: fetchMock });
    await expect(registry.registerInZone({
      zoneId: 'zone-1',
      publicKeyJwk: { ...TEST_JWK, d: 'private' } as DnsIdJWK,
      idempotencyKey: 'registration-1',
    })).rejects.toThrow('private JWK member d');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ['ordinary registration', (registry: RegistryClient) => registry.registerInZone({ zoneId: 'zone-1', publicKeyJwk: JWKS_SHAPED_JWK, idempotencyKey: 'registration-1' })],
    ['managed Live registration', (registry: RegistryClient) => registry.registerLiveAgent({ publicKeyJwk: JWKS_SHAPED_JWK }, 'live-1')],
    ['key rotation preparation', (registry: RegistryClient) => registry.prepareKeyRotation('agent.example', {
      previousKeyId: 'old-key', publicKey: JWKS_SHAPED_JWK,
    }, 'rotation-1')],
  ])('rejects a JWKS-shaped key with nested private material for %s before fetch', async (_label, call) => {
    const fetchMock = vi.fn() as unknown as typeof fetch;
    await expect(call(new RegistryClient({ fetch: fetchMock }))).rejects.toThrow('single JWK, not a JWKS');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ['zone-managed with key', (registry: RegistryClient) => registry.registerInZone({ zoneId: 'zone-1', publicKeyJwk: TEST_JWK, idempotencyKey: 'registration-1' })],
    ['zone-managed', (registry: RegistryClient) => registry.registerInZone({ zoneId: 'zone-1', publicKeyJwk: TEST_JWK, idempotencyKey: 'registration-1' })],
  ])('defaults %s registration to production', async (_label, register) => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/status')) {
        return new Response(JSON.stringify({ domain: 'assigned.zone.example', status: 'PENDING', managed: 'dnsid' }));
      }
      expect(JSON.parse(String(init?.body))).toMatchObject({ environment: 'production', managed: true });
      return new Response(JSON.stringify({ domain: 'assigned.zone.example', status: 'PENDING' }), { status: 201 });
    }) as unknown as typeof fetch;
    await expect(register(client(fetchMock))).resolves.toMatchObject({ publicationAuthority: 'registry' });
  });

  it('keeps registry and protocol status separate', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      domain: 'agent.example',
      status: 'ready_for_publication',
      managed: 'dnsid',
      dns_published: true,
      protocolStatus: {
        state: 'ACTIVE',
        lastTransitionAt: '2026-05-15T00:00:00.000Z',
      },
    }))) as unknown as typeof fetch;

    const registration = await client(fetchMock).getRegistration('agent.example');

    expect(registration).toMatchObject({
      id: 'agent-1',
      domain: 'agent.example',
      publicationAuthority: 'registry',
      registryStatus: 'ready_for_publication',
      dnsPublished: true,
      protocolStatus: { state: 'ACTIVE' },
    });
    expect(registration?.protocolStatus?.lastTransitionAt.toISOString()).toBe('2026-05-15T00:00:00.000Z');
  });

  it('exposes the registry publication configuration as typed SDK values', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      domain: 'agent.example',
      status: 'PENDING',
      managed: 'self',
      publication_config: {
        publish_profile: 'dnsid-draft-01',
        governance_id: 'example',
        ku_url: 'https://agent.example/jwks.json',
        ek_url: 'https://example/entity.jwks',
        log_ref: 'c2sp-tlog:custom',
        status_url: 'https://registry.example/status/agent.example',
        capabilities_url: 'https://agent.example/capabilities.json',
        max_key_age: '30d',
      },
    }))) as unknown as typeof fetch;

    await expect(client(fetchMock).getRegistration('agent.example')).resolves.toMatchObject({
      publicationConfig: {
        publishProfile: 'dnsid-draft-01',
        governanceId: 'example',
        kuUrl: 'https://agent.example/jwks.json',
        ekUrl: 'https://example/entity.jwks',
        logRef: 'c2sp-tlog:custom',
        statusUrl: 'https://registry.example/status/agent.example',
        capabilitiesUrl: 'https://agent.example/capabilities.json',
        maxKeyAge: '30d',
      },
    });
  });

  it.each(['REVOKED', 'RETIRED'])('stops status and publication polling when an agent is %s', async terminalStatus => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      domain: 'agent.example', status: terminalStatus, managed: 'dnsid', dns_published: false,
    }))) as unknown as typeof fetch;
    const registry = client(fetchMock);

    await expect(registry.waitForStatus('agent.example', status => status.registryStatus === terminalStatus))
      .rejects.toThrow(`terminal status ${terminalStatus}`);
    await expect(awaitRegistryManagedPublication({
      domain: 'agent.example', registryClient: registry,
      identityManager: { verifyPublicationEvidence: vi.fn() } as unknown as IdentityManager,
    })).rejects.toThrow(`publication failed with status ${terminalStatus}`);
  });

  it('does not fabricate protocol status from failed registry state', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      status: 'ERROR',
      managed: 'self',
    }))) as unknown as typeof fetch;

    await expect(client(fetchMock).getRegistration('agent.example')).resolves.toMatchObject({
      publicationAuthority: 'client',
      registryStatus: 'ERROR',
      protocolStatus: undefined,
    });
  });

  it('returns undefined when the registry has no agent status', async () => {
    const fetchMock = vi.fn(async () => new Response('not found', { status: 404 })) as unknown as typeof fetch;
    const registry = new RegistryClient({ baseUrl: 'https://registry.example', fetch: fetchMock });

    await expect(registry.getRegistration('agent.example')).resolves.toBeUndefined();
  });
});
