import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { ArgumentError, type DnsIdJWK } from '@dnsid-ai/protocol';
import { RegistryClient, RegistrationError, UnsupportedRegistry, type SubmissionOptions } from '@dnsid-ai/registry';
import { create as foundryCreate, UnsupportedRegistry as FoundryUnsupportedRegistry } from '@dnsid-ai/foundry';
import { issueManagedIdentity, resumeManagedIssuance, type ManagedIssuanceState } from '@dnsid-ai/sdk';
import { createRegistryClientFromEnvironment, loadEnvironment } from '@dnsid-ai/sdk/node';

const id = 'ERERERERERERERERERERER';
const lr = `c2sp-tlog:public:https://log.example/tlog#${id}`;
const domain = 'agent.example';
const key: DnsIdJWK = { kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', kid: 'op', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
const bytes = new TextEncoder().encode(JSON.stringify({ type: 'ISSUANCE', lr, seq: 0 }));
const hash = createHash('sha256').update(bytes).digest('hex');
const agent = (extra: Record<string, unknown> = {}) => ({
  fqdn: domain, stream_id: id, state: 'PROVISIONING', dns: 'none',
  last_transition_at: '2026-12-01T00:00:00Z', pending_entries: [],
  record: { v: 'dnsid-draft-01', gi: 'entity.example', ku: 'https://agent.example/custom-operational', ek: 'https://entity.example/keys',
    lr, su: 'https://status.example/agent', cu: 'https://capabilities.example/agent' }, ...extra,
});
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status });
function client(status: () => Record<string, unknown> | Response = agent, post: () => Response | Promise<Response> = () => json({ state: 'queued', entry_hash: hash }, 202)) {
  const fetcher = vi.fn(async (url: string, init: RequestInit) => init.method === 'GET' ? (s => s instanceof Response ? s : json(s))(status()) : post());
  return { registry: new RegistryClient({ baseUrl: 'http://127.0.0.1:7756', api: 'v2', fetch: fetcher as unknown as typeof fetch }), fetcher };
}

function submit(registry: RegistryClient, options: SubmissionOptions = {}) {
  return registry.submitPreparedEvent(domain, bytes, 'local-operation-key', { registrationId: id, ...options });
}

describe('Open DNSid Server 0.3.0 adapter', () => {
  it('selects explicitly, requires a v2 URL and bearer auth away from loopback, and loads environment selection', async () => {
    expect(new RegistryClient().api).toBe('v1');
    expect(() => new RegistryClient({ api: 'v3' as 'v2' })).toThrow(ArgumentError);
    expect(() => new RegistryClient({ api: 'v2' })).toThrow('explicit baseUrl');
    expect(() => new RegistryClient({ api: 'v2', baseUrl: 'https://registry.example' })).toThrow('bearer token');
    expect(() => new RegistryClient({ api: 'v2', baseUrl: 'https://registry.example', token: 'token' })).not.toThrow();
    const registry = await createRegistryClientFromEnvironment({ DNSID_REGISTRY_API: 'v2', DNSID_REGISTRY_URL: 'http://127.0.0.1:7756' });
    expect(registry.api).toBe('v2');
    expect(registry.registryUrl).toBe('http://127.0.0.1:7756');
    await expect(loadEnvironment({ DNSID_REGISTRY_API: 'v3' })).rejects.toBeInstanceOf(ArgumentError);
    expect((await createRegistryClientFromEnvironment({ DNSID_REGISTRY_API: 'v2' }, { api: 'v1' })).api).toBe('v1');
  });

  it('creates only declared fields and maps the supplied record without constructing public URLs', async () => {
    const { registry, fetcher } = client(agent, () => json(agent({ issuance_entry: Buffer.from(bytes).toString('base64') }), 201));
    const registration = await registry.registerAgent({ domain, name: 'name', publicKeyJwk: key });
    expect(JSON.parse(fetcher.mock.calls[0]![1].body as string)).toEqual({ fqdn: domain, display_name: 'name', public_key: key });
    expect(registration).toMatchObject({ id, domain, registryApi: 'v2', publicationAuthority: 'registry', dnsPublished: false,
      publicationConfig: { kuUrl: 'https://agent.example/custom-operational', logRef: lr, capabilitiesUrl: 'https://capabilities.example/agent' },
      protocolStatus: { state: 'PROVISIONING', lastTransitionAt: new Date('2026-12-01T00:00:00Z') } });
    expect(registration.oidcIssuerUrl).toBeUndefined();
    expect(registration.issuanceEntry).toEqual(bytes);
    expect(registration.issuanceIdempotencyKey).toBeUndefined();
  });

  it.each([200, 201])('accepts HTTP %s creation and pre-issuance replay without a key', async status => {
    const { registry, fetcher } = client(agent, () => json(agent({ issuance_entry: Buffer.from(bytes).toString('base64') }), status));
    const input = { domain: 'AGENT.EXAMPLE.', name: 'name', capabilitiesUrl: 'https://caps.example/info', managed: false, publicKeyJwk: key };
    const original = structuredClone(input);
    expect(await registry.registerAgent(input)).toMatchObject({ id, domain, registryApi: 'v2' });
    expect(input).toEqual(original);
    expect(JSON.parse(fetcher.mock.calls[0]![1].body as string)).toEqual({ fqdn: domain, display_name: 'name', capabilities_url: input.capabilitiesUrl, public_key: key });
    expect(new Headers(fetcher.mock.calls[0]![1].headers).has('Idempotency-Key')).toBe(false);
  });

  it.each([undefined, '', '%%%'])('rejects missing or malformed create-time issuance: %s', async issuance_entry => {
    const { registry, fetcher } = client(agent, () => json(agent({ issuance_entry }), 201));
    await expect(registry.registerAgent({ domain, publicKeyJwk: key })).rejects.toBeInstanceOf(RegistrationError);
    expect(fetcher).toHaveBeenCalledOnce();
  });

  it.each([undefined, ''])('rejects a missing domain (%s) before I/O', async domain => {
    const { registry, fetcher } = client();
    await expect(registry.registerAgent({ domain, publicKeyJwk: key })).rejects.toBeInstanceOf(ArgumentError);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it('preserves the original input and decoded creation facts after a malformed answer', async () => {
    const raw = agent({ record: null });
    const { registry, fetcher } = client(agent, () => json(raw, 200));
    const input = { domain: 'AGENT.EXAMPLE.', publicKeyJwk: key };
    let failure: RegistrationError | undefined;
    try { await registry.registerAgent(input); } catch (error) { failure = error as RegistrationError; }
    expect(failure).toBeInstanceOf(RegistrationError);
    expect(failure).toMatchObject({ input, creation: raw, registryApi: 'v2', registryUrl: registry.registryUrl, httpStatus: 200 });
    expect(fetcher).toHaveBeenCalledOnce();
  });

  it('does not retry a creation whose response was lost', async () => {
    const { registry, fetcher } = client(agent, () => { throw new Error('lost creation response'); });
    await expect(registry.registerAgent({ domain, publicKeyJwk: key })).rejects.toMatchObject({ input: { domain, publicKeyJwk: key }, cause: { message: 'lost creation response' } });
    expect(fetcher).toHaveBeenCalledOnce();
  });

  it.each(['governanceDomain', 'rootDomain', 'zoneId', 'tier', 'environment', 'metadata', 'idempotencyKey'])('rejects %s before creation', async field => {
    const { registry, fetcher } = client();
    await expect(registry.registerAgent({ publicKeyJwk: key, [field]: field === 'metadata' ? {} : 'value' })).rejects.toBeInstanceOf(UnsupportedRegistry);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it('has one shared unsupported error, before Foundry provisioning and unsupported I/O', async () => {
    expect(FoundryUnsupportedRegistry).toBe(UnsupportedRegistry);
    const { registry, fetcher } = client();
    for (const call of [() => registry.getOrganizationOnboarding(), () => registry.getIdentityRecordToSign(domain),
      () => registry.triggerVerification(domain), () => registry.verifyAgent(domain), () => registry.unregisterAgent(domain),
      () => registry.submitIdentityRecordSignature(domain, { signature: 'signature' }),
      () => registry.registerLiveAgent({ publicKeyJwk: key }, 'creation')]) {
      await expect(call()).rejects.toBeInstanceOf(UnsupportedRegistry);
    }
    await expect(foundryCreate('agent', { config: { registry: { api: 'v2' } } })).rejects.toBeInstanceOf(UnsupportedRegistry);
    await expect(foundryCreate('agent', { config: {}, registryClient: registry })).rejects.toBeInstanceOf(UnsupportedRegistry);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it('uses prepare/ routes without idempotency headers', async () => {
    const { registry, fetcher } = client();
    await registry.prepareIssuance(domain, 'local-key');
    await registry.prepareKeyRotation(domain, { previousKeyId: 'old', publicKey: key }, 'local-key');
    expect(fetcher.mock.calls.map(([url]) => new URL(url).pathname)).toEqual([
      `/v2/agent/${domain}/prepare/issuance`, `/v2/agent/${domain}/prepare/key-rotation`,
    ]);
    for (const [, init] of fetcher.mock.calls) expect(new Headers(init.headers).has('Idempotency-Key')).toBe(false);
  });

  it.each([
    [200, { state: 'logged', entry_hash: hash, index: 7, event_ref: `${lr}@7` }, 'accepted'],
    [202, { state: 'queued', entry_hash: hash }, 'submitting'],
    [200, { state: 'logged', entry_hash: '0'.repeat(64), index: 7, event_ref: `${lr}@7` }, 'indeterminate'],
    [200, { state: 'logged', index: 7, event_ref: `${lr}@7` }, 'indeterminate'],
    [200, { state: 'unknown', entry_hash: hash }, 'indeterminate'],
    [200, { state: 'logged', entry_hash: hash }, 'indeterminate'],
    [503, { error: 'submission_busy' }, 'indeterminate'],
    [503, { error: 'tlog_unavailable' }, 'indeterminate'],
    [500, { error: 'internal_error' }, 'indeterminate'],
    [409, { error: 'wrong_state' }, 'indeterminate'],
  ] as const)('maps HTTP %s %j to %s', async (status, answer, state) => {
    const { registry } = client(agent, () => json(answer, status));
    expect(await submit(registry)).toMatchObject({ state, entryHash: hash });
  });

  it('leaves a lost response indeterminate', async () => {
    const { registry } = client(agent, () => { throw new Error('connection lost'); });
    expect(await submit(registry)).toMatchObject({ state: 'indeterminate', entryHash: hash });
  });

  it.each(['invalid_entry', 'preparation_mismatch', 'signature_invalid'])('rejects 422 %s without another status read', async error => {
    const { registry, fetcher } = client(agent, () => json({ error, message: 'refused' }, 422));
    await expect(submit(registry)).rejects.toMatchObject({ code: error, state: 'rejected', retryWithSameBytes: false });
    expect(fetcher.mock.calls.map(([, init]) => init.method)).toEqual(['GET', 'POST']);
  });

  it.each([
    [json({ error: 'not_found', message: 'deleted by cancel' }, 404), 'rejected'],
    [agent({ pending_entries: [{ seq: 0, entry_hash: hash }] }), 'submitting'],
    [agent({ chain_head: { seq: 0, entry_hash: hash, index: 3, event_ref: `${lr}@3` } }), 'accepted'],
  ])('follows status before sending exact bytes', async (status, state) => {
    const { registry, fetcher } = client(() => status);
    expect(await submit(registry)).toMatchObject({ state, entryHash: hash });
    expect(fetcher).toHaveBeenCalledOnce();
  });

  it.each(['replacement', 'later-head', 'later-pending'])('resolves %s from the saved stream, never by resubmitting', async mode => {
    const status = agent(mode === 'replacement'
      ? { stream_id: 'replacement', record: { ...agent().record, lr: lr.replace(id, 'replacement') } }
      : mode === 'later-head' ? { chain_head: { seq: 2, entry_hash: '0'.repeat(64), index: 9, event_ref: `${lr}@9` } }
      : { pending_entries: [{ seq: 2, entry_hash: '0'.repeat(64) }] });
    const { registry, fetcher } = client(() => status);
    const search = vi.fn().mockResolvedValue(undefined);
    expect(await submit(registry, { search })).toMatchObject({ state: 'indeterminate' });
    search.mockResolvedValue({ state: 'accepted', entryHash: hash, index: 2, logRef: `${lr}@2` });
    expect(await submit(registry, { search })).toMatchObject({ state: 'accepted', index: 2, logRef: `${lr}@2` });
    expect(search).toHaveBeenCalledWith(bytes);
    expect(fetcher.mock.calls.every(([, init]) => init.method === 'GET')).toBe(true);
  });

  it.each([
    new Response('<html>proxy not found</html>', { status: 404 }),
    json({ error: 'route_not_found' }, 404),
    json({ error: 'unavailable' }, 503),
    json({ ...agent(), pending_entries: undefined }),
    json([]),
  ])('does not treat unrelated or malformed status as confirmed cancellation (%s)', async response => {
    const { registry, fetcher } = client(() => response);
    expect(await submit(registry)).toMatchObject({ state: 'indeterminate', entryHash: hash });
    expect(fetcher).toHaveBeenCalledOnce();
  });

  it.each([
    new Response('<html>proxy error</html>', { status: 502 }),
    json(null),
    json({ state: 'logged', entry_hash: hash, index: -1, event_ref: `${lr}@-1` }),
    json({ state: 'logged', entry_hash: hash, index: 3, event_ref: `${lr.replace(id, 'other')}@3` }),
  ])('keeps invalid acceptance evidence unresolved (%s)', async response => {
    const { registry } = client(agent, () => response);
    expect(await submit(registry)).toMatchObject({ state: 'indeterminate', entryHash: hash });
  });

  it('does not resubmit after a later entry or accept invalid history results', async () => {
    const { registry, fetcher } = client(() => agent({ chain_head: { seq: 1, entry_hash: '0'.repeat(64), index: 4, event_ref: `${lr}@4` } }));
    for (const result of [undefined, { state: 'accepted', entryHash: '0'.repeat(64), index: 0, logRef: `${lr}@0` },
      { state: 'accepted', entryHash: hash, index: 0, logRef: `${lr.replace(id, 'other')}@0` }]) {
      expect(await submit(registry, { search: vi.fn().mockResolvedValue(result) })).toMatchObject({ state: 'indeterminate' });
    }
    const cause = new Error('checkpoint signature invalid');
    expect(await submit(registry, { search: async () => { throw cause; } })).toMatchObject({ state: 'indeterminate', cause });
    expect(fetcher.mock.calls.every(([, init]) => init.method === 'GET')).toBe(true);
  });

  it('resends identical bytes only when status has no evidence of admission', async () => {
    const { registry, fetcher } = client();
    await submit(registry);
    const [, init] = fetcher.mock.calls[1]!;
    expect(new Uint8Array(init.body as ArrayBuffer)).toEqual(bytes);
    expect(new Headers(init.headers).has('Idempotency-Key')).toBe(false);
  });

  it('pins lifecycle calls to the saved stream and translates revocation reasons', async () => {
    const { registry, fetcher } = client(agent, () => json(agent({ state: 'REVOKED', revocation_reason: 'keyCompromise' })));
    await registry.revokeAgent(domain, id, 'key_compromise');
    expect(fetcher.mock.calls[0]![0]).toBe(`http://127.0.0.1:7756/v2/agent/${domain}/revoke?stream_id=${id}`);
    expect(JSON.parse(fetcher.mock.calls[0]![1].body as string)).toEqual({ reason: 'keyCompromise' });
    await expect(registry.cancelAgent(domain)).rejects.toBeInstanceOf(ArgumentError);
  });

  it('only treats confirmed not_found as a completed cancellation', async () => {
    const confirmed = client(agent, () => json({ error: 'not_found' }, 404));
    expect(await confirmed.registry.cancelAgent(domain, id)).toMatchObject({ id });
    for (const response of [json({ error: 'route_not_found' }, 404), new Response('proxy', { status: 404 })]) {
      const { registry, fetcher } = client(agent, () => response);
      await expect(registry.cancelAgent(domain, id)).rejects.toMatchObject({ httpStatus: 404 });
      expect(fetcher).toHaveBeenCalledOnce();
    }
  });

  it('rejects a missing or changed URL or API before key access or network I/O', async () => {
    const { registry, fetcher } = client();
    const signingKey = vi.fn();
    const options = { registryClient: registry, operationalKeyProvider: { signingKey } as never, entityKey: key,
      loadIssuance: async () => ({ registryUrl: registry.registryUrl } as ManagedIssuanceState),
      persistIssuance: vi.fn(), createIssuance: vi.fn(), activateAcceptedIssuance: vi.fn() };
    await expect(resumeManagedIssuance(options)).rejects.toThrow('registry URL or API');
    options.loadIssuance = async () => ({ registryUrl: 'https://other.example', registryApi: 'v2' } as ManagedIssuanceState);
    await expect(resumeManagedIssuance(options)).rejects.toThrow('registry URL or API');
    await expect(issueManagedIdentity({ ...options, domain, governanceId: 'entity.example', idempotencyKey: 'key' })).rejects.toThrow('original registration');
    expect(signingKey).not.toHaveBeenCalled();
    expect(fetcher).not.toHaveBeenCalled();
  });
});
