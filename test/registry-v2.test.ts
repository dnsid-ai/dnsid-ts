import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { ArgumentError, type DnsIdJWK } from '@dnsid-ai/protocol';
import { RegistryClient, UnsupportedRegistry, type SubmissionOptions } from '@dnsid-ai/registry';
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
  fqdn: domain, stream_id: id, state: 'PROVISIONING', dns: 'none', cancelled: false,
  last_transition_at: '2026-12-01T00:00:00Z', pending_entries: [],
  record: { v: 'dnsid-draft-01', gi: 'entity.example', ku: 'https://agent.example/custom-operational', ek: 'https://entity.example/keys',
    lr, su: 'https://status.example/agent', cu: 'https://capabilities.example/agent' }, ...extra,
});
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status });
function client(status: () => Record<string, unknown> = agent, post: () => Response | Promise<Response> = () => json({ state: 'queued', entry_hash: hash }, 202)) {
  const fetcher = vi.fn(async (url: string, init: RequestInit) => init.method === 'GET' ? json(status()) : post());
  return { registry: new RegistryClient({ baseUrl: 'http://127.0.0.1:7756', api: 'v2', fetch: fetcher as unknown as typeof fetch }), fetcher };
}

function submit(registry: RegistryClient, options: SubmissionOptions = {}) {
  return registry.submitPreparedEvent(domain, bytes, 'local-operation-key', { registrationId: id, ...options });
}

describe('Open DNSid Server 0.4.0 adapter', () => {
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
    const { registry, fetcher } = client(agent, () => json(agent(), 201));
    const registration = await registry.registerAgent({ domain, name: 'name', publicKeyJwk: key });
    expect(JSON.parse(fetcher.mock.calls[0]![1].body as string)).toEqual({ fqdn: domain, display_name: 'name', public_key: key });
    expect(registration).toMatchObject({ id, domain, registryApi: 'v2', publicationAuthority: 'registry', dnsPublished: false,
      publicationConfig: { kuUrl: 'https://agent.example/custom-operational', logRef: lr, capabilitiesUrl: 'https://capabilities.example/agent' },
      protocolStatus: { state: 'PROVISIONING', lastTransitionAt: new Date('2026-12-01T00:00:00Z') } });
    expect(registration.oidcIssuerUrl).toBeUndefined();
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
      () => registry.triggerVerification(domain), () => registry.unregisterAgent(domain),
      () => registry.registerAgent({ publicKeyJwk: key, managed: false })]) {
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

  it.each(['invalid_entry', 'preparation_mismatch', 'signature_invalid'])('rejects 422 %s only for the original stream', async error => {
    const { registry } = client(agent, () => json({ error, message: 'refused' }, 422));
    await expect(submit(registry)).rejects.toMatchObject({ code: error, state: 'rejected', retryWithSameBytes: false });
    let reads = 0;
    const replaced = client(() => ++reads === 1 ? agent() : agent({ stream_id: 'replacement', record: { ...agent().record, lr: lr.replace(id, 'replacement') } }), () => json({ error }, 422));
    expect(await submit(replaced.registry)).toMatchObject({ state: 'indeterminate' });
  });

  it.each([
    [agent({ cancelled: true, state: 'REVOKED' }), 'rejected'],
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
      : mode === 'later-head' ? { chain_head: { seq: 2, index: 9, event_ref: `${lr}@9` } }
      : { pending_entries: [{ seq: 2, entry_hash: '0'.repeat(64) }] });
    const { registry, fetcher } = client(() => status);
    const confirmSubmission = vi.fn().mockResolvedValue(undefined);
    expect(await submit(registry, { confirmSubmission })).toMatchObject({ state: 'indeterminate' });
    confirmSubmission.mockResolvedValue({ index: 2, logRef: `${lr}@2` });
    expect(await submit(registry, { confirmSubmission })).toMatchObject({ state: 'accepted', index: 2, logRef: `${lr}@2` });
    expect(confirmSubmission).toHaveBeenCalledWith(domain, bytes, { signal: undefined });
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

  it('rejects a changed URL or API before key access or network I/O, and treats old state as v1', async () => {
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
