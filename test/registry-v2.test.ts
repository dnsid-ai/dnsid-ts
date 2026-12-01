import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { ArgumentError, type DnsIdJWK } from '@dnsid-ai/protocol';
import { RegistryClient, UnsupportedRegistry } from '@dnsid-ai/registry';
import { createRegistryClientFromEnvironment, loadEnvironment, loadFile, mergeLoadedConfig } from '@dnsid-ai/sdk/node';
import { create } from '@dnsid-ai/foundry';
import { DRAFT01_UNSIGNED_CANONICAL } from './fixtures/draft01-record-vectors.ts';
import { publicationConfig } from './helpers/registration.ts';
import { withTemp } from './helpers/cli-directory.ts';

const domain = 'agent.example.com';
const lr = 'c2sp-tlog:public:https://log.example/tlog#ERERERERERERERERERERER';
const publicKey: DnsIdJWK = { kid: 'op', kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', x: 'gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q' };
const publication = { ...publicationConfig(domain), log_ref: lr };
const detail = { id: domain, domain, managed: 'dnsid', status: 'PENDING', dns_published: false, publication_config: publication };
const options = { baseUrl: 'https://registry.example/root', api: 'v2' as const, token: 'secret' };

describe('open server management contract', () => {
  it('selects only explicit contracts and requires a v2 URL and non-loopback credentials', () => {
    expect(new RegistryClient().api).toBe('v1');
    expect(() => new RegistryClient({ api: 'future' as 'v2' })).toThrow(ArgumentError);
    expect(() => new RegistryClient({ api: 'v2' })).toThrow('explicit baseUrl');
    expect(() => new RegistryClient({ api: 'v2', baseUrl: 'https://registry.example' })).toThrow('credentials');
    expect(new RegistryClient({ api: 'v2', baseUrl: 'http://127.0.0.1:8080' }).api).toBe('v2');
  });

  it('registers without replay keys, retains the instance, and leaves public URLs unchanged', async () => {
    const send = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json({ id: domain, domain, publication_config: publication }, { status: 201 }))
      .mockResolvedValueOnce(Response.json({ ...detail, future: true }));
    const client = new RegistryClient({ ...options, fetch: send });
    const registration = await client.registerAgent({ domain, publicKeyJwk: publicKey, name: 'Agent' });
    expect(registration).toMatchObject({ id: domain, registryUrl: options.baseUrl, registryApi: 'v2', publicationAuthority: 'registry', publicationConfig: { logRef: lr } });
    expect(send.mock.calls.map(call => String(call[0]))).toEqual([`${options.baseUrl}/v2/agent`, `${options.baseUrl}/v2/agent/${domain}/status`]);
    expect(JSON.parse(send.mock.calls[0]![1]!.body as string)).toEqual({ domain, public_key: publicKey, name: 'Agent' });
    expect(new Headers(send.mock.calls[0]![1]!.headers).has('Idempotency-Key')).toBe(false);
  });

  it.each([
    { idempotencyKey: 'key' }, { governanceDomain: 'example.com' }, { rootDomain: 'example.com' },
    { zoneId: 'zone' }, { environment: 'production' as const }, { metadata: { ignored: true } }, { managed: false },
  ])('rejects unsupported creation input before a request: %j', async input => {
    const send = vi.fn<typeof fetch>();
    const client = new RegistryClient({ ...options, fetch: send });
    await expect(client.registerAgent({ publicKeyJwk: publicKey, ...input })).rejects.toBeInstanceOf(UnsupportedRegistry);
    expect(send).not.toHaveBeenCalled();
  });

  it('requires the public key even for an exact domain', async () => {
    await expect(new RegistryClient(options).registerAgent({ domain })).rejects.toThrow('publicKeyJwk');
  });

  it('blocks product and unsafe lifecycle mutations locally', async () => {
    const send = vi.fn<typeof fetch>();
    const client = new RegistryClient({ ...options, fetch: send });
    for (const operation of [
      () => client.registerLiveAgent({ publicKeyJwk: publicKey }, 'key'),
      () => client.getOrganizationOnboarding(), () => client.triggerVerification(domain),
      () => client.revokeAgent(domain, domain, 'owner_request'), () => client.retireAgent(domain, domain),
      () => client.cancelAgent(domain), () => client.unregisterAgent(domain),
      () => client.submitIdentityRecordSignature(domain, { signature: 'signature' }),
    ]) await expect(operation()).rejects.toBeInstanceOf(UnsupportedRegistry);
    expect(send).not.toHaveBeenCalled();
    await expect(create('agent', { config: { registry: { api: 'v2' } } })).rejects.toMatchObject({ category: 'UnsupportedRegistry' });
  });

  it('reads canonical content without permitting client signature publication', async () => {
    const send = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ canonicalContent: DRAFT01_UNSIGNED_CANONICAL, signingKid: 'entity' }));
    const client = new RegistryClient({ ...options, fetch: send });
    expect(await client.getIdentityRecordToSign(domain)).toMatchObject({ canonicalContent: DRAFT01_UNSIGNED_CANONICAL, signingKid: 'entity' });
    expect(send.mock.calls[0]![1]!.body).toBe('{}');
    expect(String(send.mock.calls[0]![0])).toBe(`${options.baseUrl}/v2/agent/${domain}/record`);
  });

  it('lists one page without interpreting the cursor', async () => {
    const send = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ agents: [{ id: domain, domain, status: 'READY' }], next_cursor: 'a+b/=' }));
    const client = new RegistryClient({ ...options, fetch: send });
    expect(await client.listAgents({ limit: 2, cursor: 'a+b/=' })).toMatchObject({ agents: [{ id: domain, domain, registryStatus: 'READY' }], nextCursor: 'a+b/=' });
    expect(String(send.mock.calls[0]![0])).toBe(`${options.baseUrl}/v2/agent?limit=2&cursor=a%2Bb%2F%3D`);
  });

  it('preserves preparation and submission bytes and validates the journal acknowledgment hash', async () => {
    const bytes = new TextEncoder().encode('{"exact": "bytes"}\n');
    const hash = createHash('sha256').update(bytes).digest('hex');
    const send = vi.fn<typeof fetch>().mockResolvedValueOnce(new Response(bytes))
      .mockResolvedValueOnce(Response.json({ state: 'submitting', entry_hash: hash }, { status: 202 }))
      .mockResolvedValueOnce(Response.json({ state: 'submitting', entry_hash: '0'.repeat(64) }, { status: 202 }));
    const client = new RegistryClient({ ...options, fetch: send });
    expect((await client.prepareIssuance(domain, 'local-operation')).entryBytes).toEqual(bytes);
    expect(await client.submitPreparedEvent(domain, bytes, 'local-operation')).toMatchObject({ state: 'submitting', entryHash: hash });
    expect(new Uint8Array(send.mock.calls[1]![1]!.body as ArrayBuffer)).toEqual(bytes);
    await expect(client.submitPreparedEvent(domain, bytes, 'local-operation')).rejects.toMatchObject({ state: 'indeterminate', code: 'TLOG_INVALID_RESPONSE' });
    expect(send.mock.calls.every(call => String(call[0]).includes('/v2/'))).toBe(true);
  });

  it.each([302, 404, 401, 503])('does not redirect, probe, or fall back after HTTP %s', async status => {
    const send = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status, headers: { Location: 'https://other.example' } }));
    const client = new RegistryClient({ ...options, fetch: send });
    if (status === 404) expect(await client.getRegistration(domain)).toBeUndefined();
    else await expect(client.getRegistration(domain)).rejects.toThrow();
    expect(send).toHaveBeenCalledOnce();
    expect(send.mock.calls[0]![1]).toMatchObject({ redirect: 'manual' });
    expect(new Headers(send.mock.calls[0]![1]!.headers).get('Authorization')).toBe('Bearer secret');
  });

  it('loads, merges, and overrides the API without adding trust or secrets', async () => {
    const loaded = await loadEnvironment({ DNSID_REGISTRY_API: ' v2 ', DNSID_REGISTRY_URL: options.baseUrl, DNSID_API_KEY: 'secret' });
    expect(loaded).toEqual({ registry: { registryUrl: options.baseUrl, api: 'v2' } });
    expect(mergeLoadedConfig(loaded, { registry: { registryUrl: 'https://other.example' } }).registry?.api).toBe('v2');
    expect((await createRegistryClientFromEnvironment({ DNSID_REGISTRY_API: 'v2' }, { api: 'v1' })).api).toBe('v1');
    await expect(loadEnvironment({ DNSID_REGISTRY_API: 'future' })).rejects.toThrow(ArgumentError);
    await expect(createRegistryClientFromEnvironment({ DNSID_REGISTRY_API: 'v2' })).rejects.toThrow('explicit baseUrl');
    await withTemp(async directory => {
      const path = join(directory, 'config.json');
      await writeFile(path, JSON.stringify({ registry: { registryUrl: options.baseUrl, api: 'v2' } }));
      expect(await loadFile(path)).toEqual(loaded);
      await writeFile(path, '{"registry":{"api":"future"}}');
      await expect(loadFile(path)).rejects.toThrow(ArgumentError);
    });
  });
});
