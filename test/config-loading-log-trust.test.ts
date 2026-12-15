import { describe, expect, it, vi } from 'vitest';

import { DNSSECState, LogRegistry } from '@dnsid-ai/sdk';
import type { DNSResolver, JsonFetcher } from '@dnsid-ai/sdk';
import { createC2spTlogVerificationRegistry, createDnsidManagedVerificationRegistry, createDefaultC2spBoundedResourceFetcher } from '@dnsid-ai/log-c2sp-tlog';
import { constructIdentityManager, createNodeIdentityManagerFromEnvironment } from '@dnsid-ai/sdk/node';

vi.mock('@dnsid-ai/log-c2sp-tlog', async importOriginal => ({
  ...await importOriginal<typeof import('@dnsid-ai/log-c2sp-tlog')>(),
  createDefaultC2spBoundedResourceFetcher: vi.fn(() => ({ fetchBounded: vi.fn() })),
  createC2spTlogVerificationRegistry: vi.fn(async () => new LogRegistry()),
  createDnsidManagedVerificationRegistry: vi.fn(async () => new LogRegistry()),
}));

const deps = {
  dnsResolver: { fetchTXT: vi.fn().mockResolvedValue([[], DNSSECState.UNSIGNED]) } as DNSResolver,
  fetchJson: vi.fn() as JsonFetcher,
};

describe('constructIdentityManager() log trust wiring', () => {
  it('passes the loaded transport and the managed fixed defaults to the generic factory for policyUrl', async () => {
    await createNodeIdentityManagerFromEnvironment({
      DNSID_LOG_POLICY_URL: 'https://policy.test/p',
      DNSID_CA_BUNDLE: '/etc/dnsid/ca.pem',
      DNSID_PRIVATE_HOSTS: '.test',
    }); // no injected fetcher: transport settings need the SDK-managed default
    expect(createC2spTlogVerificationRegistry).toHaveBeenLastCalledWith({
      trustProfiles: undefined,
      policyDocument: undefined,
      policyUrl: 'https://policy.test/p',
      transport: { caBundlePath: '/etc/dnsid/ca.pem', privateAddressHosts: ['.test'] },
      checkpointMaxAge: 600_000,
      maxBundleLifetimeMs: undefined,
      allowedClockSkew: 0,
    });
  });

  it('managed: true uses the configured transport for its bounded resource fetcher', async () => {
    const transport = { caBundlePath: '/etc/dnsid/ca.pem', privateAddressHosts: ['.test'] };
    await constructIdentityManager({ dnsid: { transport }, logTrust: { managed: true } });
    expect(createDefaultC2spBoundedResourceFetcher).toHaveBeenLastCalledWith(transport);
    const fetcher = vi.mocked(createDefaultC2spBoundedResourceFetcher).mock.results.at(-1)!.value;
    expect(createDnsidManagedVerificationRegistry).toHaveBeenLastCalledWith({ resourceFetcher: fetcher });
  });

  it('constructs discovery with fixed freshness limits and excludes every other variant', async () => {
    await constructIdentityManager({ logTrust: { discovery: true } }, deps);
    expect(createC2spTlogVerificationRegistry).toHaveBeenLastCalledWith(expect.objectContaining({
      discovery: true, maxBundleLifetimeMs: 600_000, checkpointMaxAge: 600_000,
    }));
    for (const logTrust of [{ discovery: false }, { discovery: true, policyUrl: '' }, { managed: true, profiles: [] }]) {
      await expect(constructIdentityManager({ logTrust }, deps)).rejects.toMatchObject({ name: 'ArgumentError' });
    }
  });

  it('skips every factory when deps.logRegistry is supplied', async () => {
    vi.mocked(createC2spTlogVerificationRegistry).mockClear();
    vi.mocked(createDnsidManagedVerificationRegistry).mockClear();
    await constructIdentityManager({ logTrust: { managed: true } }, { ...deps, logRegistry: new LogRegistry() });
    expect(createC2spTlogVerificationRegistry).not.toHaveBeenCalled();
    expect(createDnsidManagedVerificationRegistry).not.toHaveBeenCalled();
  });

  it('does not default omitted logTrust to managed and rejects null, blank policyDocument, or invalid policyUrl', async () => {
    vi.mocked(createC2spTlogVerificationRegistry).mockClear();
    vi.mocked(createDnsidManagedVerificationRegistry).mockClear();
    await constructIdentityManager({}, deps);
    expect(createC2spTlogVerificationRegistry).not.toHaveBeenCalled();
    expect(createDnsidManagedVerificationRegistry).not.toHaveBeenCalled();
    for (const logTrust of [
      null as never,
      { policyDocument: new Uint8Array(0) },
      { policyDocument: new TextEncoder().encode(' \t\n') },
      { policyUrl: 'http://policy.test/p' },
      { policyUrl: ' https://policy.test/p' },
      { policyUrl: 'https://policy.test/p#' },
      { policyUrl: 'https://user@policy.test/p' },
    ]) {
      await expect(constructIdentityManager({ logTrust }, deps)).rejects.toMatchObject({ name: 'ArgumentError' });
    }
  });
});
