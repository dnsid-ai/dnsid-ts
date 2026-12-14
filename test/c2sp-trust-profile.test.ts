import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';

import {
  createC2spTlogVerificationRegistry,
  createDnsidManagedVerificationRegistry,
  InMemoryTrustedC2spCheckpointStore,
  requiredC2spResourceFetchGuarantees,
  parseC2spPolicyFile,
  parseC2spTlogTrustProfile,
  parseSignedNoteVerifierKey,
} from '@dnsid-ai/log-c2sp-tlog';

const POLICY = 'log log.example+3db4ee08+AcqTrBcFGHBx1nuDx/8O/oEI6OxFMFdddyaHkzPb2r58\n'
  + 'witness primary witness.example+da76602f+BG56HN0psLeP0Tr0xVmP7/TvKpcWbjym8uT7/M2AUFvx\n'
  + 'quorum primary\n';
const KEYS = [
  'dnsid-stream-bundle+dfa43feb+AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  'dnsid-stream-bundle+85e03385+AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
];

function bytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(value));
}

function verifierKey(name: string, type: number, publicKey: Uint8Array): string {
  const payload = Buffer.concat([Buffer.from([type]), Buffer.from(publicKey)]);
  const keyId = createHash('sha256').update(name).update('\n').update(payload).digest('hex').slice(0, 8);
  return `${name}+${keyId}+${payload.toString('base64')}`;
}

function profile(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: 1,
    scope: 'public',
    log_prefix: 'https://log.example',
    tlog_policy: POLICY,
    bundle_verifier_keys: KEYS,
    ...overrides,
  };
}

describe('C2SP tlog trust profiles', () => {
  it('accepts rotation keys and constrains registry readers to the exact log', async () => {
    const trust = parseC2spTlogTrustProfile(bytes(profile()));
    expect(trust.bundleVerifierKeys).toHaveLength(2);
    await expect(createC2spTlogVerificationRegistry({ trustProfile: trust }))
      .rejects.toThrow(/maxBundleLifetimeMs/);
    const registry = await createC2spTlogVerificationRegistry({
      trustProfile: trust,
      checkpointMaxAge: 60_000,
      maxBundleLifetimeMs: 60_000,
    });
    expect(() => registry.newReader('c2sp-tlog:public:https://log.example#stream')).not.toThrow();
    expect(() => registry.newReader('c2sp-tlog:public:https://other.example#stream')).toThrow(/trust profile/);
    await expect(createC2spTlogVerificationRegistry({
      trustProfile: trust,
      policyDocument: trust.policyDocument,
    })).rejects.toThrow(/exactly one/);
    await expect(createC2spTlogVerificationRegistry({
      trustProfile: trust,
      bundleVerifierKeys: trust.bundleVerifierKeys,
      maxBundleLifetimeMs: 60_000,
    })).rejects.toThrow(/mutually exclusive/);
  });

  it('adds an exact scanner-only profile without replacing managed trust', async () => {
    const entry = parseC2spTlogTrustProfile(bytes(profile({ bundle_verifier_keys: [] })));
    const registry = await createDnsidManagedVerificationRegistry({ additionalProfiles: [entry] });
    registry.newReader('c2sp-tlog:public:https://log.example#stream');
    registry.newReader('c2sp-tlog:public:https://log.dnsid.ai#stream');
    expect(() => registry.newReader('c2sp-tlog:testnet:https://log.example#stream')).toThrow();
    for (const other of [entry, { ...entry, scope: 'testnet' as const, logPrefix: 'http://log.example' }]) {
      await expect(createC2spTlogVerificationRegistry({ trustProfiles: [entry, other] })).rejects.toThrow('duplicate');
    }
    await expect(createC2spTlogVerificationRegistry({ trustProfiles: [entry], requireStreamBundle: true })).rejects.toThrow('requireStreamBundle');
  });

  it('rejects an additional selector that would replace a managed profile', async () => {
    const policy = POLICY.replace('log.example', 'log.dnsid.ai');
    const document = profile({ log_prefix: 'https://log.dnsid.ai', tlog_policy: policy });
    const duplicate = parseC2spTlogTrustProfile(bytes(document));
    await expect(createDnsidManagedVerificationRegistry({ additionalProfiles: [duplicate] }))
      .rejects.toMatchObject({ name: 'ArgumentError', message: expect.stringContaining('duplicate') });
  });

  const repeats = ['group g0 any primary', 'group g1 any primary g0'];
  for (let i = 2; i < 20; i++) repeats.push(`group g${i} any g${i - 1} g${i - 2}`);
  const lines = (count: number, member: (index: number) => string) =>
    Array.from({ length: count }, (_, i) => `group g${i} any ${member(i)}`).join('\n');
  it.each([
    ['directives', lines(4094, () => 'primary'), 'directive limit'],
    ['member references', lines(2049, i => i ? 'primary g0' : 'primary'), 'group member limit'],
    ['group depth', lines(33, i => i ? 'g' + (i - 1) : 'primary'), 'expansion limit'],
    ['expanded nodes', repeats.join('\n'), 'expansion limit'],
  ])('bounds %s in configured and discovered profiles before expansion', async (_, groups, message) => {
    const policy = POLICY + groups;
    expect(() => parseC2spPolicyFile(policy)).toThrow(message);
    const configured = parseC2spTlogTrustProfile(bytes(profile()));
    configured.policyDocument = new TextEncoder().encode(policy);
    const fetchBounded = vi.fn(async (_url: string) => bytes(profile({ tlog_policy: policy })));
    const resourceFetcher = { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees };
    const store = new InMemoryTrustedC2spCheckpointStore();
    const options = { resourceFetcher, trustedCheckpointStore: store, maxBundleLifetimeMs: 60000 };
    await expect(createC2spTlogVerificationRegistry({ ...options, trustProfiles: [configured] }))
      .rejects.toMatchObject({ name: 'ArgumentError', message: expect.stringContaining(message) });
    const registry = await createC2spTlogVerificationRegistry({ ...options, discovery: true });
    await expect(registry.newReader('c2sp-tlog:public:https://log.example#stream').rebuildHistory('agent.example'))
      .rejects.toMatchObject({ code: 'LogError', transient: false, errorCategory: 'INVALID_EVIDENCE' });
    expect(fetchBounded.mock.calls.map(([url]) => url)).toEqual(['https://log.example/dnsid-trust-profile']);
    expect(await store.load('log.example')).toBeUndefined();
  });

  it.each([
    ['selector scope', bytes(profile({ scope: 'testnet' }))],
    ['selector prefix', bytes(profile({ log_prefix: 'https://other.example', tlog_policy: POLICY.replace('log.example', 'other.example') }))],
    ['malformed key', bytes(profile({ bundle_verifier_keys: ['not-a-key'] }))],
    ['missing witness', bytes(profile({ tlog_policy: POLICY.replace(/^witness .+$/m, '') }))],
    ['no log', bytes(profile({ tlog_policy: POLICY.slice(POLICY.indexOf('witness')) }))],
    ['wrong witness type', bytes(profile({ tlog_policy: POLICY.replace(/^witness .+$/m, 'witness primary ' + KEYS[0]) }))],
    ['wrong log type', bytes(profile({ tlog_policy: POLICY.replace(/^log .+$/m, 'log ' + verifierKey('log.example', 4, new Uint8Array(32))) }))],
    ['role overlap without bundle keys', bytes(profile({
      bundle_verifier_keys: [],
      tlog_policy: POLICY.replace(/^witness .+$/m, 'witness primary ' + verifierKey('witness.example', 4, parseSignedNoteVerifierKey(POLICY.split(' ')[1]!.split('\n')[0]!).keyBytes)),
    }))],
    ['colliding key IDs', bytes(profile({ bundle_verifier_keys: [
      'dnsid-stream-bundle+50089b69+AdbTAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      'dnsid-stream-bundle+50089b69+AcjcAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    ] }))],
    ...['url', 'credentials', 'checkpointMaxAge', 'scanLimits'].map(name => [name, bytes(profile({ [name]: 'override' }))] as const),
    ['public quorum none', bytes(profile({ tlog_policy: POLICY.replace('quorum primary', 'quorum none') }))],
    ['unknown member', bytes(profile({ extra: true }))],
    ['policy origin mismatch', bytes(profile({ log_prefix: 'https://other.example' }))],
    ['wrong signer name', bytes(profile({ bundle_verifier_keys: [KEYS[0]!.replace('dnsid-stream-bundle', 'other')] }))],
    ['invalid key hash', bytes(profile({ bundle_verifier_keys: [KEYS[0]!.replace('dfa43feb', '00000000')] }))],
    ['duplicate signer', bytes(profile({ bundle_verifier_keys: [KEYS[0], KEYS[0]] }))],
    ['checkpoint key overlap', bytes(profile({
      tlog_policy: POLICY.replace(/^log .+$/m, `log ${verifierKey('log.example', 1, parseSignedNoteVerifierKey(KEYS[0]!).keyBytes)}`),
      bundle_verifier_keys: [KEYS[0]],
    }))],
    ['unsupported version', bytes(profile({ version: 2 }))],
    ['noncanonical prefix', bytes(profile({ log_prefix: 'https://log.example/' }))],
    ['duplicate member', new TextEncoder().encode(`{"version":1,"version":1,"scope":"public","log_prefix":"https://log.example","tlog_policy":${JSON.stringify(POLICY)},"bundle_verifier_keys":["${KEYS[0]}"]}`)],
  ] as const)('rejects %s before requesting evidence', async (name, document) => {
    if (name.startsWith('selector ')) expect(() => parseC2spTlogTrustProfile(document)).not.toThrow();
    else expect(() => parseC2spTlogTrustProfile(document)).toThrow();
    const fetchBounded = vi.fn(async (_url: string) => document);
    const store = new InMemoryTrustedC2spCheckpointStore();
    const registry = await createC2spTlogVerificationRegistry({
      discovery: true, maxBundleLifetimeMs: 60_000, trustedCheckpointStore: store,
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    });
    await expect(registry.newReader('c2sp-tlog:public:https://log.example#stream').rebuildHistory('agent.example'))
      .rejects.toMatchObject({ code: 'LogError', transient: false, errorCategory: 'INVALID_EVIDENCE' });
    expect(fetchBounded.mock.calls.map(([url]) => url)).toEqual(['https://log.example/dnsid-trust-profile']);
    expect(await store.load('log.example')).toBeUndefined();
  });

  it('rejects public quorum none at catalog construction before I/O', async () => {
    const entry = parseC2spTlogTrustProfile(bytes(profile({ scope: 'testnet', tlog_policy: POLICY.replace('quorum primary', 'quorum none') })));
    const fetchBounded = vi.fn();
    await expect(createC2spTlogVerificationRegistry({
      trustProfiles: [{ ...entry, scope: 'public' }], maxBundleLifetimeMs: 60_000,
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    })).rejects.toMatchObject({ name: 'ArgumentError', message: expect.stringContaining('witness quorum') });
    expect(fetchBounded).not.toHaveBeenCalled();
  });

  it('rejects malformed programmatic profiles without throwing a runtime type error', async () => {
    await expect(createC2spTlogVerificationRegistry({
      trustProfile: { version: 1, scope: 'public', logPrefix: 'https://log.example', policyDocument: new Uint8Array(), bundleVerifierKeys: 1 } as never,
    })).rejects.toThrow('invalid C2SP tlog trust profile');
  });
});
