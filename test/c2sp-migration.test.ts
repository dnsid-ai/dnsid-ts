import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateSelfSignedCert } from './helpers/self-signed-cert.ts';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { IdentityManager, InMemoryIdentityCache, LogRegistry, type KeyProvider } from '@dnsid-ai/protocol';
import { DNSSECState, DnsIdTxtRecord, createIdentityVerifier, type DnsIdJWK } from '@dnsid-ai/sdk';
import {
  C2spTlogReader, InMemoryTrustedC2spCheckpointStore, parseC2spTlogTrustProfile, canonicalBytes, checkpointPath, createC2spTlogVerificationRegistry,
  encodeEntryBundle, entryBundlePath, leafHash, merkleRootFromEntries, parseC2spPolicyFile,
  parseC2spTlogLr, parseCheckpoint, parseSignedNoteVerifierKey, requiredC2spResourceFetchGuarantees,
  signedC2spEntryBytes, type C2spMigrationVerificationLimits,
} from '@dnsid-ai/log-c2sp-tlog';

const lookup = vi.hoisted(() => vi.fn());
vi.mock('node:dns/promises', async importOriginal => ({ ...await importOriginal<typeof import('node:dns/promises')>(), lookup }));

interface MigrationLog {
  lr: string;
  policy: string;
  checkpoint: string;
  entries: Array<{ index: number; entry: string; proof: string }>;
}
interface MigrationCase {
  domain: string;
  entityJwk: DnsIdJWK;
  operationalThumbprint: string;
  logs: MigrationLog[];
  target: number;
  maxDepth: number | null;
  at: number;
  beforeGenesis: number;
}
// Generated from dnsid-sdk-compliance/harness/migration_vectors.py; all logs are hermetic fixtures.
const vectors = JSON.parse(readFileSync(new URL('./vectors/c2sp-migration.json', import.meta.url), 'utf8')) as Array<{
  id: string; input: { migrationCase: MigrationCase };
  expect: { ok: boolean; eventCount?: number; keyTimestamp?: number; cutoffEventCount?: number };
}>;
const caseFor = (name: string) => structuredClone(vectors.find(vector => vector.id === `migration-${name}`)!.input.migrationCase);
const entryBytes = (log: MigrationLog) => log.entries.map(entry => Buffer.from(entry.entry, 'base64url'));
const privateKey = (seed: number) => createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]), format: 'der', type: 'pkcs8',
});

// Fixture keys are disposable seeds shared with the compliance migration vectors.
function repackage(log: MigrationLog, entries: Uint8Array[], logSeed = 4): MigrationLog {
  const checkpoint = parseCheckpoint(log.checkpoint);
  const publicBytes = Buffer.from(createPublicKey(privateKey(logSeed)).export({ format: 'jwk' }).x!, 'base64url');
  const keyId = createHash('sha256').update(checkpoint.origin).update('\n').update(Buffer.from([1])).update(publicBytes).digest().subarray(0, 4);
  const body = `${checkpoint.origin}\n${entries.length}\n${Buffer.from(merkleRootFromEntries(entries)).toString('base64')}\n`;
  const signatures = checkpoint.signatures.map((signature, index) => {
    const time = signature.signature.slice(0, 8);
    const payload = index === 0 ? body : `cosignature/v1\ntime ${Buffer.from(time).readBigUInt64BE()}\n${body}`;
    const signed = sign(null, Buffer.from(payload), privateKey(index === 0 ? logSeed : 5));
    return `— ${signature.name} ${Buffer.concat([index === 0 ? keyId : signature.keyHash!, ...(index === 0 ? [] : [time]), signed]).toString('base64')}`;
  });
  return { ...log, policy: log.policy.replace(/^log .*$/m, `log ${checkpoint.origin}+${keyId.toString('hex')}+${Buffer.concat([Buffer.from([1]), publicBytes]).toString('base64')}`), checkpoint: `${body}\n${signatures.join('\n')}\n`, entries: entries.map((bytes, index) => ({ index, entry: Buffer.from(bytes).toString('base64url'), proof: '' })) };
}

function bundleFor(log: MigrationLog, omitLastCopy = false, lifetime = 60) {
  const name = 'dnsid-stream-bundle';
  const publicBytes = Buffer.from(createPublicKey(privateKey(6)).export({ format: 'jwk' }).x!, 'base64url');
  const keyId = createHash('sha256').update(name).update('\n').update(Buffer.from([1])).update(publicBytes).digest().subarray(0, 4);
  const keyText = `${name}+${keyId.toString('hex')}+${Buffer.concat([Buffer.from([1]), publicBytes]).toString('base64')}`;
  const key = parseSignedNoteVerifierKey(keyText);
  const bytes = entryBytes(log);
  const distinct = new Set(bytes.map(entry => Buffer.from(signedC2spEntryBytes(entry)).toString('base64url')));
  const lastType = JSON.parse(bytes.at(-1)!.toString()).type;
  const unsigned = {
    v: 1, type: 'dnsid-c2sp-stream-bundle', fqdn: 'agent.example', lr: log.lr,
    checkpoint: Buffer.from(log.checkpoint).toString('base64url'),
    policy_hash: createHash('sha256').update(log.policy).digest('base64url'),
    complete_through_size: bytes.length, completeness_mode: 'trusted-index',
    events: log.entries.filter((_, index) => !omitLastCopy || index === 0).map(entry => ({
      index: entry.index, entry: entry.entry, proof: bytes.length === 1 ? '' : Buffer.from(leafHash(bytes[1 - entry.index]!)).toString('base64url'),
    })),
    state: { event_count: distinct.size, last_event_type: lastType, logged_state: lastType === 'REVOCATION' ? 'REVOKED' : 'ACTIVE' },
    expires: Math.floor(Date.now() / 1000) + lifetime,
  };
  return { key, keyText, bytes: canonicalBytes({ ...unsigned, sig: {
    alg: 'EdDSA', kid: `${name}+${keyId.toString('hex')}`, value: sign(null, canonicalBytes(unsigned), privateKey(6)).toString('base64url'),
  } }) };
}

function readersFor(testCase: MigrationCase, limits?: C2spMigrationVerificationLimits, bundled = false, omitLastCopy = false) {
  const readers = new Map<string, C2spTlogReader>();
  testCase.logs.forEach((log, index) => {
    const bundle = bundled ? bundleFor(log, omitLastCopy) : undefined;
    readers.set(log.lr, new C2spTlogReader(log.lr, {
      policy: parseC2spPolicyFile(log.policy), entityKey: testCase.entityJwk, checkpointMaxAge: 10 ** 13,
      migrationLimits: index === testCase.target ? limits ?? (testCase.maxDepth ? { maxDepth: testCase.maxDepth } : undefined) : undefined,
      migrationReaderFactory: lr => readers.get(lr)!,
      streamSource: { load: async () => ({ checkpoint: parseCheckpoint(log.checkpoint), complete: true, entries: log.entries.map(entry => ({ index: entry.index, bytes: Buffer.from(entry.entry, 'base64url') })) }) },
      resourceFetcher: bundle ? { fetchBounded: async () => bundle.bytes, securityGuarantees: requiredC2spResourceFetchGuarantees } : undefined,
      streamBundle: bundle ? { policyDocument: Buffer.from(log.policy), bundleKeys: [bundle.key], maxBundleLifetimeMs: 10 ** 13, checkpointFreshnessMs: 10 ** 13, required: true } : undefined,
    }));
  });
  return readers;
}

describe('recursive C2SP migration', () => {
  for (const bundled of [false, true]) {
    it.each(vectors)('$id (bundled=' + bundled + ')', async vector => {
      const testCase = vector.input.migrationCase;
      const targetLog = testCase.logs[testCase.target]!;
      const reader = readersFor(testCase, undefined, bundled).get(targetLog.lr)!;
      if (!vector.expect.ok) {
        await expect(reader.rebuildHistory(testCase.domain)).rejects.toMatchObject({ code: 'LogError' });
        return;
      }
      await expect(reader.rebuildHistory(testCase.domain)).resolves.toHaveLength(vector.expect.eventCount!);
      await expect(reader.keyTimestamp(testCase.domain, testCase.operationalThumbprint)).resolves.toEqual(new Date(vector.expect.keyTimestamp! * 1000));
      await expect(reader.verifyNonRevocation(testCase.domain, new Date(testCase.at * 1000))).resolves.toMatchObject({ loggedState: 'ACTIVE', historyStart: `${testCase.logs[0]!.lr}@0`, historyEnd: `${targetLog.lr}@0` });
      await expect(reader.verifyNonRevocation(testCase.domain, new Date(testCase.beforeGenesis * 1000))).rejects.toMatchObject({ errorCategory: 'SNAPSHOT_EMPTY' });
      const cutoff = await reader.rebuildHistoryThrough(testCase.domain, `${targetLog.lr}@0`);
      expect(cutoff.priorHistory).toHaveLength(vector.expect.cutoffEventCount!);
      expect(cutoff.priorHistoryReferences).toEqual(testCase.logs.map(log => `${log.lr}@0`));
      expect(cutoff.entityKey).toEqual(testCase.entityJwk);
    });
  }

  it.each([{ maxHistoryEvents: 2 }, { maxResponseBytes: 2000 }])('carries target limits through all hops: %j', async limits => {
    const testCase = caseFor('two-hop-keeps-key-age');
    // Each predecessor fits separately; only the cumulative chain exceeds these limits.
    for (const log of testCase.logs) expect(Buffer.byteLength(log.checkpoint) + entryBytes(log)[0]!.length).toBeLessThan(2000);
    const reader = readersFor(testCase, limits).get(testCase.logs[2]!.lr)!;
    await expect(reader.rebuildHistory(testCase.domain)).rejects.toMatchObject({ errorCategory: 'INVALID_MIGRATION' });
  });

  it('bounds cumulative bundle responses across hops', async () => {
    const testCase = caseFor('two-hop-keeps-key-age');
    const maximum = Math.max(...testCase.logs.map(log => bundleFor(log).bytes.length));
    const reader = readersFor(testCase, { maxResponseBytes: maximum }, true).get(testCase.logs[2]!.lr)!;
    await expect(reader.rebuildHistory(testCase.domain)).rejects.toMatchObject({ errorCategory: 'INVALID_MIGRATION' });
  });

  it.each([0, -1, 1.5, Infinity, Number.MAX_SAFE_INTEGER + 1])('rejects invalid migration limits: %s', value => {
    const testCase = caseFor('source-genesis');
    for (const name of ['maxDepth', 'maxHistoryEvents', 'maxResponseBytes']) expect(() => readersFor(testCase, { [name]: value })).toThrow('positive safe integer');
  });

  it.each([false, true])('exports a valid later copy but rejects an invalid countersignature (bundled=%s)', async bundled => {
    const testCase = caseFor('source-genesis');
    const first = testCase.logs[0]!;
    const bytes = entryBytes(first)[0]!;
    testCase.logs[0] = repackage(first, [bytes, bytes]);
    const reader = readersFor(testCase, undefined, bundled, true).get(first.lr)!;
    const result = await reader.rebuildHistoryThrough(testCase.domain, `${first.lr}@1`);
    expect(result.priorHistory).toHaveLength(1);
    expect(result.priorHistoryReferences).toEqual([`${first.lr}@1`]);
    const invalid = JSON.parse(bytes.toString());
    invalid.sigs.op.sig = Buffer.alloc(64).toString('base64url');
    testCase.logs[0] = repackage(first, [bytes, canonicalBytes(invalid)]);
    await expect(readersFor(testCase, undefined, bundled, true).get(first.lr)!.rebuildHistoryThrough(testCase.domain, `${first.lr}@1`)).rejects.toMatchObject({ code: 'LogError' });
  });

  it('rejects a conflict through the cutoff and a cutoff that is noise or belongs to another log', async () => {
    const testCase = caseFor('source-genesis');
    const log = testCase.logs[0]!;
    const bytes = entryBytes(log)[0]!;
    const { sigs, ...payload } = JSON.parse(bytes.toString());
    payload.ts += 1;
    sigs.ae.sig = sign(null, canonicalBytes(payload), privateKey(1)).toString('base64url');
    sigs.op.sig = sign(null, canonicalBytes(payload), privateKey(2)).toString('base64url');
    testCase.logs[0] = repackage(log, [bytes, canonicalBytes({ ...payload, sigs })]);
    await expect(readersFor(testCase).get(log.lr)!.rebuildHistoryThrough(testCase.domain, `${log.lr}@1`)).rejects.toThrow();
    testCase.logs[0] = repackage(log, [bytes, Buffer.from('not a DNSid event')]);
    const reader = readersFor(testCase).get(log.lr)!;
    for (const ref of [`${log.lr}@1`, `${log.lr}@2`, `${log.lr}@00`, `${log.lr.replace('log-a', 'log-b')}@0`]) {
      await expect(reader.rebuildHistoryThrough(testCase.domain, ref)).rejects.toThrow();
    }
  });

  it('verifies the destination entity signature with the imported entity key', async () => {
    const testCase = caseFor('one-hop-keeps-key-age');
    const destination = testCase.logs[1]!;
    const event = JSON.parse(entryBytes(destination)[0]!.toString());
    event.sigs.ae.sig = Buffer.alloc(64).toString('base64url');
    testCase.logs[1] = repackage(destination, [canonicalBytes(event)]);
    await expect(readersFor(testCase).get(destination.lr)!.rebuildHistory(testCase.domain)).rejects.toThrow();
  });

  it('ignores an invalid-signature migration copy before the valid genesis', async () => {
    const testCase = caseFor('one-hop-keeps-key-age');
    const destination = testCase.logs[1]!;
    const bytes = entryBytes(destination)[0]!;
    const event = JSON.parse(bytes.toString());
    event.sigs.ae.sig = Buffer.alloc(64).toString('base64url');
    testCase.logs[1] = repackage(destination, [canonicalBytes(event), bytes]);
    await expect(readersFor(testCase).get(destination.lr)!.rebuildHistory(testCase.domain)).resolves.toHaveLength(2);
  });

  it('keeps the custom migration callback working and takes it before the factory', async () => {
    const testCase = caseFor('one-hop-keeps-key-age');
    const prior = readersFor(testCase).get(testCase.logs[0]!.lr)!;
    const destination = testCase.logs[1]!;
    const factory = vi.fn(() => { throw new Error('must not dispatch'); });
    const verifyMigration = vi.fn(event => prior.rebuildHistoryThrough(testCase.domain, event.finalEntryRef));
    const reader = new C2spTlogReader(destination.lr, {
      policy: parseC2spPolicyFile(destination.policy), entityKey: testCase.entityJwk,
      streamSource: { load: async () => ({ checkpoint: parseCheckpoint(destination.checkpoint), complete: true, entries: [{ index: 0, bytes: entryBytes(destination)[0]! }] }) },
      verifyMigration, migrationReaderFactory: factory,
    });
    await expect(reader.rebuildHistory(testCase.domain)).resolves.toHaveLength(2);
    await expect(reader.readEvent(`${destination.lr}@0`)).resolves.toMatchObject({ type: 'MIGRATION' });
    expect(factory).not.toHaveBeenCalled();
    expect(verifyMigration).toHaveBeenCalledOnce();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  async function chain(mode = 'discovery', { composed = false, bundled = false, checkpointMaxAge = 10 ** 13, targetLifetime = 60, vector = 'two-hop-keeps-key-age' } = {}) {
    const testCase = caseFor(vector);
    testCase.logs = testCase.logs.map((log, index) => repackage(log, entryBytes(log), 10 + index));
    const resources = new Map<string, Uint8Array>();
    const profiles = testCase.logs.map((log, index) => {
      const { scope, logPrefix } = parseC2spTlogLr(log.lr);
      const bundle = bundled ? bundleFor(log, false, index === testCase.target ? targetLifetime : 60) : undefined;
      if (bundle) resources.set(`${logPrefix}/streams/${testCase.domain}?format=bundle`, bundle.bytes);
      const profile = canonicalBytes({ version: 1, scope, log_prefix: logPrefix, tlog_policy: log.policy, bundle_verifier_keys: bundle ? [bundle.keyText] : [] });
      resources.set(`${logPrefix}/dnsid-trust-profile`, profile);
      resources.set(checkpointPath(logPrefix), Buffer.from(log.checkpoint));
      resources.set(entryBundlePath(logPrefix, 0, log.entries.length), encodeEntryBundle(entryBytes(log)));
      return parseC2spTlogTrustProfile(profile);
    });
    const policies = testCase.logs.map(log => log.policy.split('\n').find(line => line.startsWith('log '))).join('\n') + '\n' + testCase.logs[0]!.policy.split('\n').filter(line => !line.startsWith('log ')).join('\n');
    const store = new InMemoryTrustedC2spCheckpointStore();
    const fetchBounded = vi.fn(async (url: string) => {
      const bytes = resources.get(url);
      if (!bytes) throw new Error(`unexpected fixture URL: ${url}`);
      return bytes;
    });
    const trust = mode === 'policy' ? { policyDocument: Buffer.from(policies) }
      : mode === 'catalog' ? { trustProfiles: profiles } : { discovery: true };
    const logRegistry = await createC2spTlogVerificationRegistry({
      ...trust, ...(mode === 'policy' ? {} : { maxBundleLifetimeMs: 10 ** 13 }), checkpointMaxAge, trustedCheckpointStore: store,
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    });
    const record = new DnsIdTxtRecord();
    Object.assign(record, { v: 'dnsid-draft-01', gi: 'example', ek: 'https://entity.example/jwks', ku: 'https://agent.example/jwks', su: 'https://agent.example/status', lr: testCase.logs[testCase.target]!.lr, agentFQDN: testCase.domain });
    record.sg = sign(null, Buffer.from(record.canonical()), privateKey(1)).toString('base64url');
    const operational = JSON.parse(entryBytes(caseFor('source-genesis').logs[0]!)[0]!.toString()).ku;
    const tlsCert = { notAfter: new Date('2099-01-01'), san: [testCase.domain, 'entity.example'] };
    const cache = new InMemoryIdentityCache();
    const put = vi.spyOn(cache, 'put');
    const deps: Parameters<typeof createIdentityVerifier>[1] = {
      logRegistry, cache,
      dnsResolver: { fetchTXT: async () => [[{ strings: [record.serialize()], ttl: 300 }], DNSSECState.UNSIGNED] },
      fetchJson: async url => {
        if (url === record.ek) return { data: { keys: [testCase.entityJwk] }, tlsCert };
        if (url === record.ku) return { data: { keys: [operational] }, tlsCert };
        if (url === record.su) return { data: { state: 'ACTIVE', lastTransitionAt: new Date().toISOString() }, tlsCert };
        throw new Error(`unexpected JSON URL: ${url}`);
      },
    };
    if (composed) {
      const wrapper = new LogRegistry();
      wrapper.register('c2sp-tlog', (lr, options) => logRegistry.newReader(lr, options));
      deps.logRegistry = wrapper;
    }
    const stored = () => Promise.all(testCase.logs.map(log => store.load(parseC2spTlogLr(log.lr).origin)));
    const requests = () => fetchBounded.mock.calls.filter(([url]) => url.endsWith('/dnsid-trust-profile'));
    expect(fetchBounded).not.toHaveBeenCalled();
    return { testCase, deps, logRegistry, store, profiles, resources, record, stored, requests, fetchBounded, put };
  }

  function advertise(fixture: Awaited<ReturnType<typeof chain>>, prefix: string) {
    const { testCase, record, resources } = fixture;
    const genesis = testCase.logs[0]!;
    const origin = prefix.slice('https://'.length);
    const lr = genesis.lr.replace('https://log-a.example', prefix);
    const { sigs, ...payload } = JSON.parse(entryBytes(genesis)[0]!.toString());
    Object.assign(payload, { lr, log_origin: origin });
    for (const [role, seed] of [['ae', 1], ['op', 2]] as const) {
      sigs[role].sig = sign(null, canonicalBytes(payload), privateKey(seed)).toString('base64url');
    }
    const log = repackage({ ...genesis, lr, checkpoint: genesis.checkpoint.replaceAll('log-a.example', origin) },
      [canonicalBytes({ ...payload, sigs })]);
    const profile = { version: 1, scope: 'public', log_prefix: prefix, bundle_verifier_keys: [],
      tlog_policy: log.policy.replace(/^log .+$/gm, '$& https://ignored.example/other') };
    resources.set(prefix + '/dnsid-trust-profile', canonicalBytes(profile));
    resources.set(checkpointPath(prefix), Buffer.from(log.checkpoint));
    resources.set(entryBundlePath(prefix, 0, 1), encodeEntryBundle(entryBytes(log)));
    record.lr = lr;
    record.sg = sign(null, Buffer.from(record.canonical()), privateKey(1)).toString('base64url');
    return origin;
  }

  it('authenticates a private HTTPS path and port, checks each resolution and ignores policy URLs', async () => {
    const fixture = await chain();
    const { deps, record, store, resources } = fixture;
    const host = 'log.example.test';
    const tls = generateSelfSignedCert(host);
    const directory = await mkdtemp(join(tmpdir(), 'dnsid-log-'));
    const caBundlePath = join(directory, 'ca.pem');
    const requests: string[] = [];
    const server = createServer(tls, (request, response) => {
      const url = 'https://' + request.headers.host + request.url;
      requests.push(url);
      response.setHeader('Connection', 'close');
      if (request.headers.authorization || request.headers.cookie || !resources.has(url)) response.writeHead(403);
      response.end(resources.get(url));
    });
    try {
      await writeFile(caBundlePath, tls.cert);
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
      const prefix = `https://${host}:${(server.address() as { port: number }).port}/logs/a`;
      const origin = advertise(fixture, prefix);
      const verify = async (privateAddressHosts: string[], trustCA = true) => {
        const logRegistry = await createC2spTlogVerificationRegistry({
          discovery: true, maxBundleLifetimeMs: 60000, trustedCheckpointStore: store,
          transport: { privateAddressHosts, caBundlePath: trustCA ? caBundlePath : undefined },
        });
        return createIdentityVerifier({}, { ...deps, logRegistry }).verifyDomain(record.agentFQDN);
      };
      const loopback = [{ address: '127.0.0.1', family: 4 }];
      lookup.mockResolvedValue(loopback);
      await expect(verify(['other.example.test'])).rejects.toMatchObject({ transient: false });
      await expect(verify([host], false)).rejects.toMatchObject({ code: 'LogError' });
      expect(requests).toEqual([]);
      lookup.mockResolvedValueOnce(loopback).mockResolvedValueOnce([...loopback, { address: '169.254.169.254', family: 4 }]);
      await expect(verify([host])).rejects.toMatchObject({ transient: false });
      const profile = prefix + '/dnsid-trust-profile';
      expect(requests).toEqual([profile]);
      expect(await store.load(origin)).toBeUndefined();
      for (const allowance of [host, '.example.test']) {
        requests.length = 0;
        await verify([allowance]);
        expect(requests).toEqual([profile, checkpointPath(prefix), entryBundlePath(prefix, 0, 1)]);
      }
      expect(await store.load(origin)).toMatchObject({ discoveryScope: 'public' });
    } finally {
      server.closeAllConnections();
      server.close();
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('does not spend the last slot on denied or required-bundle attempts, and preserves existing origins at capacity', async () => {
    const fixture = await chain();
    const { deps, store, record, fetchBounded, requests, put } = fixture;
    for (let i = 0; i < 4095; i++) {
      const origin = 'used-' + i + '.example';
      await store.compareAndSwap(origin, undefined, { origin, discoveryScope: 'public', witnessTime: new Date(), treeSize: 1, rootHash: leafHash(Buffer.from(origin)) });
    }
    const required = await createC2spTlogVerificationRegistry({
      discovery: true, maxBundleLifetimeMs: 60000, requireStreamBundle: true, trustedCheckpointStore: store,
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    });
    const denied = createIdentityVerifier({ verification: { trustedEntities: [{ governanceId: 'other.example' }] } }, deps);
    const approved = createIdentityVerifier({}, deps);
    for (let i = 0; i < 8; i++) {
      const origin = advertise(fixture, 'https://log.example/logs/' + i);
      await expect(required.newReader(record.lr).rebuildHistory(record.agentFQDN)).rejects.toMatchObject({ transient: false });
      await expect(denied.verifyDomain(record.agentFQDN)).rejects.toMatchObject({ code: 'CounterpartyNotAccepted' });
      expect(await store.load(origin)).toBeUndefined();
    }
    expect(put).not.toHaveBeenCalled();
    expect(requests()).toHaveLength(16);
    const last = advertise(fixture, 'https://log.example/last');
    await approved.verifyDomain(record.agentFQDN);
    const previous = await store.load(last);
    expect(previous?.discoveryScope).toBe('public');
    const next = advertise(fixture, 'https://log.example/next');
    await expect(approved.refreshDomain(record.agentFQDN)).rejects.toMatchObject({ errorCategory: 'CHECKPOINT_STORE_ERROR' });
    expect(await store.load(next)).toBeUndefined();
    advertise(fixture, 'https://log.example/last');
    await approved.refreshDomain(record.agentFQDN);
    expect(await store.load(last)).toEqual(previous);
  });

  it('does not bypass a missing catalog predecessor through an injected reader or a discovery cache', async () => {
    const { deps, profiles, record, fetchBounded, put, requests } = await chain();
    const approved = await createIdentityVerifier({}, deps).verifyDomain(record.agentFQDN);
    expect(requests()).toHaveLength(3);
    fetchBounded.mockClear();
    const migrationReaderFactory = vi.fn(() => approved.logReader);
    const logRegistry = await createC2spTlogVerificationRegistry({
      trustProfiles: profiles.slice(1), migrationReaderFactory,
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    });
    await expect(createIdentityVerifier({}, { ...deps, logRegistry }).verifyDomain(record.agentFQDN))
      .rejects.toMatchObject({ code: 'LogError', transient: false, message: expect.stringContaining('unknown trust profile') });
    expect(migrationReaderFactory).not.toHaveBeenCalled();
    expect(fetchBounded).toHaveBeenCalledTimes(4);
    expect(requests()).toHaveLength(0);
    expect(put).toHaveBeenCalledOnce();
  });

  it.each(['catalog', 'policy'])('rejects a different log signing the target checkpoint under %s trust', async mode => {
    const { deps, testCase, resources, record, profiles, stored, fetchBounded } = await chain(mode);
    const target = testCase.logs[2]!;
    const body = target.checkpoint.split('\n\n')[0] + '\n';
    const key = parseSignedNoteVerifierKey(testCase.logs[0]!.policy.split(' ')[1]!.split('\n')[0]!);
    const signature = sign(null, Buffer.from(body), privateKey(10));
    const checkpoint = target.checkpoint.replace(/^— log-c.example .+$/m,
      `— ${key.name} ${Buffer.concat([key.keyId!, signature]).toString('base64')}`);
    const url = checkpointPath(profiles[2]!.logPrefix);
    resources.set(url, Buffer.from(checkpoint));
    await expect(createIdentityVerifier({}, deps).verifyDomain(record.agentFQDN))
      .rejects.toMatchObject({ code: 'LogError', transient: false, message: expect.stringContaining('log signature') });
    expect(fetchBounded.mock.calls.map(([url]) => url)).toEqual([url]);
    expect(await stored()).toEqual([undefined, undefined, undefined]);
  });

  it('uses one profile snapshot and one admission for two streams migrating within a selector', async () => {
    const { testCase, deps, record, resources, requests, store } = await chain();
    const [source, destination] = testCase.logs;
    const prefix = 'https://log-a.example';
    const { sigs, ...payload } = JSON.parse(entryBytes(destination!)[0]!.toString());
    record.lr = destination!.lr.replace('log-b.example', 'log-a.example');
    record.sg = sign(null, Buffer.from(record.canonical()), privateKey(1)).toString('base64url');
    Object.assign(payload, { lr: record.lr, new_lr: record.lr, log_origin: 'log-a.example' });
    sigs.ae.sig = sign(null, canonicalBytes(payload), privateKey(1)).toString('base64url');
    const entries = [...entryBytes(source!), canonicalBytes({ ...payload, sigs })];
    resources.set(checkpointPath(prefix), Buffer.from(repackage(source!, entries, 10).checkpoint));
    resources.set(entryBundlePath(prefix, 0, 2), encodeEntryBundle(entries));
    const cas = vi.spyOn(store, 'compareAndSwap');
    await createIdentityVerifier({}, deps).verifyDomain(record.agentFQDN);
    expect(requests()).toHaveLength(1);
    expect(cas).toHaveBeenCalledOnce();
    expect(await store.load('log-a.example')).toMatchObject({ treeSize: 2, discoveryScope: 'public' });
  });

  it('preloading admits nothing and each direct operation obtains its own verified chain', async () => {
    const { logRegistry, record, testCase, stored, requests, store } = await chain();
    const reader = logRegistry.newReader(record.lr);
    const session = await reader.beginLogVerification!(testCase.entityJwk, new AbortController().signal);
    expect(session.pending()).toBe(false);
    expect(requests()).toHaveLength(1);
    expect(await stored()).toEqual([undefined, undefined, undefined]);
    const cas = vi.spyOn(store, 'compareAndSwap');
    await expect(reader.verifyNonRevocation(record.agentFQDN, new Date())).resolves.toMatchObject({ loggedState: 'ACTIVE' });
    expect(requests()).toHaveLength(4);
    expect(cas).toHaveBeenCalledTimes(3);
    await expect(reader.rebuildHistory(record.agentFQDN)).resolves.toHaveLength(3);
    expect(requests()).toHaveLength(7);
  });

  for (const mode of ['catalog', 'discovery']) {
    it.each(['source-revocation-after-cutoff-is-not-imported', 'from-revoked-history-fails', 'cycle-fails'])(
      mode + ' verifies signed migration cutoffs: %s', async vector => {
        const { deps, record, requests, stored, put } = await chain(mode, { vector });
        const verification = createIdentityVerifier({}, deps).verifyDomain(record.agentFQDN);
        if (vector.endsWith('fails')) {
          await expect(verification).rejects.toMatchObject({ code: 'LogError', transient: false, errorCategory: 'INVALID_MIGRATION' });
          if (mode === 'discovery') expect(await stored()).toEqual([undefined, undefined]);
          expect(put).not.toHaveBeenCalled();
        } else {
          await expect(verification).resolves.toMatchObject({ domain: record.agentFQDN });
        }
        expect(requests()).toHaveLength(mode === 'catalog' ? 0 : 2);
      });
  }

  it.each(['catalog', 'discovery'])('keeps cumulative migration limits across %s readers', async mode => {
    const { deps, profiles, record, fetchBounded, requests, stored, store, put } = await chain(mode);
    const trust = mode === 'catalog' ? { trustProfiles: profiles } : { discovery: true, maxBundleLifetimeMs: 60000 };
    const logRegistry = await createC2spTlogVerificationRegistry({
      ...trust, trustedCheckpointStore: store, migrationLimits: { maxHistoryEvents: 2 },
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    });
    await expect(createIdentityVerifier({}, { ...deps, logRegistry }).verifyDomain(record.agentFQDN))
      .rejects.toMatchObject({ errorCategory: 'INVALID_MIGRATION', transient: false });
    expect(put).not.toHaveBeenCalled();
    expect(requests()).toHaveLength(mode === 'catalog' ? 0 : 3);
    if (mode === 'discovery') expect(await stored()).toEqual([undefined, undefined, undefined]);
  });

  it.each([['', 'RecordInvalid'], [Buffer.alloc(64).toString('base64url'), 'SignatureInvalid']])('authenticates sg before discovery (%s)', async (sg, code) => {
    const { record, deps, fetchBounded, put } = await chain();
    record.sg = sg!;
    await expect(createIdentityVerifier({}, deps).verifyDomain(record.agentFQDN)).rejects.toMatchObject({ code });
    expect(fetchBounded).not.toHaveBeenCalled();
    expect(put).not.toHaveBeenCalled();
  });

  it.each([
    ['scan age', false, 1001, 'too stale'],
    ['bundle age', true, 1001, 'too stale'],
    ['last staged bundle expiry', true, 1000, 'expired'],
    ['future witness', false, -1, 'future'],
    ['revoked status', false, 0, 'revoked'],
  ] as const)('checks every candidate after waiting for status: %s', async (_, bundled, elapsed, message) => {
    const witness = 1782176400000;
    vi.useFakeTimers({ toFake: ['Date'], now: witness });
    const { deps, store, stored, record, requests, put } = await chain('discovery', { bundled, checkpointMaxAge: 1000, targetLifetime: message === 'expired' ? 1 : 60 });
    const cas = vi.spyOn(store, 'compareAndSwap');
    let finish!: () => void;
    const verified = new Promise<void>(resolve => { finish = resolve; });
    const continuity = C2spTlogReader.prototype.verifyOperationalContinuity;
    vi.spyOn(C2spTlogReader.prototype, 'verifyOperationalContinuity').mockImplementation(async function (this: C2spTlogReader, ...args) {
      const result = await continuity.apply(this, args);
      finish();
      return result;
    });
    const fetchJson = deps.fetchJson!;
    const manager = createIdentityVerifier({}, { ...deps, fetchJson: async (url, opts) => {
      if (url === record.su) {
        await verified;
        vi.setSystemTime(witness + elapsed);
        if (message === 'revoked') {
          return { ...await fetchJson(url, opts), data: { state: 'REVOKED', revocationReason: 'superseded', lastTransitionAt: new Date().toISOString() } };
        }
      }
      return fetchJson(url, opts);
    } });
    const failure = message === 'revoked'
      ? { code: 'StatusNotActive', agentState: 'REVOKED', transient: false }
      : { code: 'LogError', transient: false, errorCategory: 'INVALID_EVIDENCE', message: expect.stringContaining(message) };
    await expect(manager.verifyDomain(record.agentFQDN)).rejects.toMatchObject(failure);
    expect(requests()).toHaveLength(3);
    expect(cas).not.toHaveBeenCalled();
    expect(await stored()).toEqual([undefined, undefined, undefined]);
    expect(put).not.toHaveBeenCalled();
  });

  it('rejects a missing application peer even after the complete chain verifies', async () => {
    const { record, deps, stored, requests, put } = await chain();
    record.fl = 'mtls';
    record.sg = sign(null, Buffer.from(record.canonical()), privateKey(1)).toString('base64url');
    await expect(createIdentityVerifier({}, deps).verifyDomain(record.agentFQDN)).rejects.toMatchObject({ code: 'TLSError' });
    expect(requests()).toHaveLength(3);
    expect(await stored()).toEqual([undefined, undefined, undefined]);
    expect(put).not.toHaveBeenCalled();
  });

  it('cancels on the first publication reload without installing or caching any origin', async () => {
    const { deps, record, store, stored, requests, put } = await chain();
    const abort = new AbortController();
    const load = store.load.bind(store);
    let reads = 0;
    vi.spyOn(store, 'load').mockImplementation(async (...args) => {
      const value = await load(...args);
      if (++reads === 4) abort.abort();
      return value;
    });
    const cas = vi.spyOn(store, 'compareAndSwap');
    const manager = createIdentityVerifier({}, deps);
    await expect(manager.verifyDomain(record.agentFQDN, undefined, { signal: abort.signal }))
      .rejects.toMatchObject({ code: 'RecordInvalid', transient: true });
    expect(reads).toBe(4);
    expect(cas).not.toHaveBeenCalled();
    expect(await stored()).toEqual([undefined, undefined, undefined]);
    expect(put).not.toHaveBeenCalled();
    await manager.verifyDomain(record.agentFQDN);
    expect(requests()).toHaveLength(6);
  });

  it('rechecks expiry after losing a publication comparison', async () => {
    const now = 1782176400000;
    vi.useFakeTimers({ toFake: ['Date'], now });
    const { deps, record, store, stored, put } = await chain('discovery', { bundled: true, targetLifetime: 1 });
    const cas = vi.spyOn(store, 'compareAndSwap').mockImplementationOnce(async () => {
      vi.setSystemTime(now + 1000);
      return false;
    });
    await expect(createIdentityVerifier({}, deps).verifyDomain(record.agentFQDN))
      .rejects.toMatchObject({ code: 'LogError', message: expect.stringContaining('expired'), transient: false });
    expect(cas).toHaveBeenCalledOnce();
    expect(await stored()).toEqual([undefined, undefined, undefined]);
    expect(put).not.toHaveBeenCalled();
  });

  it('preserves an authorized partial publication and reconciles it on a fresh retry', async () => {
    const { deps, record, store, stored, requests, put } = await chain();
    const manager = createIdentityVerifier({ verification: { trustedEntities: [{ governanceId: record.gi }] } }, deps);
    const write = store.compareAndSwap.bind(store);
    const cas = vi.spyOn(store, 'compareAndSwap').mockImplementationOnce(write).mockRejectedValueOnce(new Error('disk full'));
    await expect(manager.verifyDomain(record.agentFQDN)).rejects.toMatchObject({ errorCategory: 'CHECKPOINT_STORE_ERROR', transient: false });
    expect(cas).toHaveBeenCalledTimes(2);
    const partial = await stored();
    expect(partial).toEqual([undefined, undefined, expect.objectContaining({ discoveryScope: 'public' })]);
    expect(put).not.toHaveBeenCalled();
    await manager.verifyDomain(record.agentFQDN);
    expect(requests()).toHaveLength(6);
    expect((await stored()).filter(Boolean)).toHaveLength(3);
    expect(cas.mock.calls[2]![1]).toEqual(partial[2]);
    expect(put).toHaveBeenCalledOnce();
  });

  it.each([false, true])('isolates concurrent accepted and denied managers (composed=%s)', async composed => {
    const { deps, record, store, put, requests, stored } = await chain('discovery', { composed });
    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    const approved = createIdentityVerifier({}, { ...deps, fetchJson: async (url, options) => {
      if (url === record.su) await gate;
      return deps.fetchJson!(url, options);
    } });
    const denied = createIdentityVerifier({ verification: { trustedEntities: [{ governanceId: record.gi, entityKeyThumbprints: ['A'.repeat(43)] }] } }, deps);
    const cas = vi.spyOn(store, 'compareAndSwap');
    const pending = approved.verifyDomain(record.agentFQDN);
    await expect(denied.verifyDomain(record.agentFQDN)).rejects.toMatchObject({ code: 'CounterpartyNotAccepted' });
    expect(put).not.toHaveBeenCalled();
    expect(cas).not.toHaveBeenCalled();
    release();
    await pending;
    expect(requests()).toHaveLength(6);
    expect(cas).toHaveBeenCalledTimes(3);
    expect((await stored()).filter(Boolean)).toHaveLength(3);
    expect(put).toHaveBeenCalledOnce();
  });

  it.each([false, true])('allows local publication but never shares admission with ordinary callers (composed=%s)', async composed => {
    const { deps, record, stored, requests, store } = await chain('discovery', { composed });
    const identity = { domain: record.agentFQDN, governanceId: record.gi, logRef: record.lr, statusUrl: record.su };
    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    const manager = new IdentityManager({ identity, verification: { trustedEntities: [] } }, {
      ...deps, keyProvider: { signingKey: vi.fn() } as unknown as KeyProvider,
      fetchJson: async (url, options) => {
        if (url === record.su && options?.revalidate) await gate;
        return deps.fetchJson!(url, options);
      },
    });
    const cas = vi.spyOn(store, 'compareAndSwap');
    const results = await Promise.allSettled([manager.verifyDomain(identity.domain), manager.verifyDomain(identity.domain)]);
    for (const result of results) expect(result).toMatchObject({ status: 'rejected', reason: { code: 'CounterpartyNotAccepted' } });
    expect(requests()).toHaveLength(6);
    expect(cas).not.toHaveBeenCalled();
    const local = manager.verifyLocalPublication();
    await expect(manager.verifyDomain(identity.domain)).rejects.toMatchObject({ code: 'CounterpartyNotAccepted' });
    expect(cas).not.toHaveBeenCalled();
    release();
    await expect(local).resolves.toMatchObject({ domain: identity.domain });
    expect(cas).toHaveBeenCalledTimes(3);
    expect((await stored()).filter(Boolean)).toHaveLength(3);
    expect(requests()).toHaveLength(12);
    await manager.verifyLocalPublication();
    await expect(manager.verifyDomain(identity.domain)).rejects.toMatchObject({ code: 'CounterpartyNotAccepted' });
    expect(requests()).toHaveLength(15);
  });

  it.each(['policy', 'catalog', 'discovery', 'denied', 'catalog-bundle', 'discovery-bundle'])('verifies two-hop migration with %s trust', async variant => {
    const mode = variant.split('-')[0]!;
    const { testCase, deps, profiles, stored, requests, fetchBounded } = await chain(mode, { bundled: variant.endsWith('-bundle') });
    const manager = createIdentityVerifier(mode === 'denied' ? { verification: { trustedEntities: [] } } : {}, deps);
    if (mode === 'denied') {
      for (let attempt = 1; attempt <= 2; attempt++) {
        await expect(manager.verifyDomain(testCase.domain)).rejects.toMatchObject({ code: 'CounterpartyNotAccepted' });
        expect(await stored()).toEqual([undefined, undefined, undefined]);
        expect(requests()).toHaveLength(3 * attempt);
      }
      return;
    }
    const verified = await manager.verifyDomain(testCase.domain);
    expect(requests()).toHaveLength(mode === 'discovery' ? 3 : 0);
    expect((await stored()).map(checkpoint => checkpoint!.discoveryScope)).toEqual(profiles.map(p => mode === 'discovery' ? p.scope : undefined));
    expect((await manager.verifyDomain(testCase.domain)).domain).toBe(testCase.domain);
    expect(fetchBounded).toHaveBeenCalledTimes(variant.endsWith('-bundle') ? (mode === 'catalog' ? 3 : 6) : (mode === 'discovery' ? 9 : 6));
    expect((await manager.loadDomainLog(verified)).events).toHaveLength(3);
    expect(requests()).toHaveLength(mode === 'discovery' ? 6 : 0);
    await expect(verified.logReader.keyTimestamp(testCase.domain, testCase.operationalThumbprint)).resolves.toEqual(new Date((testCase.beforeGenesis + 1) * 1000));
  });
});
