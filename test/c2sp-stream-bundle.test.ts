import { createHash, createPrivateKey, generateKeyPairSync, sign as signEd25519, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { correctedBundle } from './helpers/corrected-c2sp-bundle.ts';

import { jwkThumbprint, VerificationCode, VerificationError, type C2spIssuanceEvent, type DnsIdJWK, type LogEvent } from '@dnsid-ai/protocol';
import {
  C2SP_TLOG_PROFILE_VERSION,
  C2SP_TLOG_SPECIFICATIONS,
  C2spTlogError,
  C2spCheckpointConsistencyError,
  C2spCheckpointStoreError,
  MissingC2spConsistencyEvidenceError,
  C2spTlogReader,
  type C2spTlogReaderOptions,
  type TrustedC2spCheckpointStore,
  InMemoryTrustedC2spCheckpointStore,
  canonicalBytes,
  c2spEventId,
  canonicalizeC2spEvent,
  checkpointPath,
  createC2spTlogVerificationRegistry,
  createFetchBackedC2spResourceFetcher,
  encodeEntryBundle,
  entryBundlePath,
  enforceCheckpointPolicy,
  leafHash,
  merkleRootFromEntries,
  parseCheckpoint,
  parseC2spPolicyFile,
  parseC2spTlogLr,
  parseC2spStreamBundle,
  parseC2spTlogTrustProfile,
  parseSignedNoteVerifierKey,
  requiredC2spResourceFetchGuarantees,
  ScanStreamSource,
  signedC2spEventBytes,
  signedC2spEntryBytes,
  stateHash,
  tilePath,
  verifyC2spStreamBundle,
  verifyStreamLifecycle,
} from '@dnsid-ai/log-c2sp-tlog';

const BUNDLE_EXTRA_ENTRY = new TextEncoder().encode('bundle tree non-lifecycle entry');
const HISTORICAL_ISSUANCE_ENTRY = '{"ek":{"alg":"EdDSA","crv":"Ed25519","kid":"ae-test-1","kty":"OKP","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"},"fqdn":"agent.example","gi":"example.com","kind":"dnsid.lifecycle","ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-1","kty":"OKP","x":"gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q"},"sigs":{"ae":{"kid":"ae-test-1","sig":"Qp_IOg6S-ksElLBrMTwUqQ6slrt-W-wbXtadHY6nXOPbUXs1013_kNdrMWYEWjVZcvXptqxwshbKu-wtz4h6CQ"},"op":{"kid":"op-test-1","sig":"jWSZhq4Cm5FeHipM1MX5LVdej9cpStNAaoCFZSG3G_w-0w4rhYss2Vvi0lz7DcvVFO8K2nde0VfX2c5Ga5bvAg"}},"ts":1782172800,"type":"ISSUANCE","v":1}';
const LR = 'c2sp-tlog:testnet:https://log.example/dnsid#test-instance';
const ORIGIN = 'log.example/dnsid';
// Regenerate actual lifecycle signatures; never rewrite a signed fixture's bytes without signing.
function signedIssuance(lr: string) {
  const { sigs, ...payload } = JSON.parse(HISTORICAL_ISSUANCE_ENTRY);
  Object.assign(payload, { method: 'c2sp-tlog', log_origin: ORIGIN, stream_id: 'test-instance', lr, seq: 0 });
  for (const [role, seed] of [['ae', 1], ['op', 2]] as const) {
    const key = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]), format: 'der', type: 'pkcs8' });
    sigs[role].sig = signEd25519(null, canonicalBytes(payload), key).toString('base64url');
  }
  return new TextDecoder().decode(canonicalBytes({ ...payload, sigs }));
}
const ISSUANCE_ENTRY = signedIssuance(LR);

interface Fixture {
  bytes: Uint8Array;
  object: Record<string, unknown>;
  options: Parameters<typeof verifyC2spStreamBundle>[1];
  bundleKeyText: string;
  checkpoint(entries: Uint8Array[], rootHash?: Uint8Array): Uint8Array;
  resign(): Uint8Array;
}

interface SharedVector {
  bundle: string;
  expected: {
    active_operational_thumbprint: string;
    bundle_signer_kid: string;
    event_count: number;
    status: string;
  };
  negative_mutations: Array<{
    append?: string;
    name: string;
    path: string;
    resign?: boolean;
    value?: unknown;
  }>;
  policy: string;
  trust: {
    bundle_verifier_key: string;
    checkpoint_freshness_ms: number;
    entity_jwk: DnsIdJWK;
    max_bundle_lifetime_ms: number;
    now: number;
  };
}

const SHARED_VECTOR = JSON.parse(readFileSync(
  new URL('./vectors/c2sp-stream-bundle-v1.json', import.meta.url),
  'utf8',
)) as SharedVector;
const HISTORICAL_BUNDLE = SHARED_VECTOR.bundle;
SHARED_VECTOR.bundle = correctedBundle(HISTORICAL_BUNDLE);

function sharedVectorOptions(): Parameters<typeof verifyC2spStreamBundle>[1] {
  return {
    expectedFqdn: 'agent.example.com',
    expectedLogReference: 'c2sp-tlog:public:https://log.example#EREREREREREREREREREREQ',
    policyBytes: new TextEncoder().encode(SHARED_VECTOR.policy),
    bundleKeys: [parseSignedNoteVerifierKey(SHARED_VECTOR.trust.bundle_verifier_key)],
    entityKey: SHARED_VECTOR.trust.entity_jwk,
    maxBundleBytes: 128 * 1024,
    maxEvents: 16,
    maxBundleLifetimeMs: SHARED_VECTOR.trust.max_bundle_lifetime_ms,
    checkpointFreshnessMs: SHARED_VECTOR.trust.checkpoint_freshness_ms,
    nowMs: SHARED_VECTOR.trust.now * 1000,
    trustedCheckpointStore: new InMemoryTrustedC2spCheckpointStore(),
  };
}

function mutateSharedVector(mutation: SharedVector['negative_mutations'][number]): Uint8Array {
  const object = JSON.parse(SHARED_VECTOR.bundle) as Record<string, unknown>;
  const segments = mutation.path.split('/').slice(1);
  let target: Record<string, unknown> | unknown[] = object;
  for (const segment of segments.slice(0, -1)) target = target[segment as keyof typeof target] as Record<string, unknown>;
  const final = segments.at(-1)!;
  const previous = target[final as keyof typeof target];
  target[final as keyof typeof target] = mutation.append ? `${String(previous)}${mutation.append}` : mutation.value;
  if (mutation.resign) {
    const { sig, ...unsigned } = object;
    const seed = Buffer.alloc(32, 6);
    const privateKey = createPrivateKey({
      key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
      format: 'der',
      type: 'pkcs8',
    });
    (sig as Record<string, unknown>).value = signEd25519(null, Buffer.from(canonicalBytes(unsigned)), privateKey).toString('base64url');
  }
  return canonicalBytes(object);
}

function signedNoteKey(name: string, signatureType: number) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicBytes = Buffer.from(publicKey.export({ format: 'jwk' }).x!, 'base64url');
  const type = Buffer.from([signatureType]);
  const keyId = createHash('sha256').update(name).update('\n').update(type).update(publicBytes).digest().subarray(0, 4);
  const text = `${name}+${keyId.toString('hex')}+${Buffer.concat([type, publicBytes]).toString('base64')}`;
  return { publicKey, privateKey, keyId, text, parsed: parseSignedNoteVerifierKey(text) };
}

function signCheckpointLine(name: string, keyId: Buffer, body: string, privateKey: KeyObject): string {
  const signature = signEd25519(null, Buffer.from(body), privateKey);
  return `— ${name} ${Buffer.concat([keyId, signature]).toString('base64')}`;
}

function fixture(extraEntry?: Uint8Array, lr = LR): Fixture {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const entryBytes = new TextEncoder().encode(lr === LR ? ISSUANCE_ENTRY : signedIssuance(lr));
  const treeEntries = extraEntry ? [entryBytes, extraEntry] : [entryBytes];
  const log = signedNoteKey(ORIGIN, 0x01);
  const witness = signedNoteKey('witness.example', 0x04);
  const checkpoint = (entries: Uint8Array[], rootHash = merkleRootFromEntries(entries)) => {
    const checkpointBody = `${ORIGIN}\n${entries.length}\n${Buffer.from(rootHash).toString('base64')}\n`;
    const timestampBytes = Buffer.alloc(8);
    timestampBytes.writeBigUInt64BE(BigInt(nowSeconds));
    const witnessSignature = signEd25519(
      null,
      Buffer.from(`cosignature/v1\ntime ${nowSeconds}\n${checkpointBody}`),
      witness.privateKey,
    );
    return new TextEncoder().encode(`${checkpointBody}\n${signCheckpointLine(ORIGIN, log.keyId, checkpointBody, log.privateKey)}\n— witness.example ${Buffer.concat([witness.keyId, timestampBytes, witnessSignature]).toString('base64')}\n`);
  };
  const checkpointBytes = checkpoint(treeEntries);
  const policyBytes = new TextEncoder().encode(`log ${log.text}\nwitness W ${witness.text}\nquorum W\n`);
  const bundleKey = signedNoteKey('dnsid-stream-bundle', 0x01);
  const unsigned = {
    v: 1,
    type: 'dnsid-c2sp-stream-bundle',
    fqdn: 'agent.example',
    lr,
    checkpoint: Buffer.from(checkpointBytes).toString('base64url'),
    policy_hash: createHash('sha256').update(policyBytes).digest('base64url'),
    complete_through_size: treeEntries.length,
    completeness_mode: 'trusted-index',
    events: [{
      index: 0,
      entry: Buffer.from(entryBytes).toString('base64url'),
      proof: extraEntry ? Buffer.from(leafHash(extraEntry)).toString('base64url') : '',
    }],
    state: { event_count: 1, last_event_type: 'ISSUANCE', logged_state: 'ACTIVE' },
    expires: nowSeconds + 30,
  };
  const object = {
    ...unsigned,
    sig: { alg: 'EdDSA', kid: `dnsid-stream-bundle+${bundleKey.keyId.toString('hex')}`, value: '' },
  };
  const resign = () => {
    const { sig: _sig, ...toSign } = object;
    (object.sig as Record<string, unknown>).value = signEd25519(null, Buffer.from(canonicalBytes(toSign)), bundleKey.privateKey).toString('base64url');
    return canonicalBytes(object);
  };
  const bytes = resign();
  return {
    object,
    bytes,
    bundleKeyText: bundleKey.text,
    checkpoint,
    resign,
    options: {
      expectedFqdn: 'agent.example',
      expectedLogReference: lr,
      policyBytes,
      bundleKeys: [bundleKey.parsed],
      entityKey: (JSON.parse(ISSUANCE_ENTRY) as { ek: DnsIdJWK }).ek,
      maxBundleBytes: 128 * 1024,
      maxEvents: 16,
      maxBundleLifetimeMs: 60_000,
      checkpointFreshnessMs: 60_000,
      nowMs: nowSeconds * 1000,
      trustedCheckpointStore: new InMemoryTrustedC2spCheckpointStore(),
    },
  };
}

async function migrationFixture(nested: boolean) {
  const lifecycleKey = (kid: string) => {
    const pair = generateKeyPairSync('ed25519');
    return {
      ...pair,
      jwk: { ...pair.publicKey.export({ format: 'jwk' }), kid, alg: 'EdDSA' } as DnsIdJWK,
    };
  };
  const entity = lifecycleKey('migration-entity');
  const operational = lifecycleKey('migration-op');
  const now = Math.floor(Date.now() / 1000);
  const oldLr = 'c2sp-tlog:testnet:https://old.example/dnsid#old-stream';
  const middleLr = 'c2sp-tlog:testnet:https://middle.example/dnsid#middle-stream';
  const priorIssuance: C2spIssuanceEvent = {
    type: 'ISSUANCE',
    domain: 'agent.example',
    governanceId: 'example.com',
    timestamp: new Date((now - 30) * 1000),
    initialOperationalKid: operational.jwk.kid,
    initialOperationalAlg: operational.jwk.alg!,
    initialOperationalPublicKey: operational.jwk,
    initialOperationalThumbprint: await jwkThumbprint(operational.jwk),
    initialEntityKid: entity.jwk.kid,
    initialEntityAlg: entity.jwk.alg!,
    initialEntityPublicKey: entity.jwk,
    initialEntityThumbprint: await jwkThumbprint(entity.jwk),
  };
  const priorHistory: LogEvent[] = [priorIssuance];
  const priorHistoryReferences = [`${oldLr}@7`];
  if (nested) {
    priorHistory.push({
      type: 'MIGRATION',
      domain: priorIssuance.domain,
      previousLog: oldLr,
      newLog: middleLr,
      finalEntryRef: `${oldLr}@7`,
      timestamp: new Date((now - 25) * 1000),
    });
    priorHistoryReferences.push(`${middleLr}@3`);
  }
  const previousLog = nested ? middleLr : oldLr;
  const migration = {
    type: 'MIGRATION' as const,
    domain: priorIssuance.domain,
    previousLog,
    newLog: LR,
    finalEntryRef: priorHistoryReferences.at(-1)!,
    timestamp: new Date((now - 20) * 1000),
  };
  const parsed = parseC2spTlogLr(LR);
  const context = { scope: parsed.scope, logOrigin: parsed.origin, streamId: parsed.streamId, lr: parsed.lr, seq: 0 };
  const signed = {
    ...migration,
    signingKid: entity.jwk.kid,
    sig: signEd25519(null, Buffer.from(signedC2spEventBytes(migration, context)), entity.privateKey).toString('base64url'),
  };
  const entryBytes = canonicalizeC2spEvent(signed, context);
  const value = fixture();
  const checkpointBytes = value.checkpoint([entryBytes]);
  value.object.checkpoint = Buffer.from(checkpointBytes).toString('base64url');
  value.object.events = [{ index: 0, entry: Buffer.from(entryBytes).toString('base64url'), proof: '' }];
  value.object.state = { event_count: 1, last_event_type: 'MIGRATION', logged_state: 'ACTIVE' };
  value.bytes = value.resign();
  value.options.entityKey = entity.jwk;
  const verificationResult = {
    entityKey: entity.jwk,
    activeOperationalKey: operational.jwk,
    priorHistory,
    priorHistoryReferences,
  };
  value.options.verifyMigration = async () => verificationResult;
  return { value, checkpointBytes, entryBytes, migration, priorHistoryReferences, verificationResult };
}

function profileDocument(value: Fixture) {
  return canonicalBytes({
    version: 1,
    scope: parseC2spTlogLr(value.options.expectedLogReference).scope,
    log_prefix: 'https://log.example/dnsid',
    tlog_policy: new TextDecoder().decode(value.options.policyBytes),
    bundle_verifier_keys: [value.bundleKeyText],
  });
}

function trustProfile(value: Fixture) {
  return parseC2spTlogTrustProfile(profileDocument(value));
}

async function missingConsistencyReader(rawEntries: Uint8Array[], required = false) {
  const value = fixture(BUNDLE_EXTRA_ENTRY);
  const endpoint = 'https://log.example/dnsid/streams/agent.example?format=bundle';
  const fetchBounded = vi.fn(async (url: string) => {
    if (url === endpoint) return value.bytes;
    if (url === checkpointPath('https://log.example/dnsid')) return value.checkpoint(rawEntries);
    if (url === entryBundlePath('https://log.example/dnsid', 0, rawEntries.length)) return encodeEntryBundle(rawEntries);
    throw new Error(`unexpected URL ${url}`);
  });
  const store = new InMemoryTrustedC2spCheckpointStore();
  await store.compareAndSwap(ORIGIN, undefined, {
    origin: ORIGIN,
    treeSize: 1,
    rootHash: merkleRootFromEntries([new TextEncoder().encode(ISSUANCE_ENTRY)]),
    witnessTime: new Date(0),
  });
  const source = new ScanStreamSource({ authenticateCheckpoint: () => {} }, {
    fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees,
  });
  const reader = new C2spTlogReader(LR, {
    policy: parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes)),
    resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    // A lower-level custom reader deliberately has no hash-tile capability.
    streamSource: { load: source.load.bind(source) },
    trustedCheckpointStore: store,
    streamBundle: { policyDocument: value.options.policyBytes, bundleKeys: value.options.bundleKeys,
      maxBundleLifetimeMs: 60_000, checkpointFreshnessMs: 60_000, required },
  });
  const issuance = JSON.parse(ISSUANCE_ENTRY) as { ek: DnsIdJWK; gi: string; ku: DnsIdJWK };
  return {
    fetchBounded,
    store,
    verify: () => reader.verifyBilateralBinding({ agentFQDN: 'agent.example', gi: issuance.gi }, issuance.ek, issuance.ku),
  };
}

async function networkConsistencyReader(required = false, trustedSize: number | null = 1) {
  const value = fixture(BUNDLE_EXTRA_ENTRY);
  const prefix = 'https://log.example/dnsid';
  const fetchBounded = vi.fn(async (url: string, maximum: number, _options: { signal?: AbortSignal; timeoutMs: number; revalidate?: boolean }) => {
    if (url === `${prefix}/streams/agent.example?format=bundle`) return value.bytes;
    if (url === tilePath(prefix, 0, 0, 2)) {
      expect(maximum).toBe(64);
      return new Uint8Array(Buffer.concat([leafHash(issuanceBytes()), leafHash(BUNDLE_EXTRA_ENTRY)]));
    }
    throw new Error(`unexpected resource ${url}`);
  });
  const store = value.options.trustedCheckpointStore;
  if (trustedSize !== null) await store.compareAndSwap(ORIGIN, undefined, {
    origin: ORIGIN, treeSize: trustedSize,
    rootHash: merkleRootFromEntries([issuanceBytes(), BUNDLE_EXTRA_ENTRY, BUNDLE_EXTRA_ENTRY].slice(0, trustedSize)),
    witnessTime: new Date(0),
  });
  const registry = await createC2spTlogVerificationRegistry({
    trustProfile: trustProfile(value),
    resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    trustedCheckpointStore: store, checkpointMaxAge: 60_000, maxBundleLifetimeMs: 60_000,
    requireStreamBundle: required,
  });
  return { value, store, fetchBounded, verify: () => {
    const issuance = JSON.parse(ISSUANCE_ENTRY);
    return (registry.newReader(LR) as C2spTlogReader).verifyBilateralBinding(
      { agentFQDN: 'agent.example', gi: issuance.gi }, issuance.ek, issuance.ku);
  } };
}

function rawReader(value: Fixture, entries: Uint8Array[], options: Partial<C2spTlogReaderOptions> = {}) {
  return new C2spTlogReader(LR, {
    policy: parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes)),
    entityKey: value.options.entityKey,
    trustedCheckpointStore: value.options.trustedCheckpointStore,
    streamSource: { load: async () => ({
      checkpoint: parseCheckpoint(new TextDecoder().decode(value.checkpoint(entries))),
      entries: entries.map((bytes, index) => ({ index, bytes })),
      complete: true,
    }) },
    ...options,
  });
}

const issuanceBytes = () => new TextEncoder().encode(ISSUANCE_ENTRY);

describe('C2SP nested signed revocations (DEV-035)', () => {
  it.each([0, 63, 64, 65, 4200, 10000, 20000])('never omits a revocation with extension depth %s', async depth => {
    const issuance = JSON.parse(ISSUANCE_ENTRY);
    const payload = {
      fqdn: issuance.fqdn, kind: issuance.kind, log_origin: ORIGIN, lr: LR,
      method: 'c2sp-tlog', stream_id: 'test-instance', type: 'REVOCATION', v: 1,
      ts: issuance.ts + 1, reason: 'cessationOfOperation', seq: 1,
      prev_event_id: c2spEventId(signedC2spEntryBytes(issuanceBytes())),
      prev_state_hash: stateHash({
        fqdn: issuance.fqdn, status: 'ACTIVE',
        entity_thumb: await jwkThumbprint(issuance.ek),
        operational_thumb: await jwkThumbprint(issuance.ku),
      }),
      x: 'NESTED',
    };
    // Splice canonical bytes so test generation does not use the SDK's nesting budget.
    const nested = '['.repeat(depth) + '0' + ']'.repeat(depth);
    const splice = (value: unknown) => Buffer.from(new TextDecoder().decode(canonicalBytes(value)).replace('"NESTED"', nested));
    const key = createPrivateKey({
      key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 1)]),
      format: 'der', type: 'pkcs8',
    });
    const signature = signEd25519(null, splice(payload), key).toString('base64url');
    const revocation = splice({ ...payload, sigs: { ae: { kid: issuance.ek.kid, sig: signature } } });
    expect(revocation.length).toBeLessThan(65536);
    const entries = [issuanceBytes(), revocation];
    const value = fixture(revocation);
    value.object.events = [
      { index: 0, entry: Buffer.from(entries[0]!).toString('base64url'), proof: Buffer.from(leafHash(revocation)).toString('base64url') },
      { index: 1, entry: revocation.toString('base64url'), proof: Buffer.from(leafHash(entries[0]!)).toString('base64url') },
    ];
    value.object.state = { event_count: 2, last_event_type: 'REVOCATION', logged_state: 'REVOKED' };
    const bundle = value.resign();
    const source = new ScanStreamSource({ authenticateCheckpoint: () => {} }, {
      securityGuarantees: requiredC2spResourceFetchGuarantees,
      fetchBounded: async url => {
        if (url === checkpointPath('https://log.example/dnsid')) return value.checkpoint(entries);
        if (url === entryBundlePath('https://log.example/dnsid', 0, entries.length)) return encodeEntryBundle(entries);
        throw new Error(`unexpected URL ${url}`);
      },
    });
    const reader = rawReader(value, entries, { streamSource: source, checkpointMaxAge: 60_000 });
    const fallback = vi.fn(async () => { throw new Error('invalid bundles must not fall back'); });
    const bundleReader = rawReader(value, entries, {
      streamSource: { load: fallback }, checkpointMaxAge: 60_000,
      resourceFetcher: { fetchBounded: async () => bundle, securityGuarantees: requiredC2spResourceFetchGuarantees },
      streamBundle: { policyDocument: value.options.policyBytes, bundleKeys: value.options.bundleKeys,
        maxBundleLifetimeMs: 60_000, checkpointFreshnessMs: 60_000 },
    });
    const operations = {
      history: async () => (await reader.rebuildHistory('agent.example')).map(event => event.type),
      nonRevocation: () => reader.verifyNonRevocation('agent.example', new Date()),
      stream: async () => (await verifyStreamLifecycle(entries.map((bytes, index) => ({ index, bytes })), 'agent.example', {
        signerKey: issuance.ek, checkpointIntegrationTimeMs: value.options.nowMs,
      })).map(item => item.event.type),
      bundle: async () => (await verifyC2spStreamBundle(bundle, value.options)).events.map(item => item.event.type),
      readEvent: async () => (await reader.readEvent(`${LR}@1`)).type,
      bundleHistory: async () => (await bundleReader.rebuildHistory('agent.example')).map(event => event.type),
      bundleNonRevocation: () => bundleReader.verifyNonRevocation('agent.example', new Date()),
    };
    for (const [path, operation] of Object.entries(operations)) {
      if (depth >= 64) {
        await expect(operation(), `path ${path}`).rejects.toMatchObject({
          name: 'C2spTlogResourceLimitError', errorCategory: 'INVALID_EVIDENCE', transient: false,
          message: 'JSON nesting limit exceeded (64)',
        });
      } else if (path === 'nonRevocation' || path === 'bundleNonRevocation') {
        await expect(operation()).rejects.toThrow('revoked');
      } else {
        await expect(operation()).resolves.toEqual(path === 'readEvent' ? 'REVOCATION' : ['ISSUANCE', 'REVOCATION']);
      }
    }
    expect(fallback).not.toHaveBeenCalled();
  });
});

describe('C2SP network hash-tile consistency', () => {
  it.each([false, true])('advances factory bundles through tiles without entry reads (required=%s)', async required => {
    const value = await networkConsistencyReader(required);
    await expect(value.verify()).resolves.toBeDefined();
    expect(value.fetchBounded.mock.calls.map(([url]) => url)).toEqual([
      'https://log.example/dnsid/streams/agent.example?format=bundle',
      tilePath('https://log.example/dnsid', 0, 0, 2),
    ]);
    await expect(value.store.load(ORIGIN)).resolves.toMatchObject({ treeSize: 2 });
  });

  it.each(['unseen', 'empty', 'equal'] as const)('needs no consistency reads for %s trust', async state => {
    const value = await networkConsistencyReader(true, state === 'unseen' ? null : state === 'empty' ? 0 : 2);
    await expect(value.verify()).resolves.toBeDefined();
    await expect(value.verify()).resolves.toBeDefined();
    expect(value.fetchBounded.mock.calls.every(([url]) => url.endsWith('?format=bundle'))).toBe(true);
  });

  it.each([false, true])('fails closed after tile errors or a failed full retry (required=%s)', async required => {
    for (const fault of ['short', 'long', 'corrupt', 'transport', 'retry', 'missing-capability'] as const) {
      const value = await networkConsistencyReader(required);
      const normal = value.fetchBounded.getMockImplementation()!;
      const cause = new C2spTlogError('tile transport failed', { status: 503, transient: true });
      value.fetchBounded.mockImplementation(async (url, ...args) => {
        if (url.includes('/tile/')) {
          if (fault === 'missing-capability') throw new MissingC2spConsistencyEvidenceError('available tile reader failed');
          if (fault === 'retry' && url.endsWith('.p/2')) throw new C2spTlogError('partial deleted', { status: 404 });
          if (fault === 'transport' || fault === 'retry') throw cause;
          return new Uint8Array(fault === 'short' ? 63 : fault === 'long' ? 65 : 64);
        }
        return normal(url, ...args);
      });
      const previous = await value.store.load(ORIGIN);
      await expect(value.verify()).rejects.toMatchObject(fault === 'transport' || fault === 'retry'
        ? { status: 503, transient: true } : { errorCategory: 'INVALID_EVIDENCE', transient: false });
      expect(value.fetchBounded).toHaveBeenCalledTimes(fault === 'retry' ? 3 : 2);
      expect(value.fetchBounded.mock.calls.every(([url]) => !url.includes('/entries/') && !url.endsWith('/checkpoint'))).toBe(true);
      await expect(value.store.load(ORIGIN)).resolves.toEqual(previous);
    }
  });

  it.each([false, true])('recovers a partial-tile 404 through the full tile (required=%s)', async required => {
    const value = await networkConsistencyReader(required);
    const normal = value.fetchBounded.getMockImplementation()!;
    value.fetchBounded.mockImplementation(async (url, ...args) => {
      if (url.endsWith('.p/2')) throw new C2spTlogError('partial deleted', { status: 404 });
      if (url.endsWith('/tile/0/000')) return new Uint8Array(Buffer.concat([
        leafHash(issuanceBytes()), leafHash(BUNDLE_EXTRA_ENTRY), Buffer.alloc(254 * 32),
      ]));
      return normal(url, ...args);
    });
    await expect(value.verify()).resolves.toBeDefined();
    expect(value.fetchBounded).toHaveBeenCalledTimes(3);
    await expect(value.store.load(ORIGIN)).resolves.toMatchObject({ treeSize: 2 });
  });

  it.each(['rollback', 'fork', 'inconsistent'] as const)('preserves %s diagnostics at the factory binding boundary', async fault => {
    const value = await networkConsistencyReader(true, fault === 'rollback' ? 3 : fault === 'fork' ? 2 : 1);
    if (fault !== 'rollback') {
      const previous = (await value.store.load(ORIGIN))!;
      await value.store.compareAndSwap(ORIGIN, previous, { ...previous, rootHash: new Uint8Array(32) });
    }
    const previous = await value.store.load(ORIGIN);
    const error = await value.verify().catch(error => error);
    expect(error).toBeInstanceOf(C2spCheckpointConsistencyError);
    expect(error).toMatchObject({ errorCategory: fault === 'rollback' ? 'LOG_ROLLBACK' : fault === 'fork' ? 'LOG_FORK' : 'LOG_INCONSISTENT',
      origin: ORIGIN, trustedTreeSize: previous!.treeSize, observedTreeSize: 2,
      trustedRootHash: previous!.rootHash, observedRootHash: merkleRootFromEntries([issuanceBytes(), BUNDLE_EXTRA_ENTRY]), transient: false });
    expect(value.fetchBounded).toHaveBeenCalledTimes(fault === 'inconsistent' ? 2 : 1);
    await expect(value.store.load(ORIGIN)).resolves.toEqual(previous);
  });

  it.each(['success', 'invalid', 'fetch', 'missing-capability'] as const)('uses an explicit source before tiles with no fallback: %s', async outcome => {
    const value = fixture(BUNDLE_EXTRA_ENTRY);
    await rawReader(value, [issuanceBytes()]).rebuildHistory('agent.example');
    const fetchBounded = vi.fn(async () => value.bytes);
    const load = vi.fn(async () => { throw new Error('no raw fallback'); });
    const cause = new C2spTlogError('proof unavailable', { status: 503, transient: true });
    const fetchConsistencyProof = vi.fn(async () => {
      if (outcome === 'missing-capability') throw new MissingC2spConsistencyEvidenceError('available proof source failed');
      if (outcome === 'fetch') throw cause;
      return outcome === 'invalid' ? [] : [leafHash(BUNDLE_EXTRA_ENTRY)];
    });
    const reader = new C2spTlogReader(LR, {
      policy: parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes)),
      entityKey: value.options.entityKey, trustedCheckpointStore: value.options.trustedCheckpointStore,
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
      streamBundle: { policyDocument: value.options.policyBytes, bundleKeys: value.options.bundleKeys,
        maxBundleLifetimeMs: 60_000, checkpointFreshnessMs: 60_000 },
      consistencyProofSource: { fetchConsistencyProof },
    });
    const scan = vi.spyOn(ScanStreamSource.prototype, 'load').mockImplementation(load);
    try {
      const result = reader.rebuildHistory('agent.example');
      if (outcome === 'success') await expect(result).resolves.toHaveLength(1);
      else if (outcome === 'missing-capability') await expect(result).rejects.toBeInstanceOf(MissingC2spConsistencyEvidenceError);
      else await expect(result).rejects.toMatchObject(outcome === 'fetch'
        ? { status: 503, transient: true } : { errorCategory: 'LOG_INCONSISTENT', transient: false });
      expect(fetchConsistencyProof).toHaveBeenCalledOnce();
      expect(fetchBounded).toHaveBeenCalledOnce();
      expect(load).not.toHaveBeenCalled();
      await expect(value.options.trustedCheckpointStore.load(ORIGIN)).resolves.toMatchObject({ treeSize: outcome === 'success' ? 2 : 1 });
    } finally { scan.mockRestore(); }
  });

  it('rejects a signed size-zero candidate with a nonempty root', () => {
    const value = fixture();
    const policy = parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes));
    const valid = parseCheckpoint(new TextDecoder().decode(value.checkpoint([])));
    expect(enforceCheckpointPolicy(valid, ORIGIN, policy, 'testnet')).toBeDefined();
    const invalid = parseCheckpoint(new TextDecoder().decode(value.checkpoint([], new Uint8Array(32))));
    expect(() => enforceCheckpointPolicy(invalid, ORIGIN, policy, 'testnet')).toThrowError(expect.objectContaining({ errorCategory: 'INVALID_EVIDENCE' }));
  });

  it('rejects a malformed stored empty root without fetching tiles or replacing trust', async () => {
    const value = await networkConsistencyReader(true);
    const previous = (await value.store.load(ORIGIN))!;
    const load = vi.spyOn(value.store, 'load').mockResolvedValue({ ...previous, treeSize: 0, rootHash: new Uint8Array(32) });
    try {
      await expect(value.verify()).rejects.toMatchObject({ errorCategory: 'CHECKPOINT_STORE_ERROR', transient: false, cause: expect.any(Error) });
      expect(value.fetchBounded).toHaveBeenCalledOnce();
    } finally { load.mockRestore(); }
    await expect(value.store.load(ORIGIN)).resolves.toEqual(previous);
  });

  it('reuses a verified lifecycle scan before an explicit source or tiles', async () => {
    const value = fixture(BUNDLE_EXTRA_ENTRY);
    await rawReader(value, [issuanceBytes()]).rebuildHistory('agent.example');
    const fetchConsistencyProof = vi.fn(async () => { throw new Error('scan must win'); });
    const fetchBounded = vi.fn(async () => { throw new Error('no duplicate evidence reads'); });
    await expect(rawReader(value, [issuanceBytes(), BUNDLE_EXTRA_ENTRY], {
      consistencyProofSource: { fetchConsistencyProof },
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    }).rebuildHistory('agent.example')).resolves.toHaveLength(1);
    expect(fetchConsistencyProof).not.toHaveBeenCalled();
    expect(fetchBounded).not.toHaveBeenCalled();
  });
});

describe('C2SP checkpoint public boundaries', () => {
  it.each(['reader', 'bundle', 'binding', 'non-revocation', 'readEvent'] as const)('preserves rollback/fork diagnostics at the %s boundary', async path => {
    const value = fixture(BUNDLE_EXTRA_ENTRY);
    const store = value.options.trustedCheckpointStore;
    await verifyC2spStreamBundle(value.bytes, value.options);
    const previous = (await store.load(ORIGIN))!;
    for (const [entries, category] of [
      [[issuanceBytes()], 'LOG_ROLLBACK'],
      [[issuanceBytes(), new TextEncoder().encode('other leaf')], 'LOG_FORK'],
    ] as const) {
      let operation: Promise<unknown>;
      if (path !== 'bundle') {
        const reader = rawReader(value, [...entries], { checkpointMaxAge: 60_000, proofs: {
          '0': { index: 0, hashes: entries.length === 1 ? [] : [leafHash(entries[1]!)],
            checkpoint: parseCheckpoint(new TextDecoder().decode(value.checkpoint([...entries]))) },
        } });
        const issuance = JSON.parse(ISSUANCE_ENTRY);
        operation = path === 'binding' ? reader.verifyBilateralBinding({ agentFQDN: 'agent.example', gi: issuance.gi }, issuance.ek, issuance.ku)
          : path === 'non-revocation' ? reader.verifyNonRevocation('agent.example', new Date())
          : path === 'readEvent' ? reader.readEvent(`${LR}@0`) : reader.rebuildHistory('agent.example');
      } else {
        value.object.checkpoint = Buffer.from(value.checkpoint([...entries])).toString('base64url');
        value.object.complete_through_size = entries.length;
        (value.object.events as Array<{ proof: string }>)[0]!.proof = entries.length === 1 ? '' : Buffer.from(leafHash(entries[1]!)).toString('base64url');
        operation = verifyC2spStreamBundle(value.resign(), value.options);
      }
      const error = await operation.catch(error => error);
      expect(error).toBeInstanceOf(C2spCheckpointConsistencyError);
      if (!(error instanceof C2spCheckpointConsistencyError)) throw error;
      expect(error).toMatchObject({ code: VerificationCode.LogError, transient: false, errorCategory: category,
        origin: ORIGIN, trustedTreeSize: 2, observedTreeSize: entries.length,
        trustedRootHash: previous.rootHash, observedRootHash: merkleRootFromEntries([...entries]) });
      error.trustedRootHash.fill(0);
      error.observedRootHash.fill(0);
      await expect(store.load(ORIGIN)).resolves.toEqual(previous);
    }
  });

  it('distinguishes a candidate-valid contradictory prefix from invalid scan evidence', async () => {
    const value = fixture();
    const store = value.options.trustedCheckpointStore;
    await rawReader(value, [issuanceBytes(), new TextEncoder().encode('old leaf')]).rebuildHistory('agent.example');
    const previous = await store.load(ORIGIN);
    const entries = [issuanceBytes(), BUNDLE_EXTRA_ENTRY, BUNDLE_EXTRA_ENTRY];
    const checkpoint = parseCheckpoint(new TextDecoder().decode(value.checkpoint(entries)));
    const verify = (scanned: Array<{ index: number; bytes: Uint8Array }>) => rawReader(value, entries, {
      streamSource: { load: async () => ({ checkpoint, entries: scanned, complete: true }) },
    }).rebuildHistory('agent.example');
    const complete = entries.map((bytes, index) => ({ index, bytes }));
    await expect(verify(complete)).rejects.toMatchObject({ errorCategory: 'LOG_INCONSISTENT',
      trustedTreeSize: 2, observedTreeSize: 3, cause: expect.any(Error) });
    for (const invalid of [complete.slice(1), [...complete.slice(0, 2), { ...complete[2]!, index: 1 }],
      [{ index: 0, bytes: BUNDLE_EXTRA_ENTRY }, ...complete.slice(1)]]) {
      await expect(verify(invalid)).rejects.toMatchObject({ errorCategory: 'INVALID_EVIDENCE', transient: false });
      await expect(store.load(ORIGIN)).resolves.toEqual(previous);
    }
  });

  it('distinguishes invalid proof, missing evidence, and retrieval failures at the offline bundle boundary', async () => {
    const value = fixture(BUNDLE_EXTRA_ENTRY);
    const store = value.options.trustedCheckpointStore;
    await rawReader(value, [issuanceBytes()]).rebuildHistory('agent.example');
    const previous = await store.load(ORIGIN);
    const verify = (source?: C2spTlogReaderOptions['consistencyProofSource']) =>
      verifyC2spStreamBundle(value.bytes, { ...value.options, consistencyProofSource: source });
    await expect(verify({ fetchConsistencyProof: async () => [] })).rejects.toMatchObject({
      errorCategory: 'LOG_INCONSISTENT', trustedRootHash: previous!.rootHash, observedTreeSize: 2, transient: false,
    });
    await expect(verify()).rejects.toBeInstanceOf(MissingC2spConsistencyEvidenceError);
    for (const transient of [true, false]) {
      const cause = new VerificationError('injected proof retrieval failure', { code: VerificationCode.TLSError, transient });
      await expect(verify({ fetchConsistencyProof: async () => { throw cause; } })).rejects.toMatchObject({
        code: VerificationCode.LogError, transient, cause,
      });
    }
    await expect(store.load(ORIGIN)).resolves.toEqual(previous);
  });

  it.each(['invalid-proof', 'fetch', 'load', 'write'] as const)('never falls back after %s in a preferred bundle reader', async fault => {
    const value = fixture(BUNDLE_EXTRA_ENTRY);
    const backing = value.options.trustedCheckpointStore;
    await rawReader(value, [issuanceBytes()]).rebuildHistory('agent.example');
    const previous = await backing.load(ORIGIN);
    const cause = new VerificationError('injected outage', { code: VerificationCode.TLSError, transient: true });
    const load = vi.fn(async () => { throw new Error('raw fallback must not run'); });
    const store: TrustedC2spCheckpointStore = {
      load: (...args) => fault === 'load' ? Promise.reject(cause) : backing.load(...args),
      compareAndSwap: (...args) => fault === 'write' ? Promise.reject(cause) : backing.compareAndSwap(...args),
    };
    const reader = rawReader(value, [], {
      streamSource: { load }, trustedCheckpointStore: store,
      consistencyProofSource: { fetchConsistencyProof: async () => {
        if (fault === 'fetch') throw cause;
        return fault === 'invalid-proof' ? [] : [leafHash(BUNDLE_EXTRA_ENTRY)];
      } },
      resourceFetcher: { fetchBounded: async () => value.bytes, securityGuarantees: requiredC2spResourceFetchGuarantees },
      streamBundle: { policyDocument: value.options.policyBytes, bundleKeys: value.options.bundleKeys,
        maxBundleLifetimeMs: 60_000, checkpointFreshnessMs: 60_000 },
    });
    await expect(reader.rebuildHistory('agent.example')).rejects.toMatchObject({
      code: VerificationCode.LogError,
      errorCategory: fault === 'invalid-proof' ? 'LOG_INCONSISTENT' : fault === 'fetch' ? 'INVALID_EVIDENCE' : 'CHECKPOINT_STORE_ERROR',
      transient: fault === 'fetch',
      ...(fault === 'invalid-proof' ? {} : { cause }),
    });
    expect(load).not.toHaveBeenCalled();
    await expect(backing.load(ORIGIN)).resolves.toEqual(previous);
  });

  it.each([false, true])('cancellation at a gated store publication (already published=%s)', async published => {
    const value = fixture(BUNDLE_EXTRA_ENTRY);
    const backing = value.options.trustedCheckpointStore;
    await rawReader(value, [issuanceBytes()]).rebuildHistory('agent.example');
    const previous = await backing.load(ORIGIN);
    let started!: () => void;
    let release!: () => void;
    let finished!: () => void;
    const ready = new Promise<void>(resolve => { started = resolve; });
    const gate = new Promise<void>(resolve => { release = resolve; });
    const done = new Promise<void>(resolve => { finished = resolve; });
    const store: TrustedC2spCheckpointStore = {
      load: (...args) => backing.load(...args),
      compareAndSwap: async (...args) => {
        try {
          if (published) await backing.compareAndSwap(...args);
          started();
          await gate;
          return published || await backing.compareAndSwap(...args);
        } finally { finished(); }
      },
    };
    const controller = new AbortController();
    const pending = verifyC2spStreamBundle(value.bytes, { ...value.options, trustedCheckpointStore: store,
      signal: controller.signal, consistencyProofSource: { fetchConsistencyProof: async () => [leafHash(BUNDLE_EXTRA_ENTRY)] } });
    await ready;
    const reason = new Error('caller canceled at publication boundary');
    controller.abort(reason);
    await expect(pending).rejects.toMatchObject({ transient: true, cause: reason });
    release();
    await done;
    if (!published) await expect(backing.load(ORIGIN)).resolves.toEqual(previous);
    else {
      await expect(backing.load(ORIGIN)).resolves.toMatchObject({ treeSize: 2 });
      await expect(verifyC2spStreamBundle(value.bytes, value.options)).resolves.toBeDefined();
    }
  });

  it.each(['load', 'write', 'corrupt', 'published'] as const)('fails closed on %s storage failure and reads actual state on the next invocation', async fault => {
    const value = fixture(BUNDLE_EXTRA_ENTRY);
    const backing = value.options.trustedCheckpointStore;
    await rawReader(value, [issuanceBytes()]).rebuildHistory('agent.example');
    const previous = await backing.load(ORIGIN);
    const cause = new VerificationError('injected storage failure', { code: VerificationCode.TLSError, transient: true });
    const store: TrustedC2spCheckpointStore = {
      load: async (origin, signal) => {
        if (fault === 'load') throw cause;
        const loaded = (await backing.load(origin, signal))!;
        return fault === 'corrupt' ? { ...loaded, rootHash: new Uint8Array(31) } : loaded;
      },
      compareAndSwap: async (...args) => {
        if (fault === 'published') await backing.compareAndSwap(...args);
        throw cause;
      },
    };
    const source = { fetchConsistencyProof: async () => [leafHash(BUNDLE_EXTRA_ENTRY)] };
    await expect(verifyC2spStreamBundle(value.bytes, { ...value.options, trustedCheckpointStore: store, consistencyProofSource: source }))
      .rejects.toMatchObject({ name: 'C2spCheckpointStoreError', code: VerificationCode.LogError,
        errorCategory: 'CHECKPOINT_STORE_ERROR', transient: false, cause: fault === 'corrupt' ? expect.any(Error) : cause });
    await expect(backing.load(ORIGIN)).resolves.toMatchObject({ treeSize: fault === 'published' ? 2 : 1 });
    if (fault !== 'published') await expect(backing.load(ORIGIN)).resolves.toEqual(previous);
    // A failed acknowledgment is not proof that publication failed. Reload through verification.
    await expect(verifyC2spStreamBundle(value.bytes, { ...value.options, consistencyProofSource: source })).resolves.toBeDefined();
    await expect(backing.load(ORIGIN)).resolves.toMatchObject({ treeSize: 2 });
  });

  it.each([{ treeSize: NaN }, { treeSize: Number.MAX_SAFE_INTEGER + 1 }, { witnessTime: new Date(NaN) },
    { witnessTime: '2026-07-24T12:00:00Z' }, { origin: '' }, { origin: 'wrong.example' }, { rootHash: 'invalid' }, null])
    ('rejects corrupt stored state %o before any write', async invalid => {
      const value = fixture();
      const compareAndSwap = vi.fn(async () => true);
      const valid = { origin: ORIGIN, treeSize: 0, rootHash: merkleRootFromEntries([]), witnessTime: new Date(0) };
      const store = { load: async () => invalid === null ? null : { ...valid, ...invalid }, compareAndSwap } as unknown as TrustedC2spCheckpointStore;
      await expect(rawReader(value, [issuanceBytes()], { trustedCheckpointStore: store }).rebuildHistory('agent.example'))
        .rejects.toBeInstanceOf(C2spCheckpointStoreError);
      expect(compareAndSwap).not.toHaveBeenCalled();
    });

  it.each(['load', 'write'] as const)('preserves an adapter-typed %s error without another wrapper', async stage => {
    const value = fixture();
    const cause = new Error('adapter failure');
    const failure = new C2spCheckpointStoreError('storage refused the operation', cause);
    const store: TrustedC2spCheckpointStore = {
      load: async () => { if (stage === 'load') throw failure; return undefined; },
      compareAndSwap: async () => { throw failure; },
    };
    await expect(verifyC2spStreamBundle(value.bytes, { ...value.options, trustedCheckpointStore: store })).rejects.toBe(failure);
    expect(failure.cause).toBe(cause);
    await expect(value.options.trustedCheckpointStore.load(ORIGIN)).resolves.toBeUndefined();
  });

  it('rejects a non-boolean CAS acknowledgment without accepting evidence', async () => {
    const value = fixture();
    const backing = value.options.trustedCheckpointStore;
    const store: TrustedC2spCheckpointStore = {
      load: (...args) => backing.load(...args),
      compareAndSwap: async () => undefined as unknown as boolean,
    };
    await expect(verifyC2spStreamBundle(value.bytes, { ...value.options, trustedCheckpointStore: store }))
      .rejects.toMatchObject({ errorCategory: 'CHECKPOINT_STORE_ERROR', transient: false });
    await expect(backing.load(ORIGIN)).resolves.toBeUndefined();
  });

  it('allows only one conflicting extension to win and checks the loser against that winner', async () => {
    const left = fixture(BUNDLE_EXTRA_ENTRY);
    const right = fixture(new TextEncoder().encode('conflicting extension'));
    const backing = left.options.trustedCheckpointStore;
    await rawReader(left, [issuanceBytes()]).rebuildHistory('agent.example');
    let arrived = 0;
    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    const store: TrustedC2spCheckpointStore = {
      load: (...args) => backing.load(...args),
      compareAndSwap: async (...args) => {
        if (++arrived === 2) release();
        await gate;
        return backing.compareAndSwap(...args);
      },
    };
    const results = await Promise.allSettled([left, right].map(value => verifyC2spStreamBundle(value.bytes, {
      ...value.options, trustedCheckpointStore: store,
      consistencyProofSource: { fetchConsistencyProof: async () => [leafHash(value === left ? BUNDLE_EXTRA_ENTRY : new TextEncoder().encode('conflicting extension'))] },
    })));
    expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
    const loser = results.find(result => result.status === 'rejected') as PromiseRejectedResult;
    expect(loser.reason).toMatchObject({ errorCategory: 'LOG_FORK', trustedTreeSize: 2, observedTreeSize: 2 });
    const winner = results[0]!.status === 'fulfilled' ? left : right;
    await expect(backing.load(ORIGIN)).resolves.toMatchObject({ treeSize: 2,
      rootHash: parseCheckpoint(Buffer.from(winner.object.checkpoint as string, 'base64url').toString()).rootHash });
  });
});

describe('C2SP stream bundles', () => {
  it.each(['abort', 'deadline'])('does not advance trust after %s during consistency fetching', async mode => {
    vi.useFakeTimers();
    let release!: (proof: Uint8Array[]) => void;
    try {
      const value = fixture(BUNDLE_EXTRA_ENTRY);
      const store = value.options.trustedCheckpointStore;
      await store.compareAndSwap(ORIGIN, undefined, {
        origin: ORIGIN, treeSize: 1, rootHash: leafHash(new TextEncoder().encode(ISSUANCE_ENTRY)), witnessTime: new Date(),
      });
      const previous = await store.load(ORIGIN);
      let started!: () => void;
      const ready = new Promise<void>(resolve => { started = resolve; });
      const proof = new Promise<Uint8Array[]>(resolve => { release = resolve; });
      let proofSignal: AbortSignal | undefined;
      const controller = new AbortController();
      const pending = verifyC2spStreamBundle(value.bytes, {
        ...value.options, signal: controller.signal, timeoutMs: 1000,
        consistencyProofSource: { fetchConsistencyProof: async (_ref, _from, _to, signal) => {
          proofSignal = signal;
          started();
          return proof; // Deliberately noncooperative fetch: a late result must not commit.
        } },
      });
      const rejected = expect(pending).rejects.toThrow(/deadline|canceled/);
      await ready;
      if (mode === 'abort') controller.abort();
      else await vi.advanceTimersByTimeAsync(1000);
      await rejected;
      expect(proofSignal?.aborted).toBe(true);
      release([leafHash(BUNDLE_EXTRA_ENTRY)]);
      await vi.advanceTimersByTimeAsync(0);
      await expect(store.load(ORIGIN)).resolves.toEqual(previous);
    } finally { release?.([]); vi.useRealTimers(); }
  });
  it('exports the exact C2SP profile pins', () => {
    expect(C2SP_TLOG_PROFILE_VERSION).toBe(1);
    expect(C2SP_TLOG_SPECIFICATIONS).toMatchObject({
      'tlog-checkpoint': 'https://c2sp.org/tlog-checkpoint@v1.0.0',
      'tlog-cosignature': 'https://c2sp.org/tlog-cosignature@v1.0.1',
      'signed-note': 'https://c2sp.org/signed-note@v1.0.0',
    });
  });

  it('reads an event without a separately injected proof using an authenticated complete scan', async () => {
    const value = fixture();
    await expect(rawReader(value, [issuanceBytes(), BUNDLE_EXTRA_ENTRY]).readEvent(`${LR}@0`))
      .resolves.toMatchObject({ type: 'ISSUANCE', domain: 'agent.example' });
  });

  it.each([false, true])('authenticates a later scan-only occurrence (invalid countersignature=%s)', async invalid => {
    const copy = JSON.parse(ISSUANCE_ENTRY);
    if (invalid) copy.sigs.op.sig = 'AA';
    const entries = [issuanceBytes(), canonicalBytes(copy)];
    const reader = rawReader(fixture(), entries);
    if (invalid) await expect(reader.readEvent(`${LR}@1`)).rejects.toThrow('operational countersignature');
    else await expect(reader.readEvent(`${LR}@1`)).resolves.toMatchObject({ type: 'ISSUANCE' });
  });

  it.each(['incomplete', 'wrong-root'] as const)('rejects %s scans when readEvent has no injected proof', async failure => {
    const value = fixture();
    const entries = [issuanceBytes(), BUNDLE_EXTRA_ENTRY];
    const checkpoint = parseCheckpoint(new TextDecoder().decode(value.checkpoint(entries)));
    const reader = rawReader(value, entries, {
      streamSource: { load: async () => ({
        checkpoint,
        entries: [{ index: 0, bytes: issuanceBytes() }, { index: 1, bytes: new TextEncoder().encode('changed entry') }],
        complete: failure !== 'incomplete',
      }) },
    });
    await expect(reader.readEvent(`${LR}@0`)).rejects.toThrow(failure === 'incomplete' ? 'incomplete' : 'root');
  });

  it.each([false, true])('authenticates the exact later readEvent occurrence (invalid countersignature=%s)', async invalid => {
    const first = new TextEncoder().encode(ISSUANCE_ENTRY);
    const copy = JSON.parse(ISSUANCE_ENTRY);
    if (invalid) copy.sigs.op.sig = 'AA';
    const copyBytes = canonicalBytes(copy);
    const value = fixture(copyBytes);
    const checkpoint = Buffer.from(value.object.checkpoint as string, 'base64url').toString();
    const reader = new C2spTlogReader(LR, {
      policy: parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes)),
      entityKey: value.options.entityKey,
      proofs: { '1': `c2sp.org/tlog-proof@v1\nindex 1\n${Buffer.from(leafHash(first)).toString('base64')}\n\n${checkpoint}` },
      streamSource: { load: async () => ({ checkpoint: parseCheckpoint(checkpoint), entries: [{ index: 0, bytes: first }, { index: 1, bytes: copyBytes }], complete: true }) },
      resourceFetcher: { fetchBounded: async () => value.bytes, securityGuarantees: requiredC2spResourceFetchGuarantees },
      streamBundle: { policyDocument: value.options.policyBytes, bundleKeys: value.options.bundleKeys, maxBundleLifetimeMs: 60000, checkpointFreshnessMs: 60000, required: true },
    });
    if (invalid) await expect(reader.readEvent(`${LR}@1`)).rejects.toThrow('operational countersignature');
    else await expect(reader.readEvent(`${LR}@1`)).resolves.toMatchObject({ type: 'ISSUANCE' });
  });

  it('counts logical events while verifying every supplied copy proof', async () => {
    const copy = JSON.parse(ISSUANCE_ENTRY);
    copy.sigs.op.sig = 'AA';
    const copyBytes = canonicalBytes(copy);
    const value = fixture(copyBytes);
    (value.object.events as unknown[]).push({ index: 1, entry: Buffer.from(copyBytes).toString('base64url'), proof: Buffer.from(leafHash(new TextEncoder().encode(ISSUANCE_ENTRY))).toString('base64url') });
    await expect(verifyC2spStreamBundle(value.resign(), value.options)).resolves.toMatchObject({ events: [{ index: 0 }] });
    (value.object.events as Array<{ proof: string }>)[1]!.proof = Buffer.alloc(32).toString('base64url');
    await expect(verifyC2spStreamBundle(value.resign(), value.options)).rejects.toThrow('inclusion proof');
  });

  it('verifies a canonical trusted-index bundle end to end', async () => {
    const value = fixture();
    const parsed = parseC2spStreamBundle(value.bytes, value.options);
    expect(parsed.events).toHaveLength(1);
    const verified = await verifyC2spStreamBundle(value.bytes, value.options);
    expect(verified.lifecycle.map(event => event.type)).toEqual(['ISSUANCE']);
    expect(verified.activeOperationalKeyThumbprint).toBe('aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU');
  });

  it.each([
    ['single migration, raw complete scan', false, false],
    ['single migration, verified stream bundle', true, false],
    ['nested migration, raw complete scan', false, true],
    ['nested migration, verified stream bundle', true, true],
  ] as const)('returns migrated evidence for %s', async (_name, bundled, nested) => {
    const { value, checkpointBytes, entryBytes, migration, priorHistoryReferences } = await migrationFixture(nested);
    const common = {
      policy: parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes)),
      entityKey: value.options.entityKey,
      checkpointMaxAge: 60_000,
      verifyMigration: value.options.verifyMigration,
    };
    const reader = bundled
      ? new C2spTlogReader(LR, {
        ...common,
        resourceFetcher: {
          fetchBounded: async () => value.bytes,
          securityGuarantees: requiredC2spResourceFetchGuarantees,
        },
        streamBundle: {
          policyDocument: value.options.policyBytes,
          bundleKeys: value.options.bundleKeys,
          maxBundleLifetimeMs: value.options.maxBundleLifetimeMs,
          checkpointFreshnessMs: value.options.checkpointFreshnessMs,
        },
      })
      : new C2spTlogReader(LR, {
        ...common,
        streamSource: {
          load: async () => ({
            checkpoint: parseCheckpoint(new TextDecoder().decode(checkpointBytes)),
            entries: [{ index: 0, bytes: entryBytes }],
            complete: true,
          }),
        },
      });

    const beforeMigration = await reader.verifyNonRevocation(migration.domain, new Date(migration.timestamp.getTime() - 1));
    expect(beforeMigration).toMatchObject({
      logReference: LR,
      historyStart: priorHistoryReferences[0],
      historyEnd: priorHistoryReferences.at(-1),
      completeThrough: '1',
      completenessMode: bundled ? 'trusted-index' : 'full-scan',
    });
    const afterMigration = await reader.verifyNonRevocation(migration.domain, migration.timestamp);
    expect(afterMigration).toMatchObject({
      logReference: LR,
      historyStart: priorHistoryReferences[0],
      historyEnd: `${LR}@0`,
      loggedState: 'ACTIVE',
      completeThrough: '1',
      completenessMode: bundled ? 'trusted-index' : 'full-scan',
    });
    expect(afterMigration.checkpoint).toEqual(checkpointBytes);
  });

  it.each([
    ['missing references', undefined, 'no verified history bounds'],
    ['malformed references', ['malformed'], 'malformed log reference'],
    ['mismatched signed cutoff', ['c2sp-tlog:testnet:https://old.example/dnsid#old-stream@6'], 'signed prev_ref'],
  ] as const)('fails closed for migrated prior evidence with %s', async (_name, references, message) => {
    const { value, checkpointBytes, entryBytes, migration, verificationResult } = await migrationFixture(false);
    const reader = new C2spTlogReader(LR, {
      policy: parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes)),
      entityKey: value.options.entityKey,
      checkpointMaxAge: 60_000,
      verifyMigration: async () => ({ ...verificationResult, priorHistoryReferences: references ? [...references] : undefined }),
      streamSource: {
        load: async () => ({
          checkpoint: parseCheckpoint(new TextDecoder().decode(checkpointBytes)),
          entries: [{ index: 0, bytes: entryBytes }],
          complete: true,
        }),
      },
    });

    await expect(reader.verifyNonRevocation(migration.domain, migration.timestamp))
      .rejects.toMatchObject({ message: expect.stringContaining(message), errorCategory: expect.any(String) });
  });

  it('rejects the historical chain and verifies independently regenerated signatures and proofs', async () => {
    await expect(verifyC2spStreamBundle(new TextEncoder().encode(HISTORICAL_BUNDLE), sharedVectorOptions())).rejects.toMatchObject({ errorCategory: 'CHAIN_CONTINUITY' });
    const bytes = new TextEncoder().encode(SHARED_VECTOR.bundle);
    expect(Buffer.from(canonicalBytes(JSON.parse(SHARED_VECTOR.bundle))).equals(Buffer.from(bytes))).toBe(true);
    const parsed = parseC2spStreamBundle(bytes, sharedVectorOptions());
    expect(parsed.signature.kid).toBe(SHARED_VECTOR.expected.bundle_signer_kid);
    const verified = await verifyC2spStreamBundle(bytes, sharedVectorOptions());
    expect(verified.events).toHaveLength(SHARED_VECTOR.expected.event_count);
    expect(verified.bundle.state.loggedState).toBe(SHARED_VECTOR.expected.status);
    expect(verified.activeOperationalKeyThumbprint).toBe(SHARED_VECTOR.expected.active_operational_thumbprint);
  });

  it.each(SHARED_VECTOR.negative_mutations)('rejects shared-vector mutation $name', async mutation => {
    const messages: Record<string, string> = {
      'padded-policy-hash': 'unpadded base64url',
      'wrong-state': 'state does not match',
      expired: 'expired',
      'unsupported-completeness': 'unsupported',
      'out-of-order-index': 'strictly increasing',
      'proof-length': 'SHA-256 nodes',
    };
    await expect(verifyC2spStreamBundle(mutateSharedVector(mutation), sharedVectorOptions()))
      .rejects.toThrow(messages[mutation.name]);
  });

  it('rejects non-canonical encoding and alternate base64url', () => {
    const value = fixture();
    expect(() => parseC2spStreamBundle(new TextEncoder().encode(`${JSON.stringify(value.object)}\n`), value.options))
      .toThrow('canonical JCS');
    const padded = structuredClone(value.object) as { events: Array<{ entry: string }> };
    padded.events[0]!.entry += '=';
    expect(() => parseC2spStreamBundle(canonicalBytes(padded), value.options)).toThrow('unpadded base64url');
  });

  it('rejects invalid completeness, policy, state, freshness, and signature claims', async () => {
    const cases: Array<[string, (value: Fixture) => void, string]> = [
      ['unsupported mode', value => { value.object.completeness_mode = 'untrusted-index'; }, 'completeness_mode'],
      ['wrong policy', value => { value.options.policyBytes = new TextEncoder().encode('changed'); }, 'policy_hash'],
      ['wrong state', value => { (value.object.state as Record<string, unknown>).logged_state = 'REVOKED'; }, 'state does not match'],
      ['expired', value => { value.object.expires = 1_782_345_700; }, 'expired'],
      ['untrusted signer', value => { value.options.bundleKeys = []; }, 'not uniquely trusted'],
      ['ambiguous signer', value => { value.options.bundleKeys.push(value.options.bundleKeys[0]!); }, 'not uniquely trusted'],
      ['checkpoint key overlap', value => {
        const logKey = new TextDecoder().decode(value.options.policyBytes).split(/\s+/)[1]!;
        value.options.bundleKeys = [parseSignedNoteVerifierKey(logKey)];
      }, 'independent of checkpoint'],
    ];
    for (const [, mutate, message] of cases) {
      const value = fixture();
      mutate(value);
      const bytes = value.resign();
      await expect(verifyC2spStreamBundle(bytes, value.options)).rejects.toThrow(message);
    }
  });

  it('does not trust a checkpoint from a bundle rejected after checkpoint validation', async () => {
    const value = fixture();
    (value.object.state as Record<string, unknown>).logged_state = 'REVOKED';

    await expect(verifyC2spStreamBundle(value.resign(), value.options)).rejects.toThrow('state does not match');
    await expect(value.options.trustedCheckpointStore.load(ORIGIN)).resolves.toBeUndefined();
  });

  it('uses one default-reader bundle snapshot for binding, continuity, key age, and non-revocation', async () => {
    const value = fixture();
    const endpoint = 'https://log.example/dnsid/streams/agent.example?format=bundle';
    let response = value.bytes;
    const fetchBounded = vi.fn(async (url: string) => {
      if (url !== endpoint) throw new Error(`unexpected raw-scan request ${url}`);
      return response;
    });
    const registry = await createC2spTlogVerificationRegistry({
      policyDocument: value.options.policyBytes,
      bundleVerifierKeys: value.options.bundleKeys,
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
      checkpointMaxAge: 60_000,
      maxBundleLifetimeMs: 60_000,
    });
    const reader = registry.newReader(LR) as C2spTlogReader;
    const issuance = JSON.parse(ISSUANCE_ENTRY) as { ek: DnsIdJWK; gi: string; ku: DnsIdJWK };
    const record = { agentFQDN: 'agent.example', gi: issuance.gi };

    const binding = await reader.verifyBilateralBinding(record, issuance.ek, issuance.ku);
    await reader.verifyOperationalContinuity('agent.example', binding.initialOperationalThumbprint, binding.initialOperationalThumbprint);
    await expect(reader.keyTimestamp('agent.example', binding.initialOperationalThumbprint)).resolves.toEqual(new Date(1_782_172_800_000));
    expect(fetchBounded).toHaveBeenCalledOnce();
    expect(fetchBounded).toHaveBeenCalledWith(endpoint, 8 * 1024 * 1024, expect.objectContaining({ timeoutMs: 10_000 }));

    await expect(reader.verifyNonRevocation('agent.example', new Date())).resolves.toEqual({
      logReference: LR,
      loggedState: 'ACTIVE',
      historyStart: `${LR}@0`,
      historyEnd: `${LR}@0`,
      completeThrough: '1',
      completenessMode: 'trusted-index',
      checkpoint: new Uint8Array(Buffer.from(value.object.checkpoint as string, 'base64url')),
      freshnessTime: expect.any(Date),
    });
    expect(fetchBounded).toHaveBeenCalledOnce();

    response = canonicalBytes({});
    const invalidReader = registry.newReader(LR) as C2spTlogReader;
    await expect(invalidReader.verifyBilateralBinding(record, issuance.ek, issuance.ku)).rejects.toThrow('members');
    expect(fetchBounded).toHaveBeenCalledTimes(2);
  });

  it('binds bundle authorization to the proofed readEvent entry', async () => {
    const value = fixture();
    const proofedObject = JSON.parse(ISSUANCE_ENTRY) as Record<string, unknown>;
    proofedObject.ts = (proofedObject.ts as number) - 1;
    const proofedEntry = canonicalBytes(proofedObject);
    const checkpoint = parseCheckpoint(new TextDecoder().decode(value.checkpoint([proofedEntry])));
    const reader = new C2spTlogReader(LR, {
      policy: parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes)),
      entityKey: value.options.entityKey,
      streamSource: { load: async () => ({ checkpoint, entries: [{ index: 0, bytes: proofedEntry }], complete: false }) },
      proofs: { '0': { index: 0, hashes: [], checkpoint } },
      resourceFetcher: {
        fetchBounded: async () => value.bytes,
        securityGuarantees: requiredC2spResourceFetchGuarantees,
      },
      streamBundle: {
        policyDocument: value.options.policyBytes,
        bundleKeys: value.options.bundleKeys,
        maxBundleLifetimeMs: value.options.maxBundleLifetimeMs,
        checkpointFreshnessMs: value.options.checkpointFreshnessMs,
      },
    });

    await expect(reader.readEvent(`${LR}@0`)).rejects.toThrow('not authorized by its lifecycle history');
  });

  it.each([404, 599])('falls back to the bounded raw scanner for status %i', async (status) => {
    const value = fixture();
    const endpoint = 'https://log.example/dnsid/streams/agent.example?format=bundle';
    const entryBytes = new TextEncoder().encode(ISSUANCE_ENTRY);
    const rawBundle = encodeEntryBundle([entryBytes]);
    const fetchBounded = vi.fn(async (url: string) => {
      if (url === endpoint) throw new C2spTlogError('unavailable', { status });
      if (url === checkpointPath('https://log.example/dnsid')) return new Uint8Array(Buffer.from(value.object.checkpoint as string, 'base64url'));
      if (url === entryBundlePath('https://log.example/dnsid', 0, 1)) return rawBundle;
      throw new Error(`unexpected URL ${url}`);
    });
    const registry = await createC2spTlogVerificationRegistry({
      trustProfile: trustProfile(value),
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
      checkpointMaxAge: 60_000,
      maxBundleLifetimeMs: 60_000,
    });
    const issuance = JSON.parse(ISSUANCE_ENTRY) as { ek: DnsIdJWK; gi: string; ku: DnsIdJWK };
    const reader = registry.newReader(LR) as C2spTlogReader;

    await expect(reader.verifyBilateralBinding({ agentFQDN: 'agent.example', gi: issuance.gi }, issuance.ek, issuance.ku)).resolves.toBeDefined();
    expect(fetchBounded.mock.calls.map(([url]) => url)).toEqual([
      endpoint,
      checkpointPath('https://log.example/dnsid'),
      entryBundlePath('https://log.example/dnsid', 0, 1),
    ]);

    fetchBounded.mockClear();
    const requiredRegistry = await createC2spTlogVerificationRegistry({
      trustProfile: trustProfile(value),
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
      checkpointMaxAge: 60_000,
      maxBundleLifetimeMs: 60_000,
      requireStreamBundle: true,
    });
    await expect((requiredRegistry.newReader(LR) as C2spTlogReader)
      .verifyBilateralBinding({ agentFQDN: 'agent.example', gi: issuance.gi }, issuance.ek, issuance.ku))
      .rejects.toThrow('unavailable');
    expect(fetchBounded).toHaveBeenCalledOnce();
  });

  it.each(['success', 'LOG_ROLLBACK', 'LOG_FORK', 'LOG_INCONSISTENT', 'CHECKPOINT_STORE_ERROR'])(
    'reacquires all signing roots without resetting continuity: %s', async outcome => {
      const prefix = 'https://log.example/dnsid';
      const profile = prefix + '/dnsid-trust-profile';
      const bundle = prefix + '/streams/agent.example?format=bundle';
      const tile = tilePath(prefix, 0, 0, 2);
      const first = fixture(outcome === 'LOG_FORK' || outcome === 'LOG_ROLLBACK' ? BUNDLE_EXTRA_ENTRY : undefined);
      const second = fixture(outcome === 'LOG_ROLLBACK' ? undefined : Buffer.from('new leaf'));
      const leaves = [issuanceBytes(), Buffer.from('new leaf')];
      if (outcome === 'LOG_INCONSISTENT') {
        leaves.reverse();
        second.object.checkpoint = Buffer.from(second.checkpoint(leaves)).toString('base64url');
        (second.object.events as { index: number }[])[0]!.index = 1;
        second.bytes = second.resign();
      }
      let current = first;
      const store = first.options.trustedCheckpointStore;
      const fetchBounded = vi.fn(async (url: string) => {
        if (url === profile) return profileDocument(current);
        if (url === bundle) return current.bytes;
        if (url === tile) return Buffer.concat(leaves.map(leaf => leafHash(leaf)));
        throw new Error('unexpected ' + url);
      });
      const registry = await createC2spTlogVerificationRegistry({
        discovery: true, maxBundleLifetimeMs: 60_000, trustedCheckpointStore: store,
        resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
      });
      const reader = registry.newReader(LR);
      const { ek, gi, ku } = JSON.parse(ISSUANCE_ENTRY);
      await reader.verifyBilateralBinding({ agentFQDN: 'agent.example', gi }, ek, ku);
      const previous = await store.load(ORIGIN);
      current = second;
      if (outcome === 'CHECKPOINT_STORE_ERROR') vi.spyOn(store, 'compareAndSwap').mockRejectedValueOnce(new Error('store unavailable'));
      const result = reader.rebuildHistory('agent.example');
      if (outcome === 'success') {
        await expect(result).resolves.toHaveLength(1);
        expect(await store.load(ORIGIN)).toMatchObject({ treeSize: 2, discoveryScope: 'testnet' });
      } else {
        await expect(result).rejects.toMatchObject({ errorCategory: outcome, transient: false });
        expect(await store.load(ORIGIN)).toEqual(previous);
      }
      const growth = previous!.treeSize === 1;
      expect(fetchBounded.mock.calls.map(([url]) => url)).toEqual([profile, bundle, profile, bundle, ...(growth ? [tile] : [])]);
    });

  it('races first publication in two scopes and retains the winner across registry recreation', async () => {
    const store = new InMemoryTrustedC2spCheckpointStore();
    const write = store.compareAndSwap.bind(store);
    let release!: () => void;
    const both = new Promise<void>(resolve => { release = resolve; });
    const cas = vi.spyOn(store, 'compareAndSwap').mockImplementation(async (...args) => {
      if (cas.mock.calls.length === 2) release();
      await both;
      return write(...args);
    });
    const { ek, gi, ku } = JSON.parse(ISSUANCE_ENTRY);
    const attempts = [LR, LR.replace('testnet', 'public')].map(lr => {
      const value = fixture(undefined, lr);
      const fetchBounded = vi.fn(async (url: string) => url.endsWith('/dnsid-trust-profile') ? profileDocument(value) : value.bytes);
      return async () => {
        const registry = await createC2spTlogVerificationRegistry({
          discovery: true, maxBundleLifetimeMs: 60_000, trustedCheckpointStore: store,
          resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
        });
        return registry.newReader(lr).verifyBilateralBinding({ agentFQDN: 'agent.example', gi }, ek, ku);
      };
    });
    const results = await Promise.allSettled(attempts.map(run => run()));
    const winner = results.findIndex(r => r.status === 'fulfilled');
    expect(winner).toBeGreaterThanOrEqual(0);
    const conflict = { errorCategory: 'CHECKPOINT_STORE_ERROR', transient: false };
    expect(results[1 - winner]).toMatchObject({ status: 'rejected', reason: conflict });
    const retained = await store.load(ORIGIN);
    expect(retained?.discoveryScope).toBe(winner ? 'public' : 'testnet');
    await expect(attempts[1 - winner]!()).rejects.toMatchObject(conflict);
    expect(cas).toHaveBeenCalledTimes(2);
    expect(await store.load(ORIGIN)).toEqual(retained);
  });

  it('accepts testnet quorum none but requires witnessed time to verify lifecycle evidence', async () => {
    const value = fixture();
    const prefix = 'https://log.example/dnsid';
    const policy = new TextDecoder().decode(value.options.policyBytes).replace('quorum W', 'quorum none');
    const document = canonicalBytes({ version: 1, scope: 'testnet', log_prefix: prefix, tlog_policy: policy, bundle_verifier_keys: [] });
    const fetchBounded = vi.fn(async (url: string) => {
      if (url.endsWith('/dnsid-trust-profile')) return document;
      if (url === checkpointPath(prefix)) return value.checkpoint([issuanceBytes()]);
      return encodeEntryBundle([issuanceBytes()]);
    });
    const { ek, gi, ku } = JSON.parse(ISSUANCE_ENTRY);
    const registry = await createC2spTlogVerificationRegistry({
      discovery: true, maxBundleLifetimeMs: 60_000, trustedCheckpointStore: value.options.trustedCheckpointStore,
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
    });
    await expect(registry.newReader(LR).verifyBilateralBinding({ agentFQDN: 'agent.example', gi }, ek, ku))
      .rejects.toMatchObject({ message: expect.stringContaining('timestamped witness'), transient: false });
    expect(fetchBounded.mock.calls.map(([url]) => url)).toEqual([prefix + '/dnsid-trust-profile', checkpointPath(prefix), entryBundlePath(prefix, 0, 1)]);
    expect(await value.options.trustedCheckpointStore.load(ORIGIN)).toBeUndefined();
  });

  it('admits an advertised bundle only after direct verification and isolates pinned trust', async () => {
    const value = fixture();
    const store = value.options.trustedCheckpointStore;
    const fetchBounded = vi.fn(async (url: string) =>
      url === 'https://log.example/dnsid/dnsid-trust-profile' ? profileDocument(value) : value.bytes);
    const options = {
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
      trustedCheckpointStore: store, maxBundleLifetimeMs: 60_000, requireStreamBundle: true,
    };
    const registry = await createC2spTlogVerificationRegistry({ ...options, discovery: true });
    const reader = registry.newReader(LR);
    const { ek, gi, ku } = JSON.parse(ISSUANCE_ENTRY);
    await expect(reader.verifyBilateralBinding({ agentFQDN: 'agent.example', gi: 'wrong.example' }, ek, ku)).rejects.toThrow();
    expect(await store.load(ORIGIN)).toBeUndefined();
    await reader.verifyBilateralBinding({ agentFQDN: 'agent.example', gi }, ek, ku);
    expect(await store.load(ORIGIN)).toMatchObject({ discoveryScope: 'testnet' });
    const pinned = await createC2spTlogVerificationRegistry({ ...options, trustProfiles: [trustProfile(value)] });
    const unmarked = new InMemoryTrustedC2spCheckpointStore();
    const standalone = await createC2spTlogVerificationRegistry({ ...options, trustProfiles: [trustProfile(value)], trustedCheckpointStore: unmarked });
    await standalone.newReader(LR).verifyBilateralBinding({ agentFQDN: 'agent.example', gi }, ek, ku);
    const saved = await unmarked.load(ORIGIN);
    const reopened = await createC2spTlogVerificationRegistry({ ...options, discovery: true, trustedCheckpointStore: unmarked });
    await expect(reopened.newReader(LR).verifyBilateralBinding({ agentFQDN: 'agent.example', gi }, ek, ku))
      .rejects.toMatchObject({ errorCategory: 'CHECKPOINT_STORE_ERROR' });
    expect(await unmarked.load(ORIGIN)).toEqual(saved);
    await expect(pinned.newReader(LR).verifyBilateralBinding({ agentFQDN: 'agent.example', gi }, ek, ku))
      .rejects.toMatchObject({ errorCategory: 'CHECKPOINT_STORE_ERROR' });
  });

  it('reads an event through the domain bundle without a complete scan', async () => {
    const value = fixture();
    const load = vi.fn(async () => { throw new Error('complete scan'); });
    const discoverEntry = vi.fn(async (_prefix: string, index: number): Promise<{ index: number; bytes: Uint8Array }> => ({ index, bytes: issuanceBytes() }));
    const fetchBounded = vi.fn(async () => value.bytes);
    const reader = new C2spTlogReader(LR, {
      policy: parseC2spPolicyFile(new TextDecoder().decode(value.options.policyBytes)),
      entityKey: value.options.entityKey,
      streamSource: { load, discoverEntry },
      resourceFetcher: { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees },
      streamBundle: { policyDocument: value.options.policyBytes, bundleKeys: value.options.bundleKeys, maxBundleLifetimeMs: 60000, checkpointFreshnessMs: 60000 },
    });
    await expect(reader.readEvent(`${LR}@0`)).resolves.toMatchObject({ type: 'ISSUANCE', domain: 'agent.example' });
    expect(discoverEntry).toHaveBeenCalledOnce();
    expect(fetchBounded).toHaveBeenCalledOnce();
    expect(load).not.toHaveBeenCalled();
    const other = JSON.parse(ISSUANCE_ENTRY);
    other.sigs.op.sig = 'AA';
    discoverEntry.mockResolvedValueOnce({ index: 0, bytes: canonicalBytes(other) });
    await expect(reader.readEvent(`${LR}@0`)).rejects.toThrow('does not match its authenticated lifecycle evidence');
  });

  it('discovers one raw entry from one entry bundle', async () => {
    const prefix = 'https://log.example/dnsid';
    const entries = Array.from({ length: 44 }, (_, i) => new TextEncoder().encode(`entry ${256 + i}`));
    const fetchBounded = vi.fn(async (url: string) => {
      if (url === checkpointPath(prefix)) return new TextEncoder().encode(`origin\n300\n${Buffer.alloc(32).toString('base64')}\n`);
      if (url === entryBundlePath(prefix, 1, 44)) return encodeEntryBundle(entries);
      throw new Error(`unexpected URL ${url}`);
    });
    const authenticateCheckpoint = vi.fn();
    const source = new ScanStreamSource({ authenticateCheckpoint }, { fetchBounded, securityGuarantees: requiredC2spResourceFetchGuarantees });
    await expect(source.discoverEntry(prefix, 260)).resolves.toEqual({ index: 260, bytes: entries[4] });
    expect(authenticateCheckpoint).toHaveBeenCalledOnce();
    expect(fetchBounded).toHaveBeenCalledTimes(2);
    await expect(source.discoverEntry(prefix, 300)).rejects.toThrow('outside checkpoint size');
  });

  it('fails closed instead of falling back for status 600', async () => {
    const value = fixture();
    const fetchImpl = vi.fn(async () => ({
      body: null,
      headers: new Headers(),
      redirected: false,
      status: 600,
    }) as Response);
    const registry = await createC2spTlogVerificationRegistry({
      trustProfile: trustProfile(value),
      resourceFetcher: createFetchBackedC2spResourceFetcher(fetchImpl, requiredC2spResourceFetchGuarantees()),
      checkpointMaxAge: 60_000,
      maxBundleLifetimeMs: 60_000,
    });
    const issuance = JSON.parse(ISSUANCE_ENTRY) as { ek: DnsIdJWK; gi: string; ku: DnsIdJWK };

    await expect((registry.newReader(LR) as C2spTlogReader)
      .verifyBilateralBinding({ agentFQDN: 'agent.example', gi: issuance.gi }, issuance.ek, issuance.ku))
      .rejects.toMatchObject({ status: 600, transient: false });
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it('allows a custom reader without tiles to use a matching complete scan', async () => {
    const entry = new TextEncoder().encode(ISSUANCE_ENTRY);
    const value = await missingConsistencyReader([entry, BUNDLE_EXTRA_ENTRY]);

    await expect(value.verify()).resolves.toBeDefined();
    expect(value.fetchBounded.mock.calls.map(([url]) => url)).toEqual([
      'https://log.example/dnsid/streams/agent.example?format=bundle',
      checkpointPath('https://log.example/dnsid'),
      entryBundlePath('https://log.example/dnsid', 0, 2),
    ]);
    await expect(value.store.load(ORIGIN)).resolves.toMatchObject({ treeSize: 2 });
  });

  it('accepts a newer raw scan only when its bundle-size prefix matches', async () => {
    const value = await missingConsistencyReader([
      new TextEncoder().encode(ISSUANCE_ENTRY),
      BUNDLE_EXTRA_ENTRY,
      new TextEncoder().encode('newer unrelated log entry'),
    ]);

    await expect(value.verify()).resolves.toBeDefined();
    await expect(value.store.load(ORIGIN)).resolves.toMatchObject({ treeSize: 2 });
  });

  it.each([
    ['conflicting bundle prefix', [new TextEncoder().encode(ISSUANCE_ENTRY), new TextEncoder().encode('conflict')], 'candidate checkpoint'],
    ['raw scan shorter than bundle', [new TextEncoder().encode(ISSUANCE_ENTRY)], 'candidate checkpoint prefix'],
  ])('rejects missing-consistency fallback with a %s', async (_name, entries, message) => {
    const value = await missingConsistencyReader(entries);

    await expect(value.verify()).rejects.toThrow(message);
    await expect(value.store.load(ORIGIN)).resolves.toMatchObject({ treeSize: 1 });
  });

  it('rejects missing custom-reader capability when bundles are required', async () => {
    const value = await missingConsistencyReader([new TextEncoder().encode(ISSUANCE_ENTRY), BUNDLE_EXTRA_ENTRY], true);

    await expect(value.verify()).rejects.toBeInstanceOf(MissingC2spConsistencyEvidenceError);
    expect(value.fetchBounded).toHaveBeenCalledOnce();
    await expect(value.store.load(ORIGIN)).resolves.toMatchObject({ treeSize: 1 });
  });

  it('allows historical bundle verification without enabling fresh non-revocation', async () => {
    const value = fixture();
    const registry = await createC2spTlogVerificationRegistry({
      trustProfile: trustProfile(value),
      resourceFetcher: {
        fetchBounded: async () => value.bytes,
        securityGuarantees: requiredC2spResourceFetchGuarantees,
      },
      maxBundleLifetimeMs: 60_000,
    });
    const reader = registry.newReader(LR) as C2spTlogReader;
    await expect(reader.verifyNonRevocation('agent.example', new Date()))
      .rejects.toThrow('checkpointMaxAge');
  });

  it('rejects event bounds and malformed inclusion proofs before verification', async () => {
    const value = fixture();
    value.object.events = [
      { index: 0, entry: Buffer.from(ISSUANCE_ENTRY).toString('base64url'), proof: '' },
      { index: 0, entry: Buffer.from(ISSUANCE_ENTRY).toString('base64url'), proof: '' },
    ];
    expect(() => parseC2spStreamBundle(canonicalBytes(value.object), value.options)).toThrow('strictly increasing');

    const malformed = fixture();
    (malformed.object.events as Array<Record<string, unknown>>)[0]!.proof = Buffer.alloc(31).toString('base64url');
    expect(() => parseC2spStreamBundle(canonicalBytes(malformed.object), malformed.options)).toThrow('SHA-256 nodes');

    const bounded = fixture();
    bounded.options.maxEvents = 0;
    expect(() => parseC2spStreamBundle(bounded.bytes, bounded.options)).toThrow('positive integer');

    const oversizedTree = fixture(BUNDLE_EXTRA_ENTRY);
    oversizedTree.options.maxTreeSize = 1;
    await expect(verifyC2spStreamBundle(oversizedTree.bytes, oversizedTree.options))
      .rejects.toThrow('tree-size maximum');
  });
});
