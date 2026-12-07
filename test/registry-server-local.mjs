// Destructive check: use only the isolated stack started by scripts/test-registry-servers.sh.
import assert from 'node:assert/strict';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { RegistryClient, awaitRegistryManagedPublication } from '@dnsid-ai/registry';
import { createJoseProfile, issueManagedIdentity, resumeManagedIssuance, rotateManagedOperationalKey, resumeManagedOperationalKeyRotation } from '@dnsid-ai/sdk';
import { createNodeIdentityManager, LocalKeyProvider } from '@dnsid-ai/sdk/node';
import { C2spTlogReader, createC2spTlogVerificationRegistry, createDefaultC2spBoundedResourceFetcher, parseC2spPolicyFile, parseCheckpoint } from '@dnsid-ai/log-c2sp-tlog';
import { createDnsidFetch, createDefaultDnsResolver } from '@dnsid-ai/transport';

const api = process.env.DNSID_TEST_API ?? 'v2';
const baseline = process.env.DNSID_TEST_BASELINE === '1';
const selection = process.env.DNSID_TEST_SELECTION ?? api;
const baseUrl = process.env.DNSID_REGISTRY_URL ?? process.env.DNSID_V2_URL;
assert(baseUrl, 'select an isolated registry; this check creates and ends identities');
const v2 = api === 'v2';
const prefix = baseline ? 'baseline' : selection;
const domainFor = name => `${prefix}-${name}.${v2 ? 'test' : 'dev.dnsid.test'}`;
const transport = { dnsServer: process.env.DNSID_DNS_SERVER, caBundlePath: process.env.DNSID_CA_BUNDLE, privateAddressHosts: ['.test'] };
const fetchPublic = createDnsidFetch(transport);
const dns = createDefaultDnsResolver(transport);
const requests = [];
let dropSubmission = false;
let dropLifecycle = false;
let dropCreation = v2;
const registry = new RegistryClient({ baseUrl, ...(baseline || selection === 'default' ? {} : { api: selection }), fetch: async (url, init) => {
  requests.push({ url, init });
  if (v2) assert.equal(new Headers(init?.headers).has('Idempotency-Key'), false);
  const response = await fetch(url, init);
  if (dropSubmission && url.endsWith('/events') || dropCreation && url.endsWith('/v2/agent') && init.method === 'POST'
    || dropLifecycle && new URL(url).pathname.endsWith('/retire')) {
    dropSubmission = dropCreation = dropLifecycle = false;
    await response.arrayBuffer();
    throw new Error('local check: discard an applied response');
  }
  return response;
} });
let issuedSearch;
const submitPreparedEvent = registry.submitPreparedEvent.bind(registry);
registry.submitPreparedEvent = (domain, bytes, key, options) => {
  if (v2) {
    assert.equal(typeof options?.search, 'function', 'every v2 submission must have SubmissionSearch');
    issuedSearch ??= options.search;
  }
  return submitPreparedEvent(domain, bytes, key, options);
};
if (v2) assert.equal((await (await fetch(`${baseUrl}/openapi.json`)).json()).info.version, '0.3.0');
// The operator supplies this policy URL; registration does not grant trust.
const policyResponse = await fetch(`${baseUrl}${v2 ? '/tlog' : ''}/dnsid-policy`);
assert.equal(policyResponse.status, 200);
const policyDocument = new Uint8Array(await policyResponse.arrayBuffer());
const logRegistry = await createC2spTlogVerificationRegistry({ policyDocument, transport, checkpointMaxAge: 60_000, allowedClockSkew: 2_000 });
const policy = parseC2spPolicyFile(new TextDecoder().decode(policyDocument));
const resourceFetcher = createDefaultC2spBoundedResourceFetcher(transport);
function freshHistory(issued) {
  // A reader intentionally keeps one verified snapshot. Use a new one after lifecycle changes.
  return new C2spTlogReader(issued.registration.publicationConfig.logRef, { policy, resourceFetcher, entityKey: issued.entityKey, revalidate: true, allowedClockSkew: 2_000 }).rebuildHistory(issued.registration.domain);
}

async function until(action) {
  const end = Date.now() + 60_000;
  while (true) {
    const value = await action();
    if (value) return value;
    assert(Date.now() < end, 'server convergence timed out');
    await delay(500);
  }
}
async function saveUpgrade(name, value) {
  await writeFile(`/state/upgrade/${name}.json`, JSON.stringify(value, (_key, item) => item instanceof Uint8Array ? { bytes: Buffer.from(item).toString('base64') } : item), { mode: 0o600 });
}
async function loadUpgrade(name) {
  return JSON.parse(await readFile(`/state/upgrade/${name}.json`, 'utf8'), (_key, item) => item && typeof item === 'object' && Object.keys(item).length === 1 && typeof item.bytes === 'string' ? new Uint8Array(Buffer.from(item.bytes, 'base64')) : item);
}
async function issue(domain, stopUnresolved = false) {
  const keyPath = `/state/upgrade/${domain}-keys.json`;
  const provider = await LocalKeyProvider.load(keyPath, true);
  const input = { domain, name: `SDK registry compatibility ${domain}`, publicKeyJwk: await provider.signingKey() };
  let registration;
  try { registration = await registry.registerAgent(input, v2 ? undefined : `create-${domain}`); } catch (error) {
    if (!v2 || error.name !== 'RegistrationError' || !error.cause.message.includes('discard an applied response')) throw error;
    const observed = await registry.getRegistration(domain);
    registration = await registry.registerAgent(input);
    assert.equal(registration.id, observed.id, 'creation replay must preserve the stream');
  }
  if (!baseline) assert.equal(registration.registryApi, api);
  assert.equal(registration.registryUrl, baseUrl);
  const pub = registration.publicationConfig;
  assert(pub && pub.logRef.endsWith(`#${registration.id}`));
  const entityKey = (await (await fetchPublic(pub.ekUrl)).json()).keys[0];
  const manager = await createNodeIdentityManager({ identity: { ...pub, domain }, transport }, { keyProvider: provider, logRegistry });
  let saved;
  const coordination = {
    entityKey, operationalKeyProvider: provider, registryClient: registry, registration,
    confirmationReader: logRegistry.newReader(pub.logRef),
    loadIssuance: async () => saved,
    createIssuance: async intent => { saved = structuredClone(intent); },
    persistIssuance: async state => { saved = structuredClone(state); },
    activateAcceptedIssuance: async () => {},
  };
  dropSubmission = true;
  try {
    await issueManagedIdentity({ ...coordination, domain, governanceId: pub.governanceId, logReference: pub.logRef, idempotencyKey: `issue-${domain}` });
  } catch (error) {
    assert.equal(error.name, 'ManagedIssuanceSubmissionError');
    assert.equal(saved.submission.state, 'indeterminate');
  }
  assert(saved.entryBytes && !saved.activated);
  const original = saved.entryBytes.slice();
  if (stopUnresolved) {
    await saveUpgrade('issuance', { registration, entityKey, keyPath, state: saved });
    return;
  }
  await until(async () => (await resumeManagedIssuance(coordination)).activated);
  assert.deepEqual(saved.entryBytes, original);
  const verified = await verifyPublication(domain, registration, manager);
  const submissions = requests.filter(request => request.url.endsWith(`/agent/${domain}${v2 ? '' : '/tlog'}/events`));
  if (v2) assert.equal(submissions.length, 1, 'status must resolve a lost response without another POST');
  else {
    assert(submissions.length >= 2);
    for (const request of submissions) {
      assert.equal(new Headers(request.init.headers).get('Idempotency-Key'), `issue-${domain}`);
      assert.deepEqual(new Uint8Array(request.init.body), original);
    }
  }
  const reader = verified.logReader;
  assert.equal((await reader.rebuildHistory(domain)).filter(event => event.type === 'ISSUANCE').length, 1);
  console.log(`issued, signed and verified ${domain}`);
  return { provider, registration, manager, issuance: saved, reader, keyPath, entityKey };
}
async function verifyPublication(domain, registration, manager) {
  await until(async () => (await dns.fetchTXT(`_dnsid.${domain}`))[0].some(record => record.strings.join('').includes(registration.publicationConfig.logRef)));
  const published = await awaitRegistryManagedPublication({ domain, registryClient: registry, identityManager: manager, expectedRegistration: registration, intervalMs: 500 });
  assert.equal(published.publicationStatus, v2 ? 'ACTIVE' : 'READY');
  const verified = await manager.verifyLocalPublication();
  assert.equal(verified.record.lr, registration.publicationConfig.logRef);
  const jose = createJoseProfile({ domain, keyProvider: manager.getKeyProvider(), identityResolver: manager });
  const payload = new TextEncoder().encode('registry interoperability');
  assert.deepEqual((await jose.verifyJWS(await jose.createJWS(payload))).payload, payload);
  return verified;
}
async function rotate(issued, stopUnresolved = false) {
  let rotation;
  let paused = false;
  let signer;
  const coordination = {
    registryClient: registry, identityManager: issued.manager, confirmationReader: issued.reader,
    persistRotation: async state => { rotation = structuredClone(state); },
    setApplicationSigningPaused: async value => { paused = value; },
    setApplicationSigner: async (_provider, kid) => { signer = kid; },
  };
  dropSubmission = true;
  try {
    await rotateManagedOperationalKey({ ...coordination, domain: issued.registration.domain,
      logReference: issued.registration.publicationConfig.logRef, registration: issued.registration,
      keyProvider: issued.provider, previousProviderReference: 'local', newProviderReference: 'local', idempotencyKey: `rotation-${issued.registration.domain}` });
  } catch (error) {
    assert.equal(error.name, 'ManagedKeyRotationSubmissionError');
    assert(error.cause.message.includes('discard an applied response'));
  }
  assert(rotation.entryBytes && !rotation.activated && paused);
  assert.equal((await issued.provider.signingKey()).kid, rotation.previousKid, 'an unresolved rotation must not switch the signer');
  if (stopUnresolved) {
    await saveUpgrade('rotation', { registration: issued.registration, entityKey: issued.entityKey, keyPath: issued.keyPath, state: rotation });
    return;
  }
  await until(async () => {
    try { return (await resumeManagedOperationalKeyRotation({ ...coordination, rotation, resolveKeyProvider: async () => issued.provider })).activated; }
    catch (error) { if (error.name !== 'ManagedKeyRotationActivationError') throw error; return false; }
  });
  assert.equal(paused, false);
  assert.equal(signer, rotation.newKid);
  assert.equal((await issued.provider.signingKey()).kid, rotation.newKid);
  await verifyPublication(issued.registration.domain, issued.registration, issued.manager);
  assert.equal((await freshHistory(issued)).filter(event => event.type === 'KEY_ROTATION').length, 1);
  console.log('rotated and verified the new operational key');
  return rotation;
}

await mkdir('/state/upgrade', { recursive: true });
const issued = await issue(domainFor('issued'));
await rotate(issued);
await registry.revokeAgent(issued.registration.domain, issued.registration.id, 'key_compromise');
await until(async () => (await registry.getRegistration(issued.registration.domain)).registryStatus === 'REVOKED');
if (v2) assert.equal((await registry.getRegistration(issued.registration.domain)).protocolStatus.revocationReason, 'keyCompromise');
await until(async () => (await freshHistory(issued)).some(event => event.type === 'REVOCATION'));

if (v2) {
  // A later head, then a replacement name, must resolve from the original verified stream.
  const search = issuedSearch;
  for (const replacement of [false, true]) {
    if (replacement) {
      const key = await LocalKeyProvider.generate();
      const created = await registry.registerAgent({ domain: issued.registration.domain, publicKeyJwk: await key.signingKey() });
      assert.notEqual(created.id, issued.registration.id);
    }
    assert.equal((await registry.submitPreparedEvent(issued.registration.domain, issued.issuance.entryBytes, undefined, { registrationId: issued.registration.id, search })).state, 'accepted');
  }
  const replacement = await registry.getRegistration(issued.registration.domain);
  await registry.cancelAgent(replacement.domain, replacement.id);
}
const retired = await issue(domainFor('retired'));
dropLifecycle = true;
await assert.rejects(registry.retireAgent(retired.registration.domain, retired.registration.id), /discard an applied response/);
assert.equal((await registry.getRegistration(retired.registration.domain)).registryStatus, 'RETIRED');
await until(async () => (await freshHistory(retired)).some(event => event.type === 'RETIREMENT'));
const checkpointSize = async () => parseCheckpoint(await (await fetchPublic(`${retired.reader.parsed.logPrefix}/checkpoint`, { cache: 'no-store' })).text()).treeSize;
const beforeRetry = await checkpointSize();
await registry.retireAgent(retired.registration.domain, retired.registration.id);
assert.equal(await checkpointSize(), beforeRetry, 'retirement retry must not append another log leaf');
assert.equal((await freshHistory(retired)).filter(event => event.type === 'RETIREMENT').length, 1);

const provider = await LocalKeyProvider.generate();
const first = await registry.registerAgent({ domain: domainFor('cancelled'), publicKeyJwk: await provider.signingKey() });
await registry.cancelAgent(first.domain, first.id);
if (v2) {
  assert.equal(await registry.getRegistration(first.domain), undefined);
  await registry.cancelAgent(first.domain, first.id);
  const replacement = await registry.registerAgent({ domain: first.domain, publicKeyJwk: await provider.signingKey() });
  assert.notEqual(first.id, replacement.id);
  await assert.rejects(registry.cancelAgent(first.domain, first.id), error => error.code === 'registration_replaced');
  assert.equal((await registry.getRegistration(first.domain)).id, replacement.id);
  await registry.cancelAgent(replacement.domain, replacement.id);
}
if (!baseline) {
  const listed = [];
  for (const name of ['list-a', 'list-b']) {
    const key = await LocalKeyProvider.generate();
    listed.push(await registry.registerAgent({ domain: domainFor(name), publicKeyJwk: await key.signingKey() }));
  }
  const rows = [];
  let cursor;
  const seen = new Set();
  do {
    const page = await registry.listAgents({ limit: 1, cursor });
    assert(page.agents.length <= 1, 'server did not honor the page limit');
    rows.push(...page.agents);
    cursor = page.nextCursor;
    assert(!cursor || !seen.has(cursor), 'pagination repeated its cursor');
    seen.add(cursor);
  } while (cursor);
  assert(rows.every(row => row.id && row.domain && row.createdAt instanceof Date));
  assert.equal(new Set(rows.map(row => row.id)).size, rows.length, 'pagination duplicated an identity');
  for (const registration of listed) {
    assert(rows.some(row => row.id === registration.id && row.domain === registration.domain && row.status === registration.registryStatus));
    await registry.cancelAgent(registration.domain, registration.id);
  }
  const wrongRequests = [];
  const wrong = new RegistryClient({ baseUrl, api: v2 ? 'v1' : 'v2', fetch: async (...args) => { wrongRequests.push(args); return fetch(...args); } });
  await assert.rejects(wrong.listAgents());
  assert.equal(wrongRequests.length, 1, 'wrong selection must not probe or fall back');
}
if (baseline) {
  await issue('upgrade-issuance.dev.dnsid.test', true);
  await rotate(await issue('upgrade-rotation.dev.dnsid.test'), true);
} else if (!v2 && selection === 'default') {
  const old = await loadUpgrade('issuance');
  assert.equal(old.state.registryApi, undefined);
  assert.equal(old.state.registryUrl, undefined);
  const provider = await LocalKeyProvider.load(old.keyPath);
  const originalIssuance = old.state.entryBytes.slice();
  const options = { registryClient: registry, operationalKeyProvider: provider, entityKey: old.entityKey,
    loadIssuance: async () => old.state, persistIssuance: async state => { old.state = structuredClone(state); }, activateAcceptedIssuance: async () => {} };
  await until(async () => (await resumeManagedIssuance(options)).activated);
  assert.deepEqual(old.state.entryBytes, originalIssuance);
  const upgraded = await createNodeIdentityManager({ identity: { ...old.registration.publicationConfig, domain: old.registration.domain }, transport }, { keyProvider: provider, logRegistry });
  await verifyPublication(old.registration.domain, old.registration, upgraded);
  assert.equal((await freshHistory({ registration: old.registration, entityKey: old.entityKey })).filter(event => event.type === 'ISSUANCE').length, 1);
  const saved = await loadUpgrade('rotation');
  assert.equal(saved.state.registryApi, undefined);
  assert.equal(saved.state.registryUrl, undefined);
  const originalRotation = saved.state.entryBytes.slice();
  const rotatingProvider = await LocalKeyProvider.load(saved.keyPath);
  const manager = await createNodeIdentityManager({ identity: { ...saved.registration.publicationConfig, domain: saved.registration.domain }, transport }, { keyProvider: rotatingProvider, logRegistry });
  await until(async () => {
    try { return (await resumeManagedOperationalKeyRotation({ registryClient: registry, rotation: saved.state, identityManager: manager,
      resolveKeyProvider: async () => rotatingProvider, persistRotation: async state => { saved.state = structuredClone(state); },
      setApplicationSigningPaused: async () => {}, setApplicationSigner: async () => {} })).activated; }
    catch (error) { if (error.name !== 'ManagedKeyRotationActivationError') throw error; return false; }
  });
  assert.deepEqual(saved.state.entryBytes, originalRotation);
  assert.equal((await rotatingProvider.signingKey()).kid, saved.state.newKid);
  await verifyPublication(saved.registration.domain, saved.registration, manager);
  assert.equal((await freshHistory({ registration: saved.registration, entityKey: saved.entityKey })).filter(event => event.type === 'KEY_ROTATION').length, 1);
  console.log('resumed real pre-merge unresolved issuance and rotation records with the original v1 client');
}
console.log(`PASS ${baseline ? 'pre-merge baseline' : selection}: ${requests.length} SDK management requests, real CoreDNS and trusted TLS`);
