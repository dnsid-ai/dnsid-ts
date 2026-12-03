// Run against an isolated Open DNSid Server 0.3.0 with DNS and trusted TLS configured.
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { RegistryClient, awaitRegistryManagedPublication } from '@dnsid-ai/registry';
import { issueManagedIdentity, resumeManagedIssuance, rotateManagedOperationalKey, resumeManagedOperationalKeyRotation } from '@dnsid-ai/sdk';
import { createNodeIdentityManager, LocalKeyProvider } from '@dnsid-ai/sdk/node';
import { createC2spTlogVerificationRegistry } from '@dnsid-ai/log-c2sp-tlog';
import { createDnsidFetch, createDefaultDnsResolver } from '@dnsid-ai/transport';

const baseUrl = process.env.DNSID_V2_URL;
assert(baseUrl, 'DNSID_V2_URL must select an isolated test server; this check creates and ends identities');
const transport = { dnsServer: process.env.DNSID_DNS_SERVER, caBundlePath: process.env.DNSID_CA_BUNDLE, privateAddressHosts: ['.test'] };
const fetchPublic = createDnsidFetch(transport);
const dns = createDefaultDnsResolver(transport);
const requests = [];
let dropNextSubmission = true;
const registry = new RegistryClient({ baseUrl, api: 'v2', fetch: async (url, init) => {
  requests.push({ url, init });
  assert.equal(new Headers(init?.headers).has('Idempotency-Key'), false);
  const response = await fetch(url, init);
  if (dropNextSubmission && url.endsWith('/events')) {
    dropNextSubmission = false;
    await response.arrayBuffer();
    throw new Error('local check: discard an applied submission response');
  }
  return response;
} });
let issuedSearch;
const submitPreparedEvent = registry.submitPreparedEvent.bind(registry);
registry.submitPreparedEvent = (domain, bytes, key, options) => {
  assert.equal(typeof options?.search, 'function', 'every v2 submission must have SubmissionSearch');
  issuedSearch ??= options.search;
  return submitPreparedEvent(domain, bytes, key, options);
};
assert.equal((await (await fetch(`${baseUrl}/openapi.json`)).json()).info.version, '0.3.0');
// This policy URL is supplied by the local operator, not inferred from a registration.
const policyDocument = new Uint8Array(await (await fetch(`${baseUrl}/tlog/dnsid-policy`)).arrayBuffer());
const logRegistry = await createC2spTlogVerificationRegistry({ policyDocument, transport, checkpointMaxAge: 60_000, allowedClockSkew: 2_000 });

async function until(action) {
  const end = Date.now() + 60_000;
  while (true) {
    const value = await action();
    if (value) return value;
    assert(Date.now() < end, 'server convergence timed out');
    await delay(500);
  }
}

async function issue(domain) {
  const provider = await LocalKeyProvider.generate();
  const registration = await registry.registerAgent({ domain, name: 'SDK v2 local check', publicKeyJwk: await provider.signingKey() });
  assert.equal(registration.registryApi, 'v2');
  assert.equal(registration.registryStatus, 'PROVISIONING');
  const pub = registration.publicationConfig;
  assert(pub);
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
  await issueManagedIdentity({ ...coordination, domain, governanceId: pub.governanceId, logReference: pub.logRef, idempotencyKey: `issue-${domain}` });
  await until(async () => (await resumeManagedIssuance(coordination)).activated);
  // The zonefile provider finishes before CoreDNS reloads; wait for this stream, not a stale name.
  await until(async () => (await dns.fetchTXT(`_dnsid.${domain}`))[0].some(record => record.strings.join('').includes(pub.logRef)));
  assert.equal(requests.filter(request => request.url.endsWith(`/agent/${domain}/events`)).length, 1);
  await awaitRegistryManagedPublication({ domain, registryClient: registry, identityManager: manager, expectedRegistration: registration, intervalMs: 500 });
  const verified = await manager.verifyLocalPublication();
  assert.equal(verified.record.lr, pub.logRef);
  console.log(`issued and verified ${domain}`);
  return { provider, registration, manager, issuance: saved, reader: verified.logReader };
}

const issued = await issue('issued.test');
let rotation;
let paused = false;
let signer;
const coordination = {
  registryClient: registry, identityManager: issued.manager, confirmationReader: issued.reader,
  persistRotation: async state => { rotation = structuredClone(state); },
  setApplicationSigningPaused: async value => { paused = value; },
  setApplicationSigner: async (_provider, kid) => { signer = kid; },
};
await rotateManagedOperationalKey({ ...coordination, domain: issued.registration.domain,
  logReference: issued.registration.publicationConfig.logRef, registration: issued.registration,
  keyProvider: issued.provider, previousProviderReference: 'local', newProviderReference: 'local', idempotencyKey: 'rotation' });
await until(async () => {
  try {
    return (await resumeManagedOperationalKeyRotation({ ...coordination, rotation, resolveKeyProvider: async () => issued.provider })).activated;
  } catch (error) {
    if (error.name !== 'ManagedKeyRotationActivationError') throw error;
    return false;
  }
});
assert.equal(paused, false);
assert.equal(signer, rotation.newKid);
assert.equal((await issued.provider.signingKey()).kid, rotation.newKid);
assert(await issued.reader.confirmSubmission('issued.test', rotation.entryBytes));
console.log('rotated and verified the new operational key');

// Once another event is the head, recover the ISSUANCE from its original verified stream.
await registry.revokeAgent('issued.test', issued.registration.id, 'key_compromise');
await until(async () => (await registry.getRegistration('issued.test')).raw.chain_head?.type === 'REVOCATION');
// Reuse the SDK-built search from issuance, still bound to the original stream.
const search = issuedSearch;
assert.equal(typeof search, 'function');
const historical = await registry.submitPreparedEvent('issued.test', issued.issuance.entryBytes, undefined, {
  registrationId: issued.registration.id, search,
});
assert.equal(historical.state, 'accepted');
assert.equal((await registry.getRegistration('issued.test')).protocolStatus.revocationReason, 'keyCompromise');
const replacementKey = await LocalKeyProvider.generate();
const replacementIssued = await registry.registerAgent({ domain: 'issued.test', publicKeyJwk: await replacementKey.signingKey() });
assert.notEqual(replacementIssued.id, issued.registration.id);
assert.equal((await registry.submitPreparedEvent('issued.test', issued.issuance.entryBytes, undefined, {
  registrationId: issued.registration.id, search,
})).state, 'accepted');
await registry.cancelAgent(replacementIssued.domain, replacementIssued.id);
console.log('revoked and recovered the earlier ISSUANCE from verified history');

const retired = await issue('retired.test');
await registry.retireAgent('retired.test', retired.registration.id);
await until(async () => (await registry.getRegistration('retired.test')).raw.chain_head?.type === 'RETIREMENT');
assert.equal((await registry.getRegistration('retired.test')).protocolStatus.state, 'RETIRED');

const provider = await LocalKeyProvider.generate();
const first = await registry.registerAgent({ domain: 'cancelled.test', publicKeyJwk: await provider.signingKey() });
await registry.cancelAgent(first.domain, first.id);
// A cancel deletes the registration, and a retried cancel is done.
assert.equal(await registry.getRegistration(first.domain), undefined);
await registry.cancelAgent(first.domain, first.id);
const replacement = await registry.registerAgent({ domain: first.domain, publicKeyJwk: await provider.signingKey() });
assert.notEqual(first.id, replacement.id);
await assert.rejects(registry.cancelAgent(first.domain, first.id), error => error.code === 'registration_replaced');
assert.equal((await registry.getRegistration(first.domain)).id, replacement.id);
await registry.cancelAgent(replacement.domain, replacement.id);
console.log('retired, cancelled, and protected a replacement registration');
console.log(`PASS: ${requests.length} SDK management requests; no Idempotency-Key headers`);
