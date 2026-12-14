import assert from 'node:assert/strict';
import { mkdir, mkdtemp, open } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import { RegistryClient, normalizeFQDN, type DnsIdJWK, type registry } from '@dnsid-ai/sdk';
import { LocalKeyProvider } from '@dnsid-ai/sdk/node';
import {
  C2spTlogError, C2spTlogReader, InMemoryTrustedC2spCheckpointStore,
  parseC2spPolicyFile, parseC2spSignatures, parseC2spTlogLr,
} from '@dnsid-ai/log-c2sp-tlog';
import {
  c2spTlogEntryBytes, parsePreparedC2spTlogIssuance, signPreparedC2spTlogEvent,
} from '@dnsid-ai/log-c2sp-tlog/writer';
import { createLocalPublicFetcher } from './local.ts';

async function main() {
  const { values } = parseArgs({ options: {
    api: { type: 'string' }, registry: { type: 'string' },
    domain: { type: 'string' }, state: { type: 'string' },
  } });

  const { api, registry: baseUrl } = values;
  assert((api === 'v1' || api === 'v2') && baseUrl && values.domain,
    '--api v1|v2, --registry, and --domain are required; see README.md');

  const domain = normalizeFQDN(values.domain, true);
  const publicFetcher = createLocalPublicFetcher(baseUrl);
  const signal = AbortSignal.timeout(120_000);
  const registry = new RegistryClient({
    api, baseUrl, token: process.env.DNSID_API_KEY,
    fetch: (input, init) => fetch(input, { ...init, signal }),
  });

  const directory = values.state ? path.resolve(values.state)
    : await mkdtemp(path.join(tmpdir(), 'dnsid-issuance-'));
  if (values.state) await mkdir(directory, { mode: 0o700 });
  console.log('saved files (retain even after errors):', directory);

  const provider = await LocalKeyProvider.load(path.join(directory, 'keys.json'), true);
  const publicKeyJwk = await provider.signingKey();

  const request: registry.AgentRegistrationInput = { domain, name: 'TypeScript issuance example', publicKeyJwk };
  let creationKey: string | undefined;
  let issuanceKey: string | undefined;

  // V2 is always registry-managed and uses no transport idempotency keys.
  if (api === 'v1') {
    request.managed = true;
    creationKey = `create-${publicKeyJwk.kid}`;
    issuanceKey = `issuance-${publicKeyJwk.kid}`;
  }

  await save(directory, 'request.json', JSON.stringify({ api, baseUrl, request, creationKey, issuanceKey }, null, 2));

  const registration = await registry.registerAgent(request, creationKey);
  await save(directory, 'registration.json', JSON.stringify(registration, null, 2));
  console.log('agent:', registration.domain, 'stream ID:', registration.id);

  const publication = registration.publicationConfig;
  assert(publication && registration.publicationAuthority === 'registry', 'registry-managed publication is required');
  const reference = parseC2spTlogLr(publication.logRef);
  assert.equal(registration.domain, domain);
  assert.equal(reference.streamId, registration.id);
  assert.equal(reference.entryIndex, undefined);

  // Trust bootstrap comes from the selected local server, not independent production trust.
  async function readDocument(url: string) {
    return publicFetcher.fetchBounded(url, 1 << 20, { signal, timeoutMs: 15_000 });
  }

  const entityDocument: { keys: DnsIdJWK[] } = JSON.parse(
    new TextDecoder().decode(await readDocument(publication.ekUrl)));
  assert(Array.isArray(entityDocument.keys) && entityDocument.keys.length === 1,
    'example requires exactly one entity public key');
  const entityKey = entityDocument.keys[0];

  const policy = parseC2spPolicyFile(new TextDecoder().decode(
    await readDocument(`${reference.logPrefix}/dnsid-policy`)));
  const reader = new C2spTlogReader(publication.logRef, {
    policy, entityKey, resourceFetcher: publicFetcher, signal, revalidate: true,
    checkpointMaxAge: 10 * 60_000,
    // shortcut: checkpoint trust lasts one run; use a durable store for production recovery.
    trustedCheckpointStore: new InMemoryTrustedC2spCheckpointStore(),
  });

  const context = { expectedFqdn: domain, expectedGovernanceId: publication.governanceId,
    entityKey, operationalKey: publicKeyJwk };

  // v2 publishes DNS only after submission. A v1 create-time entry needs its own submission key.
  let preparation = registration.issuanceEntry;
  if (preparation && (api === 'v2' || registration.issuanceIdempotencyKey)) {
    issuanceKey = registration.issuanceIdempotencyKey;
  } else {
    preparation = (await registry.prepareIssuance(domain, issuanceKey, { signal })).entryBytes;
  }
  let prepared = await parsePreparedC2spTlogIssuance(preparation, context);
  assert.equal(prepared.reference.lr, publication.logRef);
  assert(parseC2spSignatures(prepared.envelope.sigs, 'ISSUANCE', false).ae,
    'registry preparation must include the entity signature');

  prepared = await signPreparedC2spTlogEvent(prepared, 'OperationalCountersignature', provider, context);
  const entryBytes = await c2spTlogEntryBytes(prepared, context);
  await save(directory, 'issuance.json', entryBytes);

  // Follow only known queued submissions; stop on uncertain outcomes without preparing again.
  let submission = await registry.submitPreparedEvent(domain, entryBytes, issuanceKey,
    { registrationId: registration.id, signal });

  while (submission.state === 'submitting') {
    await delay(1000, undefined, { signal });
    submission = await registry.submitPreparedEvent(domain, entryBytes, issuanceKey,
      { registrationId: registration.id, signal });
  }

  assert.equal(submission.state, 'accepted', `submission stopped: ${JSON.stringify(submission)}`);
  await save(directory, 'submission.json', JSON.stringify(submission, null, 2));

  assert(submission.logRef && submission.index !== undefined, 'acceptance must include a final reference and index');
  const accepted = parseC2spTlogLr(submission.logRef);
  assert.equal(accepted.lr, publication.logRef);
  assert.equal(accepted.entryIndex, submission.index);

  // Acceptance alone is not inclusion. Confirm the exact bytes against witnessed lifecycle evidence.
  for (;;) {
    try {
      const proven = await reader.confirmSubmission(domain, entryBytes);
      if (proven) {
        assert.equal(proven.index, submission.index);
        assert.equal(proven.logRef, submission.logRef);
        break;
      }
    } catch (error) {
      if (!(error instanceof C2spTlogError)
        || (!error.transient && error.status !== 404 && error.errorCategory !== 'GENESIS_REQUIRED')) throw error;
    }
    await delay(1000, undefined, { signal });
  }

  console.log('issuance inclusion and both signatures verified:', submission.logRef);
}

async function save(directory: string, name: string, data: string | Uint8Array) {
  const file = await open(path.join(directory, name), 'wx', 0o600);
  try {
    await file.writeFile(data);
    await file.sync();
  } finally {
    await file.close();
  }

  const dir = await open(directory, 'r');
  try { await dir.sync(); } finally { await dir.close(); }
}

main().catch(error => {
  console.error(error);
  console.error('Retain the saved files and reconcile the registration before retrying. Do not generate a new key or re-prepare an uncertain issuance.');
  process.exitCode = 1;
});
