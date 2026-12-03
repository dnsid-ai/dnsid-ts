// Offline feature self-check in a clean Chrome profile; never uses a real identity or endpoint.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { build } from 'esbuild';
import { chromium } from 'playwright-core';
import { buildEvidenceBundle, proofSourceFromCll, sealCapsule, createEd25519Identity, signCapsuleId, jcs, bundleDigest } from '@action-state-group/agent-action-capsule';
import { MmrTree, signCheckpoint, createCheckpointIdentity } from '@action-state-group/cll';

const server = spawn(process.execPath, [fileURLToPath(new URL('./serve.mjs', import.meta.url))], {
  env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'inherit'],
});
let browser;
try {
  const [output] = await Promise.race([
    once(server.stdout, 'data'),
    once(server, 'exit').then(([code]) => { throw new Error(`Page server exited: ${code}`); }),
  ]);
  const url = output.toString().match(/http:\/\/127\.0\.0\.1:\d+\//)?.[0];
  assert(url, 'server must print its loopback URL');
  const helper = await build({
    stdin: {
      contents: `export * from './src/browser-key-provider.ts';
        export * from './src/receipt.ts';
        export { bundleDigest, jcs, classifyCountersignatures, countersignV1SigningInput } from '@action-state-group/agent-action-capsule';
        export { createWebBotAuthProfile, httpSignatures, verifyWithKey } from '@dnsid-ai/sdk';`,
      resolveDir: fileURLToPath(new URL('./', import.meta.url)),
    },
    bundle: true, write: false, platform: 'browser', format: 'iife', globalName: 'SelfCheck',
    tsconfig: fileURLToPath(new URL('../../tsconfig.json', import.meta.url)),
  });
  browser = await chromium.launch({ channel: 'chrome', headless: process.env.HEADED !== '1' });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('https://**', () => { throw new Error('Offline self-check attempted a network request.'); });
  const settled = async () => {
    await page.waitForFunction(() => ['done', 'rejected'].includes(document.querySelector('#result')?.dataset.state));
  };
  const loadHelpers = () => page.evaluate(`${helper.outputFiles[0].text}\nglobalThis.SelfCheck = SelfCheck;`);
  const exportBlocked = () => page.evaluate(async () => {
    const key = await SelfCheck.loadBrowserKey();
    try { await crypto.subtle.exportKey('jwk', key.privateKey); return false; }
    catch (error) { return !key.privateKey.extractable && error.name === 'InvalidAccessError'; }
  });
  await page.goto(url);
  await settled();
  assert.equal(await page.locator('#generate').isEnabled(), true);
  await page.click('#generate');
  await settled();
  const generated = JSON.parse(await page.locator('#public-key').textContent());
  assert.equal(generated.crv, 'Ed25519');
  assert.equal(generated.d, undefined);
  await loadHelpers();
  assert(await exportBlocked(), 'generated private key must not be exportable');
  assert(await page.evaluate(async () => {
    try { await SelfCheck.saveBrowserKey(await SelfCheck.generateBrowserKey()); return false; }
    catch { return true; }
  }), 'a second key must not overwrite the saved key');
  await page.reload();
  await settled();
  await loadHelpers();
  assert.deepEqual(JSON.parse(await page.locator('#public-key').textContent()), generated);
  assert(await exportBlocked(), 'non-exportability must survive IndexedDB persistence');

  page.once('dialog', dialog => dialog.accept());
  await page.click('#forget');
  await settled();
  assert.equal(await page.locator('#generate').isEnabled(), true);
  await page.setInputFiles('#key-file', { name: 'invalid.jwk', mimeType: 'application/json', buffer: Buffer.from('{}') });
  await page.click('#import');
  await settled();
  assert.equal(await page.locator('#result').getAttribute('data-state'), 'rejected');
  assert.equal(await page.locator('#generate').isEnabled(), true);

  const fixturePair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const fixture = await crypto.subtle.exportKey('jwk', fixturePair.privateKey);
  assert(await page.evaluate(async jwk => {
    const other = await SelfCheck.generateBrowserKey();
    try { await SelfCheck.importBrowserKey({ ...jwk, x: other.publicJwk.x }); return false; }
    catch { return true; }
  }, fixture), 'mismatched private/public material must fail import');
  await page.setInputFiles('#key-file', {
    name: 'test-key.jwk', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(fixture)),
  });
  await page.click('#import');
  await settled();
  assert.equal(await page.locator('#result').getAttribute('data-state'), 'done', await page.locator('#result').textContent());
  const imported = JSON.parse(await page.locator('#public-key').textContent());
  assert.equal(imported.x, fixture.x);
  assert.equal(imported.d, undefined);
  assert.equal(await page.locator('#key-file').inputValue(), '');
  await page.reload();
  await settled();
  await loadHelpers();
  assert.equal(JSON.parse(await page.locator('#public-key').textContent()).x, fixture.x);
  assert(await exportBlocked(), 'imported private key must not be exportable after reload');

  const signing = await page.evaluate(async () => {
    const key = await SelfCheck.loadBrowserKey();
    const profile = SelfCheck.createWebBotAuthProfile({
      domain: 'agent.example', keyProvider: new SelfCheck.BrowserKeyProvider(key),
    });
    const signed = await profile.createWebBotAuthSignedRequest(new Request('https://receiver.example/check?a=1', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"hello":"world"}',
      credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
    }), { additionalComponents: ['@method', '@target-uri', 'content-type'] });
    const params = SelfCheck.httpSignatures.parseSignatureInput(signed.headers.get('Signature-Input')).get('sig1');
    const signature = SelfCheck.httpSignatures.parseSignature(signed.headers.get('Signature')).get('sig1');
    const verify = request => SelfCheck.verifyWithKey(
      SelfCheck.httpSignatures.buildSignatureInput(request, params), signature, key.publicJwk, 'EdDSA',
    );
    return {
      valid: await verify(signed),
      wrongTarget: await verify(new Request('https://receiver.example/other', { method: signed.method, headers: signed.headers })),
      wrongMethod: await verify(new Request(signed.url, { method: 'GET', headers: signed.headers })),
      tag: params.tag, keyid: params.keyId, nonce: params.nonce,
      digest: signed.headers.get('Content-Digest'), agent: signed.headers.get('Signature-Agent'),
      credentials: signed.credentials, redirect: signed.redirect,
    };
  });
  assert.equal(signing.valid, true);
  assert.equal(signing.wrongTarget, false);
  assert.equal(signing.wrongMethod, false);
  assert.equal(signing.tag, 'web-bot-auth');
  assert.equal(signing.keyid, imported.kid);
  assert(signing.nonce);
  assert(signing.digest?.startsWith('sha-256=:'));
  assert(signing.agent?.includes('https://agent.example/.well-known/http-message-signatures-directory'));
  assert.equal(signing.credentials, 'omit');
  assert.equal(signing.redirect, 'error');
  assert(await page.evaluate(() => typeof globalThis.Buffer === 'undefined' && typeof globalThis.process === 'undefined'));
  console.log('PASS: generated/imported keys persist, cannot export or overwrite, and sign operation-bound Web Bot Auth requests.');

  // Make genuine signed producer evidence using upstream builders, with disposable test keys.
  const producerSeed = new Uint8Array(32).fill(77);
  const producerIdentity = createEd25519Identity(producerSeed);
  const record = await sealCapsule({
    spec_version: 'draft-mih-scitt-agent-action-capsule-05', format_version: '4', canonicalization_id: 'jcs',
    action_id: 'receipt-self-check', action_type: 'fyi', operator: 'Test producer', developer: 'self-check',
    timestamp: new Date().toISOString(),
  });
  const tree = new MmrTree();
  await tree.appendHexIdentity(record.capsule_id);
  const checkpoint = await signCheckpoint({
    logId: 'receipt-self-check', mmrSize: tree.size, peaks: tree.peakHashes(), previousSize: 0n,
    previousPeaks: [], timestamp: new Date(), identity: createCheckpointIdentity(producerSeed),
  });
  const source = proofSourceFromCll({
    scanEntries: async (after, limit) => [{ value: new Uint8Array(Buffer.from(record.capsule_id, 'hex')) }].slice(Number(after), Number(after) + limit),
    loadCll: async () => ({ nodes: tree.nodes(), checkpoint: checkpoint.cose, checkpointSize: tree.size, checkpointIndexedSeq: 1n }),
  }, { get: async () => ({ capsule: jcs(record), producerEnvelope: signCapsuleId(record.capsule_id, producerIdentity) }) });
  const bundle = await buildEvidenceBundle(source, { root: record.capsule_id, intervalFrom: 1, producerKey: producerIdentity.publicKey });
  const producerJwk = { kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', kid: 'fixture', x: Buffer.from(producerIdentity.publicKey).toString('base64url') };

  // DNSid discovery is a trusted fixture at this module boundary, not a substitute for testing the SDK.
  const receiptChecks = await page.evaluate(async ({ bundle, producerJwk }) => {
    const key = await SelfCheck.loadBrowserKey();
    const provider = new SelfCheck.BrowserKeyProvider(key);
    const identity = (domain, publicJwk) => ({
      domain, record: { gi: `${domain}-owner.example` }, jwks: { signingKeys: () => [publicJwk] },
      cachedState: () => 'ACTIVE', assertFresh() {},
    });
    const producer = identity('producer.example', producerJwk), witness = identity('witness.example', key.publicJwk);
    const bytes = SelfCheck.jcs(bundle);
    const review = await SelfCheck.inspectReceipt(bytes, producer, witness);
    const signed = await SelfCheck.countersignReceipt(bytes, review, producer, witness, provider);
    const again = await SelfCheck.inspectReceipt(SelfCheck.jcs(signed.bundle), producer, witness);
    const twice = await SelfCheck.countersignReceipt(SelfCheck.jcs(signed.bundle), again, producer, witness, provider);
    const rejects = async action => { try { await action(); return false; } catch { return true; } };
    const changed = { ...bundle, changed: true };
    const wrongProducer = identity('producer.example', key.publicJwk);
    const wrongReview = await SelfCheck.inspectReceipt(bytes, wrongProducer, witness);
    const selfReview = await SelfCheck.inspectReceipt(bytes, producer, identity('producer.example', producerJwk));
    const tampered = JSON.parse(JSON.stringify(signed.bundle));
    tampered.countersignatures[0].statement.checks[0].result = 'failed';
    const tamperedReview = await SelfCheck.inspectReceipt(SelfCheck.jcs(tampered), producer, witness);
    const forgedRecord = JSON.parse(JSON.stringify(bundle));
    forgedRecord.records[0].operator = 'someone else';
    const forgedReview = await SelfCheck.inspectReceipt(SelfCheck.jcs(forgedRecord), producer, witness);
    const changedOwner = { ...witness, record: { gi: 'different-owner.example' } };
    const renamed = { ...signed.entry, signer: { ...signed.entry.signer, id: 'another-identity.example' } };
    renamed.signature = Array.from(await provider.sign(SelfCheck.countersignV1SigningInput(renamed)), byte => byte.toString(16).padStart(2, '0')).join('');
    const renamedReview = await SelfCheck.inspectReceipt(SelfCheck.jcs({ ...bundle, countersignatures: [renamed] }), producer, witness);
    return {
      valid: review.canCountersign, verdict: review.verdict, resolved: again.countersignatures[0].kind,
      preservedDigest: await SelfCheck.bundleDigest(signed.bundle) === await SelfCheck.bundleDigest(bundle),
      existingPreserved: twice.bundle.countersignatures.length === 2
        && new TextDecoder().decode(SelfCheck.jcs(twice.bundle.countersignatures[0]))
          === new TextDecoder().decode(SelfCheck.jcs(signed.bundle.countersignatures[0])),
      rawKeyId: signed.entry.signer.key_id.length === 64 && signed.entry.signer.key_id !== key.publicJwk.kid,
      differentDeclaredIdentity: renamedReview.countersignatures[0].kind === 'unresolved-signer',
      wrongProducer: !wrongReview.canCountersign, selfSigning: !selfReview.canCountersign,
      tampered: !tamperedReview.canCountersign, forgedRecord: !forgedReview.canCountersign,
      changedReceipt: await rejects(() => SelfCheck.countersignReceipt(SelfCheck.jcs(changed), review, producer, witness, provider)),
      changedIdentity: await rejects(() => SelfCheck.countersignReceipt(bytes, review, producer, changedOwner, provider)),
      wrongKey: await rejects(async () => SelfCheck.countersignReceipt(bytes, review, producer, witness,
        new SelfCheck.BrowserKeyProvider(await SelfCheck.generateBrowserKey()))),
      duplicateJson: await rejects(() => SelfCheck.inspectReceipt(new TextEncoder().encode('{"records":[],"records":[]}'), producer, witness)),
      fractionalJson: await rejects(() => SelfCheck.inspectReceipt(new TextEncoder().encode(JSON.stringify({ ...bundle, extra: 1.5 })), producer, witness)),
      unsignedChecksOnly: signed.entry.statement.checks.every(check => ['established', 'failed', 'not present', 'not checked', 'inconclusive'].includes(check.result)),
    };
  }, { bundle, producerJwk });
  assert.equal(receiptChecks.verdict, 'VALID');
  assert.equal(receiptChecks.resolved, 'resolved');
  for (const [name, passed] of Object.entries(receiptChecks)) {
    if (!['verdict', 'resolved'].includes(name)) assert.equal(passed, true, name);
  }
  console.log('PASS: receipt verification, DNSid key binding, countersigning, preservation, and rejection checks.');

  // Exercise the actual UI with only identity discovery replaced by explicit public-key fixtures.
  // The shipped page has no mock mode and continues to use full DNSid verification.
  const uiBundle = await build({
    entryPoints: [fileURLToPath(new URL('./src/main.ts', import.meta.url))], bundle: true, write: false,
    platform: 'browser', format: 'esm', target: 'es2022', tsconfig: fileURLToPath(new URL('../../tsconfig.json', import.meta.url)),
    plugins: [{ name: 'fixture-identities', setup(build) {
      build.onLoad({ filter: /browser-identity\.ts$/ }, () => ({ loader: 'js', contents: `
        const keys = ${JSON.stringify({ 'producer.example': producerJwk, 'witness.example': imported })};
        export async function verifyBrowserIdentity(domain) {
          if (!keys[domain]) throw new Error('Unknown fixture identity');
          return {domain, record: {gi: domain + '-owner.example'}, jwks: {signingKeys: () => [keys[domain]]},
            cachedState: () => 'ACTIVE', assertFresh() {}};
        }` }));
    } }],
  });
  const script = uiBundle.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
  const html = (await readFile(new URL('./index.template.html', import.meta.url), 'utf8'))
    .replace('<script type="module" src="./app.js"></script>', () => `<script type="module">${script}</script>`)
    .replace('__APP_HASH__', createHash('sha256').update(script).digest('base64'));
  await page.route(url, route => route.fulfill({ contentType: 'text/html', body: html }));
  await page.reload();
  await settled();
  await page.fill('#domain', 'witness.example');
  await page.fill('#producer-domain', 'producer.example');
  await page.setInputFiles('#receipt-file', { name: 'receipt.json', mimeType: 'application/json', buffer: Buffer.from(jcs(bundle)) });
  await page.getByRole('button', { name: 'Verify receipt', exact: true }).click();
  await settled();
  assert.equal(await page.locator('#result').getAttribute('data-state'), 'done', await page.locator('#result').textContent());
  assert.equal(await page.locator('#receipt-sign').isDisabled(), true, 'verification must not automatically authorize signing');
  await page.check('#receipt-approve');
  assert.equal(await page.locator('#receipt-sign').isEnabled(), true);
  await page.fill('#producer-domain', 'changed.example');
  assert.equal(await page.locator('#receipt-sign').isDisabled(), true, 'input changes must invalidate approval');
  await page.fill('#producer-domain', 'producer.example');
  await page.getByRole('button', { name: 'Verify receipt', exact: true }).click();
  await settled();
  await page.check('#receipt-approve');
  await page.click('#receipt-sign');
  await settled();
  assert.equal(await page.locator('#receipt-download').isVisible(), true, await page.locator('#result').textContent());
  const [download] = await Promise.all([page.waitForEvent('download'), page.click('#receipt-download')]);
  const exported = JSON.parse(await readFile(await download.path(), 'utf8'));
  assert.equal(await bundleDigest(exported), await bundleDigest(bundle));
  assert.equal(exported.countersignatures.length, 1);
  assert.equal(exported.countersignatures[0].type, 'countersign/v1');
  assert.equal(exported.countersignatures[0].signer.id, 'witness.example');
  assert.deepEqual(errors, []);
  console.log('PASS: explicit review approval, input invalidation, signing, and countersigned-bundle download in Chrome.');
} finally {
  await browser?.close();
  server.kill();
}
