// Native browser/Web Crypto checks with a virtual CTAP2.0 key; no physical credentials are created.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { once } from 'node:events';
import { createHash, createPublicKey, createPrivateKey, sign, verify } from 'node:crypto';
import { chromium } from 'playwright-core';

const html = await readFile(new URL('./index.html', import.meta.url), 'utf8');
const script = html.match(/<script type="module">([\s\S]*?)<\/script>/)[1];
assert(html.includes(`script-src 'sha256-${createHash('sha256').update(script).digest('base64')}'`), 'CSP hash must match the script');
// Exercise the same pure DER parser embedded in the page, including rare short integers.
const parserSource = script.slice(script.indexOf('function derToRaw('), script.indexOf('function checkClientData('));
const derToRaw = new Function(`${parserSource}\nreturn derToRaw;`)();
const short = derToRaw(Buffer.from('3006020101020101', 'hex'));
assert.equal(short.length, 64);
assert.equal(short[31], 1);
assert.equal(short[63], 1);
const padded = derToRaw(Buffer.from('300802020080020200ff', 'hex'));
assert.equal(padded[31], 128);
assert.equal(padded[63], 255);
for (const malformed of [
  '30060201ff020101', '300702020001020101', '300602010102010100',
  '308106020101020101', '30060201010201', '3006020001020101',
  `3026022101${'00'.repeat(32)}020101`,
]) assert.throws(() => derToRaw(Buffer.from(malformed, 'hex')), undefined, malformed);

const server = createServer((_request, response) => {
  response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  response.end(html);
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');
let browser;
try {
  browser = await chromium.launch({ channel: 'chrome', headless: process.env.HEADED !== '1' });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('https://**', route => route.abort());
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', ctap2Version: 'ctap2_0', transport: 'usb', hasResidentKey: false,
    hasUserVerification: false, isUserVerified: false, hasPrf: false, automaticPresenceSimulation: true,
  } });
  await page.addInitScript(() => {
    globalThis.observations = { creates: 0, gets: 0, softwareSigns: 0, privateImports: 0 };
    const create = navigator.credentials.create.bind(navigator.credentials);
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.create = async options => {
      observations.creates++;
      if (options.publicKey.pubKeyCredParams[0].alg !== -7 || options.publicKey.extensions) throw new Error('Expected ES256 without extensions');
      return create(options);
    };
    navigator.credentials.get = async options => {
      observations.gets++;
      if (options.publicKey.userVerification !== 'discouraged' || options.publicKey.extensions) throw new Error('Expected no PIN/PRF requirement');
      return get(options);
    };
    const sign = crypto.subtle.sign.bind(crypto.subtle);
    crypto.subtle.sign = async (...args) => { observations.softwareSigns++; return sign(...args); };
    const importKey = crypto.subtle.importKey.bind(crypto.subtle);
    crypto.subtle.importKey = async (...args) => {
      if (args[4].includes('sign')) observations.privateImports++;
      return importKey(...args);
    };
  });
  const storageKey = 'dnsid-yubikey-webauthn-p256-v1';
  const message = 'Approve deployment #42: café 🔑';
  const url = `http://localhost:${server.address().port}/`;
  const settled = () => page.waitForFunction(() => ['done', 'rejected'].includes(document.querySelector('#status').dataset.state));
  const done = async () => {
    await settled();
    assert.equal(await page.locator('#status').getAttribute('data-state'), 'done', await page.locator('#status').textContent());
  };
  await page.goto(url);
  await done();
  await page.evaluate(() => {
    localStorage.setItem('unrelated', 'keep');
    localStorage.setItem('dnsid-yubikey-prf-v1', 'untouched PRF metadata');
  });
  await page.click('#register');
  await done();
  const metadata = await page.evaluate(key => JSON.parse(localStorage.getItem(key)), storageKey);
  assert.deepEqual(Object.keys(metadata).sort(), ['credentialId', 'publicKeySpki']);
  assert.equal(await page.locator('#register').isDisabled(), true);
  const publicKey = createPublicKey({ key: Buffer.from(metadata.publicKeySpki, 'base64url'), format: 'der', type: 'spki' });
  assert.equal(publicKey.asymmetricKeyDetails.namedCurve, 'prime256v1');
  await page.fill('#message', message);
  await page.click('#sign');
  await done();
  const original = JSON.parse(await page.locator('#assertion').inputValue());
  const signedBytes = assertion => Buffer.concat([
    Buffer.from(assertion.authenticatorData, 'base64url'),
    createHash('sha256').update(Buffer.from(assertion.clientDataJSON, 'base64url')).digest(),
  ]);
  assert(verify('sha256', signedBytes(original), publicKey, Buffer.from(original.signature, 'base64url')));
  assert(verify('sha256', signedBytes(original), { key: publicKey, dsaEncoding: 'ieee-p1363' }, derToRaw(Buffer.from(original.signature, 'base64url'))));
  assert.equal(JSON.parse(Buffer.from(original.clientDataJSON, 'base64url')).challenge,
    createHash('sha256').update(message).digest('base64url'));
  const result = JSON.parse(await page.locator('#verification').textContent());
  assert.equal(result.userPresent, true);
  assert.equal(result.userVerified, false, 'presence must not be reported as PIN/user verification');
  await page.click('#verify');
  await done();
  assert.deepEqual(await page.evaluate(() => observations), { creates: 1, gets: 1, softwareSigns: 0, privateImports: 0 });

  // Re-sign deliberately bad claims with this disposable virtual key to test semantic checks, not just crypto failure.
  const credentials = (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials;
  const testPrivateKey = createPrivateKey({ key: Buffer.from(credentials[0].privateKey, 'base64'), format: 'der', type: 'pkcs8' });
  const fixture = (clientChanges = {}, changeAuth = () => {}) => {
    const auth = Buffer.from(original.authenticatorData, 'base64url');
    changeAuth(auth);
    const client = { ...JSON.parse(Buffer.from(original.clientDataJSON, 'base64url')), ...clientChanges };
    const data = { ...original, authenticatorData: auth.toString('base64url'), clientDataJSON: Buffer.from(JSON.stringify(client)).toString('base64url') };
    data.signature = sign('sha256', signedBytes(data), testPrivateKey).toString('base64url');
    assert(verify('sha256', signedBytes(data), publicKey, Buffer.from(data.signature, 'base64url')));
    return data;
  };
  const rejected = async (assertion, expected) => {
    await page.fill('#assertion', JSON.stringify(assertion));
    await page.click('#verify');
    await settled();
    assert.equal(await page.locator('#status').getAttribute('data-state'), 'rejected');
    assert.match(await page.locator('#status').textContent(), expected);
  };
  await rejected(fixture({ challenge: 'wrong-message-hash' }), /challenge|origin/);
  await rejected(fixture({ origin: 'https://other.example' }), /origin/);
  await rejected(fixture({ type: 'webauthn.create' }), /type/);
  await rejected(fixture({ crossOrigin: true }), /origin/);
  await rejected(fixture({ topOrigin: 'https://other.example' }), /origin/);
  await rejected(fixture({}, auth => { auth[0] ^= 1; }), /RP ID hash/);
  await rejected(fixture({}, auth => { auth[32] &= ~1; }), /user presence/);
  for (const flag of [0x02, 0x20, 0x40, 0x80]) await rejected(fixture({}, auth => { auth[32] |= flag; }), /flags/);
  await rejected(fixture({}, auth => { auth[32] = (auth[32] | 0x10) & ~8; }), /flags/);
  await rejected({ ...original, credentialId: 'different' }, /credential ID/);
  await rejected({ ...original, signature: Buffer.from('300702020001020101', 'hex').toString('base64url') }, /DER/);
  const changedSignature = Buffer.from(original.signature, 'base64url');
  changedSignature[changedSignature.length - 1] ^= 1;
  await rejected({ ...original, signature: changedSignature.toString('base64url') }, /INVALID/);
  await page.fill('#message', 'different message');
  await rejected(original, /challenge/);
  await page.fill('#message', message);
  await page.click('#sign');
  await done();
  await page.fill('#assertion', JSON.stringify(original));
  await page.click('#verify');
  await done(); // Historical assertions remain valid: this demo does not claim replay prevention.
  assert.equal(await page.evaluate(() => observations.gets), 2, 'verification and rejection must never prompt the authenticator');
  await page.reload();
  await done();
  assert.deepEqual(await page.evaluate(key => JSON.parse(localStorage.getItem(key)), storageKey), metadata);
  await page.fill('#message', message);
  await page.fill('#assertion', JSON.stringify(original));
  await page.click('#verify');
  await done();
  assert.equal(await page.evaluate(() => observations.gets), 0);
  page.once('dialog', dialog => dialog.accept());
  await page.click('#reset');
  await done();
  assert.equal(await page.evaluate(key => localStorage.getItem(key), storageKey), null);
  assert.equal(await page.evaluate(() => localStorage.getItem('unrelated')), 'keep');
  assert.equal(await page.evaluate(() => localStorage.getItem('dnsid-yubikey-prf-v1')), 'untouched PRF metadata');
  assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 1);
  await page.evaluate(key => localStorage.setItem(key, '{bad registration'), storageKey);
  await page.reload();
  await settled();
  assert.equal(await page.locator('#register').isDisabled(), true);
  assert.equal(await page.locator('#reset').isEnabled(), true);
  assert.deepEqual(errors, []);
  console.log('PASS: native virtual CTAP2.0 ES256 signing without PRF/PIN, strict DER conversion, WebAuthn binding/flag checks, metadata-only storage, persistence and reset.');
  console.log('Not checked: physical YubiKey or cross-browser interoperability. No physical credential was created.');
} finally {
  await browser?.close();
  await new Promise(resolve => server.close(resolve));
}
