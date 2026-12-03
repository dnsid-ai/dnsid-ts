// Uses Chrome's virtual CTAP2.0 authenticator only; never enrolls or signs with a physical YubiKey.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { once } from 'node:events';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { chromium } from 'playwright-core';

const html = await readFile(new URL('./index.html', import.meta.url), 'utf8');
const script = html.match(/<script type="module">([\s\S]*?)<\/script>/)[1];
assert(html.includes(`script-src 'sha256-${createHash('sha256').update(script).digest('base64')}'`), 'CSP hash must match the inline script');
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
  const options = {
    protocol: 'ctap2', ctap2Version: 'ctap2_0', transport: 'usb', hasResidentKey: false,
    hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
  };
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options });
  await page.addInitScript(() => {
    // Test-only observations and cancellation. Native registration, PRF, HKDF and signing still run.
    globalThis.observations = { creates: 0, gets: 0, cancelNext: false, prfBuffers: [], edImports: [] };
    const create = navigator.credentials.create.bind(navigator.credentials);
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.create = async options => { observations.creates++; return create(options); };
    navigator.credentials.get = async options => {
      observations.gets++;
      if (observations.cancelNext) {
        observations.cancelNext = false;
        throw new DOMException('Self-check cancellation', 'NotAllowedError');
      }
      const assertion = await get(options);
      const secret = assertion?.getClientExtensionResults()?.prf?.results?.first;
      if (secret) observations.prfBuffers.push(secret);
      return assertion;
    };
    const importKey = crypto.subtle.importKey.bind(crypto.subtle);
    crypto.subtle.importKey = async (...args) => {
      if (args[0] === 'pkcs8' && args[2] === 'Ed25519') observations.edImports.push(args[3]);
      return importKey(...args);
    };
  });
  const url = `http://localhost:${server.address().port}/`;
  const settled = () => page.waitForFunction(() => ['done', 'rejected'].includes(document.querySelector('#status').dataset.state));
  const done = async () => {
    await settled();
    assert.equal(await page.locator('#status').getAttribute('data-state'), 'done', await page.locator('#status').textContent());
  };
  await page.goto(url);
  await done();
  await page.evaluate(() => { localStorage.setItem('unrelated', 'keep'); observations.cancelNext = true; });
  await page.click('#register');
  await settled();
  assert.equal(await page.locator('#status').getAttribute('data-state'), 'rejected');
  assert.equal(await page.locator('#register').textContent(), 'Complete YubiKey setup');
  await page.click('#register');
  await done();
  const metadata = await page.evaluate(() => JSON.parse(localStorage.getItem('dnsid-yubikey-prf-v1')));
  assert.deepEqual(Object.keys(metadata).sort(), ['credentialId', 'publicKeyX', 'salt']);
  assert.equal(Buffer.from(metadata.salt, 'base64url').length, 32);
  assert.equal(Buffer.from(metadata.publicKeyX, 'base64url').length, 32);
  assert.equal(await page.evaluate(() => observations.creates), 1, 'cancelled first get must not require another credential');
  assert.equal(await page.locator('#register').isDisabled(), true, 'must not silently overwrite a saved identity');

  const message = 'Raw Ed25519 self-check: café 🔑';
  await page.fill('#message', message);
  await page.click('#sign');
  await done();
  const first = await page.locator('#signature').inputValue();
  assert.equal(Buffer.from(first, 'hex').length, 64);
  const publicKey = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: metadata.publicKeyX }, format: 'jwk' });
  assert(verify(null, Buffer.from(message), publicKey, Buffer.from(first, 'hex')), 'must be a raw interoperable Ed25519 signature');
  await page.click('#sign');
  await done();
  assert.equal(await page.locator('#signature').inputValue(), first, 'same credential, salt and message must derive the same key/signature');
  const beforeVerify = await page.evaluate(() => observations.gets);
  await page.click('#verify');
  await done();
  assert.equal(await page.evaluate(() => observations.gets), beforeVerify, 'verification must not prompt the authenticator');
  await page.fill('#message', 'tampered');
  await page.click('#verify');
  await settled();
  assert.equal(await page.locator('#status').getAttribute('data-state'), 'rejected');
  await page.fill('#message', message);
  await page.fill('#signature', '00'.repeat(64));
  await page.click('#verify');
  await settled();
  assert.equal(await page.locator('#status').getAttribute('data-state'), 'rejected');
  assert(await page.evaluate(() => observations.prfBuffers.every(buffer => new Uint8Array(buffer).every(byte => byte === 0))), 'accessible PRF output buffers should be wiped');
  assert.deepEqual(await page.evaluate(() => observations.edImports), [false, true, false, false], 'only setup may import an extractable private key');
  assert.equal(await page.evaluate(() => observations.gets), 4, 'one cancelled setup prompt, one completed setup, and one prompt per signature');

  await page.reload();
  await done();
  assert.deepEqual(await page.evaluate(() => JSON.parse(localStorage.getItem('dnsid-yubikey-prf-v1'))), metadata);
  await page.fill('#message', message);
  await page.click('#sign');
  await done();
  assert.equal(await page.locator('#signature').inputValue(), first, 'key identity must survive reload without storing a private key');
  page.once('dialog', dialog => dialog.accept());
  await page.click('#reset');
  await done();
  assert.equal(await page.evaluate(() => localStorage.getItem('dnsid-yubikey-prf-v1')), null);
  assert.equal(await page.evaluate(() => localStorage.getItem('unrelated')), 'keep');
  assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 1, 'reset must not delete an authenticator credential');

  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { ...options, hasPrf: false } });
  await page.click('#register');
  await settled();
  assert.equal(await page.locator('#status').getAttribute('data-state'), 'rejected');
  assert.equal(await page.evaluate(() => localStorage.getItem('dnsid-yubikey-prf-v1')), null, 'PRF failure must not create a software fallback');
  await page.evaluate(() => localStorage.setItem('dnsid-yubikey-prf-v1', '{broken metadata'));
  await page.reload();
  await settled();
  assert.equal(await page.locator('#register').isDisabled(), true, 'corrupt metadata must not be silently overwritten');
  assert.equal(await page.locator('#reset').isEnabled(), true, 'explicit recovery must remain available');
  assert.deepEqual(errors, []);
  console.log('PASS: native virtual CTAP2.0 PRF, retryable setup, deterministic raw Ed25519 signing, verification, metadata persistence, reset, and fail-closed checks.');
  console.log('Not checked: physical YubiKey/browser interoperability. No physical credential was created.');
} finally {
  await browser?.close();
  await new Promise(resolve => server.close(resolve));
}
