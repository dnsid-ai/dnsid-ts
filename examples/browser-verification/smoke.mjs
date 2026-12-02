import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium } from 'playwright-core';

const root = fileURLToPath(new URL('./', import.meta.url));
const interactive = process.argv.includes('--open');
// Live mode: real DNSid services, ordinary DNS, and normal certificate checks.
const live = process.argv.includes('--live');
const htmlFile = live ? 'live.html' : 'index.html';
const args = ['--no-proxy-server'];
let config;
if (live) {
  const html = await readFile(`${root}dist/live.html`, 'utf8');
  config = JSON.parse(html.match(/<script id="config" type="application\/json">([\s\S]*?)<\/script>/)[1]);
} else {
  config = JSON.parse(await readFile(`${root}.local/browser-config.json`, 'utf8'));
  const certDir = `${root}.local/certs`;
  const pins = [];
  for (const name of await readdir(certDir)) {
    if (!/^[a-f0-9]{64}\.pem$/.test(name)) continue;
    const cert = new X509Certificate(await readFile(`${certDir}/${name}`));
    pins.push(createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64'));
  }
  assert(pins.length > 0, 'Run npm run setup first');
  args.push('--host-resolver-rules=MAP *.browser.test 127.0.0.1, EXCLUDE localhost', `--ignore-certificate-errors-spki-list=${pins.join(',')}`);
}
const browser = await chromium.launch({
  channel: 'chrome',
  headless: !interactive && process.env.HEADED !== '1',
  args,
});
try {
  const page = await browser.newPage();
  if (interactive) {
    await page.goto(pathToFileURL(`${root}dist/${htmlFile}`).href);
    console.log('Opened local HTML in isolated Chrome. Click Verify in browser; close the window to exit.');
    await page.waitForEvent('close', { timeout: 0 });
  } else {
    const requests = [];
    const errors = [];
    const evidence = new Map();
    const reads = [];
    page.on('response', response => {
      const path = new URL(response.url()).pathname;
      if (response.status() === 200 && (path === '/dns-query' || path.startsWith('/tile/entries/'))) {
        reads.push(response.body().then(body => evidence.set(path, body)));
      }
    });
    page.on('request', request => requests.push(request.url()));
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') console.error('browser:', message.text()); });
    await page.goto(pathToFileURL(`${root}dist/${htmlFile}`).href);
    await page.waitForFunction(() => document.querySelector('#log-origin')?.textContent);
    assert(page.url().startsWith('file:'));
    assert.equal(await page.locator('#domain').inputValue(), config.domain);
    assert.equal(await page.locator('#doh').inputValue(), config.dohUrl);
    assert(!requests.some(url => /\/(app\.js|config\.json)(\?|$)/.test(url)), 'Page must be self-contained');
    assert.deepEqual(await page.evaluate(() => ({
      buffer: typeof globalThis.Buffer,
      process: typeof globalThis.process,
    })), { buffer: 'undefined', process: 'undefined' });

    async function verify(expected) {
      await page.getByRole('button', { name: 'Verify in browser' }).click();
      await page.waitForFunction(() => ['verified', 'rejected'].includes(document.querySelector('#result')?.dataset.state), undefined, { timeout: 45_000 });
      const result = page.locator('#result');
      const body = await result.textContent();
      assert.equal(await result.getAttribute('data-state'), expected, body);
      return JSON.parse(body);
    }
    const positive = await verify('verified');
    assert.equal(positive.domain, config.domain);
    assert.equal(positive.status, 'ACTIVE');
    assert.equal(positive.verificationRuntime, 'browser');
    if (!live) assert.equal(positive.dnssec, 'UNKNOWN');
    assert(requests.some(url => new URL(url).pathname === '/dns-query'));
    assert(requests.some(url => new URL(url).pathname === '/.well-known/dnsid-ek.json'));
    assert(requests.some(url => new URL(url).pathname === '/.well-known/jwks.json'));
    // Live managed logs prefer signed stream bundles; the local log is scanned from tiles.
    assert(requests.some(url => live ? new URL(url).origin === new URL(positive.logReference.split(':').slice(2).join(':')).origin : new URL(url).pathname === '/checkpoint'));
    if (!live) assert(requests.some(url => new URL(url).pathname.startsWith('/tile/entries/')));
    assert(requests.some(url => new URL(url).pathname.startsWith('/v1/status/')));
    assert(!requests.some(url => new URL(url).pathname.startsWith('/api/')));
    console.log('PASS: DoH, record signature, issuance binding, continuity, status, and non-revocation verified in Chrome.');

    await Promise.all(reads);
    const dohPattern = '**/dns-query?*';
    await page.route(dohPattern, async route => {
      const body = Buffer.from(evidence.get('/dns-query'));
      const query = Buffer.from(new URL(route.request().url()).searchParams.get('dns'), 'base64url');
      query.copy(body, 0, 0, 2);
      const marker = body.indexOf(Buffer.from('sg='));
      assert(marker !== -1, 'Expected signed TXT record in DoH reply');
      body[marker + 3] = body[marker + 3] === 65 ? 66 : 65;
      await route.fulfill({ status: 200, contentType: 'application/dns-message', body,
        headers: { 'Access-Control-Allow-Origin': 'null' } });
    });
    const badRecord = await verify('rejected');
    assert.equal(badRecord.code, 'SignatureInvalid');
    await page.unroute(dohPattern);
    console.log('PASS: tampered DNS identity signature rejected in browser.');
    // The live managed path reads signed stream bundles, not the tiles this check alters.
    if (!live) {
      await page.route('**/tile/entries/**', async route => {
        const body = Buffer.from(evidence.get(new URL(route.request().url()).pathname));
        body[body.length - 1] ^= 1;
        await route.fulfill({ status: 200, contentType: 'application/octet-stream', body,
          headers: { 'Access-Control-Allow-Origin': 'null' } });
      });
      const badLog = await verify('rejected');
      assert.equal(badLog.code, 'LogError');
      console.log('PASS: tampered log entry rejected in browser.');
    }
    assert.deepEqual(errors, []);
    console.log(JSON.stringify(positive, null, 2));
  }
} finally {
  await browser.close();
}
