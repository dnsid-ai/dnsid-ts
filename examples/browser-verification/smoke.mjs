// Opens dist/index.html in a clean headless Chrome (ordinary DNS, normal certificate checks) and
// verifies a live identity, then checks that a tampered DNS record signature is rejected.
// DOMAIN=<fqdn> overrides the page's default agent; HEADED=1 shows Chrome; --open leaves it open.
import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';

const open = process.argv.includes('--open');
const browser = await chromium.launch({ channel: 'chrome', headless: !open && process.env.HEADED !== '1' });
try {
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto(new URL('./dist/index.html', import.meta.url).href);
  if (process.env.DOMAIN) await page.fill('#domain', process.env.DOMAIN);
  if (open) {
    console.log('Click Verify in browser; close the window to exit.');
    await page.waitForEvent('close', { timeout: 0 });
  } else {
    const verify = async expected => {
      await page.getByRole('button', { name: 'Verify in browser' }).click();
      await page.waitForFunction(() => ['verified', 'rejected'].includes(document.querySelector('#result')?.dataset.state), undefined, { timeout: 60_000 });
      const body = await page.locator('#result').textContent();
      assert.equal(await page.locator('#result').getAttribute('data-state'), expected, body);
      return JSON.parse(body);
    };
    const result = await verify('verified');
    assert.equal(result.status, 'ACTIVE');
    console.log(JSON.stringify(result, null, 2));
    console.log('PASS: verified in Chrome.');

    // Change one character of the record signature in the real DoH answer.
    await page.route('**/dns-query?*', async route => {
      const response = await route.fetch();
      const body = Buffer.from(await response.body());
      const at = body.indexOf('sg=') + 3;
      assert(at > 2, 'expected a signed TXT record in the DoH answer');
      body[at] = body[at] === 65 ? 66 : 65;
      await route.fulfill({ response, body });
    });
    assert.equal((await verify('rejected')).code, 'SignatureInvalid');
    console.log('PASS: tampered DNS record signature rejected.');
    assert.deepEqual(errors, []);
  }
} finally {
  await browser.close();
}
