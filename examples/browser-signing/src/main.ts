import { httpSignatures, jwkThumbprint, normalizeFQDN } from '@dnsid-ai/sdk';
import { createWebBotAuthProfile } from '@dnsid-ai/web-bot-auth';
import { jcs } from '@action-state-group/agent-action-capsule';
import { BrowserKeyProvider, forgetBrowserKey, generateBrowserKey, importBrowserKey, loadBrowserKey, saveBrowserKey, type BrowserKey } from './browser-key-provider.ts';
import { verifyBrowserIdentity } from './browser-identity.ts';
import { countersignReceipt, ed25519KeyHex, inspectReceipt, MAX_RECEIPT_BYTES, type ReceiptReview } from './receipt.ts';

const keyControls = document.querySelector<HTMLFieldSetElement>('#key-controls')!;
const requestControls = document.querySelector<HTMLFieldSetElement>('#request-controls')!;
const identityControls = document.querySelector<HTMLFieldSetElement>('#identity-controls')!;
const receiptControls = document.querySelector<HTMLFieldSetElement>('#receipt-controls')!;
const receiptFile = document.querySelector<HTMLInputElement>('#receipt-file')!;
const receiptReview = document.querySelector<HTMLElement>('#receipt-review')!;
const receiptOriginal = document.querySelector<HTMLElement>('#receipt-original')!;
const receiptApprove = document.querySelector<HTMLInputElement>('#receipt-approve')!;
const receiptSign = document.querySelector<HTMLButtonElement>('#receipt-sign')!;
const receiptDownload = document.querySelector<HTMLAnchorElement>('#receipt-download')!;
const receiptSignature = document.querySelector<HTMLElement>('#receipt-signature')!;
const file = document.querySelector<HTMLInputElement>('#key-file')!;
const keyStatus = document.querySelector<HTMLElement>('#key-status')!;
const publicKey = document.querySelector<HTMLElement>('#public-key')!;
const result = document.querySelector<HTMLElement>('#result')!;
const requestOutput = document.querySelector<HTMLElement>('#signed-request')!;
const method = document.querySelector<HTMLSelectElement>('#method')!;
const body = document.querySelector<HTMLTextAreaElement>('#body')!;
const value = (id: string) => document.querySelector<HTMLInputElement>(`#${id}`)!.value.trim();
let key: BrowserKey | undefined;
let ready = false;
let reviewedReceipt: { bytes: Uint8Array; review: ReceiptReview; producer: string; witness: string; doh: string } | undefined;
let downloadUrl: string | undefined;

function invalidateReceipt(): void {
  reviewedReceipt = undefined;
  receiptApprove.checked = false;
  receiptSign.disabled = true;
  receiptDownload.hidden = true;
  receiptDownload.removeAttribute('href');
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = undefined;
  receiptReview.textContent = 'No receipt verified. Verify again after changing the file, identity, or key.';
  receiptOriginal.textContent = 'No receipt loaded.';
  receiptSignature.textContent = 'No countersignature created.';
}

function updateReceiptSigning(): void {
  receiptSign.disabled = !reviewedReceipt || !key || !receiptApprove.checked
    || ed25519KeyHex(key.publicJwk) !== reviewedReceipt.review.witness.key;
}

function showKey(): void {
  keyStatus.textContent = key ? 'Ed25519 key saved in this browser. Private key export is disabled.' : 'No key saved.';
  publicKey.textContent = key ? JSON.stringify(key.publicJwk, null, 2) : 'A public JWK will appear here.';
  document.querySelector<HTMLButtonElement>('#generate')!.disabled = !!key;
  document.querySelector<HTMLButtonElement>('#import')!.disabled = !!key;
  file.disabled = !!key;
  document.querySelector<HTMLButtonElement>('#forget')!.disabled = !key;
  requestControls.disabled = !key;
  receiptControls.disabled = !ready;
  identityControls.disabled = !ready;
  updateReceiptSigning();
}

async function run(action: () => Promise<void>): Promise<void> {
  keyControls.disabled = true;
  requestControls.disabled = true;
  receiptControls.disabled = true;
  identityControls.disabled = true;
  result.dataset.state = 'running';
  result.textContent = 'Working…';
  try {
    await action();
    result.dataset.state = 'done';
  } catch (error) {
    result.textContent = error instanceof Error ? error.message : String(error);
    result.dataset.state = 'rejected';
  } finally {
    keyControls.disabled = !ready;
    if (ready) showKey();
  }
}

async function save(created: BrowserKey): Promise<void> {
  await saveBrowserKey(created);
  key = created;
  invalidateReceipt();
  result.textContent = 'Key saved. Its published DNSid operational-key binding is checked before signing.';
}

// No replacement path: forgetting an existing key requires a separate confirmation.
document.querySelector('#generate')!.addEventListener('click', () => void run(async () => {
  await save(await generateBrowserKey());
}));
document.querySelector('#import')!.addEventListener('click', () => void run(async () => {
  const selected = file.files?.[0];
  if (!selected || selected.size > 16_384) throw new Error('Select a private JWK file no larger than 16 KiB.');
  try {
    let jwk: unknown;
    try { jwk = JSON.parse(await selected.text()); }
    catch { throw new Error('The selected file is not valid JSON.'); }
    await save(await importBrowserKey(jwk));
  } finally {
    file.value = '';
  }
}));
document.querySelector('#forget')!.addEventListener('click', () => {
  if (!confirm('Delete this browser’s saved key? Generated keys have no export or backup. This does not revoke the DNSid identity. Close other tabs using this key.')) return;
  void run(async () => {
    await forgetBrowserKey();
    key = undefined;
    invalidateReceipt();
    requestOutput.textContent = 'No signed request.';
    result.textContent = 'Local key deleted. Its published DNSid identity has not been revoked.';
  });
});
method.addEventListener('change', () => { body.disabled = method.value === 'GET'; });

function httpsUrl(raw: string): URL {
  const url = new URL(raw);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new Error('Use an HTTPS URL without credentials or a fragment.');
  }
  return url;
}

document.querySelector('#request-form')!.addEventListener('submit', event => {
  event.preventDefault();
  void run(async () => {
    requestOutput.textContent = 'No signed request.';
    if (!key) throw new Error('Import or generate a key first.');
    // Reopen storage so a key deleted or replaced in another tab is not used here.
    const saved = await loadBrowserKey();
    if (!saved || saved.publicJwk.kid !== key.publicJwk.kid) {
      throw new Error('Saved key changed in another tab. Reload this page.');
    }
    const domain = normalizeFQDN(value('domain'), true);
    const target = httpsUrl(value('target'));
    // shortcut: directory publication is external; add coordinated publishing for browser-generated-key deployments.
    const directory = httpsUrl(value('directory') || `https://${domain}/.well-known/http-message-signatures-directory`);
    const requestMethod = method.value;
    const content = requestMethod === 'POST' ? body.value : undefined;
    if (content !== undefined) {
      if (new TextEncoder().encode(content).length > 65_536) throw new Error('Request body exceeds 64 KiB.');
      try { JSON.parse(content); } catch { throw new Error('POST body must be valid JSON.'); }
    }
    result.textContent = 'Verifying DNSid, lifecycle history, non-revocation, and the current operational key…';
    const verified = await verifyBrowserIdentity(domain, value('doh'));
    const thumbprints = await Promise.all(verified.jwks.signingKeys().map(jwkThumbprint));
    if (!thumbprints.includes(saved.publicJwk.kid)) {
      throw new Error('Saved key does not match the agent’s published operational key. Register or authorize rotation before signing.');
    }
    const ku = new URL(verified.record.ku);
    if (directory.origin === ku.origin && directory.pathname === ku.pathname) {
      throw new Error('The Web Bot Auth directory must be separate from the operational JWKS endpoint.');
    }
    const profile = createWebBotAuthProfile({
      domain, keyProvider: new BrowserKeyProvider(saved), webBotAuth: { signatureAgent: { uri: directory.href } },
    });
    verified.assertFresh();
    const signed = await profile.createWebBotAuthSignedRequest(new Request(target, {
      method: requestMethod, body: content,
      headers: content === undefined ? undefined : { 'Content-Type': 'application/json' },
      credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
    }), { additionalComponents: ['@method', '@target-uri', ...(content === undefined ? [] : ['content-type'])] });
    requestOutput.textContent = JSON.stringify({
      method: signed.method, url: signed.url, headers: Object.fromEntries(signed.headers), body: content,
    }, null, 2);
    result.textContent = 'Sending signed request…';
    try {
      const signal = AbortSignal.timeout(30_000);
      const response = await fetch(signed, { signal });
      const bytes = response.body ? await httpSignatures.readBoundedBody(response, signal, 65_536) : new ArrayBuffer(0);
      result.textContent = JSON.stringify({
        status: response.status, ok: response.ok, body: new TextDecoder().decode(bytes),
        note: 'HTTP status alone does not prove the receiver enforced DNSid or Web Bot Auth verification.',
      }, null, 2);
    } catch (error) {
      throw new Error(`Request or response failed: ${error instanceof Error ? error.message : String(error)}. Check CORS and network errors in Developer Tools. The server may have executed the request; do not blindly retry an action.`);
    }
  });
});

for (const input of [receiptFile, document.querySelector('#producer-domain')!, ...identityControls.querySelectorAll('input')]) {
  input.addEventListener('input', invalidateReceipt);
  input.addEventListener('change', invalidateReceipt);
}
receiptApprove.addEventListener('change', updateReceiptSigning);

document.querySelector('#receipt-form')!.addEventListener('submit', event => {
  event.preventDefault();
  invalidateReceipt();
  void run(async () => {
    const selected = receiptFile.files?.[0];
    if (!selected || selected.size > MAX_RECEIPT_BYTES) throw new Error('Select an Evidence Bundle JSON file no larger than 1 MiB.');
    const bytes = new Uint8Array(await selected.arrayBuffer());
    const producer = normalizeFQDN(value('producer-domain'), true);
    const witness = normalizeFQDN(value('domain'), true);
    const doh = value('doh');
    result.textContent = 'Verifying producer and witness DNSid identities, lifecycle history, and non-revocation…';
    const [producerIdentity, witnessIdentity] = await Promise.all([
      verifyBrowserIdentity(producer, doh), verifyBrowserIdentity(witness, doh),
    ]);
    const review = await inspectReceipt(bytes, producerIdentity, witnessIdentity);
    receiptReview.textContent = JSON.stringify(review, null, 2);
    receiptOriginal.textContent = new TextDecoder().decode(bytes);
    if (!review.canCountersign) throw new Error('Receipt is not eligible for countersigning. Review the evidence claims, producer key binding, and witness key.');
    reviewedReceipt = { bytes, review, producer, witness, doh };
    result.textContent = key && ed25519KeyHex(key.publicJwk) === review.witness.key
      ? 'Review the verification results and disclosures. Signing requires your separate approval below them.'
      : 'Receipt verified. Import the current operational key for the selected witness to countersign it, then verify again.';
  });
});

receiptSign.addEventListener('click', () => {
  const reviewed = reviewedReceipt;
  if (!reviewed || !receiptApprove.checked) return;
  receiptApprove.checked = false;
  void run(async () => {
    const saved = await loadBrowserKey();
    if (!key || !saved || saved.publicJwk.kid !== key.publicJwk.kid) {
      throw new Error('Saved key changed. Reload and review the receipt again.');
    }
    result.textContent = 'Refreshing both DNSid identities and recomputing the reviewed checks before signing…';
    const [producer, witness] = await Promise.all([
      verifyBrowserIdentity(reviewed.producer, reviewed.doh), verifyBrowserIdentity(reviewed.witness, reviewed.doh),
    ]);
    const signed = await countersignReceipt(reviewed.bytes, reviewed.review, producer, witness, new BrowserKeyProvider(saved));
    receiptReview.textContent = JSON.stringify(signed.review, null, 2);
    receiptSignature.textContent = JSON.stringify(signed.entry, null, 2);
    downloadUrl = URL.createObjectURL(new Blob([new Uint8Array(jcs(signed.bundle))], { type: 'application/json' }));
    receiptDownload.href = downloadUrl;
    receiptDownload.hidden = false;
    reviewedReceipt = undefined;
    result.textContent = 'Countersignature verified. Download the bundle to keep it; this page does not save receipts or publish them.';
  });
});

void run(async () => {
  if (!isSecureContext || !crypto.subtle) throw new Error('Open this page through its loopback server or HTTPS.');
  key = await loadBrowserKey();
  ready = true;
  result.textContent = 'Ready. Use a dedicated test identity and synthetic request data.';
});
