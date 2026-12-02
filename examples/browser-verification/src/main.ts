import { createBrowserJsonFetcher, createDohResolver, createIdentityVerifier, VerificationError } from '@dnsid-ai/sdk';
import { createBrowserC2spResourceFetcher, createC2spTlogVerificationRegistry } from '@dnsid-ai/log-c2sp-tlog';

interface Config { domain: string; dohUrl: string; logOrigin: string; policy: string }
const config: Config = JSON.parse(document.querySelector('#config')!.textContent!);
const form = document.querySelector<HTMLFormElement>('form')!;
const domain = document.querySelector<HTMLInputElement>('#domain')!;
const doh = document.querySelector<HTMLInputElement>('#doh')!;
const output = document.querySelector<HTMLPreElement>('#result')!;
const button = document.querySelector<HTMLButtonElement>('button')!;
domain.value = config.domain;
doh.value = config.dohUrl;
document.querySelector('#log-origin')!.textContent = config.logOrigin;
if (!config.policy) {
  button.disabled = true;
  output.textContent = 'Run npm run setup to embed the trusted local log policy, then open dist/index.html.';
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  button.disabled = true;
  output.dataset.state = 'running';
  output.textContent = 'Resolving TXT through DoH, then verifying signatures, log history, and status in this browser…';
  try {
    const logRegistry = await createC2spTlogVerificationRegistry({
      // Setup pins these trust bytes before the browser sees any identity record.
      policyDocument: new TextEncoder().encode(config.policy),
      resourceFetcher: createBrowserC2spResourceFetcher([config.logOrigin]),
      checkpointMaxAge: 10 * 60 * 1000,
      scanLimits: { maxTreeSize: 10_000, maxTotalEntryBytes: 16 * 1024 * 1024 },
    });
    const verifier = createIdentityVerifier({}, {
      dnsResolver: createDohResolver(doh.value), fetchJson: createBrowserJsonFetcher(), logRegistry, browserManagedTls: true,
    });
    const verified = await verifier.verifyDomain(domain.value);
    const evidence = await verified.verifyNonRevocation();
    output.textContent = JSON.stringify({
      domain: verified.domain,
      governanceId: verified.record.gi,
      status: verified.cachedState(),
      dnssec: verified.dnssecState,
      entityKeyThumbprint: verified.signingKeyThumbprint,
      logReference: evidence.logReference,
      freshnessTime: evidence.freshnessTime,
      tls: 'Browser-validated HTTPS; certificate metadata unavailable; identity caching disabled',
      verificationRuntime: 'browser',
    }, null, 2);
    output.dataset.state = 'verified';
  } catch (error) {
    output.textContent = JSON.stringify({
      error: error instanceof Error ? error.message : String(error),
      code: error instanceof VerificationError ? error.code : undefined,
    }, null, 2);
    output.dataset.state = 'rejected';
  } finally {
    button.disabled = false;
  }
});
