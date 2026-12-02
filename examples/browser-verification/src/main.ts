import { createBrowserJsonFetcher, createDohResolver, createIdentityVerifier, VerificationError } from '@dnsid-ai/sdk';
import { createBrowserC2spResourceFetcher, createDnsidManagedVerificationRegistry, DNSID_MANAGED_LOG_ORIGINS } from '@dnsid-ai/log-c2sp-tlog';

const form = document.querySelector('form')!;
const domain = document.querySelector<HTMLInputElement>('#domain')!;
const doh = document.querySelector<HTMLInputElement>('#doh')!;
const output = document.querySelector<HTMLPreElement>('#result')!;
const button = document.querySelector('button')!;
document.querySelector('#log-origins')!.textContent = DNSID_MANAGED_LOG_ORIGINS.join(', ');

form.addEventListener('submit', async event => {
  event.preventDefault();
  button.disabled = true;
  output.dataset.state = 'running';
  output.textContent = 'Resolving TXT through DoH, then verifying signatures, log history, and status in this browser…';
  try {
    // Trust roots bundled with the SDK, selected only for exact managed log references.
    const logRegistry = await createDnsidManagedVerificationRegistry({
      resourceFetcher: createBrowserC2spResourceFetcher(DNSID_MANAGED_LOG_ORIGINS),
    });
    const verifier = createIdentityVerifier({}, {
      dnsResolver: createDohResolver(doh.value),
      fetchJson: createBrowserJsonFetcher(),
      logRegistry,
      browserManagedTls: true, // browsers validate HTTPS but cannot expose the certificate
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
