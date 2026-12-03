import { createBrowserJsonFetcher, createDohResolver, createIdentityVerifier, normalizeFQDN, type VerifiedDomain } from '@dnsid-ai/sdk';
import { createBrowserC2spResourceFetcher, createDnsidManagedVerificationRegistry, DNSID_MANAGED_LOG_ORIGINS } from '@dnsid-ai/log-c2sp-tlog';

/** Fresh discovery and non-revocation, using only the SDK's managed log trust. */
export async function verifyBrowserIdentity(domain: string, doh: string): Promise<VerifiedDomain> {
  const endpoint = new URL(doh);
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.hash) {
    throw new Error('Use an HTTPS DoH URL without credentials or a fragment.');
  }
  const logRegistry = await createDnsidManagedVerificationRegistry({
    resourceFetcher: createBrowserC2spResourceFetcher(DNSID_MANAGED_LOG_ORIGINS),
  });
  const verifier = createIdentityVerifier({}, {
    dnsResolver: createDohResolver(endpoint.href),
    fetchJson: createBrowserJsonFetcher(), logRegistry, browserManagedTls: true,
  });
  const identity = await verifier.verifyDomain(normalizeFQDN(domain, true));
  await identity.verifyNonRevocation();
  identity.assertFresh();
  return identity;
}
