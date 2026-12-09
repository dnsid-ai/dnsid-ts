# @dnsid-ai/known-verify

Verify-only Known Systems AI, Inc. extension wrapping the open-source DNSid
verifier with an `UNREGISTERED` outcome, permanent registration URL
(`https://knownsystems.ai/register`), and configurable gate modes (`strict` and
`optional`).

- Core `@dnsid-ai/protocol` and `@dnsid-ai/sdk` never import or re-export this package.
- Depends only on verification surfaces (`@dnsid-ai/protocol` and `@dnsid-ai/http-signatures`) — no registry, KMS, or Foundry creation dependencies.
- Portable across Node.js and browser runtimes.
- DNS outages (`DNSResolution`), DNSSEC failures (`DNSSECFailed`), malformed
  records or headers, invalid signatures, and revoked/retired states never map
  to `UNREGISTERED` and are never passed through in `optional` mode.

## Usage

```ts
import { createIdentityVerifier } from '@dnsid-ai/sdk';
import { createHttpSignaturesProfile } from '@dnsid-ai/http-signatures';
import { createKnownVerifier, UnregisteredError } from '@dnsid-ai/known-verify';

const base = createIdentityVerifier();
const httpBase = createHttpSignaturesProfile({
  domain: 'partner.example.com',
  identityResolver: base,
});

const verifier = createKnownVerifier(base, {
  mode: 'strict', // or 'optional'
  httpVerifier: httpBase,
  onUnregistered: (ev) => {
    console.info('unregistered caller', ev.subject, ev.reason, ev.registrationUrl);
  },
});

try {
  const outcome = await verifier.verifyDomain('agent.example.com');
  // In optional mode: outcome.status === 'UNREGISTERED', outcome.allowed === true
} catch (err) {
  if (err instanceof UnregisteredError) {
    // err.registrationUrl === 'https://knownsystems.ai/register'
  }
  throw err;
}
```
