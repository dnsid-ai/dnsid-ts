# `@dnsid-ai/known-verify`

Verify-only Known Systems AI, Inc. extension layered on top of the open-source
DNSid verifier SDK.

This package is a **product extension** and is not part of the open DNSid
protocol. Core open-source verification packages (`@dnsid-ai/protocol`,
`@dnsid-ai/sdk`, `@dnsid-ai/http-signatures`) remain unchanged and do not import
or re-export `@dnsid-ai/known-verify`.

> **Release status:** Marked `"private": true` in `package.json` (and excluded
> from public generated API reference docs) until the initial manual npm publish,
> npmjs trusted-publisher registration, and `https://knownsystems.ai/register`
> HTTP 302 redirect verification are complete.

## Usage

### Node.js

```ts
import { createNodeIdentityVerifier } from '@dnsid-ai/sdk/node';
import { createHttpSignaturesProfile } from '@dnsid-ai/http-signatures';
import {
  createKnownVerifier,
  UnregisteredError,
} from '@dnsid-ai/known-verify';

const base = await createNodeIdentityVerifier();
const httpVerifier = createHttpSignaturesProfile({
  domain: 'partner.example.com',
  identityResolver: base,
});

const verifier = createKnownVerifier(base, {
  mode: 'strict', // default; or 'optional' to allow UNREGISTERED only
  httpVerifier,
  onUnregistered: (event) => {
    console.warn('unregistered caller', event);
  },
});

try {
  const outcome = await verifier.verifyDomain('agent.example.com');
  console.log(outcome.status, outcome.allowed);
} catch (err) {
  if (err instanceof UnregisteredError) {
    console.log('Register at:', err.registrationUrl, err.reason);
  }
  throw err;
}
```

### Runtime-neutral / Browser / Workers

```ts
import { createIdentityVerifier } from '@dnsid-ai/sdk';
import { createKnownVerifier } from '@dnsid-ai/known-verify';

const base = createIdentityVerifier({}, { dnsResolver, fetchJson });
const verifier = createKnownVerifier(base, { mode: 'optional' });
const outcome = await verifier.verifyDomain('agent.example.com');
```
