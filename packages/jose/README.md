# @dnsid-ai/jose

DNSid JOSE profile helpers for JWT and JWS workflows.

This package builds on `@dnsid-ai/protocol` contracts and does not perform DNS or HTTPS transport itself. Provide an identity resolver and key provider directly, or construct the profile from a signing `IdentityManager`.

## Install

```sh
npm install @dnsid-ai/jose @dnsid-ai/protocol
```

## Example

```ts
import { createJoseProfile } from '@dnsid-ai/jose';

const joseProfile = createJoseProfile({
  domain: 'agent.example',
  keyProvider,
  identityResolver,
});
```

## DPoP (RFC 9449)

Proof creation and verification require an absolute HTTPS URI, including for loopback requests.

```ts
import { createDPoPProof, verifyDPoPProof } from '@dnsid-ai/jose';

const proof = await createDPoPProof({
  purpose: 'standalone', keyProvider, method: 'GET', uri: 'https://api.example/jobs',
});

// On the server, use the actual method, trusted external URI and uncombined field lines.
const verified = await verifyDPoPProof({
  purpose: 'standalone', method, uri, headers: fieldLines,
  policy: { afterSignature: ({ jkt }) => trustedThumbprints.has(jkt) },
  checkAndRecord: (key, retainUntil, signal) => store.insertIfAbsent(key, retainUntil, signal),
});
```

The store must atomically reject duplicates across replicas and retain entries through
`retainUntil` (Unix seconds). Pass `expectedNonce` once you issue a nonce. A nonce can
cover several fresh proofs. The defaults allow 120 seconds of age, 30 seconds of future
skew, five seconds of replay grace, and an 8 KiB proof. Set `policy.rawPath` on both
sides to preserve original escapes and dot segments. Use the original URI string
before a URL parser normalizes it.

A standalone proof establishes key possession only. Use separate targets for
`standalone` and `token-endpoint`. For `protected-resource`, supply `validateToken(token, signal)`.
Validate the exact access token, issuer, audience, activity and permissions before
returning `{ jkt: authenticatedCnf.jkt, validUntil: expiryInUnixSeconds }`. Reject bound
tokens on any Bearer path. The SDK checks the token hash and key binding.

Use `allowedHeaders` and `allowedClaims` to permit signing extensions. Use
`beforeSignature` for structural checks on untrusted data and `afterSignature` for
trust and content checks before replay storage. Return `true` or `{ validUntil }`
on success. The proof alone does not protect the query or body.

## Verification

A verification-only profile may omit `domain` and `keyProvider`:

```ts
const verifier = createJoseProfile({ identityResolver });
await verifier.verifyJWT(token, {
  expectedAudience: 'service.example', // trusted configuration, never token-derived
  peerCert, // trusted current application peer; required for fl=mtls
  timeoutMs: 5000,
  signal,
});
await verifier.verifyJWS(jws, { peerCert, signal });
```

Both helpers default to a 30-second overall deadline and pass cancellation to
identity discovery. Compact tokens are limited to 1 MiB and encoded headers to
16 KiB before decoding. Duplicate JSON members, unsupported critical/unencoded
headers, and incorrectly typed claims are rejected before discovery. Expiration
has no skew grace and is checked again after verification; fractional NumericDates
and explicit zero clock skew are supported. Explicit invalid lifetimes are errors.
`fl=logchk` remains caller-owned operation policy.

`@dnsid-ai/sdk` also re-exports this package as `jose` and exports `JoseProfile` / `createJoseProfile` directly.
