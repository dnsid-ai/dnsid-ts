# Browser-held key and Action State receipt countersigning

Import an existing Ed25519 operational private JWK, or generate an Ed25519 key
with Web Crypto. Both options save a non-exportable private CryptoKey in
IndexedDB. The page displays only the public JWK.

## Run

From the repository root:

```sh
npm install
npm run start -w @dnsid-ai/example-browser-signing
```

Open http://127.0.0.1:4174/ in Chrome. Keep the same browser profile and origin
(including the port) to reopen the saved key. Do not open the HTML from disk:
this example uses a stable loopback origin for key storage. The local Node
server serves the page only; it never receives the private key, receipt, or signing inputs.

## Verify, review, and countersign a receipt

1. Import your existing operational private JWK, or generate a key and complete
   registration or authorized rotation elsewhere. Both key options are non-exportable.
2. Set your witness DNSid domain. It defaults to `10n245pchwqkgv.ac`.
3. Select an original Evidence Bundle JSON file, such as Atticus's downloaded
   `receipt.json`. Enter the expected producer identity yourself; the default is
   `atticus.agents.dnsid-example.com`. Do not take that expectation from the file.
4. Click **Verify receipt**. The page verifies both DNSid identities and current
   non-revocation, then uses Action State's strict verifier to check record identities,
   producer signatures, graph closure, the signed checkpoint, range and membership
   proofs, and disclosures. Every record and the checkpoint must use the producer's
   current DNSid-authorized Ed25519 key.
5. Review the results, the two accountable entities, and the original disclosures.
   Check the approval box and click **Countersign reviewed receipt**. The page
   refreshes both identities and recomputes the checks. Changed identities, keys,
   evidence, or results require a new review. Verification alone never signs.
6. Download the countersigned bundle. The file retains all original bundle members,
   disclosures, and existing countersignatures, with one new entry appended. Receipts
   stay in page memory until downloaded; reloading loses that state, not the saved key.

Another reader can load the download in this same UI and select the expected
producer and witness domains to verify it without possessing a private key.
Only a countersignature whose signed `signer.id` and raw public key match the
selected, independently DNSid-verified witness resolves to that name. Other
signers remain unresolved or unverified; their own names or lists in the file
are not trust sources. Invalid existing signatures block new countersigning.

This is a `countersign/v1` verification statement from the
[Evidence Bundle draft](https://github.com/action-state-group/agent-action-capsule/blob/dc0efdef8eaaba537660f81f54654db9fabd8b23/spec/draft-mih-zhang-agent-disclosure-bundle-04.md#bundle-digest-and-countersignatures),
not a business acceptance, trusted timestamp, or proof of an external event. It
uses the upstream `bundleDigest`, `countersignV1SigningInput`, strict verifier,
and countersignature verifier. The digest is SHA-256 of JCS of the entire original
bundle except `countersignatures`. The Ed25519 signature binds that digest, the
signer, and the statement's named check results; it is not a signature over the
digest alone. Action State's raw-key hexadecimal identifiers are compared with
the public material of DNSid's operational JWK, not its JWK thumbprint.

The receipt flow needs no WBA directory, transaction API, remote countersigning
service, or application CORS preflight. Only identity and log reads use the network;
the receipt is not uploaded. Those identity services must still permit CORS.
The download includes all original disclosures, which can contain sensitive data.

Limits: at most 1 MiB, 256 records, and 64 countersignatures; one current producer
key; non-composed Evidence Bundles only. The page refuses invalid or incomplete
core evidence and self-countersigning with the producer's key. Different keys,
even under different DNSid domains, do not establish independent operators.
Unknown extension semantics, original request intent, checkpoint witness receipts,
latest-history claims, and historical key authorization are not established.
The signing time is the browser clock, and no transparency receipt is issued.
The UI does not convert an unchecked result into a pass or add an aggregate result
or rating to the signed statement. It does not implement the full x-deal profile.

The existing CLI can verify the `countersign/v1` signature with
`capsulectl countersign verify FILE --directory DIRECTORY`; its countersigner
list is separate from WBA's directory and does not automatically resolve DNSid.
The DNSid identity adapter here supplies that binding in the browser.

## Web Bot Auth request (separate experiment)

Open the Web Bot Auth section below the receipt controls.

1. Import a private JWK file, or generate a key. The import accepts a single
   Ed25519 JWK, not a JWKS or a LocalKeyProvider store. It checks that the
   private and public key material match.
2. Enter the agent's DNSid domain. A generated key must first go through
   registration or authorized rotation. This example does not perform either.
3. Enter the agent's public signed Web Bot Auth directory URL, or leave it blank
   for the standard well-known path at the agent domain.
4. Enter a receiving endpoint that enforces this SDK's DNSid Web Bot Auth
   profile. Choose GET or POST with a JSON body, then click **Verify, sign, and send**.

Each request first verifies the DNSid record, lifecycle history, status,
non-revocation, and saved-key binding against SDK-managed log trust. It uses
browser-managed HTTPS and the selected DoH resolver, with the same
[trust limits as browser verification](../browser-verification/README.md).
It then signs with `@dnsid-ai/web-bot-auth`, covering the method, full target URI,
discovery header, and POST content type and digest. The UI displays the signed
request and HTTP response. An HTTP success does not prove the receiver enforced
verification. No receiving endpoint is included or assumed.

### Web Bot Auth public directory and CORS

A remote verifier cannot read IndexedDB. The agent still needs a public
HTTPS signed `/.well-known/http-message-signatures-directory` (or configured
equivalent), separate from its DNSid operational JWKS. The directory must
contain the same operational public key and have fresh response signatures.
This page does not publish or refresh that directory. Keeping its signer
elsewhere means keeping another private-key copy; a browser-only non-exportable
key needs a separate, coordinated publication design.

The target must answer the browser's OPTIONS preflight, allow the page origin,
and allow `Signature`, `Signature-Input`, `Signature-Agent`, `Content-Digest`,
and `Content-Type` as applicable. Identity services and logs must also permit
CORS reads. Requests omit cookies and reject redirects. Do not disable browser
security to get past a CORS error.

Configure the receiver to enforce DNSid acceptance policy, method and full-target
coverage, body integrity, and atomic nonce consumption. See the
[Web Bot Auth profile](../../packages/web-bot-auth/README.md). This uses the
draft-01 DNSid WBA profile, not arbitrary external WBA implementations.
A timeout or CORS failure can occur after server execution; do not blindly retry
a state-changing request.

## Key safety

Use a dedicated test identity and synthetic data. Non-exportable does not mean
hardware-backed. Same-origin JavaScript can still request signatures, and the
operational key also has DNSid rotation authority. Use a dedicated origin and
do not add third-party scripts.

Import reads the private JWK into page memory once and clears the file input.
It does not upload the file or delete its original copy. The saved CryptoKey
cannot be exported through Web Crypto. A generated key has no export or backup.
Clearing site data, losing the profile, or browser eviction can destroy it;
private browsing does not provide durable storage. Plan recovery before
registering it as an operational key.

The UI refuses to overwrite a saved key. **Forget local key** requires
confirmation and removes the saved copy; it does not revoke the published
identity or erase other copies. Close other tabs that could still hold the key.
This example does not implement rotation, revocation, recovery, or private-key
export.

## Checks

```sh
npm run typecheck -w @dnsid-ai/example-browser-signing
npm run smoke -w @dnsid-ai/example-browser-signing
```

The offline Chrome self-check covers generation, import, persistence, blocked
export, key-pair validation, Web Bot Auth signing, genuine signed Evidence Bundle
verification, countersigning, digest and prior-signature preservation, wrong-key
and tamper rejection, review invalidation, explicit approval, and download.
Receipt checks use disposable producer and witness keys with fixture-supplied
DNSid identities at the discovery boundary; the shipped page has no mock mode.
The browser runs without Node globals or polyfills. It does not establish live
DNSid publication, verification of a production Atticus receipt, historical key
authorization, a public WBA directory, receiver enforcement, or cross-browser support.
