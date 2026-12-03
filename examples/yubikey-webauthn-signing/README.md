# Native WebAuthn/P-256 signing

A single HTML file that registers an external ES256 authenticator, signs a message
through WebAuthn, and verifies the full assertion with native Web Crypto. It uses
no PRF, key derivation, third-party JavaScript, or signing backend. When you select
your YubiKey, the private key remains on that device; the page receives its public
key and assertions only.

This is separate from the [PRF/Ed25519 demo](../yubikey-prf-signing/README.md).
The output is a WebAuthn assertion, not a raw Ed25519 signature or a bare-message
ECDSA signature. It cannot replace an Action State `countersign/v1` signature
without an explicitly supported WebAuthn verification profile. No DNSid registration,
rotation, identity binding, or receipt integration is implemented here.

## Run

From the repository root:

```sh
python3 -m http.server 4176 --bind 127.0.0.1 --directory examples/yubikey-webauthn-signing
```

Open **http://localhost:4176/**, or serve the HTML on an existing HTTPS static
host. Keep the same origin and browser profile for saved registration metadata.
`file://` and embedded frames are refused. No npm installation or build is needed
to use the page. The browser must expose `getPublicKey()` and
`getPublicKeyAlgorithm()` on the registration response.

1. **Register YubiKey (ES256)** requests an external, non-discoverable credential
   with `alg: -7`. localStorage saves only its credential ID and SPKI public key,
   both base64url encoded. Existing registration is not silently overwritten.
2. Enter a UTF-8 message and click **Sign with WebAuthn**. Its SHA-256 digest is
   the WebAuthn challenge. After the authenticator response, the page verifies the
   assertion before displaying JSON. Copy the JSON to keep it; assertions are not
   stored automatically.
3. **Verify** checks the current message and pasted assertion using the previously
   saved public registration. It does not prompt the authenticator. Changing either
   input clears the earlier verification result.
4. **Reset local metadata** removes only this demo's registration after confirmation.
   It does not delete the authenticator credential, reset FIDO2, revoke an identity,
   or modify either other signing demo. Losing the credential ID can prevent reuse
   of this non-discoverable credential.

Both WebAuthn requests use `userVerification: 'discouraged'`. No PRF support or
FIDO2 PIN is required by this demo, although the browser or device can still enforce
verification. If a PIN prompt appears and you do not know the PIN, cancel rather
than guessing or resetting the device. Manufacturer attestation is not checked:
the demo uses the compatible external authenticator you select.

## Verification rules

The verifier requires the saved credential ID and P-256 SPKI key. It never takes
a replacement trust key or expected origin from the assertion. It checks:

- `clientDataJSON.type === 'webauthn.get'`, the base64url SHA-256 message challenge,
  and an exact match to the current page origin. Cross-origin and top-origin
  contexts are rejected.
- The authenticator's RP ID hash against SHA-256 of the page hostname, and the
  user-presence flag. User verification is displayed separately and is not inferred
  from a touch.
- A fixed 37-byte assertion authenticator header, with valid backup flags and no
  reserved flags, attested-credential data, or extensions. This example requests
  no extensions and refuses unparsed extension data.
- The ES256 signature over the original bytes
  `authenticatorData || SHA-256(clientDataJSON)`. The DER converter enforces a
  complete, minimally encoded P-256 sequence with two nonnegative integers and
  converts it to Web Crypto's 64-byte `r || s` format.

The verifier imports only public keys and never calls `crypto.subtle.sign()`.
Verification is limited to the current origin and saved registration. A production
verifier would need separately trusted registration and expected-origin/RP settings.

**This is not a replay-resistant authorization service.** An earlier assertion
remains valid for the same message; the challenge contains no server nonce, and
the displayed signature counter is not enforced. Authorization needs unique action
context and server-issued, consumed challenges. The demo supplies neither a trusted
timestamp nor proof that an external action occurred.

The authenticator has no trusted message display. A malicious page can ask for a
different challenge when you touch the key, even though it cannot extract the
YubiKey's private key. Trust the page and host. The inline script has a CSP hash
and makes no network requests, but a compromised host can replace both HTML and CSP.

## Offline feature self-check

With the repository's development dependencies and Google Chrome installed:

```sh
node examples/yubikey-webauthn-signing/smoke.mjs
```

The check uses a virtual CTAP2.0 USB authenticator without PRF or user-verification
support. It covers native registration/signing, independent Node ES256 verification,
strict DER conversion, and metadata-only persistence. It also signs deliberately
invalid message/origin/RP/flag claims with the disposable virtual key, then checks
that the page rejects them even though their cryptographic signatures are valid.
It checks reset scope and confirms that verification needs no authenticator and
that the page performs no private-key import or software signing.

No physical credential is created. Physical YubiKey and cross-browser interoperability
remain untested. If you edit the inline script, update its CSP hash; the self-check
checks that hash before opening the page.
