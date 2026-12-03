# YubiKey PRF-gated Ed25519 demo

A single HTML file using WebAuthn PRF and native Web Crypto. The page has no
third-party JavaScript or crypto dependencies, and uploads nothing. It is separate
from `examples/browser-signing`; it does not yet countersign Action State bundles
or register or rotate a DNSid identity.

For signing that keeps the private key on the authenticator, see the separate
[native WebAuthn/P-256 demo](../yubikey-webauthn-signing/README.md). It produces a
WebAuthn assertion instead of a raw Ed25519 signature and requires no PRF support.

## Run

From the repository root:

```sh
python3 -m http.server 4175 --bind 127.0.0.1 --directory examples/yubikey-prf-signing
```

Open **http://localhost:4175/** in a browser with external-authenticator PRF and
native Web Crypto Ed25519 support. No npm installation or build is needed to use
the page. Keep the same hostname, port, and browser profile for stored metadata.
An existing HTTPS static host also works. `file://` and embedded frames are refused.

1. Click **Register YubiKey** and follow the browser prompt. Registration requests
   an external ES256 credential (`alg: -7`) with the PRF extension, not a FIDO
   Ed25519 credential. The page requires `prf.enabled === true`.
2. Complete the second prompt to evaluate PRF and derive the signing public key.
   Chrome's tested path requires user verification, so PRF requests specify
   `userVerification: 'required'`. Your YubiKey can request its FIDO2 PIN and touch.
   If you do not know the PIN, cancel rather than guessing or resetting FIDO2.
3. Enter a message and click **Sign with YubiKey**. Each action requests a fresh
   PRF evaluation. The page displays a raw 64-byte Ed25519 signature as hex and
   base64, after verifying it against the saved public key.
4. **Verify** checks the current message and hex signature without the YubiKey.
   You can edit either input to check rejection.
5. **Reset local metadata** removes only this demo's localStorage entry after
   confirmation. It does not delete the WebAuthn credential, reset the device,
   or revoke a DNSid key.

Cancellation after registration preserves the credential ID and salt so setup
can resume without creating another credential. The page refuses to overwrite a
completed signing identity. Corrupt metadata requires explicit reset. Missing
PRF support fails closed; there is no software-key fallback. The demo does not
verify manufacturer attestation, so it uses whichever compatible external
authenticator you select.

The connected YubiKey 5 NFC reports firmware 5.1.2. Its FIDO2 hmac-secret capability
is the proposed hardware mechanism, but physical PRF interoperability with this
page has not been tested. Browser, OS, transport, and PIN support all matter;
a successful ordinary FIDO test alone does not establish PRF support. No fixed
Firefox or Safari compatibility claim is made.

## Key derivation and custody

localStorage contains only `credentialId`, a random 32-byte `salt`, and, after
setup, `publicKeyX`. The salt is the fixed input to WebAuthn PRF for that
credential. The page derives a 32-byte Ed25519 seed from the PRF result with
HKDF-SHA-256, a zero 32-byte HKDF salt, and the UTF-8 info string
`ed25519-signing-key-v1`. It prepends the RFC 8410 PKCS#8 Ed25519 prefix
`302e020100300506032b657004220420` and imports the key into Web Crypto.

During setup only, the page imports an extractable key to obtain JWK `x`; the
exported JWK temporarily includes private `d` in memory. Signing imports are
non-exportable. No private CryptoKey, seed, private JWK, or PRF result is persisted.
Accessible secret buffers are filled with zeros on success or failure. JavaScript
and Web Crypto do not provide guaranteed erasure of internal copies or key handles.

**This is software signing gated by hardware authorization.** The PRF output and
Ed25519 seed enter browser memory. Malicious same-origin code, a compromised page
host, or a privileged extension can capture them during an authorized operation
and sign later without the YubiKey. Touch and PIN do not make this equivalent to
a hardware-isolated Ed25519 key. The page uses a restrictive CSP and no network
connections, but the host can replace both the page and its CSP.

Preserve the credential ID and salt if you intend to retain this signing identity.
Losing localStorage can prevent recovery even with the same hardware. The derived
public key is new; using it for `10n245pchwqkgv.ac` requires separately authorized
DNSid operational-key rotation. This demo performs no such rotation.

## Offline feature self-check

With the repository's development dependencies and Google Chrome installed:

```sh
node examples/yubikey-prf-signing/smoke.mjs
```

The check uses Chrome's virtual CTAP2.0 USB authenticator with PRF and user
verification. It covers cancelled setup and retry, one prompt per signing action,
deterministic key derivation across reloads, raw signature interoperability with
Node's Ed25519 verifier, edited-message/signature rejection, metadata-only storage,
non-exportable signing imports, accessible PRF-buffer clearing, explicit reset,
and PRF/corrupt-metadata rejection. It creates no physical YubiKey credentials.
It does not establish physical-key or cross-browser compatibility.

The inline script has a CSP SHA-256 hash. If you edit it, update that hash; the
self-check verifies it before opening the page.
