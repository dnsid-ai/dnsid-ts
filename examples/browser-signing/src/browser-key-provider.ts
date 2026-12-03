import { jwkThumbprint, verifyWithKey, type DnsIdJWK, type KeyProvider } from '@dnsid-ai/protocol';

export interface BrowserKey {
  privateKey: CryptoKey;
  publicJwk: DnsIdJWK;
}

async function validateKey(privateKey: CryptoKey, publicJwk: JsonWebKey): Promise<BrowserKey> {
  if (!(privateKey instanceof CryptoKey) || privateKey.extractable || privateKey.type !== 'private'
    || privateKey.algorithm.name !== 'Ed25519' || !privateKey.usages.includes('sign')
    || publicJwk.kty !== 'OKP' || publicJwk.crv !== 'Ed25519' || typeof publicJwk.x !== 'string') {
    throw new Error('Expected a non-exportable Ed25519 signing key.');
  }
  const pub: DnsIdJWK = { kty: 'OKP', crv: 'Ed25519', x: publicJwk.x, alg: 'EdDSA', kid: '' };
  pub.kid = await jwkThumbprint(pub);
  const probe = crypto.getRandomValues(new Uint8Array(32));
  const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, probe));
  if (!await verifyWithKey(probe, signature, pub, 'EdDSA')) {
    throw new Error('Private and public key material do not match.');
  }
  return { privateKey, publicJwk: pub };
}

export async function generateBrowserKey(): Promise<BrowserKey> {
  const pair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']) as CryptoKeyPair;
  return validateKey(pair.privateKey, await crypto.subtle.exportKey('jwk', pair.publicKey));
}

export async function importBrowserKey(value: unknown): Promise<BrowserKey> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Expected a private JWK object.');
  const jwk = value as JsonWebKey;
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.d !== 'string' || typeof jwk.x !== 'string'
    || (jwk.alg !== undefined && jwk.alg !== 'EdDSA' && jwk.alg !== 'Ed25519')) {
    throw new Error('Import a single Ed25519 private JWK.');
  }
  const privateKey = await crypto.subtle.importKey('jwk', {
    kty: 'OKP', crv: 'Ed25519', x: jwk.x, d: jwk.d,
  }, 'Ed25519', false, ['sign']);
  return validateKey(privateKey, jwk);
}

async function storage<T>(mode: IDBTransactionMode, operation: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open('dnsid-browser-signing', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('keys');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    return await new Promise<T>((resolve, reject) => {
      const transaction = db.transaction('keys', mode);
      const request = operation(transaction.objectStore('keys'));
      transaction.oncomplete = () => resolve(request.result);
      transaction.onabort = () => reject(transaction.error ?? new Error('Key storage transaction aborted.'));
      transaction.onerror = () => reject(transaction.error ?? new Error('Key storage failed.'));
    });
  } finally {
    db.close();
  }
}

export async function loadBrowserKey(): Promise<BrowserKey | undefined> {
  const saved = await storage<BrowserKey | undefined>('readonly', store => store.get('active'));
  return saved ? validateKey(saved.privateKey, saved.publicJwk) : undefined;
}

export async function saveBrowserKey(key: BrowserKey): Promise<void> {
  // add, not put: a second tab must not silently replace an existing key.
  await storage('readwrite', store => store.add(key, 'active'));
}

export async function forgetBrowserKey(): Promise<void> {
  await storage('readwrite', store => store.delete('active'));
}

export class BrowserKeyProvider implements KeyProvider {
  constructor(private readonly key: BrowserKey) {}
  async signingKey(): Promise<DnsIdJWK> { return { ...this.key.publicJwk }; }
  async jwk(kid: string): Promise<DnsIdJWK> {
    if (kid !== this.key.publicJwk.kid) throw new Error('Unknown key ID.');
    return this.signingKey();
  }
  async listKeyIds(): Promise<string[]> { return [this.key.publicJwk.kid]; }
  async sign(payload: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.sign('Ed25519', this.key.privateKey, new Uint8Array(payload)));
  }
  async signKey(kid: string, payload: Uint8Array): Promise<Uint8Array> {
    await this.jwk(kid);
    return this.sign(payload);
  }
  async generateKey(): Promise<string> { throw new Error('This example does not support key rotation.'); }
  async activate(): Promise<void> { throw new Error('This example does not support key rotation.'); }
  async supersede(): Promise<void> { throw new Error('This example does not support key rotation.'); }
}
