import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';

import { ArgumentError, verifyWithKey } from '@dnsid-ai/protocol';
import { AwsKmsKeyProvider, AwsSdkKmsFacade, validateAwsKmsSettings } from '@dnsid-ai/key-aws';
import type {
  AwsKmsCreateSigningKeyInput,
  AwsKmsFacade,
  AwsKmsGetPublicKeyInput,
  AwsKmsKeyState,
  AwsKmsSignInput,
  AwsSdkKmsClient,
} from '@dnsid-ai/key-aws';

async function expectArgumentError(promise: Promise<unknown>, pattern: RegExp): Promise<ArgumentError> {
  const result = await promise.then(
    value => ({ value, error: undefined }),
    (error: unknown) => ({ value: undefined, error }),
  );
  expect(result.value).toBeUndefined();
  expect(result.error).toBeInstanceOf(ArgumentError);
  expect((result.error as Error).message).toMatch(pattern);
  return result.error as ArgumentError;
}

it('validates non-secret provider settings and supported algorithms before any KMS call', () => {
  expect(() => validateAwsKmsSettings({ region: 'us-east-1', algorithm: 'EdDSA' })).not.toThrow();
  expect(() => validateAwsKmsSettings({ algorithm: 'ES256' })).not.toThrow();
  for (const settings of [{ region: '' }, { algorithm: 'RS256' }, { secretAccessKey: 'secret' }, { token: 'secret' }]) {
    expect(() => validateAwsKmsSettings(settings)).toThrow();
  }
});

class FakeAwsKms implements AwsKmsFacade {
  readonly createInputs: AwsKmsCreateSigningKeyInput[] = [];
  readonly signInputs: AwsKmsSignInput[] = [];
  readonly publicKeyInputs: AwsKmsGetPublicKeyInput[] = [];
  readonly deletedKeyIds: string[] = [];
  private readonly keys = new Map<string, CryptoKeyPair>();
  private readonly algorithms = new Map<string, 'ECDSA_SHA_256' | 'ED25519_SHA_512'>();
  private readonly aliases = new Map<string, string>();
  private nextId = 1;

  async addP256Key(keyId: string): Promise<void> {
    this.keys.set(keyId, await generateP256KeyPair());
    this.algorithms.set(keyId, 'ECDSA_SHA_256');
  }

  async addEd25519Key(keyId: string): Promise<void> {
    this.keys.set(keyId, await generateEd25519KeyPair());
    this.algorithms.set(keyId, 'ED25519_SHA_512');
  }

  addAlias(alias: string, keyId: string): void {
    this.aliases.set(alias, keyId);
  }

  cloneKeyMaterial(sourceKeyId: string, targetKeyId: string): void {
    this.keys.set(targetKeyId, this.key(sourceKeyId));
    this.algorithms.set(targetKeyId, this.algorithm(sourceKeyId));
  }

  async publicKid(keyId: string): Promise<string> {
    const jwk = await crypto.subtle.exportKey('jwk', this.key(keyId).publicKey);
    const canonical = jwk.kty === 'EC'
      ? JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })
      : JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
    return createHash('sha256').update(canonical).digest('base64url');
  }

  async createSigningKey(input: AwsKmsCreateSigningKeyInput): Promise<{ keyId: string }> {
    this.createInputs.push(input);
    const keyId = `arn:aws:kms:us-east-1:111122223333:key/generated-${this.nextId++}`;
    if (input.keySpec === 'ECC_NIST_EDWARDS25519') await this.addEd25519Key(keyId);
    else await this.addP256Key(keyId);
    return { keyId };
  }

  async getPublicKey(input: AwsKmsGetPublicKeyInput): Promise<{
    keyId: string;
    publicKey: Uint8Array;
    keySpec: string;
    keyUsage: string;
    signingAlgorithms: string[];
  }> {
    this.publicKeyInputs.push(input);
    const keyId = this.resolve(input.keyId);
    const pair = this.key(input.keyId);
    return {
      keyId,
      publicKey: new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)),
      keySpec: this.algorithm(input.keyId) === 'ED25519_SHA_512' ? 'ECC_NIST_EDWARDS25519' : 'ECC_NIST_P256',
      keyUsage: 'SIGN_VERIFY',
      signingAlgorithms: [this.algorithm(input.keyId)],
    };
  }

  async sign(input: AwsKmsSignInput): Promise<{ keyId: string; signature: Uint8Array; signingAlgorithm: string }> {
    this.signInputs.push(input);
    const pair = this.key(input.keyId);
    const algorithm = this.algorithm(input.keyId);
    const raw = new Uint8Array(await crypto.subtle.sign(
      algorithm === 'ED25519_SHA_512'
        ? { name: 'Ed25519' } as AlgorithmIdentifier
        : { name: 'ECDSA', hash: 'SHA-256' },
      pair.privateKey,
      toArrayBuffer(input.message),
    ));
    return {
      keyId: this.resolve(input.keyId),
      signature: algorithm === 'ED25519_SHA_512' ? raw : joseEcdsaSignatureToDer(raw, 32),
      signingAlgorithm: input.signingAlgorithm,
    };
  }

  async scheduleKeyDeletion(input: { keyId: string }): Promise<void> {
    this.deletedKeyIds.push(input.keyId);
  }

  private key(keyId: string): CryptoKeyPair {
    const resolved = this.resolve(keyId);
    const pair = this.keys.get(resolved);
    if (!pair) throw new Error(`missing fake KMS key ${keyId}`);
    return pair;
  }

  private algorithm(keyId: string): 'ECDSA_SHA_256' | 'ED25519_SHA_512' {
    const resolved = this.resolve(keyId);
    const algorithm = this.algorithms.get(resolved);
    if (!algorithm) throw new Error(`missing fake KMS algorithm ${keyId}`);
    return algorithm;
  }

  private resolve(keyId: string): string {
    return this.aliases.get(keyId) ?? keyId;
  }
}

describe('AwsKmsKeyProvider', () => {
  it('drains KMS signing before activation and refuses new signing while draining', async () => {
    const kms = new FakeAwsKms();
    await kms.addP256Key('active-key');
    const provider = await AwsKmsKeyProvider.load(kms, { activeKeyId: 'active-key', algorithm: 'ECDSA_SHA_256' });
    const previous = await provider.signingKey();
    const pending = await provider.generateKey();
    const payload = new Uint8Array([1, 2, 3]);
    let begin!: () => void;
    let finish!: () => void;
    const started = new Promise<void>(resolve => { begin = resolve; });
    const release = new Promise<void>(resolve => { finish = resolve; });
    const sign = kms.sign.bind(kms);
    vi.spyOn(kms, 'sign').mockImplementationOnce(async input => {
      begin();
      await release;
      return sign(input);
    });
    try {
      const signature = provider.sign(payload);
      await started;
      const activation = provider.activate(pending);
      await expect(provider.sign(payload)).rejects.toThrow('activation is in progress');
      await expect(provider.activate(pending)).rejects.toThrow('activation is already in progress');
      expect((await provider.signingKey()).kid).toBe(previous.kid);
      finish();
      expect(await verifyWithKey(payload, await signature, previous, 'ES256')).toBe(true);
      await activation;
      expect((await provider.signingKey()).kid).toBe(pending);
      await expect(provider.sign(payload)).resolves.toHaveLength(64);
    } finally { finish(); }
  });

  it('loads active and retained public keys as JWKs with RFC 7638 thumbprint kids, active first', async () => {
    const kms = new FakeAwsKms();
    await kms.addP256Key('active-key');
    await kms.addP256Key('retained-key');
    const activeKid = await kms.publicKid('active-key');
    const retainedKid = await kms.publicKid('retained-key');

    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'active-key',
      retainedKeyIds: ['retained-key'],
      algorithm: 'ECDSA_SHA_256',
    });

    await expect(provider.listKeyIds()).resolves.toEqual([activeKid, retainedKid]);
    const signingKey = await provider.signingKey();
    expect(signingKey).toMatchObject({
      kid: activeKid,
      kty: 'EC',
      crv: 'P-256',
      alg: 'ES256',
      use: 'sig',
    });
    expect(signingKey.kid).not.toBe('active-key');
    expect(signingKey).not.toHaveProperty('d');
    expect(signingKey).not.toHaveProperty('ext');
    expect(signingKey).not.toHaveProperty('key_ops');
    const retainedJwk = await provider.jwk(retainedKid);
    expect(retainedJwk).toMatchObject({
      kid: retainedKid,
      kty: 'EC',
      crv: 'P-256',
      alg: 'ES256',
      use: 'sig',
    });
    expect(retainedJwk).not.toHaveProperty('d');
    expect(retainedJwk).not.toHaveProperty('ext');
    expect(retainedJwk).not.toHaveProperty('key_ops');
    expect(provider.stateSnapshot()).toEqual({
      activeKeyId: 'active-key',
      retainedKeyIds: ['retained-key'],
      pendingKeyIds: [],
    });
    // Raw KMS key IDs are rejected by KeyProvider methods; only thumbprint kids are accepted.
    await expectArgumentError(provider.jwk('active-key'), /key not found: active-key/);
    await expectArgumentError(provider.jwk('retained-key'), /key not found: retained-key/);
    // Mutating returned JWKs from signingKey() or jwk() must not corrupt the provider's cache.
    signingKey.kid = 'mutated-signing';
    retainedJwk.kid = 'mutated-retained';
    expect((await provider.signingKey()).kid).toBe(activeKid);
    expect((await provider.jwk(retainedKid)).kid).toBe(retainedKid);
  });

  it('resolves aliases to canonical key IDs in state while exposing RFC 7638 thumbprint kids', async () => {
    const kms = new FakeAwsKms();
    await kms.addP256Key('canonical-key');
    await kms.addP256Key('pending-key');
    kms.addAlias('alias/current', 'canonical-key');
    kms.addAlias('alias/pending', 'pending-key');
    const canonicalKid = await kms.publicKid('canonical-key');
    const pendingKid = await kms.publicKid('pending-key');
    const state: AwsKmsKeyState = { activeKeyId: 'alias/current', retainedKeyIds: [], pendingKeyIds: ['alias/pending'] };

    const provider = await AwsKmsKeyProvider.load(kms, {
      state,
      algorithm: 'ECDSA_SHA_256',
    });

    expect(state.activeKeyId).toBe('canonical-key');
    expect(state.pendingKeyIds).toEqual(['pending-key']);
    expect(await provider.listKeyIds()).toEqual([canonicalKid]);
    expect(await provider.signingKey()).toMatchObject({ kid: canonicalKid });

    // Retargeting the alias after load must not affect signing against the resolved canonical key ID.
    await kms.addP256Key('replacement-key');
    kms.addAlias('alias/current', 'replacement-key');
    const payload = new TextEncoder().encode('payload');
    const signature = await provider.sign(payload);
    expect(kms.signInputs[0]!.keyId).toBe('canonical-key');
    expect(await verifyWithKey(payload, signature, await provider.signingKey(), 'ES256')).toBe(true);

    await expectArgumentError(provider.activate('pending-key'), /no pending key with kid "pending-key"/);
    await provider.activate(pendingKid);
    expect(await provider.listKeyIds()).toEqual([pendingKid, canonicalKid]);
    expect(state).toEqual({
      activeKeyId: 'pending-key',
      retainedKeyIds: ['canonical-key'],
      pendingKeyIds: [],
    });
  });

  it('signs with the active KMS key and converts AWS DER ECDSA signatures to JOSE raw signatures', async () => {
    const kms = new FakeAwsKms();
    await kms.addP256Key('active-key');
    const activeKid = await kms.publicKid('active-key');
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'active-key',
      algorithm: 'ECDSA_SHA_256',
    });

    const payload = new TextEncoder().encode('payload to sign');
    const signature = await provider.sign(payload);
    const explicitSignature = await provider.signKey(activeKid, payload);
    const signingKey = await provider.signingKey();

    expect(signature).toHaveLength(64);
    expect(explicitSignature).toHaveLength(64);
    expect(await verifyWithKey(payload, signature, signingKey, 'ES256')).toBe(true);
    expect(await verifyWithKey(payload, explicitSignature, signingKey, 'ES256')).toBe(true);
    await expectArgumentError(provider.signKey('active-key', payload), /key is not active or pending for signing: active-key/);
    expect(kms.signInputs[0]).toMatchObject({
      keyId: 'active-key',
      signingAlgorithm: 'ECDSA_SHA_256',
      messageType: 'RAW',
    });

    await provider.sign(new Uint8Array(4097));
    expect(kms.signInputs[2]).toMatchObject({
      keyId: 'active-key',
      signingAlgorithm: 'ECDSA_SHA_256',
      messageType: 'DIGEST',
      message: new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(4097))),
    });
  });

  it('rejects unsupported generation algorithms before creating a KMS key', async () => {
    const kms = new FakeAwsKms();
    await kms.addP256Key('active-key');
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'active-key', algorithm: 'ECDSA_SHA_256',
    });
    await provider.validateKeyGeneration('ES256');
    await expectArgumentError(provider.generateKey('EdDSA'), /generation settings do not support EdDSA/);
    expect(kms.createInputs).toHaveLength(0);
    const pending = await provider.generateKey('ES256');
    expect((await provider.jwk(pending)).alg).toBe('ES256');
  });

  it('supports AWS KMS Ed25519 keys and returns raw EdDSA signatures', async () => {
    const kms = new FakeAwsKms();
    await kms.addEd25519Key('ed-key');
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'ed-key',
      algorithm: 'ED25519_SHA_512',
    });

    const generatedKid = await provider.generateKey();
    const generatedArn = provider.stateSnapshot().pendingKeyIds![0]!;
    expect(generatedArn).toBe('arn:aws:kms:us-east-1:111122223333:key/generated-1');
    expect(generatedKid).toBe(await kms.publicKid(generatedArn));
    expect(generatedKid).not.toBe(generatedArn);
    expect(kms.createInputs[0]).toMatchObject({ keySpec: 'ECC_NIST_EDWARDS25519' });
    await provider.activate(generatedKid);

    const payload = new TextEncoder().encode('payload to sign with Ed25519');
    const signature = await provider.sign(payload);
    const signingKey = await provider.signingKey();

    expect(signature).toHaveLength(64);
    expect(signingKey).toMatchObject({
      kid: generatedKid,
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
    });
    expect(signingKey).not.toHaveProperty('d');
    expect(signingKey).not.toHaveProperty('ext');
    expect(signingKey).not.toHaveProperty('key_ops');
    expect(await verifyWithKey(payload, signature, signingKey, 'EdDSA')).toBe(true);
    expect(kms.signInputs[0]).toMatchObject({
      keyId: generatedArn,
      signingAlgorithm: 'ED25519_SHA_512',
      messageType: 'RAW',
    });
  });

  it('keeps generated keys pending until activation, then retains the previous active key', async () => {
    const kms = new FakeAwsKms();
    await kms.addP256Key('active-key');
    const activeKid = await kms.publicKid('active-key');
    const state: AwsKmsKeyState = { activeKeyId: 'active-key', retainedKeyIds: [], pendingKeyIds: [] };
    const provider = await AwsKmsKeyProvider.load(kms, {
      state,
      algorithm: 'ECDSA_SHA_256',
      description: 'DNSid signing key',
      tags: { service: 'dnsid' },
    });

    const newKid = await provider.generateKey();
    const generatedArn = 'arn:aws:kms:us-east-1:111122223333:key/generated-1';
    expect(newKid).toBe(await kms.publicKid(generatedArn));
    expect(await provider.listKeyIds()).toEqual([activeKid]);
    await expect(provider.jwk(newKid)).resolves.toMatchObject({ kid: newKid });
    expect(state.pendingKeyIds).toEqual([generatedArn]);
    expect(kms.createInputs[0]).toEqual({
      keySpec: 'ECC_NIST_P256',
      description: 'DNSid signing key',
      tags: { service: 'dnsid' },
    });

    await provider.activate(newKid);
    expect(await provider.listKeyIds()).toEqual([newKid, activeKid]);
    expect(state.activeKeyId).toBe(generatedArn);
    expect(state.retainedKeyIds).toEqual(['active-key']);
    expect(state.pendingKeyIds).toEqual([]);
    expect(provider.stateSnapshot()).toEqual(state);
  });

  it('supersedes only rotated-out keys and can optionally schedule KMS deletion', async () => {
    const kms = new FakeAwsKms();
    await kms.addP256Key('active-key');
    await kms.addP256Key('old-key');
    const activeKid = await kms.publicKid('active-key');
    const oldKid = await kms.publicKid('old-key');
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'active-key',
      retainedKeyIds: ['old-key'],
      algorithm: 'ECDSA_SHA_256',
      scheduleKeyDeletionOnPurge: true,
      deletionWindowInDays: 7,
    });

    await expectArgumentError(provider.supersede(activeKid), /cannot supersede the active key/);
    await expectArgumentError(provider.supersede('old-key'), /no retained key with kid "old-key"/);
    await provider.supersede(oldKid);
    expect(await provider.listKeyIds()).toEqual([activeKid]);
    expect(kms.deletedKeyIds).toEqual(['old-key']);
    await expectArgumentError(provider.jwk(oldKid), /key not found/);
  });

  it('supports deprecated purge() alias with thumbprint kids and rejects raw KMS key IDs', async () => {
    const kms = new FakeAwsKms();
    await kms.addEd25519Key('active-key');
    await kms.addEd25519Key('old-key');
    const activeKid = await kms.publicKid('active-key');
    const oldKid = await kms.publicKid('old-key');
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'active-key',
      retainedKeyIds: ['old-key'],
      algorithm: 'ED25519_SHA_512',
      scheduleKeyDeletionOnPurge: true,
      deletionWindowInDays: 7,
    });

    await expectArgumentError(provider.purge('old-key'), /no retained key with kid "old-key"/);
    await expectArgumentError(provider.purge(activeKid), /cannot supersede the active key/);
    await provider.purge(oldKid);
    expect(await provider.listKeyIds()).toEqual([activeKid]);
    expect(kms.deletedKeyIds).toEqual(['old-key']);
    await expectArgumentError(provider.jwk(oldKid), /key not found/);
  });

  it('rejects duplicate canonical KMS keys across or within AwsKmsKeyState without mutating caller state', async () => {
    const kms = new FakeAwsKms();
    const arnA = 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111';
    const arnB = 'arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222';
    const arnC = 'arn:aws:kms:us-east-1:111122223333:key/33333333-3333-4333-8333-333333333333';
    await kms.addEd25519Key(arnA);
    await kms.addEd25519Key(arnB);
    await kms.addEd25519Key(arnC);
    kms.addAlias('alias/a', arnA);
    kms.addAlias('alias/b', arnB);

    const cases: Array<{ label: string; state: AwsKmsKeyState }> = [
      { label: 'active+retained direct', state: { activeKeyId: arnA, retainedKeyIds: [arnA], pendingKeyIds: [] } },
      { label: 'active+retained alias->ARN', state: { activeKeyId: 'alias/a', retainedKeyIds: [arnA] } },
      { label: 'active+pending direct', state: { activeKeyId: arnA, retainedKeyIds: [], pendingKeyIds: [arnA] } },
      { label: 'active+pending alias->ARN', state: { activeKeyId: arnA, pendingKeyIds: ['alias/a'] } },
      { label: 'retained+pending direct', state: { activeKeyId: arnA, retainedKeyIds: [arnB], pendingKeyIds: [arnB] } },
      { label: 'duplicate within retained', state: { activeKeyId: arnA, retainedKeyIds: [arnB, 'alias/b'], pendingKeyIds: [] } },
      { label: 'duplicate within pending', state: { activeKeyId: arnA, retainedKeyIds: [], pendingKeyIds: [arnC, arnC] } },
    ];

    for (const { state } of cases) {
      const snapshotBefore = structuredClone(state);
      await expectArgumentError(
        AwsKmsKeyProvider.load(kms, { state, algorithm: 'ED25519_SHA_512' }),
        /duplicate key ID/,
      );
      expect(state).toEqual(snapshotBefore);
    }
  });

  it('rejects distinct KMS keys that expose the same public key material', async () => {
    const kms = new FakeAwsKms();
    const firstArn = 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111';
    const secondArn = 'arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222';
    await kms.addEd25519Key(firstArn);
    kms.cloneKeyMaterial(firstArn, secondArn);
    const state: AwsKmsKeyState = { activeKeyId: firstArn, pendingKeyIds: [secondArn] };
    await expectArgumentError(AwsKmsKeyProvider.load(kms, {
      state,
      algorithm: 'ED25519_SHA_512',
    }), /already bound to a different KMS key ID/);
    expect(state).toEqual({ activeKeyId: firstArn, pendingKeyIds: [secondArn] });

    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: firstArn,
      algorithm: 'ED25519_SHA_512',
    });
    vi.spyOn(kms, 'createSigningKey').mockResolvedValueOnce({ keyId: secondArn });
    await expectArgumentError(provider.generateKey(), /generated duplicate public key/);
    expect(provider.stateSnapshot()).toEqual({
      activeKeyId: firstArn,
      retainedKeyIds: [],
      pendingKeyIds: [],
    });
  });

  it('rejects generateKey when KMS returns an already-tracked key ID with same or different public material', async () => {
    const kms = new FakeAwsKms();
    const firstArn = 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111';
    const otherArn = 'arn:aws:kms:us-east-1:111122223333:key/99999999-9999-4999-8999-999999999999';
    await kms.addEd25519Key(firstArn);
    await kms.addEd25519Key(otherArn);
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: firstArn,
      algorithm: 'ED25519_SHA_512',
    });
    const originalSigningKey = await provider.signingKey();
    const otherKid = await kms.publicKid(otherArn);

    // (a) createSigningKey returns already-tracked ARN with the same public key.
    vi.spyOn(kms, 'createSigningKey').mockResolvedValueOnce({ keyId: firstArn });
    await expectArgumentError(provider.generateKey(), /generated duplicate key ID/);
    expect(provider.stateSnapshot()).toEqual({ activeKeyId: firstArn, retainedKeyIds: [], pendingKeyIds: [] });
    expect(await provider.signingKey()).toEqual(originalSigningKey);

    // (b) createSigningKey returns already-tracked ARN with DIFFERENT public key bytes.
    const otherPublic = await kms.getPublicKey({ keyId: otherArn });
    vi.spyOn(kms, 'createSigningKey').mockResolvedValueOnce({ keyId: firstArn });
    const getPublicSpy = vi.spyOn(kms, 'getPublicKey').mockResolvedValueOnce({ ...otherPublic, keyId: firstArn });
    await expectArgumentError(provider.generateKey(), /generated duplicate key ID/);
    getPublicSpy.mockRestore();
    expect(provider.stateSnapshot()).toEqual({ activeKeyId: firstArn, retainedKeyIds: [], pendingKeyIds: [] });
    expect(await provider.signingKey()).toEqual(originalSigningKey);
    expect(await provider.jwk(originalSigningKey.kid)).toEqual(originalSigningKey);
    await expectArgumentError(provider.jwk(otherKid), /key not found/);

    // (c) Non-exact publicJwk fails closed if KMS returns different public material for an already-cached key ID.
    kms.addAlias('alias/first-a', firstArn);
    kms.addAlias('alias/first-b', firstArn);
    const getPublic = kms.getPublicKey.bind(kms);
    vi.spyOn(kms, 'getPublicKey').mockImplementation(async input => {
      if (input.keyId === 'alias/first-b') return { ...otherPublic, keyId: firstArn };
      return getPublic(input);
    });
    await expectArgumentError(AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'alias/first-a',
      retainedKeyIds: ['alias/first-b'],
      algorithm: 'ED25519_SHA_512',
    }), /public key changed unexpectedly/);
  });

  it('rolls back local state and cache if scheduleKeyDeletion fails during supersede()', async () => {
    const kms = new FakeAwsKms();
    await kms.addEd25519Key('active-key');
    await kms.addEd25519Key('old-key');
    const activeKid = await kms.publicKid('active-key');
    const oldKid = await kms.publicKid('old-key');
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'active-key',
      retainedKeyIds: ['old-key'],
      algorithm: 'ED25519_SHA_512',
      scheduleKeyDeletionOnPurge: true,
    });
    const kmsError = Object.assign(new Error('KMS deletion denied'), { name: 'AccessDeniedException' });
    vi.spyOn(kms, 'scheduleKeyDeletion').mockRejectedValueOnce(kmsError);

    await expect(provider.supersede(oldKid)).rejects.toBe(kmsError);
    expect(provider.stateSnapshot()).toEqual({
      activeKeyId: 'active-key',
      retainedKeyIds: ['old-key'],
      pendingKeyIds: [],
    });
    expect(await provider.listKeyIds()).toEqual([activeKid, oldKid]);
    expect((await provider.jwk(oldKid)).kid).toBe(oldKid);
  });

  it('rejects concurrent supersede() calls for the same key and calls scheduleKeyDeletion once', async () => {
    const kms = new FakeAwsKms();
    await kms.addEd25519Key('active-key');
    await kms.addEd25519Key('old-key');
    const activeKid = await kms.publicKid('active-key');
    const oldKid = await kms.publicKid('old-key');
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'active-key',
      retainedKeyIds: ['old-key'],
      algorithm: 'ED25519_SHA_512',
      scheduleKeyDeletionOnPurge: true,
    });

    let markStarted!: () => void;
    let releaseDeletion!: () => void;
    const started = new Promise<void>(resolve => { markStarted = resolve; });
    const release = new Promise<void>(resolve => { releaseDeletion = resolve; });
    const realDelete = kms.scheduleKeyDeletion.bind(kms);
    const deleteSpy = vi.spyOn(kms, 'scheduleKeyDeletion').mockImplementationOnce(async input => {
      markStarted();
      await release;
      return realDelete(input);
    });

    try {
      const first = provider.supersede(oldKid);
      await started;
      // While deletion is in flight, the key is already hidden and a second supersede() fails closed.
      expect(await provider.listKeyIds()).toEqual([activeKid]);
      await expectArgumentError(provider.jwk(oldKid), /key not found/);
      await expectArgumentError(provider.supersede(oldKid), /no retained key/);
      releaseDeletion();
      await first;
      expect(deleteSpy).toHaveBeenCalledTimes(1);
      expect(kms.deletedKeyIds).toEqual(['old-key']);
      expect(provider.stateSnapshot()).toEqual({
        activeKeyId: 'active-key',
        retainedKeyIds: [],
        pendingKeyIds: [],
      });
    } finally { releaseDeletion(); }
  });

  it('rejects supersede() while activate() is draining in-flight signing', async () => {
    const kms = new FakeAwsKms();
    await kms.addEd25519Key('active-key');
    await kms.addEd25519Key('retained-key');
    const retainedKid = await kms.publicKid('retained-key');
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'active-key',
      retainedKeyIds: ['retained-key'],
      algorithm: 'ED25519_SHA_512',
      scheduleKeyDeletionOnPurge: true,
    });
    const pendingKid = await provider.generateKey();

    let markStarted!: () => void;
    let releaseSign!: () => void;
    const started = new Promise<void>(resolve => { markStarted = resolve; });
    const release = new Promise<void>(resolve => { releaseSign = resolve; });
    const realSign = kms.sign.bind(kms);
    vi.spyOn(kms, 'sign').mockImplementationOnce(async input => {
      markStarted();
      await release;
      return realSign(input);
    });

    try {
      const signing = provider.sign(new Uint8Array([1, 2, 3]));
      await started;
      const activating = provider.activate(pendingKid);
      await expectArgumentError(provider.supersede(retainedKid), /activation is in progress/);
      expect(kms.deletedKeyIds).toEqual([]);
      releaseSign();
      await signing;
      await activating;
      await provider.supersede(retainedKid);
      expect(kms.deletedKeyIds).toEqual(['retained-key']);
    } finally { releaseSign(); }
  });

  it('validates sign response keyId via read-only lookup without polluting cache', async () => {
    const kms = new FakeAwsKms();
    const activeArn = 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111';
    const otherArn = 'arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222';
    await kms.addEd25519Key(activeArn);
    await kms.addEd25519Key(otherArn);
    kms.addAlias('alias/active', activeArn);
    const activeKid = await kms.publicKid(activeArn);
    const otherKid = await kms.publicKid(otherArn);
    const provider = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: activeArn,
      algorithm: 'ED25519_SHA_512',
    });
    const payload = new TextEncoder().encode('sign-response-check');
    const realSign = kms.sign.bind(kms);

    // (a) Response keyId names a different valid key -> rejects and never caches otherArn/otherKid.
    vi.spyOn(kms, 'sign').mockImplementationOnce(async input => ({
      ...(await realSign(input)),
      keyId: otherArn,
    }));
    await expectArgumentError(provider.sign(payload), /signed with unexpected key/);
    expect(await provider.listKeyIds()).toEqual([activeKid]);
    await expectArgumentError(provider.jwk(otherKid), /key not found/);
    expect(provider.stateSnapshot()).toEqual({
      activeKeyId: activeArn,
      retainedKeyIds: [],
      pendingKeyIds: [],
    });

    // (b) Response keyId is an alias resolving to the same canonical active key -> succeeds.
    vi.spyOn(kms, 'sign').mockImplementationOnce(async input => ({
      ...(await realSign(input)),
      keyId: 'alias/active',
    }));
    const sig = await provider.sign(payload);
    expect(await verifyWithKey(payload, sig, await provider.signingKey(), 'EdDSA')).toBe(true);
  });

  it('reloads a three-slot stateSnapshot (active, retained, pending) and routes all methods by thumbprint only', async () => {
    const kms = new FakeAwsKms();
    const activeArn = 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111';
    const retainedArn = 'arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222';
    const pendingArn = 'arn:aws:kms:us-east-1:111122223333:key/33333333-3333-4333-8333-333333333333';
    await kms.addEd25519Key(activeArn);
    await kms.addEd25519Key(retainedArn);
    await kms.addEd25519Key(pendingArn);
    const activeKid = await kms.publicKid(activeArn);
    const retainedKid = await kms.publicKid(retainedArn);
    const pendingKid = await kms.publicKid(pendingArn);

    const initial = await AwsKmsKeyProvider.load(kms, {
      activeKeyId: activeArn,
      retainedKeyIds: [retainedArn],
      pendingKeyIds: [pendingArn],
      algorithm: 'ED25519_SHA_512',
    });
    const provider = await AwsKmsKeyProvider.load(kms, {
      state: initial.stateSnapshot(),
      algorithm: 'ED25519_SHA_512',
    });

    expect(await provider.listKeyIds()).toEqual([activeKid, retainedKid]);
    expect((await provider.signingKey()).kid).toBe(activeKid);
    expect((await provider.jwk(activeKid)).kid).toBe(activeKid);
    expect((await provider.jwk(retainedKid)).kid).toBe(retainedKid);
    expect((await provider.jwk(pendingKid)).kid).toBe(pendingKid);

    const payload = new TextEncoder().encode('three-slot-reload');
    expect(await verifyWithKey(payload, await provider.sign(payload), await provider.jwk(activeKid), 'EdDSA')).toBe(true);
    expect(await verifyWithKey(payload, await provider.signKey(activeKid, payload), await provider.jwk(activeKid), 'EdDSA')).toBe(true);
    expect(await verifyWithKey(payload, await provider.signKey(pendingKid, payload), await provider.jwk(pendingKid), 'EdDSA')).toBe(true);
    await expectArgumentError(provider.signKey(retainedKid, payload), /key is not active or pending for signing/);

    // Raw KMS ARNs fail closed across every KeyProvider method.
    await expectArgumentError(provider.jwk(activeArn), /key not found/);
    await expectArgumentError(provider.signKey(activeArn, payload), /key is not active or pending for signing/);
    await expectArgumentError(provider.activate(pendingArn), /no pending key/);
    await expectArgumentError(provider.supersede(retainedArn), /no retained key/);
    await expectArgumentError(provider.purge(retainedArn), /no retained key/);

    await provider.activate(pendingKid);
    expect(await provider.listKeyIds()).toEqual([pendingKid, retainedKid, activeKid]);
    await provider.supersede(retainedKid);
    await provider.purge(activeKid);
    expect(await provider.listKeyIds()).toEqual([pendingKid]);
    expect(provider.stateSnapshot()).toEqual({
      activeKeyId: pendingArn,
      retainedKeyIds: [],
      pendingKeyIds: [],
    });
  });

  it('rejects unsupported algorithm or mismatched keySpec in load() before calling KMS', async () => {
    const kms = new FakeAwsKms();
    await kms.addEd25519Key('ed-key');
    await expectArgumentError(AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'ed-key',
      algorithm: 'ED25519_SHA_512',
      keySpec: 'ECC_NIST_P256',
    }), /does not match algorithm/);
    await expectArgumentError(AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'ed-key',
      algorithm: 'RSASSA_PSS_SHA_256' as never,
    }), /unsupported AWS KMS signing algorithm/);
    expect(kms.publicKeyInputs).toHaveLength(0);
  });

  it('rejects active key IDs that cannot be used as DNSid kids', async () => {
    const kms = new FakeAwsKms();
    await expectArgumentError(AwsKmsKeyProvider.load(kms, {
      activeKeyId: 'bad#kid',
      algorithm: 'ECDSA_SHA_256',
    }), /must not contain '#'/);
  });
});

describe('AwsSdkKmsFacade', () => {
  it('translates facade calls into AWS SDK v3 KMS commands', async () => {
    const client = new FakeAwsSdkClient();
    const facade = new AwsSdkKmsFacade(client as unknown as AwsSdkKmsClient);
    const publicKey = new Uint8Array([1, 2, 3]);
    const signature = new Uint8Array([4, 5, 6]);

    client.outputs.push(
      { KeyMetadata: { Arn: 'arn:aws:kms:us-east-1:111122223333:key/new-key', KeyId: 'new-key' } },
      {
        KeyId: 'key-1',
        PublicKey: publicKey,
        KeySpec: 'ECC_NIST_P256',
        KeyUsage: 'SIGN_VERIFY',
        SigningAlgorithms: ['ECDSA_SHA_256'],
      },
      {
        KeyId: 'key-1',
        Signature: signature,
        SigningAlgorithm: 'ECDSA_SHA_256',
      },
      {},
    );

    await expect(facade.createSigningKey({
      keySpec: 'ECC_NIST_P256',
      description: 'DNSid signing key',
      tags: { service: 'dnsid', env: 'test' },
    })).resolves.toEqual({ keyId: 'arn:aws:kms:us-east-1:111122223333:key/new-key' });
    await expect(facade.getPublicKey({ keyId: 'key-1' })).resolves.toEqual({
      keyId: 'key-1',
      publicKey,
      keySpec: 'ECC_NIST_P256',
      keyUsage: 'SIGN_VERIFY',
      signingAlgorithms: ['ECDSA_SHA_256'],
    });
    await expect(facade.sign({
      keyId: 'key-1',
      message: new Uint8Array([7, 8, 9]),
      signingAlgorithm: 'ECDSA_SHA_256',
      messageType: 'RAW',
    })).resolves.toEqual({
      keyId: 'key-1',
      signature,
      signingAlgorithm: 'ECDSA_SHA_256',
    });
    await expect(facade.scheduleKeyDeletion({
      keyId: 'old-key',
      pendingWindowInDays: 7,
    })).resolves.toBeUndefined();

    expect(client.commands.map(c => c.name)).toEqual([
      'CreateKeyCommand',
      'GetPublicKeyCommand',
      'SignCommand',
      'ScheduleKeyDeletionCommand',
    ]);
    expect(client.commands[0]!.input).toEqual({
      KeyUsage: 'SIGN_VERIFY',
      KeySpec: 'ECC_NIST_P256',
      Description: 'DNSid signing key',
      Tags: [
        { TagKey: 'service', TagValue: 'dnsid' },
        { TagKey: 'env', TagValue: 'test' },
      ],
    });
    expect(client.commands[1]!.input).toEqual({ KeyId: 'key-1' });
    expect(client.commands[2]!.input).toEqual({
      KeyId: 'key-1',
      Message: new Uint8Array([7, 8, 9]),
      MessageType: 'RAW',
      SigningAlgorithm: 'ECDSA_SHA_256',
    });
    expect(client.commands[3]!.input).toEqual({
      KeyId: 'old-key',
      PendingWindowInDays: 7,
    });
  });
});

async function generateP256KeyPair(): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  ) as CryptoKeyPair;
}

async function generateEd25519KeyPair(): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey(
    { name: 'Ed25519' } as AlgorithmIdentifier,
    true,
    ['sign', 'verify'],
  ) as CryptoKeyPair;
}

function joseEcdsaSignatureToDer(raw: Uint8Array, partLength: number): Uint8Array {
  const r = derInteger(raw.slice(0, partLength));
  const s = derInteger(raw.slice(partLength));
  const body = new Uint8Array(r.length + s.length);
  body.set(r, 0);
  body.set(s, r.length);
  return derSequence(body);
}

function derSequence(body: Uint8Array): Uint8Array {
  return new Uint8Array([0x30, ...derLength(body.length), ...body]);
}

function derInteger(raw: Uint8Array): Uint8Array {
  let value = raw;
  while (value.length > 0 && value[0] === 0) value = value.slice(1);
  if (value.length === 0) value = new Uint8Array([0]);
  if ((value[0]! & 0x80) !== 0) value = new Uint8Array([0, ...value]);
  return new Uint8Array([0x02, ...derLength(value.length), ...value]);
}

function derLength(length: number): number[] {
  if (length < 0x80) return [length];
  return [0x81, length];
}

function toArrayBuffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer && bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  return new Uint8Array(bytes);
}

class FakeAwsSdkClient {
  readonly commands: Array<{ name: string; input: unknown }> = [];
  readonly outputs: unknown[] = [];

  async send(command: { input: unknown; constructor: { name: string } }): Promise<unknown> {
    this.commands.push({ name: command.constructor.name, input: command.input });
    return this.outputs.shift();
  }
}

// Mode: fake-only. Existing-key faults, one immutable reference, no regional Cartesian product.
for (const fault of ['AccessDeniedException', 'DisabledException', 'NotFoundException', 'KMSInternalException']) {
  for (const boundary of ['open', 'sign']) {
    if (fault === 'AccessDeniedException' && boundary === 'open') continue; // existing functional read denial
    it(`Given ${fault}, When existing AWS ${boundary} fails, Then no result or replacement`, async () => {
      const ref = 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111';
      const client = new FakeAwsKms();
      await client.addEd25519Key(ref);
      const calls: string[] = [];
      const error = Object.assign(new Error(`${fault} selected ${ref}`), { name: fault });
      const read = client.getPublicKey.bind(client);
      vi.spyOn(client, 'getPublicKey').mockImplementation(async input => {
        calls.push(`read:${input.keyId}`);
        if (boundary === 'open') throw error;
        return read(input);
      });
      vi.spyOn(client, 'sign').mockImplementation(async input => {
        calls.push(`sign:${input.keyId}`);
        throw error;
      });
      const create = vi.spyOn(client, 'createSigningKey').mockImplementation(async () => { throw new Error('forbidden create'); });
      const deletion = vi.spyOn(client, 'scheduleKeyDeletion').mockImplementation(async () => { throw new Error('forbidden delete'); });
      const load = () => AwsKmsKeyProvider.load(client, { activeKeyId: ref, algorithm: 'ED25519_SHA_512' });
      const expected = [`read:${ref}`];
      if (boundary === 'open') await expect(load()).rejects.toBe(error);
      else {
        const provider = await load();
        const key = await provider.signingKey();
        const ids = await provider.listKeyIds();
        expect(key).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA' });
        expect(ids).toEqual([key.kid]);
        await expect(provider.sign(new Uint8Array([42]))).rejects.toBe(error);
        expect(await provider.signingKey()).toEqual(key);
        expect(await provider.listKeyIds()).toEqual(ids);
        expected.push(`sign:${ref}`);
      }
      expect(calls).toEqual(expected);
      expect(create).not.toHaveBeenCalled();
      expect(deletion).not.toHaveBeenCalled();
    });
  }
}
