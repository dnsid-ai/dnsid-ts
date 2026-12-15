import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { GetPublicKeyCommand, KMSClient, SignCommand } from '@aws-sdk/client-kms';
import { create, SigningPaused } from '@dnsid-ai/foundry';
import {
  AwsKmsKeyProvider,
  type AwsKmsCreateSigningKeyInput,
  type AwsKmsFacade,
  type AwsKmsGetPublicKeyInput,
  type AwsKmsSignInput,
} from '@dnsid-ai/key-aws';
import { JoseProfile, jwkThumbprint } from '@dnsid-ai/sdk';
import { canonicalBytes, parseC2spEventEntry, prepareC2spTlogEventForSigning, signedC2spEntryBytes } from '@dnsid-ai/log-c2sp-tlog';
import { withTemp } from './helpers/cli-directory.ts';
import { DOMAIN, LR, ORG, foundryFixture } from './helpers/foundry.ts';

const FIRST_ARN = 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111';
const SECOND_ARN = 'arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222';
const STORE_KEY = { registryUrl: 'https://registry.example', organizationId: ORG, name: 'agent' };

// Public RFC 8032 section 7.1 test seeds; private material stays inside the fake KMS client.
const FIRST_SEED = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const SECOND_SEED = '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb';

interface Ed25519Material {
  privateKey: ReturnType<typeof createPrivateKey>;
  publicKey: ReturnType<typeof createPublicKey>;
  spki: Uint8Array;
  x: string;
  thumbprint: string;
}

function ed25519Material(seedHex: string): Ed25519Material {
  const privateKey = createPrivateKey({
    key: Buffer.from(`302e020100300506032b657004220420${seedHex}`, 'hex'),
    format: 'der',
    type: 'pkcs8',
  });
  const publicKey = createPublicKey(privateKey);
  const x = publicKey.export({ format: 'jwk' }).x!;
  // Independent RFC 7638 SHA-256 thumbprint oracle (not derived from the provider under test).
  const thumbprint = createHash('sha256')
    .update(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x }))
    .digest('base64url');
  return {
    privateKey,
    publicKey,
    spki: new Uint8Array(publicKey.export({ format: 'der', type: 'spki' })),
    x,
    thumbprint,
  };
}

class FakeEd25519AwsKms implements AwsKmsFacade {
  readonly signCalls: AwsKmsSignInput[] = [];
  readonly publicKeyCalls: AwsKmsGetPublicKeyInput[] = [];
  readonly createCalls: AwsKmsCreateSigningKeyInput[] = [];
  private readonly keys = new Map<string, Ed25519Material>();
  private readonly pendingArns: Array<{ arn: string; material: Ed25519Material }>;

  constructor(initial: Array<{ arn: string; material: Ed25519Material }>, pending: Array<{ arn: string; material: Ed25519Material }> = []) {
    for (const entry of initial) this.keys.set(entry.arn, entry.material);
    this.pendingArns = [...pending];
  }

  async createSigningKey(input: AwsKmsCreateSigningKeyInput): Promise<{ keyId: string }> {
    this.createCalls.push(input);
    const next = this.pendingArns.shift();
    if (!next) throw new Error('unexpected KMS createSigningKey call');
    this.keys.set(next.arn, next.material);
    return { keyId: next.arn };
  }

  async getPublicKey(input: AwsKmsGetPublicKeyInput) {
    this.publicKeyCalls.push(input);
    const material = this.keys.get(input.keyId);
    if (!material) throw new Error(`missing fake KMS key: ${input.keyId}`);
    return {
      keyId: input.keyId,
      publicKey: material.spki,
      keySpec: 'ECC_NIST_EDWARDS25519',
      keyUsage: 'SIGN_VERIFY',
      signingAlgorithms: ['ED25519_SHA_512'],
    };
  }

  async sign(input: AwsKmsSignInput) {
    this.signCalls.push(input);
    const material = this.keys.get(input.keyId);
    if (!material) throw new Error(`missing fake KMS key: ${input.keyId}`);
    expect(input.signingAlgorithm).toBe('ED25519_SHA_512');
    expect(input.messageType).toBe('RAW');
    return {
      keyId: input.keyId,
      signature: new Uint8Array(sign(null, input.message, material.privateKey)),
      signingAlgorithm: 'ED25519_SHA_512',
    };
  }
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Foundry with AwsKmsKeyProvider', () => {
  it('creates, activates, signs with RFC 7638 thumbprint kid, retains KMS ARN in state, and reopens cleanly', async () => {
    const first = ed25519Material(FIRST_SEED);
    const fakeKms = new FakeEd25519AwsKms([{ arn: FIRST_ARN, material: first }]);
    const provider = await AwsKmsKeyProvider.load(fakeKms, {
      activeKeyId: FIRST_ARN,
      algorithm: 'ED25519_SHA_512',
    });

    expect(provider.stateSnapshot()).toEqual({
      activeKeyId: FIRST_ARN,
      retainedKeyIds: [],
      pendingKeyIds: [],
    });
    expect((await provider.signingKey()).kid).toBe(first.thumbprint);
    expect((await provider.signingKey()).kid).not.toBe(FIRST_ARN);

    await withTemp(async root => {
      const f = await foundryFixture(root, undefined, provider);
      const options = {
        ...f.options,
        providerReference: { provider: 'aws-kms', keyRef: FIRST_ARN },
      };

      const id = await create('agent', options);
      expect(id.domain).toBe(DOMAIN);
      await expect(id.sign(new Uint8Array([1, 2, 3]))).rejects.toBeInstanceOf(SigningPaused);

      // Verify registration request and persisted recovery document use the RFC 7638 thumbprint kid.
      const registerInput = vi.mocked(f.registry.registerLiveAgent).mock.calls[0]![0];
      expect(registerInput.publicKeyJwk.kid).toBe(first.thumbprint);
      expect(registerInput.publicKeyJwk.kid).not.toBe(FIRST_ARN);

      const savedBeforeActive = JSON.parse(Buffer.from(await options.store!.export(STORE_KEY)).toString());
      expect(savedBeforeActive.initialPublicKey.kid).toBe(first.thumbprint);
      expect(savedBeforeActive.initialPublicKey.kid).not.toBe(FIRST_ARN);
      expect(savedBeforeActive.creationInput.public_key.kid).toBe(first.thumbprint);

      // Complete issuance and verify public readiness.
      expect(await id.active()).toBe(id);
      expect(id.state).toBe('ACTIVE');

      const submittedBytes = vi.mocked(f.registry.submitPreparedEvent).mock.calls[0]![1];
      const submittedEnvelope = JSON.parse(Buffer.from(submittedBytes).toString()) as {
        ku: { kid: string; x: string };
        sigs: { op: { kid: string; sig: string } };
      };
      expect(submittedEnvelope.ku.kid).toBe(first.thumbprint);
      expect(submittedEnvelope.sigs.op.kid).toBe(first.thumbprint);
      expect(submittedEnvelope.sigs.op.kid).not.toBe(FIRST_ARN);
      expect(verify(
        null,
        signedC2spEntryBytes(submittedBytes),
        first.publicKey,
        Buffer.from(submittedEnvelope.sigs.op.sig, 'base64url'),
      )).toBe(true);

      // Provider state still retains the canonical AWS KMS ARN, and KMS received the ARN on Sign.
      expect(provider.stateSnapshot().activeKeyId).toBe(FIRST_ARN);
      expect(fakeKms.signCalls.every(call => call.keyId === FIRST_ARN)).toBe(true);

      // Raw application signing and JOSE JWT signing verify against the public key and carry the thumbprint kid.
      const payload = new TextEncoder().encode('foundry-aws-kms-signed-payload');
      const rawSig = await id.sign(payload);
      expect(rawSig).toHaveLength(64);
      expect(verify(null, payload, first.publicKey, rawSig)).toBe(true);
      expect(verify(null, new TextEncoder().encode('tampered'), first.publicKey, rawSig)).toBe(false);

      const jwt = await JoseProfile.fromIdentityManager(id.identityManager()).createJWT({ audience: DOMAIN });
      const [headerPart, payloadPart, sigPart] = jwt.split('.');
      const header = JSON.parse(Buffer.from(headerPart!, 'base64url').toString()) as { alg: string; kid: string };
      expect(header.alg).toBe('EdDSA');
      expect(header.kid).toBe(first.thumbprint);
      expect(header.kid).not.toBe(FIRST_ARN);
      expect(verify(null, Buffer.from(`${headerPart}.${payloadPart}`), first.publicKey, Buffer.from(sigPart!, 'base64url'))).toBe(true);

      // Persisted state after active() retains the RFC 7638 thumbprint kid.
      const savedComplete = JSON.parse(Buffer.from(await options.store!.export(STORE_KEY)).toString());
      expect(savedComplete.phase).toBe('complete');
      expect(savedComplete.initialPublicKey.kid).toBe(first.thumbprint);

      // Reopen using a fresh AwsKmsKeyProvider loaded from provider.stateSnapshot().
      const reopenedProvider = await AwsKmsKeyProvider.load(fakeKms, {
        state: provider.stateSnapshot(),
        algorithm: 'ED25519_SHA_512',
      });
      expect(reopenedProvider.stateSnapshot().activeKeyId).toBe(FIRST_ARN);
      expect((await reopenedProvider.signingKey()).kid).toBe(first.thumbprint);

      const reopened = await create('agent', { ...options, keyProvider: reopenedProvider });
      expect(reopened.domain).toBe(DOMAIN);
      const reopenedSig = await reopened.sign(payload);
      expect(verify(null, payload, first.publicKey, reopenedSig)).toBe(true);
      await reopened.active();
      expect(reopened.state).toBe('ACTIVE');
    });
  });

  it('supports KMS-first AwsKmsKeyProvider.create() -> activate() -> Foundry create()/active()/rotate()', async () => {
    const first = ed25519Material(FIRST_SEED);
    const second = ed25519Material(SECOND_SEED);
    const fakeKms = new FakeEd25519AwsKms([], [
      { arn: FIRST_ARN, material: first },
      { arn: SECOND_ARN, material: second },
    ]);

    const created = await AwsKmsKeyProvider.create(fakeKms, { algorithm: 'ED25519_SHA_512' });
    expect(created.kid).toBe(first.thumbprint);
    expect(created.keyRef).toBe(FIRST_ARN);
    expect(created.kid).not.toBe(created.keyRef);
    expect(created.provider.stateSnapshot()).toEqual({
      activeKeyId: '',
      retainedKeyIds: [],
      pendingKeyIds: [FIRST_ARN],
    });

    await created.provider.activate(created.kid);
    expect(created.provider.stateSnapshot().activeKeyId).toBe(FIRST_ARN);

    await withTemp(async root => {
      const f = await foundryFixture(root, undefined, created.provider);
      const options = {
        ...f.options,
        providerReference: { provider: 'aws-kms', keyRef: created.keyRef },
      };

      const id = await create('agent', options);
      await id.active();

      let rotatedEntry: Awaited<ReturnType<typeof parseC2spEventEntry>> | undefined;
      f.registry.prepareKeyRotation = vi.fn(async (domain, request) => {
        expect(request.publicKey.kid).toBe(second.thumbprint);
        expect(request.publicKey.kid).not.toBe(SECOND_ARN);
        return {
          entryBytes: canonicalBytes(prepareC2spTlogEventForSigning({
            type: 'KEY_ROTATION',
            domain,
            previousOperationalKid: first.thumbprint,
            previousOperationalThumbprint: request.previousKeyId,
            newOperationalKid: request.publicKey.kid,
            newOperationalAlg: request.publicKey.alg!,
            newOperationalPublicKey: request.publicKey,
            newOperationalThumbprint: await jwkThumbprint(request.publicKey),
            timestamp: new Date('2026-10-27T12:00:00Z'),
          }, LR, {
            sequence: 1,
            previousEventId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            previousStateHash: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          }).envelope),
        };
      });
      f.registry.submitPreparedEvent = vi.fn(async (_domain, bytes) => {
        rotatedEntry = await parseC2spEventEntry(bytes);
        const parsed = JSON.parse(Buffer.from(bytes).toString()) as { new_ku: typeof f.publicKey };
        f.publicKey = parsed.new_ku;
        return {
          state: 'accepted' as const,
          index: 1,
          logRef: `${LR}@1`,
          keyId: parsed.new_ku.kid,
          entryHash: createHash('sha256').update(bytes).digest('hex'),
        };
      });
      vi.mocked(f.reader.readEvent).mockImplementation(async () => rotatedEntry!);

      const rotated = await id.rotate();
      expect(rotated).toEqual({ success: true, oldKid: first.thumbprint, newKid: second.thumbprint });
      expect(created.provider.stateSnapshot()).toEqual({
        activeKeyId: SECOND_ARN,
        retainedKeyIds: [FIRST_ARN],
        pendingKeyIds: [],
      });

      const payload = new TextEncoder().encode('post-rotation-aws-kms');
      const sig = await id.sign(payload);
      expect(verify(null, payload, second.publicKey, sig)).toBe(true);
      expect(verify(null, payload, first.publicKey, sig)).toBe(false);

      // Reopen after rotation from persisted AwsKmsKeyState snapshot.
      const reopenedProvider = await AwsKmsKeyProvider.load(fakeKms, {
        state: created.provider.stateSnapshot(),
        algorithm: 'ED25519_SHA_512',
      });
      const reopened = await create('agent', { ...options, keyProvider: reopenedProvider });
      expect(verify(null, payload, second.publicKey, await reopened.sign(payload))).toBe(true);
    });
  });

  it('creates and reopens through Foundry config-driven keySource.provider=aws-kms', async () => {
    const first = ed25519Material(FIRST_SEED);
    const rpc = vi.spyOn(KMSClient.prototype, 'send').mockImplementation(async command => {
      if (command instanceof GetPublicKeyCommand) {
        expect(command.input.KeyId).toBe(FIRST_ARN);
        return {
          KeyId: FIRST_ARN,
          PublicKey: first.spki,
          KeySpec: 'ECC_NIST_EDWARDS25519',
          KeyUsage: 'SIGN_VERIFY',
          SigningAlgorithms: ['ED25519_SHA_512'],
        };
      }
      if (command instanceof SignCommand) {
        expect(command.input.KeyId).toBe(FIRST_ARN);
        expect(command.input.SigningAlgorithm).toBe('ED25519_SHA_512');
        expect(command.input.MessageType).toBe('RAW');
        return {
          KeyId: FIRST_ARN,
          SigningAlgorithm: 'ED25519_SHA_512',
          Signature: new Uint8Array(sign(null, command.input.Message!, first.privateKey)),
        };
      }
      throw new Error(`unexpected AWS KMS command: ${command.constructor.name}`);
    });

    try {
      const seedProvider = await AwsKmsKeyProvider.load(new FakeEd25519AwsKms([{ arn: FIRST_ARN, material: first }]), {
        activeKeyId: FIRST_ARN,
        algorithm: 'ED25519_SHA_512',
      });
      await withTemp(async root => {
        const f = await foundryFixture(root, undefined, seedProvider);
        const configOptions = {
          ...f.options,
          keyProvider: undefined,
          providerReference: undefined,
          config: {
            ...f.options.config,
            keySource: {
              provider: 'aws-kms' as const,
              keyRef: FIRST_ARN,
              settings: { region: 'us-east-1', algorithm: 'EdDSA' },
            },
          },
        };

        const id = await create('agent', configOptions);
        await id.active();
        const saved = JSON.parse(Buffer.from(await configOptions.store!.export(STORE_KEY)).toString());
        expect(saved.initialPublicKey.kid).toBe(first.thumbprint);
        expect(saved.initialPublicKey.kid).not.toBe(FIRST_ARN);
        expect(saved.keySource).toEqual({
          provider: 'aws-kms',
          keyRef: FIRST_ARN,
          settings: { region: 'us-east-1', algorithm: 'EdDSA' },
        });

        const payload = new TextEncoder().encode('config-driven-aws-kms');
        expect(verify(null, payload, first.publicKey, await id.sign(payload))).toBe(true);

        const reopened = await create('agent', configOptions);
        expect(verify(null, payload, first.publicKey, await reopened.sign(payload))).toBe(true);
      });
    } finally {
      rpc.mockRestore();
    }
  });
});
