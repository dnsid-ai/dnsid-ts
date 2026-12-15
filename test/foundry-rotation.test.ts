import { createHash, createPublicKey } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { RegistryRequestError, PreparedEventSubmissionError } from '@dnsid-ai/registry';
import { create, SigningPaused } from '@dnsid-ai/foundry';
import { jwkThumbprint, VerificationError, VerificationCode, ManagedKeyRotationActivationError } from '@dnsid-ai/sdk';
import { canonicalBytes, parseC2spEventEntry, prepareC2spTlogEventForSigning } from '@dnsid-ai/log-c2sp-tlog';
import { Deadline } from '../packages/foundry/src/errors.ts';
import { AwsSdkKmsFacade } from '@dnsid-ai/key-aws';
import { DOMAIN, LR, ORG, foundryFixture } from './helpers/foundry.ts';

afterEach(() => vi.restoreAllMocks());

describe('Foundry rotation', () => {
  it.each(['ku', 'log', 'submission', 'aws-restart', 'activation-crash', 'rejected', 'prepare-denied', 'provider-change', 'rejected-http', 'prepare-503', 'prepare-429', 'generate-denied', 'rejected-new-ku', 'rejected-terminal-log'] as const)('waits for %s and resumes the same rotation', async lag => {
    const directory = await mkdtemp(join(tmpdir(), 'foundry-rotation-'));
    try {
      const f = await foundryFixture(directory);
      const aws = lag === 'aws-restart';
      const kms = new Map([['original', f.operationalKey.kid]]);
      if (aws) {
        f.options.keyProvider = undefined;
        f.options.providerReference = { deployment: 'primary' };
        f.options.config!.keySource = { provider: 'aws-kms', keyRef: 'original' };
        vi.spyOn(AwsSdkKmsFacade.prototype, 'createSigningKey').mockImplementation(async () => {
          kms.set('next', await f.provider.generateKey());
          return { keyId: 'next' };
        });
        vi.spyOn(AwsSdkKmsFacade.prototype, 'getPublicKey').mockImplementation(async ({ keyId }) => ({
          keyId, keyUsage: 'SIGN_VERIFY', keySpec: 'ECC_NIST_EDWARDS25519', signingAlgorithms: ['ED25519_SHA_512'],
          publicKey: createPublicKey({ format: 'jwk', key: { ...await f.provider.jwk(kms.get(keyId)!) } }).export({ format: 'der', type: 'spki' }),
        }));
        vi.spyOn(AwsSdkKmsFacade.prototype, 'sign').mockImplementation(async ({ keyId, message }) =>
          ({ keyId, signature: await f.provider.signKey(kms.get(keyId)!, message) }));
      }
      let id = await create('agent', f.options).then(id => id.active());
      if (lag === 'activation-crash') {
        const activate = f.provider.activate.bind(f.provider);
        vi.spyOn(f.provider, 'activate').mockImplementationOnce(async kid => { await activate(kid); throw new Error('process stopped after activation'); });
      }
      const oldKid = f.operationalKey.kid;
      const generate = vi.spyOn(f.provider, 'generateKey');
      if (lag === 'generate-denied') generate.mockRejectedValueOnce(new Error('KMS CreateKey denied'));
      if (lag === 'rejected-terminal-log') {
        const read = vi.mocked(f.reader.verifyNonRevocation).getMockImplementation()!;
        vi.mocked(f.reader.verifyNonRevocation).mockImplementation(async (...args) => ({ ...await read(...args), loggedState: 'REVOKED' }));
      }
      let visible = false;
      let entry: Awaited<ReturnType<typeof parseC2spEventEntry>>;
      let preparations = 0;
      f.registry.prepareKeyRotation = vi.fn(async (domain, request) => {
        if ((lag === 'prepare-503' || lag === 'prepare-429') && preparations++ === 0) {
          throw new RegistryRequestError(Number(lag.slice(8)), 'REQUEST_FAILED', 'try later');
        }
        if (lag === 'prepare-denied') throw new RegistryRequestError(403, 'FORBIDDEN', 'preparation denied');
        return { entryBytes: canonicalBytes(prepareC2spTlogEventForSigning({
        type: 'KEY_ROTATION', domain, previousOperationalKid: oldKid, previousOperationalThumbprint: request.previousKeyId,
        newOperationalKid: request.publicKey.kid, newOperationalAlg: request.publicKey.alg!,
        newOperationalPublicKey: request.publicKey, newOperationalThumbprint: await jwkThumbprint(request.publicKey), timestamp: new Date('2026-07-27T12:00:00Z'),
      }, LR, { sequence: 1, previousEventId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', previousStateHash: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }).envelope) }; });
      const submissions: Uint8Array[] = [];
      f.registry.submitPreparedEvent = vi.fn<NonNullable<typeof f.registry.submitPreparedEvent>>(async (_domain, bytes) => {
        submissions.push(bytes.slice());
        entry = await parseC2spEventEntry(bytes);
        if (lag === 'rejected-http') throw new PreparedEventSubmissionError({ httpStatus: 422, code: 'TLOG_INVALID_ENTRY',
          state: 'rejected', retryable: false, retryWithSameBytes: false, message: 'invalid entry' });
        if (lag === 'rejected-new-ku') f.publicKey = JSON.parse(Buffer.from(bytes).toString()).new_ku;
        if (lag === 'rejected' || lag === 'rejected-new-ku' || lag === 'rejected-terminal-log') return { state: 'rejected', entryHash: createHash('sha256').update(bytes).digest('hex'), errorCode: 'TLOG_INVALID_ENTRY' };
        if (lag !== 'ku' || visible) f.publicKey = JSON.parse(Buffer.from(bytes).toString()).new_ku;
        return { state: (lag === 'submission' || lag === 'provider-change' || aws) && !visible ? 'pending' : 'accepted', index: 1, logRef: `${LR}@1`,
          keyId: JSON.parse(Buffer.from(bytes).toString()).new_ku.kid, entryHash: createHash('sha256').update(bytes).digest('hex') };
      });
      vi.mocked(f.reader.readEvent).mockImplementation(async () => {
        if (lag === 'log' && !visible) throw new VerificationError('not integrated', { code: VerificationCode.LogError, transient: true });
        return entry;
      });
      const wait = vi.spyOn(Deadline.prototype, 'wait').mockImplementation(async () => {
        if (['rejected', 'rejected-http', 'prepare-denied', 'generate-denied', 'rejected-new-ku', 'rejected-terminal-log'].includes(lag)) throw new Error('permanent failure must not poll');
        if (lag === 'provider-change' || aws) throw new Error('stop after pending submission');
        await expect(id.sign(new Uint8Array([1]))).rejects.toBeInstanceOf(SigningPaused);
        if (lag === 'activation-crash' && !visible) { visible = true; throw new Error('process stopped'); }
        visible = true;
        if (entry) f.publicKey = JSON.parse(Buffer.from(submissions[0]!).toString()).new_ku;
      });
      if (lag === 'activation-crash') {
        await expect(id.rotate()).rejects.toMatchObject({ cause: expect.any(ManagedKeyRotationActivationError) });
        id = await create('agent', f.options);
        await expect(id.sign(new Uint8Array([1]))).rejects.toBeInstanceOf(SigningPaused);
      }
      if (aws) {
        const stale = await create('agent', f.options);
        await expect(id.rotate()).rejects.toThrow('stop after pending submission');
        await expect(stale.rotate()).rejects.toThrow('AWS provider state changed');
        await expect(create('agent', { ...f.options, providerReference: { deployment: 'other' } })).rejects.toMatchObject({ category: 'binding' });
        const config = { ...f.options.config, keySource: { ...f.options.config!.keySource, keyRef: 'other' } };
        await expect(create('agent', { ...f.options, config })).rejects.toMatchObject({ category: 'binding' });
        await expect(create('agent', { ...f.options, keyProvider: f.provider })).rejects.toMatchObject({ category: 'binding' });
        id = await create('agent', f.options);
        await expect(id.sign(new Uint8Array([1]))).rejects.toBeInstanceOf(SigningPaused);
        visible = true;
      }
      if (lag === 'provider-change') {
        await expect(id.rotate()).rejects.toThrow('stop after pending submission');
        id = await create('agent', { ...f.options, providerReference: { provider: 'changed' } });
        wait.mockClear();
        await expect(id.rotate()).rejects.toMatchObject({ category: 'binding', message: 'rotation provider changed' });
        expect(wait).not.toHaveBeenCalled();
        await expect(id.sign(new Uint8Array([1]))).rejects.toBeInstanceOf(SigningPaused);
        return;
      }
      if (lag === 'rejected-new-ku' || lag === 'rejected-terminal-log') {
        await expect(id.rotate()).rejects.toMatchObject({ category: 'resumable', resumable: true });
        expect(wait).not.toHaveBeenCalled();
        await expect(id.sign(new Uint8Array([1]))).rejects.toBeInstanceOf(SigningPaused);
        return;
      }
      if (lag === 'rejected' || lag === 'rejected-http' || lag === 'prepare-denied' || lag === 'generate-denied') {
        await expect(id.rotate()).rejects.toThrow();
        expect(wait).not.toHaveBeenCalled();
        expect(await id.sign(new Uint8Array([1]))).toBeInstanceOf(Uint8Array);
        const reopened = await create('agent', f.options);
        expect(await reopened.sign(new Uint8Array([1]))).toBeInstanceOf(Uint8Array);
        await reopened.active();
        return;
      }
      const result = await id.rotate();
      expect(result).toEqual({ success: true, newKid: aws ? kms.get('next') : (await f.provider.signingKey()).kid, oldKid });
      expect(result.newKid).not.toBe(oldKid);
      expect(generate).toHaveBeenCalledOnce();
      for (const bytes of submissions) expect(bytes).toEqual(submissions[0]);
      expect(await f.provider.jwk(oldKid)).toEqual(f.operationalKey);
      expect(await id.sign(new Uint8Array([1]))).toBeInstanceOf(Uint8Array);
      const reopened = await create('agent', f.options);
      expect(await reopened.sign(new Uint8Array([1]))).toBeInstanceOf(Uint8Array);
      if (aws) {
        expect(AwsSdkKmsFacade.prototype.sign).toHaveBeenLastCalledWith(expect.objectContaining({ keyId: 'next' }));
        // A temporary loss of access to a retained key must not overwrite recovery state.
        kms.delete('original');
        await expect(create('agent', f.options)).rejects.toThrow('key not found');
        kms.set('original', oldKid);
        await expect(create('agent', f.options)).resolves.toMatchObject({ domain: DOMAIN });
        expect(generate).toHaveBeenCalledOnce();
        const key = { name: 'agent', registryUrl: f.registry.registryUrl, organizationId: ORG };
        await f.options.store!.withLock(key, new Deadline(5000), async tx => {
          const saved = (await tx.load())!;
          expect(saved.keySource).toEqual(f.options.providerReference);
          expect(saved.providerState).toEqual({ activeKeyId: 'next', retainedKeyIds: ['original'], pendingKeyIds: [] });
          await tx.save({ ...saved, providerState: { ...(saved.providerState as object), extra: true } });
        });
        await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'storage' });
      }
    } finally { await rm(directory, { recursive: true, force: true }); }
  });
});
