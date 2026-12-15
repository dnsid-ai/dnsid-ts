import { describe, expect, it, vi } from 'vitest';
import { attachDPoPProof, createDPoPProof, readDPoPResourceResponse, verifyDPoPProof } from '@dnsid-ai/jose';
import { jwkThumbprint, parseCompactJws, toBase64Url } from '@dnsid-ai/protocol';
import { LocalKeyProvider } from '@dnsid-ai/sdk/node';

const uri = 'https://api.example.com/items';
const request = { purpose: 'standalone', method: 'GET', uri } as const;

describe('DPoP', () => {
  it('checks the request and nonce before recording a proof for replay protection', async () => {
    const keyProvider = await LocalKeyProvider.generate('ES256');
    const proof = await createDPoPProof({ ...request, keyProvider, nonce: 'issued' });
    const checkAndRecord = vi.fn().mockReturnValueOnce(true).mockReturnValue(false);
    const opts = { ...request, headers: [['DPoP', proof]] as const, checkAndRecord, expectedNonce: 'issued' };
    const tampered = proof.slice(0, proof.lastIndexOf('.') + 1) + 'A'.repeat(86);
    await expect(verifyDPoPProof({ ...opts, headers: [['DPoP', tampered]] })).rejects.toThrow('invalid signature');
    await expect(verifyDPoPProof({ ...opts, method: 'POST' })).rejects.toThrow('request mismatch');
    await expect(verifyDPoPProof({ ...opts, uri: `${uri}/other` })).rejects.toThrow('request mismatch');
    await expect(verifyDPoPProof({ ...opts, expectedNonce: undefined })).rejects.toThrow('nonce mismatch');
    await expect(verifyDPoPProof({ ...opts, expectedNonce: 'other' })).rejects.toThrow('nonce mismatch');
    expect(checkAndRecord).not.toHaveBeenCalled();

    const { claims, jkt } = await verifyDPoPProof(opts);
    await expect(verifyDPoPProof(opts)).rejects.toThrow('replayed proof');
    expect(checkAndRecord.mock.calls.map(([key]) => key)).toEqual(Array(2).fill(JSON.stringify([jkt, claims.jti])));
  });

  it('rejects signed proofs with the wrong type, algorithm or private key material', async () => {
    const keyProvider = await LocalKeyProvider.generate('ES256');
    const { header, parts } = parseCompactJws(await createDPoPProof({ ...request, keyProvider }));
    const encoder = new TextEncoder();
    for (const [change, reason] of [
      [{ typ: 'JWT' }, 'invalid protected header'],
      [{ alg: 'EdDSA' }, 'invalid protected header'],
      [{ jwk: { ...header.jwk as object, d: 'private' } }, 'invalid public key material'],
    ] as const) {
      const encoded = toBase64Url(encoder.encode(JSON.stringify({ ...header, ...change })));
      const input = `${encoded}.${parts[1]}`;
      const signature = await keyProvider.sign(encoder.encode(input));
      const proof = `${input}.${toBase64Url(new Uint8Array(signature))}`;
      await expect(verifyDPoPProof({ ...request, headers: [['DPoP', proof]], checkAndRecord: () => true }))
        .rejects.toThrow(reason);
    }
  });

  it('requires ath at resources and rejects Bearer credentials at the token endpoint', async () => {
    const keyProvider = await LocalKeyProvider.generate('ES256');
    const proof = await createDPoPProof({ ...request, keyProvider, purpose: 'token-endpoint' });
    const opts = { ...request, checkAndRecord: () => true };
    await expect(verifyDPoPProof({
      ...opts, purpose: 'protected-resource', headers: [['DPoP', proof], ['Authorization', 'DPoP token']],
      validateToken: vi.fn(),
    })).rejects.toThrow('missing ath');
    await expect(verifyDPoPProof({
      ...opts, purpose: 'token-endpoint', headers: [['DPoP', proof], ['Authorization', 'Bearer token']],
    })).rejects.toThrow('unexpected access token');
  });

  it('enforces the default age and clock skew limits', async () => {
    const keyProvider = await LocalKeyProvider.generate('ES256');
    const start = 1_800_000_000_000;
    const clock = vi.spyOn(Date, 'now').mockReturnValue(start);
    try {
      const proof = await createDPoPProof({ ...request, keyProvider });
      const opts = { ...request, headers: [['DPoP', proof]] as const, checkAndRecord: () => true };
      for (const offset of [-30, 120]) {
        clock.mockReturnValue(start + offset * 1000);
        await expect(verifyDPoPProof(opts)).resolves.toBeDefined();
      }
      for (const offset of [-31, 121]) {
        clock.mockReturnValue(start + offset * 1000);
        await expect(verifyDPoPProof(opts)).rejects.toThrow('stale proof');
      }
    } finally {
      clock.mockRestore();
    }
  });

  it('checks policy and nonce callbacks before recording the custom replay key', async () => {
    const keyProvider = await LocalKeyProvider.generate('ES256');
    const proof = await createDPoPProof({ ...request, keyProvider, nonce: 'issued' });
    const checkAndRecord = vi.fn(() => true);
    const opts = { ...request, headers: [['DPoP', proof]] as const, expectedNonce: 'issued', checkAndRecord };
    for (const hook of ['beforeSignature', 'afterSignature']) {
      for (const result of [false, { validUntil: 0 }]) {
        await expect(verifyDPoPProof({ ...opts, policy: { [hook]: () => result } }))
          .rejects.toThrow('check failed or expired');
      }
    }
    await expect(verifyDPoPProof({ ...opts, expectedNonce: () => false })).rejects.toThrow('check failed or expired');
    expect(checkAndRecord).not.toHaveBeenCalled();

    const { claims } = await verifyDPoPProof({
      ...opts, expectedNonce: nonce => nonce === 'issued',
      policy: { replayKey: proof => `custom:${proof.claims.jti}` },
    });
    expect(checkAndRecord).toHaveBeenCalledWith(`custom:${claims.jti}`, expect.any(Number), expect.any(AbortSignal));
  });

  it('binds a resource proof to the challenge, access token and proof key', async () => {
    const keyProvider = await LocalKeyProvider.generate('EdDSA');
    const jkt = await jwkThumbprint(await keyProvider.signingKey());
    const resource = new Request(`${uri}?page=2`);
    const state = readDPoPResourceResponse(resource, new Response(null, {
      status: 401, headers: {
        'WWW-Authenticate': 'Bearer realm="api", DPoP error="use_dpop_nonce", algs="EdDSA"',
        'DPoP-Nonce': 'retry',
      },
    }));
    expect(state).toMatchObject({ nonce: 'retry', algorithms: ['EdDSA'], error: 'use_dpop_nonce' });
    const signer = { keyProvider, accessToken: 'token', expectedJkt: jkt, state };
    await expect(attachDPoPProof(resource, { ...signer, expectedJkt: 'other' })).rejects.toThrow('credential key mismatch');
    await expect(attachDPoPProof(resource, { ...signer, state: { ...state, algorithms: ['ES256'] } }))
      .rejects.toThrow('algorithm not accepted by recipient');
    const signed = await attachDPoPProof(resource, signer);
    expect(signed.headers.get('Authorization')).toBe('DPoP token');
    const evidence = { jkt, validUntil: Date.now() / 1000 + 60 };
    const opts = {
      purpose: 'protected-resource' as const, method: 'GET', uri, headers: signed.headers,
      expectedNonce: 'retry', validateToken: () => evidence, checkAndRecord: () => true,
    };
    await expect(verifyDPoPProof(opts)).resolves.toMatchObject({ jkt, claims: { htu: uri } });
    const headers = new Headers(signed.headers);
    headers.set('Authorization', 'DPoP other');
    await expect(verifyDPoPProof({ ...opts, headers })).rejects.toThrow('token hash mismatch');
    await expect(verifyDPoPProof({ ...opts, validateToken: () => ({ ...evidence, jkt: 'other' }) }))
      .rejects.toThrow('token key mismatch');
  });
});
