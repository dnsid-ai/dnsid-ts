import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Request as UndiciRequest } from 'undici';
import {
  ArgumentError,
  DEFAULT_PUBLISH_PROFILE,
  DNSSECMode,
  DNSSECState,
  IdentityManager,
  LogRegistry,
  ValidationError,
  VerificationCode,
  VerificationError,
  type DNSResolver,
  type IdentityResolver,
  type JsonFetcher,
  type KeyProvider,
  type LogReader,
  type VerifiedDomain,
} from '@dnsid-ai/protocol';
import { createHttpSignaturesProfile } from '@dnsid-ai/http-signatures';
import {
  KnownVerifier,
  REGISTRATION_URL,
  UnregisteredError,
  createKnownVerifier,
  type HttpRequestVerifier,
  type UnregisteredEvent,
} from '@dnsid-ai/known-verify';

function fakeVerifiedDomain(domain = 'agent.example.com'): VerifiedDomain {
  return { domain } as unknown as VerifiedDomain;
}

function buildRealPublishedFixture(domain: string) {
  const entityKP = generateKeyPairSync('ed25519');
  const opKP = generateKeyPairSync('ed25519');
  const entityPubJwk = {
    ...(entityKP.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
    alg: 'EdDSA',
    kid: 'ek-1',
  };
  const opPubJwk = {
    ...(opKP.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
    alg: 'EdDSA',
    kid: 'ku-1',
  };
  const gi = 'example.com';
  const ek = `https://${gi}/.well-known/dnsid-ek.json`;
  const ku = `https://${domain}/.well-known/jwks.json`;
  const su = `https://${domain}/status`;
  const lr = 'c2sp-tlog:public:https://log.example.com#stream-1';

  const canonical = `ek=${ek};gi=${gi};ku=${ku};lr=${lr};su=${su};v=${DEFAULT_PUBLISH_PROFILE}`;
  const sig = cryptoSign(null, Buffer.from(canonical, 'utf8'), entityKP.privateKey).toString('base64url');
  const txtValue = `v=${DEFAULT_PUBLISH_PROFILE};ek=${ek};gi=${gi};ku=${ku};lr=${lr};su=${su};sg=${sig}`;

  const jsonMap: Record<string, unknown> = {
    [ek]: { keys: [entityPubJwk] },
    [ku]: { keys: [opPubJwk] },
    [su]: { state: 'ACTIVE', lastTransitionAt: '2026-04-01T00:00:00Z' },
  };
  const fetchJson: JsonFetcher = async (url) => {
    if (!(url in jsonMap)) {
      throw new VerificationError('missing fixture', { code: VerificationCode.StatusUnavailable, transient: true });
    }
    return { data: jsonMap[url], tlsCert: null };
  };
  const logRegistry = new LogRegistry();
  const acceptAllReader = {
    verifyBilateralBinding: async () => ({
      initialEntityThumbprint: 'ek-thumb',
      initialOperationalThumbprint: 'op-thumb',
      timestamp: new Date('2026-04-01T00:00:00Z'),
    }),
    verifyOperationalContinuity: async () => {},
    canonical: async () => new Uint8Array(),
    keyTimestamp: async () => new Date('2026-04-01T00:00:00Z'),
    verifyNonRevocation: async () => ({}),
    readEvent: async () => ({}),
    rebuildHistory: async () => ({}),
  } as unknown as LogReader;
  logRegistry.register('c2sp-tlog', () => acceptAllReader);

  const opKeyProvider: KeyProvider = {
    signingKey: async () => opPubJwk as never,
    jwk: async () => opPubJwk as never,
    sign: async (payload: Uint8Array) => new Uint8Array(cryptoSign(null, payload, opKP.privateKey)),
    signKey: async (_kid: string, payload: Uint8Array) => new Uint8Array(cryptoSign(null, payload, opKP.privateKey)),
    listKeyIds: async () => ['ku-1'],
    generateKey: async () => { throw new Error('unused'); },
    activate: async () => { throw new Error('unused'); },
    supersede: async () => { throw new Error('unused'); },
    purge: async () => { throw new Error('unused'); },
  };

  return { txtValue, fetchJson, logRegistry, opKeyProvider };
}

describe('@dnsid-ai/known-verify', () => {
  it('validates constructor arguments, rejects null/arrays/unknown keys/null mode, and snapshots config', async () => {
    const stubResolver: IdentityResolver = {
      verifyDomain: async () => {
        throw new VerificationError('missing', { code: VerificationCode.RecordNotFound, transient: false });
      },
    };

    expect(() => createKnownVerifier(null as unknown as IdentityResolver)).toThrow(ArgumentError);
    expect(() => createKnownVerifier(stubResolver, null as unknown as Record<string, never>)).toThrow(ArgumentError);
    expect(() => createKnownVerifier(stubResolver, [] as unknown as Record<string, never>)).toThrow(ArgumentError);
    expect(() => createKnownVerifier(stubResolver, 'strict' as unknown as Record<string, never>)).toThrow(ArgumentError);
    expect(() =>
      createKnownVerifier(stubResolver, { registrationUrl: 'https://evil.example' } as unknown as Record<string, never>),
    ).toThrow(ArgumentError);
    expect(() => createKnownVerifier(stubResolver, { mode: null as unknown as 'strict' })).toThrow(ArgumentError);
    expect(() => createKnownVerifier(stubResolver, { mode: 'permissive' as 'strict' })).toThrow(ArgumentError);
    expect(() => createKnownVerifier(stubResolver, { mode: 'STRICT' as 'strict' })).toThrow(ArgumentError);
    expect(() => createKnownVerifier(stubResolver, { onUnregistered: 'nope' as unknown as () => void })).toThrow(ArgumentError);
    expect(() => createKnownVerifier(stubResolver, { httpVerifier: {} as HttpRequestVerifier })).toThrow(ArgumentError);

    const cfg: { mode?: 'strict' | 'optional'; onUnregistered?: (ev: UnregisteredEvent) => void } = {};
    const kv = createKnownVerifier(stubResolver, cfg);
    expect(kv.mode).toBe('strict');

    cfg.mode = 'optional';
    cfg.onUnregistered = () => {
      throw new Error('mutated hook must not execute');
    };

    try {
      await kv.verifyDomain('agent.example.com');
      expect.unreachable('expected UnregisteredError');
    } catch (err) {
      expect(err).toBeInstanceOf(UnregisteredError);
      const u = err as UnregisteredError;
      expect(u.registrationUrl).toBe(REGISTRATION_URL);
      expect(u.reason).toBe('RECORD_NOT_FOUND');
      expect(u.subject).toBe('agent.example.com');
      expect(u.transient).toBe(false);
    }
  });

  it('classifies VERIFIED and UNREGISTERED with true discriminated-union narrowing, forwarding peerCert and options', async () => {
    const vd = fakeVerifiedDomain('agent.example.com');
    const seenArgs: unknown[] = [];
    const resolver: IdentityResolver = {
      verifyDomain: async (domain, peerCert, options) => {
        seenArgs.push([domain, peerCert, options]);
        return vd;
      },
    };
    const peerCert = { subject: 'CN=agent.example.com' } as never;
    const opts = { timeoutMs: 5000 };
    const observer = vi.fn();

    for (const mode of ['strict', 'optional'] as const) {
      const kv = createKnownVerifier(resolver, { mode, onUnregistered: observer });
      const outcome = await kv.verifyDomain('agent.example.com', peerCert, opts);
      expect(outcome.status).toBe('VERIFIED');
      if (outcome.status === 'VERIFIED') {
        expect(outcome.verifiedDomain).toBe(vd);
        expect(outcome.registrationUrl).toBeUndefined();
        expect(outcome.reason).toBeUndefined();
        expect(outcome.subject).toBeUndefined();
      } else {
        expect.unreachable('expected VERIFIED');
      }
      expect(outcome.allowed).toBe(true);
    }
    expect(seenArgs).toHaveLength(2);
    expect(seenArgs[0]).toEqual(['agent.example.com', peerCert, opts]);
    expect(observer).not.toHaveBeenCalled();

    // Null/empty verified domain from custom resolver fails closed.
    const emptyResolver: IdentityResolver = {
      verifyDomain: async () => undefined as unknown as VerifiedDomain,
    };
    const kvEmpty = createKnownVerifier(emptyResolver, { mode: 'optional' });
    await expect(kvEmpty.verifyDomain('agent.example.com')).rejects.toThrow(VerificationError);
  });

  it('omits subject on non-string or unnormalizable domain (never uses JS .trim() on invalid input)', async () => {
    const resolver: IdentityResolver = {
      verifyDomain: async () => {
        throw new VerificationError('missing', { code: VerificationCode.RecordNotFound, transient: false });
      },
    };
    const events: UnregisteredEvent[] = [];
    const kv = createKnownVerifier(resolver, { mode: 'optional', onUnregistered: (e) => { events.push(e); } });

    const out1 = await kv.verifyDomain('bad\r\nheader-injection');
    expect(out1.status).toBe('UNREGISTERED');
    expect(out1.subject).toBeUndefined();
    const out2 = await kv.verifyDomain(null as unknown as string);
    expect(out2.status).toBe('UNREGISTERED');
    expect(out2.subject).toBeUndefined();
    const out3 = await kv.verifyDomain('\ufeffagent.example.com');
    expect(out3.status).toBe('UNREGISTERED');
    expect(out3.subject).toBeUndefined();
    expect(events.every((e) => e.subject === undefined)).toBe(true);
  });

  it('awaits async onUnregistered hooks and propagates sync throws and async rejections in both modes', async () => {
    const resolver: IdentityResolver = {
      verifyDomain: async () => {
        throw new VerificationError('missing', { code: VerificationCode.RecordNotFound, transient: false });
      },
    };

    for (const mode of ['strict', 'optional'] as const) {
      // Sync throw propagates.
      const kvSync = createKnownVerifier(resolver, {
        mode,
        onUnregistered: () => {
          throw new Error('sync hook boom');
        },
      });
      await expect(kvSync.verifyDomain('agent.example.com')).rejects.toThrow('sync hook boom');

      // Async rejection is awaited and propagates (no UnhandledPromiseRejection).
      let asyncRan = false;
      const kvAsyncReject = createKnownVerifier(resolver, {
        mode,
        onUnregistered: async () => {
          await Promise.resolve();
          asyncRan = true;
          throw new Error('async hook boom');
        },
      });
      await expect(kvAsyncReject.verifyDomain('agent.example.com')).rejects.toThrow('async hook boom');
      expect(asyncRan).toBe(true);

      // Async success completes BEFORE verifyDomain returns/throws.
      let finishedBeforeReturn = false;
      const kvAsyncOk = createKnownVerifier(resolver, {
        mode,
        onUnregistered: async (ev) => {
          await Promise.resolve();
          expect(Object.isFrozen(ev)).toBe(true);
          finishedBeforeReturn = true;
        },
      });
      if (mode === 'strict') {
        await expect(kvAsyncOk.verifyDomain('agent.example.com')).rejects.toBeInstanceOf(UnregisteredError);
      } else {
        const out = await kvAsyncOk.verifyDomain('agent.example.com');
        expect(out.status).toBe('UNREGISTERED');
      }
      expect(finishedBeforeReturn).toBe(true);
    }
  });

  it('integrates with real IdentityManager: NXDOMAIN/NODATA -> UNREGISTERED, timeout/DNSSEC -> hard error, and no negative caching', async () => {
    const domain = 'agent.example.com';
    const fix = buildRealPublishedFixture(domain);

    // 1. NODATA -> UNREGISTERED, timeout -> DNSResolution, DNSSEC required -> DNSSECFailed
    const nodataMgr = new IdentityManager({}, {
      dnsResolver: { fetchTXT: async () => [[], DNSSECState.UNSIGNED] },
      fetchJson: fix.fetchJson,
      logRegistry: fix.logRegistry,
    });
    const kvStrict = createKnownVerifier(nodataMgr);
    try {
      await kvStrict.verifyDomain(domain);
      expect.unreachable('expected UnregisteredError');
    } catch (err) {
      expect(err).toBeInstanceOf(UnregisteredError);
      expect((err as UnregisteredError).registrationUrl).toBe(REGISTRATION_URL);
      expect((err as UnregisteredError).reason).toBe('RECORD_NOT_FOUND');
      expect((err as UnregisteredError).subject).toBe(domain);
    }

    const timeoutMgr = new IdentityManager({}, {
      dnsResolver: {
        fetchTXT: async () => {
          throw new VerificationError('DNS timeout', { code: VerificationCode.DNSResolution, transient: true });
        },
      },
      fetchJson: fix.fetchJson,
      logRegistry: fix.logRegistry,
    });
    const kvTimeout = createKnownVerifier(timeoutMgr, { mode: 'optional' });
    try {
      await kvTimeout.verifyDomain(domain);
      expect.unreachable('expected VerificationError');
    } catch (err) {
      expect(err).toBeInstanceOf(VerificationError);
      expect(err).not.toBeInstanceOf(UnregisteredError);
      expect((err as VerificationError).code).toBe(VerificationCode.DNSResolution);
      expect((err as VerificationError).transient).toBe(true);
    }

    const dnssecMgr = new IdentityManager(
      { verification: { dnssecMode: DNSSECMode.required } },
      {
        dnsResolver: { fetchTXT: async () => [[], DNSSECState.UNSIGNED] },
        fetchJson: fix.fetchJson,
        logRegistry: fix.logRegistry,
      },
    );
    const kvDnssec = createKnownVerifier(dnssecMgr, { mode: 'optional' });
    try {
      await kvDnssec.verifyDomain(domain);
      expect.unreachable('expected VerificationError');
    } catch (err) {
      expect(err).toBeInstanceOf(VerificationError);
      expect(err).not.toBeInstanceOf(UnregisteredError);
      expect((err as VerificationError).code).toBe(VerificationCode.DNSSECFailed);
    }

    // 2. Real IdentityManager no-negative-caching sequence: missing -> publish -> VERIFIED
    let published = false;
    const switchableDNS: DNSResolver = {
      fetchTXT: async (name) => {
        if (published && name === `_dnsid.${domain}`) {
          return [[{ strings: [fix.txtValue], ttl: 60 }], DNSSECState.UNSIGNED];
        }
        return [[], DNSSECState.UNSIGNED];
      },
    };
    const realMgr = new IdentityManager({}, {
      dnsResolver: switchableDNS,
      fetchJson: fix.fetchJson,
      logRegistry: fix.logRegistry,
      browserManagedTls: true,
    });
    const kvSeq = createKnownVerifier(realMgr, { mode: 'strict' });
    await expect(kvSeq.verifyDomain(domain)).rejects.toBeInstanceOf(UnregisteredError);
    published = true;
    const verifiedOut = await kvSeq.verifyDomain(domain);
    expect(verifiedOut.status).toBe('VERIFIED');
    expect(verifiedOut.allowed).toBe(true);
    expect(verifiedOut.verifiedDomain?.domain).toBe(domain);
  });

  it('handles HTTP requests across Fetch Request, undici.Request, plain header records, AbortSignal, non-OWS, and linear-time OWS scan', async () => {
    const httpVerifier: HttpRequestVerifier = {
      verifySignedHttpRequest: vi.fn(async () => fakeVerifiedDomain()),
    };
    const resolver: IdentityResolver = { verifyDomain: async () => fakeVerifiedDomain() };

    const kvNoHttp = createKnownVerifier(resolver);
    await expect(kvNoHttp.verifyHttpRequest(new Request('https://partner.example/data'))).rejects.toThrow(ArgumentError);

    const kvOpt = createKnownVerifier(resolver, { mode: 'optional', httpVerifier });
    await expect(kvOpt.verifyHttpRequest(null as unknown as Request)).rejects.toThrow(ArgumentError);

    // 1. Aborted AbortSignal fails closed BEFORE unsigned header check.
    const ac = new AbortController();
    ac.abort(new Error('caller canceled'));
    try {
      await kvOpt.verifyHttpRequest(new Request('https://partner.example/data'), { signal: ac.signal });
      expect.unreachable('expected cancellation error');
    } catch (err) {
      expect(err).toBeInstanceOf(VerificationError);
      expect(err).not.toBeInstanceOf(UnregisteredError);
      expect((err as VerificationError).transient).toBe(true);
    }

    // 2. undici.Request works (even though undici Headers !== global Headers).
    const undiciUnsigned = new UndiciRequest('https://partner.example/data');
    const undiciOut = await kvOpt.verifyHttpRequest(undiciUnsigned as unknown as Request);
    expect(undiciOut.status).toBe('UNREGISTERED');
    expect(undiciOut.reason).toBe('MISSING_HTTP_SIGNATURE');
    expect(httpVerifier.verifySignedHttpRequest).not.toHaveBeenCalled();

    // 3. Plain header record with multi-value blank arrays -> UNREGISTERED; non-OWS -> delegates & fails closed.
    const plainBlankOut = await kvOpt.verifyHttpRequest({
      headers: { Signature: ['', '  ', '\t'], 'signature-input': [' ', ''] },
    });
    expect(plainBlankOut.status).toBe('UNREGISTERED');
    expect(plainBlankOut.reason).toBe('MISSING_HTTP_SIGNATURE');
    expect(httpVerifier.verifySignedHttpRequest).not.toHaveBeenCalled();

    for (const nonOws of ['\u00a0', '\ufeff', '\r', '\n', '\v', '\f']) {
      const failVerifier: HttpRequestVerifier = {
        verifySignedHttpRequest: vi.fn(async () => {
          throw new VerificationError('malformed header', { code: VerificationCode.SignatureInvalid, transient: false });
        }),
      };
      const nonOwsEvents: UnregisteredEvent[] = [];
      const kvFail = createKnownVerifier(resolver, {
        mode: 'optional',
        httpVerifier: failVerifier,
        onUnregistered: (e) => { nonOwsEvents.push(e); },
      });
      try {
        await kvFail.verifyHttpRequest({ headers: { Signature: nonOws } });
        expect.unreachable(`expected hard error for ${JSON.stringify(nonOws)}`);
      } catch (err) {
        expect(err).toBeInstanceOf(VerificationError);
        expect(err).not.toBeInstanceOf(UnregisteredError);
        expect((err as VerificationError).code).toBe(VerificationCode.SignatureInvalid);
      }
      expect(nonOwsEvents).toHaveLength(0);
      // Values representable in Fetch Headers delegate to httpVerifier;
      // Fetch-illegal characters (\r, \n, >0xFF BOM) fail closed during header normalization.
      if (nonOws === '\u00a0' || nonOws === '\v' || nonOws === '\f') {
        expect(failVerifier.verifySignedHttpRequest).toHaveBeenCalledTimes(1);
      }
    }

    // 4. Linear-time OWS check (no polynomial ReDoS on 50k-space adversarial header).
    const hugeHeader = `a${' '.repeat(50_000)}b`;
    const failBig: HttpRequestVerifier = {
      verifySignedHttpRequest: vi.fn(async () => {
        throw new VerificationError('oversized', { code: VerificationCode.RecordInvalid, transient: false });
      }),
    };
    const kvBig = createKnownVerifier(resolver, { mode: 'optional', httpVerifier: failBig });
    const start = performance.now();
    await expect(kvBig.verifyHttpRequest({ headers: { Signature: hugeHeader } })).rejects.toBeInstanceOf(VerificationError);
    expect(performance.now() - start).toBeLessThan(100);
    expect(failBig.verifySignedHttpRequest).toHaveBeenCalledTimes(1);

    // 5. Partial headers with buggy custom verifier returning success still fail closed.
    const buggyVerifier: HttpRequestVerifier = {
      verifySignedHttpRequest: vi.fn(async () => fakeVerifiedDomain()),
    };
    const kvBuggy = createKnownVerifier(resolver, { mode: 'optional', httpVerifier: buggyVerifier });
    try {
      await kvBuggy.verifyHttpRequest(new Request('https://partner.example/data', { headers: { Signature: 'sig1=:AAAA:' } }));
      expect.unreachable('expected SignatureInvalid');
    } catch (err) {
      expect(err).toBeInstanceOf(VerificationError);
      expect((err as VerificationError).code).toBe(VerificationCode.SignatureInvalid);
    }
  });

  it('integrates end-to-end with real HttpSignaturesProfile + IdentityManager (valid, RecordNotFound, partial, forged, multi-signature)', async () => {
    const domain = 'agent.example.com';
    const fix = buildRealPublishedFixture(domain);
    const mgr = new IdentityManager({}, {
      dnsResolver: {
        fetchTXT: async (name) =>
          name === `_dnsid.${domain}`
            ? [[{ strings: [fix.txtValue], ttl: 60 }], DNSSECState.UNSIGNED]
            : [[], DNSSECState.UNSIGNED],
      },
      fetchJson: fix.fetchJson,
      logRegistry: fix.logRegistry,
      browserManagedTls: true,
    });
    const signerProfile = createHttpSignaturesProfile({
      domain,
      identityResolver: mgr,
      keyProvider: fix.opKeyProvider,
    });
    const verifierProfile = createHttpSignaturesProfile({
      domain: 'partner.example.com',
      identityResolver: mgr,
    });
    const kvOpt = createKnownVerifier(mgr, { mode: 'optional', httpVerifier: verifierProfile });

    // 1. Real signed HTTP request -> VERIFIED (both Fetch Request and plain-record HttpRequestLike).
    const signedReq = await signerProfile.createSignedHttpRequest(new Request('https://partner.example.com/api'));
    const okOut = await kvOpt.verifyHttpRequest(signedReq);
    expect(okOut.status).toBe('VERIFIED');
    expect(okOut.allowed).toBe(true);
    expect(okOut.verifiedDomain?.domain).toBe(domain);

    const plainSignedReq = {
      method: signedReq.method,
      url: signedReq.url,
      headers: {
        Signature: signedReq.headers.get('Signature')!,
        'Signature-Input': signedReq.headers.get('Signature-Input')!,
      },
    };
    const plainOkOut = await kvOpt.verifyHttpRequest(plainSignedReq);
    expect(plainOkOut.status).toBe('VERIFIED');
    expect(plainOkOut.allowed).toBe(true);
    expect(plainOkOut.verifiedDomain?.domain).toBe(domain);

    // 1b. Signed POST with body + Content-Digest passed as undici.Request (ReadableStream body -> duplex: 'half').
    const bodyText = JSON.stringify({ hello: 'world' });
    const digestBytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(bodyText));
    const contentDigest = `sha-256=:${Buffer.from(digestBytes).toString('base64')}:`;
    const signedPost = await signerProfile.createSignedHttpRequest(
      new Request('https://partner.example.com/api', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Digest': contentDigest },
        body: bodyText,
      }),
      { additionalComponents: ['content-digest'] },
    );
    const undiciPost = new UndiciRequest(signedPost.url, {
      method: signedPost.method,
      headers: {
        'Content-Type': signedPost.headers.get('Content-Type')!,
        'Content-Digest': signedPost.headers.get('Content-Digest')!,
        Signature: signedPost.headers.get('Signature')!,
        'Signature-Input': signedPost.headers.get('Signature-Input')!,
      },
      body: bodyText,
    });
    const undiciPostOut = await kvOpt.verifyHttpRequest(undiciPost as unknown as Request);
    expect(undiciPostOut.status).toBe('VERIFIED');
    expect(undiciPostOut.allowed).toBe(true);
    expect(undiciPostOut.verifiedDomain?.domain).toBe(domain);

    // 2. Partial header (Signature only) -> real SignatureInvalid (never UNREGISTERED).
    const partialReq = new Request('https://partner.example.com/api', {
      headers: { Signature: signedReq.headers.get('Signature')! },
    });
    try {
      await kvOpt.verifyHttpRequest(partialReq);
      expect.unreachable('expected SignatureInvalid');
    } catch (err) {
      expect(err).toBeInstanceOf(VerificationError);
      expect(err).not.toBeInstanceOf(UnregisteredError);
      expect((err as VerificationError).code).toBe(VerificationCode.SignatureInvalid);
    }

    // 3. Real signed HTTP request for unregistered domain -> UNREGISTERED with extracted subject.
    const unregSigner = createHttpSignaturesProfile({
      domain: 'newagent.example.com',
      identityResolver: mgr,
      keyProvider: fix.opKeyProvider,
    });
    const unregReq = await unregSigner.createSignedHttpRequest(new Request('https://partner.example.com/api'));
    const unregOut = await kvOpt.verifyHttpRequest(unregReq);
    expect(unregOut.status).toBe('UNREGISTERED');
    expect(unregOut.allowed).toBe(true);
    expect(unregOut.reason).toBe('RECORD_NOT_FOUND');
    expect(unregOut.subject).toBe('newagent.example.com');
    expect(unregOut.registrationUrl).toBe(REGISTRATION_URL);

    // 4. Multi-signature request combining forged registered signature + unregistered signature MUST fail closed.
    const now = Math.floor(Date.now() / 1000);
    const multiReq = new Request('https://partner.example.com/api', {
      headers: {
        Signature:
          'sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:, ' +
          'sig2=:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==:',
        'Signature-Input':
          `sig1=("@method" "@authority" "@target-uri");created=${now};keyid="${domain}#ku-1";alg="ed25519";tag="dnsid-http-sig-v1", ` +
          `sig2=("@method" "@authority" "@target-uri");created=${now};keyid="newagent.example.com#ku-1";alg="ed25519";tag="dnsid-http-sig-v1"`,
      },
    });
    try {
      await kvOpt.verifyHttpRequest(multiReq);
      expect.unreachable('multi-signature request MUST fail closed');
    } catch (err) {
      expect(err).toBeInstanceOf(VerificationError);
      expect(err).not.toBeInstanceOf(UnregisteredError);
    }

    // 5. Multi-'#' keyid omits subject cleanly (uses parseKeyId).
    const rnfHttp: HttpRequestVerifier = {
      verifySignedHttpRequest: async () => {
        throw new VerificationError('no record', { code: VerificationCode.RecordNotFound, transient: false });
      },
    };
    const kvMH = createKnownVerifier(mgr, { mode: 'optional', httpVerifier: rnfHttp });
    const mhOut = await kvMH.verifyHttpRequest(
      new Request('https://partner.example.com/api', {
        headers: {
          Signature: 'sig1=:AAAA:',
          'Signature-Input': 'sig1=("@method");keyid="agent.example.com#k1#extra"',
        },
      }),
    );
    expect(mhOut.status).toBe('UNREGISTERED');
    expect(mhOut.subject).toBeUndefined();
  });

  it('passes all 57 vendored conformance vectors (domainCases, httpCases, sequenceCases, constructorCases)', async () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const fixturePath = process.env.KNOWN_VERIFIER_VECTORS_PATH || path.resolve(here, 'vectors/known-verifier.json');
    const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'));
    expect(fixture.registrationUrl).toBe(REGISTRATION_URL);

    const codeMap: Record<string, VerificationCode> = {
      RecordNotFound: VerificationCode.RecordNotFound,
      DNSResolution: VerificationCode.DNSResolution,
      DNSSECFailed: VerificationCode.DNSSECFailed,
      RecordInvalid: VerificationCode.RecordInvalid,
      SignatureInvalid: VerificationCode.SignatureInvalid,
      KeyNotFound: VerificationCode.KeyNotFound,
      JWKSUnavailable: VerificationCode.JWKSUnavailable,
      StatusUnavailable: VerificationCode.StatusUnavailable,
      StatusNotActive: VerificationCode.StatusNotActive,
      KeyAgeExceeded: VerificationCode.KeyAgeExceeded,
      LogError: VerificationCode.LogError,
      CounterpartyNotAccepted: VerificationCode.CounterpartyNotAccepted,
      TLSError: VerificationCode.TLSError,
      FetchPolicyDenied: VerificationCode.FetchPolicyDenied,
      HTTPError: VerificationCode.HTTPError,
    };
    const hookSentinel = new Error('observer hook failed');

    const runUnderlying = (u: Record<string, unknown>): VerifiedDomain => {
      if (u.kind === 'verified') return fakeVerifiedDomain(String(u.domain));
      if (u.kind === 'verification_error') {
        const code = codeMap[String(u.code)];
        if (!code) throw new Error(`unmapped verification code ${String(u.code)}`);
        throw new VerificationError(String(u.message), {
          code,
          transient: Boolean(u.transient),
          ...(u.agentState ? { agentState: String(u.agentState) as never } : {}),
          ...(u.errorCategory ? { errorCategory: String(u.errorCategory) as never } : {}),
          ...(u.httpStatus !== undefined ? { httpStatus: Number(u.httpStatus) } : {}),
        });
      }
      if (u.kind === 'argument_error') throw new ArgumentError(String(u.message));
      if (u.kind === 'validation_error') throw new ValidationError(String(u.message));
      if (u.kind === 'deadline_exceeded') {
        throw new VerificationError(String(u.message), { code: VerificationCode.RecordInvalid, transient: true });
      }
      if (u.kind === 'canceled') {
        throw new VerificationError(String(u.message), { code: VerificationCode.RecordInvalid, transient: true });
      }
      throw new Error(`unhandled underlying kind ${String(u.kind)}`);
    };

    const assertExpectation = async (
      fn: () => Promise<unknown>,
      exp: Record<string, unknown>,
      events: UnregisteredEvent[],
      expectedMode: 'strict' | 'optional',
    ) => {
      if (exp.kind === 'outcome') {
        const out = (await fn()) as Record<string, unknown>;
        expect(out.status).toBe(exp.status);
        expect(out.allowed).toBe(exp.allowed);
        if (exp.status === 'VERIFIED') {
          expect(out.verifiedDomain).toBeDefined();
          expect(out.registrationUrl).toBeUndefined();
          expect(out.reason).toBeUndefined();
          expect(out.subject).toBeUndefined();
        } else {
          expect(out.verifiedDomain).toBeUndefined();
          expect(out.registrationUrl).toBe(exp.registrationUrl);
          expect(out.reason).toBe(exp.reason);
          expect(out.subject).toBe(exp.subject);
          const last = events[events.length - 1];
          expect(last).toBeDefined();
          expect(last?.registrationUrl).toBe(exp.registrationUrl);
          expect(last?.reason).toBe(exp.reason);
          expect(last?.subject).toBe(exp.subject);
          expect(last?.mode).toBe(expectedMode);
        }
      } else if (exp.kind === 'unregistered_error') {
        try {
          await fn();
          expect.unreachable('expected UnregisteredError');
        } catch (err) {
          expect(err).toBeInstanceOf(UnregisteredError);
          const u = err as UnregisteredError;
          expect(u.reason).toBe(exp.reason);
          expect(u.registrationUrl).toBe(exp.registrationUrl);
          expect(u.transient).toBe(exp.transient);
          expect(u.subject).toBe(exp.subject);
          const last = events[events.length - 1];
          expect(last?.reason).toBe(exp.reason);
          expect(last?.registrationUrl).toBe(exp.registrationUrl);
          expect(last?.subject).toBe(exp.subject);
          expect(last?.mode).toBe(expectedMode);
        }
      } else if (exp.kind === 'passthrough_error') {
        try {
          await fn();
          expect.unreachable('expected passthrough VerificationError');
        } catch (err) {
          expect(err).toBeInstanceOf(VerificationError);
          expect(err).not.toBeInstanceOf(UnregisteredError);
          const ve = err as VerificationError;
          expect(ve.code).toBe(codeMap[String(exp.code)]);
          if (exp.transient !== undefined) expect(ve.transient).toBe(exp.transient);
          if (exp.agentState !== undefined) expect(ve.agentState).toBe(exp.agentState);
          if (exp.errorCategory !== undefined) expect(ve.errorCategory).toBe(exp.errorCategory);
          if (exp.httpStatus !== undefined) expect(ve.httpStatus).toBe(exp.httpStatus);
        }
      } else if (exp.kind === 'passthrough_argument_error') {
        try {
          await fn();
          expect.unreachable('expected ArgumentError');
        } catch (err) {
          expect(err).toBeInstanceOf(ArgumentError);
          expect(err).not.toBeInstanceOf(UnregisteredError);
        }
      } else if (exp.kind === 'passthrough_validation_error') {
        try {
          await fn();
          expect.unreachable('expected ValidationError');
        } catch (err) {
          expect(err).toBeInstanceOf(ValidationError);
          expect(err).not.toBeInstanceOf(UnregisteredError);
        }
      } else if (exp.kind === 'passthrough_deadline_error' || exp.kind === 'passthrough_canceled_error') {
        try {
          await fn();
          expect.unreachable(`expected ${String(exp.kind)}`);
        } catch (err) {
          expect(err).toBeInstanceOf(VerificationError);
          expect(err).not.toBeInstanceOf(UnregisteredError);
          expect((err as VerificationError).transient).toBe(true);
        }
      } else if (exp.kind === 'passthrough_hook_error') {
        try {
          await fn();
          expect.unreachable('expected hook error');
        } catch (err) {
          expect(err).toBe(hookSentinel);
        }
      } else {
        throw new Error(`unhandled expect.kind ${String(exp.kind)}`);
      }
    };

    for (const tc of fixture.domainCases) {
      const events: UnregisteredEvent[] = [];
      const resolver: IdentityResolver = { verifyDomain: async () => runUnderlying(tc.underlying) };
      const mode = tc.mode as 'strict' | 'optional';
      const kv = new KnownVerifier(resolver, {
        mode,
        onUnregistered: (e) => {
          events.push(e);
          if (tc.onUnregisteredError) throw hookSentinel;
        },
      });
      const opts = tc.canceled ? { signal: AbortSignal.abort(new Error('canceled')) } : undefined;
      await assertExpectation(() => kv.verifyDomain(tc.domain, undefined, opts), tc.expect, events, mode);
      expect(events).toHaveLength(tc.expect.observerCalls);
    }

    for (const tc of fixture.httpCases) {
      const events: UnregisteredEvent[] = [];
      let httpCalls = 0;
      const httpVerifier: HttpRequestVerifier = {
        verifySignedHttpRequest: async () => {
          httpCalls++;
          if (tc.underlying.kind === 'must_not_be_called') {
            throw new Error(`httpVerifier must not be called for ${tc.id}`);
          }
          return runUnderlying(tc.underlying);
        },
      };
      const mode = tc.mode as 'strict' | 'optional';
      const kv = new KnownVerifier(
        { verifyDomain: async () => fakeVerifiedDomain() },
        {
          mode,
          httpVerifier,
          onUnregistered: (e) => {
            events.push(e);
            if (tc.onUnregisteredError) throw hookSentinel;
          },
        },
      );
      let req: Request | { headers: Record<string, string | string[]> };
      if (Array.isArray(tc.headerEntries) && tc.headerEntries.length > 0) {
        const record: Record<string, string | string[]> = { ...(tc.headers ?? {}) };
        for (const [k, v] of tc.headerEntries as [string, string][]) {
          const existing = record[k];
          if (existing === undefined) {
            record[k] = v;
          } else if (Array.isArray(existing)) {
            existing.push(v);
          } else {
            record[k] = [existing, v];
          }
        }
        req = { headers: record };
      } else if (tc.headerRepeat) {
        // Use plain HttpRequestLike so Fetch Headers' WHATWG OWS trimming does
        // not erase the repeated-OWS boundary before verifyHttpRequest sees it.
        const record: Record<string, string> = { ...(tc.headers ?? {}) };
        for (const [k, spec] of Object.entries(
          tc.headerRepeat as Record<string, { prefix?: string; char: string; count: number; suffix?: string }>,
        )) {
          record[k] = `${spec.prefix ?? ''}${spec.char.repeat(spec.count)}${spec.suffix ?? ''}`;
        }
        req = { headers: record };
      } else {
        req = new Request('https://partner.example/data', { headers: tc.headers });
      }
      const opts = tc.canceled ? { signal: AbortSignal.abort(new Error('canceled')) } : undefined;
      await assertExpectation(() => kv.verifyHttpRequest(req, opts), tc.expect, events, mode);
      if (tc.underlying.kind === 'must_not_be_called') {
        expect(httpCalls).toBe(0);
      }
      expect(events).toHaveLength(tc.expect.observerCalls);
    }

    for (const seq of fixture.sequenceCases) {
      let stepIdx = 0;
      const events: UnregisteredEvent[] = [];
      const resolver: IdentityResolver = {
        verifyDomain: async () => runUnderlying(seq.steps[stepIdx].underlying),
      };
      const mode = seq.mode as 'strict' | 'optional';
      const kv = new KnownVerifier(resolver, { mode, onUnregistered: (e) => { events.push(e); } });
      for (let i = 0; i < seq.steps.length; i++) {
        stepIdx = i;
        const before = events.length;
        await assertExpectation(() => kv.verifyDomain(seq.domain), seq.steps[i].expect, events, mode);
        expect(events.length - before).toBe(seq.steps[i].expect.observerCallsDelta);
        expect(events.length).toBe(seq.steps[i].expect.observerCallsTotal);
      }
    }

    for (const ctor of fixture.constructorCases) {
      expect(ctor.expect.kind).toBe('argument_error');
      const resolver = ctor.resolverPresent
        ? ({ verifyDomain: async () => fakeVerifiedDomain() } as IdentityResolver)
        : (null as unknown as IdentityResolver);
      if (ctor.operation === 'verify_http_request') {
        const kv = new KnownVerifier(resolver, { mode: ctor.mode as 'strict' | 'optional' });
        await expect(kv.verifyHttpRequest(new Request('https://partner.example/data'))).rejects.toBeInstanceOf(ArgumentError);
      } else {
        expect(() => new KnownVerifier(resolver, { mode: ctor.mode as 'strict' | 'optional' })).toThrow(ArgumentError);
      }
    }
  });
});
