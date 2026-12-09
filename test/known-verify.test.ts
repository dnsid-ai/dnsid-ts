import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  ArgumentError,
  DNSSECMode,
  DNSSECState,
  IdentityManager,
  VerificationCode,
  VerificationError,
  type DNSResolver,
  type IdentityResolver,
  type VerifiedDomain,
} from '@dnsid-ai/protocol';
import { createHttpSignaturesProfile } from '@dnsid-ai/http-signatures';
import {
  createKnownVerifier,
  KnownVerifier,
  REGISTRATION_URL,
  UnregisteredError,
  type GateMode,
  type HttpRequestVerifier,
  type KnownVerifierConfig,
  type UnregisteredEvent,
} from '@dnsid-ai/known-verify';

const fakeVerifiedDomain = { domain: 'agent.example.com' } as unknown as VerifiedDomain;

describe('@dnsid-ai/known-verify', () => {
  describe('constructor validation & config ownership', () => {
    it('rejects missing resolver with ArgumentError', () => {
      expect(() => createKnownVerifier(null as unknown as IdentityResolver)).toThrow(ArgumentError);
    });

    it('rejects unknown gate mode with ArgumentError', () => {
      const resolver: IdentityResolver = { verifyDomain: async () => fakeVerifiedDomain };
      expect(() => createKnownVerifier(resolver, { mode: 'permissive' as GateMode })).toThrow(ArgumentError);
    });

    it('defaults mode to strict', () => {
      const resolver: IdentityResolver = { verifyDomain: async () => fakeVerifiedDomain };
      const kv = createKnownVerifier(resolver);
      expect(kv.mode).toBe('strict');
    });

    it('snapshots config so later caller mutation does not alter behavior', async () => {
      const resolver: IdentityResolver = {
        verifyDomain: async () => {
          throw new VerificationError('no txt', { code: VerificationCode.RecordNotFound });
        },
      };
      const cfg: KnownVerifierConfig = { mode: 'strict' };
      const kv = createKnownVerifier(resolver, cfg);

      cfg.mode = 'optional';
      let mutatedHookCalled = false;
      cfg.onUnregistered = () => {
        mutatedHookCalled = true;
      };

      await expect(kv.verifyDomain('agent.example.com')).rejects.toBeInstanceOf(UnregisteredError);
      expect(mutatedHookCalled).toBe(false);
    });
  });

  describe('verifyDomain classification & gate modes', () => {
    it('returns VERIFIED in both modes without invoking observer', async () => {
      const resolver: IdentityResolver = { verifyDomain: async () => fakeVerifiedDomain };
      for (const mode of ['strict', 'optional'] as const) {
        let calls = 0;
        const kv = createKnownVerifier(resolver, { mode, onUnregistered: () => { calls++; } });
        const out = await kv.verifyDomain('agent.example.com');
        expect(out).toEqual({ status: 'VERIFIED', verifiedDomain: fakeVerifiedDomain, allowed: true });
        expect(calls).toBe(0);
      }
    });

    it('throws UnregisteredError in strict mode on RecordNotFound and invokes observer', async () => {
      const cause = new VerificationError('no txt', { code: VerificationCode.RecordNotFound });
      const resolver: IdentityResolver = { verifyDomain: async () => { throw cause; } };
      const events: UnregisteredEvent[] = [];
      const kv = createKnownVerifier(resolver, {
        mode: 'strict',
        onUnregistered: (ev) => events.push(ev),
      });

      let caught: unknown;
      try {
        await kv.verifyDomain('Missing.Example.COM.');
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(UnregisteredError);
      const unreg = caught as UnregisteredError;
      expect(unreg.registrationUrl).toBe(REGISTRATION_URL);
      expect(unreg.reason).toBe('RECORD_NOT_FOUND');
      expect(unreg.subject).toBe('missing.example.com');
      expect(unreg.transient).toBe(false);
      expect(unreg.cause).toBe(cause);
      expect(events).toEqual([
        {
          subject: 'missing.example.com',
          reason: 'RECORD_NOT_FOUND',
          registrationUrl: REGISTRATION_URL,
          mode: 'strict',
        },
      ]);
    });

    it('logs and passes in optional mode on RecordNotFound', async () => {
      const resolver: IdentityResolver = {
        verifyDomain: async () => {
          throw new VerificationError('no txt', { code: VerificationCode.RecordNotFound });
        },
      };
      const events: UnregisteredEvent[] = [];
      const kv = createKnownVerifier(resolver, {
        mode: 'optional',
        onUnregistered: (ev) => events.push(ev),
      });
      const out = await kv.verifyDomain('agent.example.com');
      expect(out).toEqual({
        status: 'UNREGISTERED',
        registrationUrl: REGISTRATION_URL,
        reason: 'RECORD_NOT_FOUND',
        subject: 'agent.example.com',
        allowed: true,
      });
      expect(events).toHaveLength(1);
      expect(events[0]?.mode).toBe('optional');
    });

    it('propagates all non-RecordNotFound errors unchanged in both strict and optional modes', async () => {
      const errors = [
        new VerificationError('timeout', { code: VerificationCode.DNSResolution, transient: true }),
        new VerificationError('bogus', { code: VerificationCode.DNSSECFailed }),
        new VerificationError('bad txt', { code: VerificationCode.RecordInvalid }),
        new VerificationError('bad sig', { code: VerificationCode.SignatureInvalid }),
        new VerificationError('tls', { code: VerificationCode.TLSError }),
        new VerificationError('old key', { code: VerificationCode.KeyAgeExceeded }),
        new VerificationError('revoked', { code: VerificationCode.StatusNotActive, agentState: 'REVOKED' }),
        new VerificationError('log', { code: VerificationCode.LogError }),
        new VerificationError('denied', { code: VerificationCode.CounterpartyNotAccepted }),
        new ArgumentError('invalid domain'),
      ];
      for (const mode of ['strict', 'optional'] as const) {
        for (const expectedErr of errors) {
          let calls = 0;
          const kv = createKnownVerifier(
            { verifyDomain: async () => { throw expectedErr; } },
            { mode, onUnregistered: () => { calls++; } },
          );
          let caught: unknown;
          try {
            await kv.verifyDomain('agent.example.com');
          } catch (err) {
            caught = err;
          }
          expect(caught).toBe(expectedErr);
          expect(caught).not.toBeInstanceOf(UnregisteredError);
          expect(calls).toBe(0);
        }
      }
    });

    it('real IdentityManager distinguishes NXDOMAIN/NODATA from DNS outage and DNSSEC failure with no negative cache', async () => {
      let mode: 'nodata' | 'timeout' | 'dnssec' = 'nodata';
      const dnsResolver: DNSResolver = {
        fetchTXT: async () => {
          if (mode === 'timeout') {
            throw new VerificationError('dns timeout', { code: VerificationCode.DNSResolution, transient: true });
          }
          if (mode === 'dnssec') {
            return [[], DNSSECState.FAILED];
          }
          return [[], DNSSECState.UNSIGNED];
        },
      };
      const idm = new IdentityManager(
        { verification: { dnssecMode: DNSSECMode.auto } },
        { dnsResolver },
      );
      const kv = new KnownVerifier(idm, { mode: 'strict' });

      await expect(kv.verifyDomain('agent.example.com')).rejects.toBeInstanceOf(UnregisteredError);

      mode = 'timeout';
      await expect(kv.verifyDomain('agent.example.com')).rejects.toMatchObject({
        code: VerificationCode.DNSResolution,
        transient: true,
      });

      mode = 'dnssec';
      await expect(kv.verifyDomain('agent.example.com')).rejects.toMatchObject({
        code: VerificationCode.DNSSECFailed,
      });
    });

    it('does not negatively cache UNREGISTERED when domain subsequently verifies', async () => {
      let published = false;
      const resolver: IdentityResolver = {
        verifyDomain: async () => {
          if (!published) {
            throw new VerificationError('no record', { code: VerificationCode.RecordNotFound });
          }
          return fakeVerifiedDomain;
        },
      };
      const kv = createKnownVerifier(resolver, { mode: 'strict' });
      await expect(kv.verifyDomain('agent.example.com')).rejects.toBeInstanceOf(UnregisteredError);
      published = true;
      const out = await kv.verifyDomain('agent.example.com');
      expect(out.status).toBe('VERIFIED');
      expect(out.allowed).toBe(true);
    });
  });

  describe('verifyHttpRequest', () => {
    it('rejects missing httpVerifier or null request with ArgumentError', async () => {
      const resolver: IdentityResolver = { verifyDomain: async () => fakeVerifiedDomain };
      const kv = createKnownVerifier(resolver);
      await expect(kv.verifyHttpRequest(new Request('https://partner.example/data'))).rejects.toBeInstanceOf(ArgumentError);

      const kvWithHttp = createKnownVerifier(resolver, {
        httpVerifier: { verifySignedHttpRequest: async () => fakeVerifiedDomain },
      });
      await expect(kvWithHttp.verifyHttpRequest(null as unknown as Request)).rejects.toBeInstanceOf(ArgumentError);
    });

    it('classifies completely unsigned requests as UNREGISTERED without calling httpVerifier', async () => {
      for (const headers of [{}, { Signature: '  \t ', 'Signature-Input': ' ' }] as Record<string, string>[]) {
        for (const mode of ['strict', 'optional'] as const) {
          let called = 0;
          const httpVerifier: HttpRequestVerifier = {
            verifySignedHttpRequest: async () => {
              called++;
              return fakeVerifiedDomain;
            },
          };
          const events: UnregisteredEvent[] = [];
          const kv = createKnownVerifier(
            { verifyDomain: async () => fakeVerifiedDomain },
            { mode, httpVerifier, onUnregistered: (ev) => events.push(ev) },
          );
          const req = new Request('https://partner.example/data', { headers });
          if (mode === 'strict') {
            await expect(kv.verifyHttpRequest(req)).rejects.toMatchObject({
              name: 'UnregisteredError',
              reason: 'MISSING_HTTP_SIGNATURE',
              registrationUrl: REGISTRATION_URL,
              transient: false,
            });
          } else {
            const out = await kv.verifyHttpRequest(req);
            expect(out).toEqual({
              status: 'UNREGISTERED',
              reason: 'MISSING_HTTP_SIGNATURE',
              registrationUrl: REGISTRATION_URL,
              allowed: true,
            });
          }
          expect(called).toBe(0);
          expect(events).toHaveLength(1);
        }
      }
    });

    it('delegates partial signature headers to real HttpSignaturesProfile and keeps hard error in optional mode', async () => {
      const idm = new IdentityManager();
      const httpProfile = createHttpSignaturesProfile({
        domain: 'partner.example.com',
        identityResolver: idm,
      });
      let observerCalls = 0;
      const kv = createKnownVerifier(idm, {
        mode: 'optional',
        httpVerifier: httpProfile,
        onUnregistered: () => { observerCalls++; },
      });

      const partial1 = new Request('https://partner.example/data', {
        headers: { Signature: 'sig1=:AAAA:' },
      });
      const partial2 = new Request('https://partner.example/data', {
        headers: { 'Signature-Input': 'sig1=("@method");keyid="agent.example.com#k1";created=1700000000' },
      });

      for (const req of [partial1, partial2]) {
        let caught: unknown;
        try {
          await kv.verifyHttpRequest(req);
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(VerificationError);
        expect(caught).not.toBeInstanceOf(UnregisteredError);
      }
      expect(observerCalls).toBe(0);
    });

    it('maps RecordNotFound from signed HTTP request to UNREGISTERED with normalized claimed domain', async () => {
      const kv = createKnownVerifier(
        { verifyDomain: async () => fakeVerifiedDomain },
        {
          mode: 'strict',
          httpVerifier: {
            verifySignedHttpRequest: async () => {
              throw new VerificationError('no record', { code: VerificationCode.RecordNotFound });
            },
          },
        },
      );
      const req = new Request('https://partner.example/data', {
        headers: {
          Signature: 'sig1=:AAAA:',
          'Signature-Input': 'sig1=("@method");keyid="NewAgent.Example.COM.#k1";created=1700000000',
        },
      });
      await expect(kv.verifyHttpRequest(req)).rejects.toMatchObject({
        name: 'UnregisteredError',
        reason: 'RECORD_NOT_FOUND',
        subject: 'newagent.example.com',
        registrationUrl: REGISTRATION_URL,
      });
    });
  });

  describe('conformance vectors (when sibling compliance repo is present)', () => {
    const fixturePath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '..',
      '..',
      'dnsid-sdk-compliance',
      'docs',
      'sdk-design',
      'conformance',
      'known-verifier.json',
    );
    const runIfPresent = existsSync(fixturePath) ? it : it.skip;

    runIfPresent('matches every domain, HTTP, sequence, and constructor vector', async () => {
      const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'));
      expect(fixture.registrationUrl).toBe(REGISTRATION_URL);

      const codeMap: Record<string, VerificationCode> = {
        RecordNotFound: VerificationCode.RecordNotFound,
        DNSResolution: VerificationCode.DNSResolution,
        DNSSECFailed: VerificationCode.DNSSECFailed,
        RecordInvalid: VerificationCode.RecordInvalid,
        SignatureInvalid: VerificationCode.SignatureInvalid,
        StatusNotActive: VerificationCode.StatusNotActive,
        TerminalState: VerificationCode.StatusNotActive,
        KeyAgeExceeded: VerificationCode.KeyAgeExceeded,
        LogError: VerificationCode.LogError,
        CounterpartyNotAccepted: VerificationCode.CounterpartyNotAccepted,
      };

      for (const tc of fixture.domainCases) {
        let observerCalls = 0;
        const resolver: IdentityResolver = {
          verifyDomain: async () => {
            if (tc.resolverOutcome.type === 'verified') return fakeVerifiedDomain;
            if (tc.resolverOutcome.type === 'argument_error') throw new ArgumentError('bad domain');
            throw new VerificationError('fixture', {
              code: codeMap[tc.resolverOutcome.code],
              transient: tc.resolverOutcome.transient,
              ...(tc.resolverOutcome.agentState ? { agentState: tc.resolverOutcome.agentState } : {}),
            });
          },
        };
        const kv = createKnownVerifier(resolver, {
          mode: tc.mode.toLowerCase() as GateMode,
          onUnregistered: () => { observerCalls++; },
        });
        if (tc.expect.kind === 'outcome') {
          const out = await kv.verifyDomain(tc.domain);
          expect(out.status, tc.id).toBe(tc.expect.status);
          expect(out.allowed, tc.id).toBe(tc.expect.allowed);
          if (tc.expect.registrationUrl) expect(out.registrationUrl, tc.id).toBe(tc.expect.registrationUrl);
          if (tc.expect.reason) expect(out.reason, tc.id).toBe(tc.expect.reason);
          if (tc.expect.subject) expect(out.subject, tc.id).toBe(tc.expect.subject);
        } else if (tc.expect.kind === 'unregistered_error') {
          await expect(kv.verifyDomain(tc.domain), tc.id).rejects.toMatchObject({
            name: 'UnregisteredError',
            reason: tc.expect.reason,
            subject: tc.expect.subject,
            registrationUrl: tc.expect.registrationUrl,
            transient: false,
          });
        } else if (tc.expect.kind === 'passthrough_error') {
          let caught: unknown;
          try { await kv.verifyDomain(tc.domain); } catch (e) { caught = e; }
          expect(caught, tc.id).toBeInstanceOf(VerificationError);
          expect(caught, tc.id).not.toBeInstanceOf(UnregisteredError);
          expect((caught as VerificationError).code, tc.id).toBe(codeMap[tc.expect.code]);
        } else if (tc.expect.kind === 'argument_error') {
          await expect(kv.verifyDomain(tc.domain), tc.id).rejects.toBeInstanceOf(ArgumentError);
        }
        expect(observerCalls, tc.id).toBe(tc.expect.observerCalls);
      }

      for (const tc of fixture.httpCases) {
        let observerCalls = 0;
        const httpVerifier: HttpRequestVerifier = {
          verifySignedHttpRequest: async () => {
            if (tc.httpVerifierOutcome.type === 'must_not_be_called') {
              throw new Error(`HTTPVerifier must not be called for ${tc.id}`);
            }
            if (tc.httpVerifierOutcome.type === 'verified') return fakeVerifiedDomain;
            throw new VerificationError('fixture', {
              code: codeMap[tc.httpVerifierOutcome.code],
              transient: tc.httpVerifierOutcome.transient,
            });
          },
        };
        const kv = createKnownVerifier(
          { verifyDomain: async () => fakeVerifiedDomain },
          {
            mode: tc.mode.toLowerCase() as GateMode,
            httpVerifier,
            onUnregistered: () => { observerCalls++; },
          },
        );
        const req = new Request('https://partner.example/data', { headers: tc.headers });
        if (tc.expect.kind === 'outcome') {
          const out = await kv.verifyHttpRequest(req);
          expect(out.status, tc.id).toBe(tc.expect.status);
          expect(out.allowed, tc.id).toBe(tc.expect.allowed);
          if (tc.expect.registrationUrl) expect(out.registrationUrl, tc.id).toBe(tc.expect.registrationUrl);
        } else if (tc.expect.kind === 'unregistered_error') {
          await expect(kv.verifyHttpRequest(req), tc.id).rejects.toMatchObject({
            name: 'UnregisteredError',
            reason: tc.expect.reason,
            registrationUrl: tc.expect.registrationUrl,
            transient: false,
          });
        } else if (tc.expect.kind === 'passthrough_error') {
          let caught: unknown;
          try { await kv.verifyHttpRequest(req); } catch (e) { caught = e; }
          expect(caught, tc.id).toBeInstanceOf(VerificationError);
          expect(caught, tc.id).not.toBeInstanceOf(UnregisteredError);
          expect((caught as VerificationError).code, tc.id).toBe(codeMap[tc.expect.code]);
        }
        expect(observerCalls, tc.id).toBe(tc.expect.observerCalls);
      }
    });
  });
});
