import * as dnsPromises from 'node:dns/promises';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { create, Deadline, SigningPaused, deriveRegistrationKey, deriveIssuanceKey, validateName, FoundryError } from '@dnsid-ai/foundry';
import { ArgumentError, IdentityManager, JoseProfile, LogRegistry, VerificationCode, VerificationError, jwkThumbprint } from '@dnsid-ai/sdk';
import { LocalKeyProvider, constructIdentityManager, loadEnvironment, loadFile, type LoadedConfig } from '@dnsid-ai/sdk/node';
import { RegistryRequestError, UnsupportedRegistry } from '@dnsid-ai/registry';
import { withTemp } from './helpers/cli-directory.ts';
import { DOMAIN, GI, ORG, foundryFixture } from './helpers/foundry.ts';
import { generateSelfSignedCert } from './helpers/self-signed-cert.ts';

const TRUST_PROFILE = {
  version: 1,
  scope: 'public',
  log_prefix: 'https://log.example',
  tlog_policy: 'log log.example+3db4ee08+AcqTrBcFGHBx1nuDx/8O/oEI6OxFMFdddyaHkzPb2r58\n'
    + 'witness primary witness.example+da76602f+BG56HN0psLeP0Tr0xVmP7/TvKpcWbjym8uT7/M2AUFvx\n'
    + 'quorum primary\n',
  bundle_verifier_keys: [
    'dnsid-stream-bundle+dfa43feb+AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    'dnsid-stream-bundle+85e03385+AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  ],
};
const POLICY_DOCUMENT = new TextEncoder().encode(TRUST_PROFILE.tlog_policy);

const vectors = JSON.parse(readFileSync(new URL('./vectors/foundry-registration.json', import.meta.url), 'utf8')) as {
  organizationId: string; initialKeyId: string;
  registration: Array<{ name: string; registrationKey: string }>;
  issuance: Array<{ registrationKey: string; issuanceKey: string }>;
  rejectedNames: string[];
};

const key = { registryUrl: 'https://registry.example', organizationId: ORG, name: 'agent' };
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); });

describe('Known Foundry create', () => {
  it('passes every shared RFC 8785 name and hash vector without normalization', () => {
    expect(vectors.registration.length + vectors.issuance.length).toBe(17);
    for (const { name, registrationKey } of vectors.registration) {
      expect(validateName(name)).toBe(name);
      expect(deriveRegistrationKey(vectors.organizationId, name, vectors.initialKeyId)).toBe(registrationKey);
    }
    for (const { registrationKey, issuanceKey } of vectors.issuance) expect(deriveIssuanceKey(registrationKey)).toBe(issuanceKey);
    for (const invalid of vectors.rejectedNames) expect(() => validateName(invalid)).toThrow();
  });

  it('durably creates, pauses signing, completes the shared issuance flow and verifies public readiness', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const id = await create('agent', f.options);
      expect(id.domain).toBe(DOMAIN);
      expect(id.state).toBeUndefined();
      expect(id.registryStatus).toBe('VERIFIED');
      await expect(id.sign(new Uint8Array([1]))).rejects.toBeInstanceOf(SigningPaused);
      expect(() => id.identityManager()).toThrow(SigningPaused);
      expect(await id.active()).toBe(id);
      expect(id.state).toBe('ACTIVE');
      const manager = id.identityManager();
      expect(id.identityManager()).toBe(manager);
      await expect(id.sign(new Uint8Array([1]))).resolves.toHaveLength(64);
      await expect(JoseProfile.fromIdentityManager(manager).createJWT({ audience: DOMAIN })).resolves.toBeTypeOf('string');
      expect(f.registry.prepareIssuance).toHaveBeenCalledOnce();
      const submitted = vi.mocked(f.registry.submitPreparedEvent).mock.calls[0]!;
      expect(submitted[2]).toBe(deriveIssuanceKey(deriveRegistrationKey(ORG, 'agent', await jwkThumbprint(f.operationalKey))));
      const document = JSON.parse(Buffer.from(await f.options.store!.export(key)).toString());
      expect(document.phase).toBe('complete');
      expect(document.oidcIssuerUrl).toBe('https://issuer.example/exact');
      expect(document.issuance.entryBytes).toBe(Buffer.from(submitted[1]).toString('base64url'));
      expect(document.issuance.preparedEntryBytes).toBe(Buffer.from(f.prepared()!).toString('base64url'));
      expect(JSON.stringify(document)).not.toMatch(/"d":|credential|secret/);
    });
  });

  // gi is a registrant domain, not an agent FQDN, so Foundry takes the 253-octet DNS limit on
  // every gi path: the configured expected gi, onboarding, saved bindings, the ISSUANCE event
  // and the publication config. A 250-octet gi must create and activate rather than fail
  // as a binding error.
  it('creates and activates with a gi up to the 253-octet DNS limit', async () => {
    const labels = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.`;
    const gi = `${labels}${'d'.repeat(50)}.example`;
    expect(gi).toHaveLength(250);
    await withTemp(async root => {
      const f = await foundryFixture(root, gi);
      f.options.config!.foundry = { organizationId: ORG, governanceId: `${gi.toUpperCase()}.` };
      const id = await create('agent', f.options);
      expect(await id.active()).toBe(id);
      expect(id.state).toBe('ACTIVE');
      const document = JSON.parse(Buffer.from(await f.options.store!.export(key)).toString());
      expect(document).toMatchObject({ phase: 'complete', governanceId: gi });
    });
  });

  // No configured expected gi, so only the length limit (not a binding mismatch) can reject it.
  it('refuses an onboarding gi over the 253-octet DNS limit before registration', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      f.options.config!.foundry = { organizationId: ORG };
      f.governanceId = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(54)}.example`;
      await expect(create('agent', f.options)).rejects.toThrow(/253-octet/);
      expect(f.registry.registerLiveAgent).not.toHaveBeenCalled();
    });
  });

  it('reopens completed state without public network calls or reissuance and caches the signing binding', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      await (await create('agent', f.options)).active();
      const fetcher = vi.mocked(f.options.fetchJson!);
      const resolver = vi.mocked(f.options.dnsResolver!.fetchTXT);
      fetcher.mockClear(); resolver.mockClear();
      const providerCheck = vi.spyOn(f.provider, 'signingKey');
      const reopened = await create('agent', f.options);
      const checks = providerCheck.mock.calls.length;
      await reopened.sign(new Uint8Array([1]));
      await reopened.sign(new Uint8Array([2]));
      expect(providerCheck).toHaveBeenCalledTimes(checks);
      expect(fetcher).not.toHaveBeenCalled(); expect(resolver).not.toHaveBeenCalled();
      expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();
      expect(f.registry.submitPreparedEvent).toHaveBeenCalledOnce();
      await reopened.active();
      expect(fetcher).toHaveBeenCalled(); expect(resolver).toHaveBeenCalled();
    });
  });

  it('saves known facts and returns a resumable error when replay omits the domain', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root); f.replayWithoutDomain = true;
      await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'resumable', identityId: 'agent-1', registryStatus: 'VERIFIED', resumable: true });
      const state = JSON.parse(Buffer.from(await f.options.store!.export(key)).toString());
      expect(state.identityId).toBe('agent-1'); expect(state.domain).toBeUndefined();
      await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'resumable' });
      expect(f.registry.registerLiveAgent).toHaveBeenCalledTimes(2);
      const calls = vi.mocked(f.registry.registerLiveAgent).mock.calls;
      expect(calls[1]!.slice(0, 2)).toEqual(calls[0]!.slice(0, 2));
      expect(f.registry.getRegistration).not.toHaveBeenCalled();
    });
  });

  it('resolves a saved ID when the next identical creation replay returns a domain', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root); f.replayWithoutDomain = true;
      await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'resumable', identityId: 'agent-1' });
      f.replayWithoutDomain = false;
      const id = await create('agent', f.options);
      expect(id.domain).toBe(DOMAIN);
      const calls = vi.mocked(f.registry.registerLiveAgent).mock.calls;
      expect(calls).toHaveLength(2);
      expect(calls[1]!.slice(0, 2)).toEqual(calls[0]!.slice(0, 2));
      await id.active();
      await expect(id.sign(new Uint8Array())).resolves.toHaveLength(64);
      await create('agent', f.options);
      expect(f.registry.registerLiveAgent).toHaveBeenCalledTimes(2);
    });
  });

  it('rejects a creation replay that changes the saved ID', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root); f.replayWithoutDomain = true;
      await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'resumable' });
      const replay = vi.mocked(f.registry.registerLiveAgent).getMockImplementation()!;
      vi.mocked(f.registry.registerLiveAgent).mockImplementationOnce(async (...args) => ({ ...await replay(...args), agentId: 'other-agent' }));
      await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'binding', identityId: 'agent-1' });
    });
  });

  it('replays an unknown creation with the same frozen input and registration key', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      vi.mocked(f.registry.registerLiveAgent).mockRejectedValueOnce(new Error('lost response'));
      await expect(create('agent', f.options)).rejects.toMatchObject({ resumable: true });
      const id = await create('agent', f.options);
      expect(id.domain).toBe(DOMAIN);
      const calls = vi.mocked(f.registry.registerLiveAgent).mock.calls;
      expect(calls[1]!.slice(0, 2)).toEqual(calls[0]!.slice(0, 2));
    });
  });

  it('continues from the assigned identity without signing or submitting a registration nonce', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root); f.registryStatus = 'challenge_pending';
      const sign = vi.spyOn(f.provider, 'signKey');
      const read = vi.mocked(f.registry.getRegistration).getMockImplementation()!;
      vi.mocked(f.registry.getRegistration).mockImplementation(async (...args) => {
        if (f.registryStatus === 'challenge_pending') f.registryStatus = 'PROVISIONING';
        else if (f.registryStatus === 'PROVISIONING') f.registryStatus = 'VERIFIED';
        return read(...args);
      });
      vi.spyOn(Deadline.prototype, 'wait').mockResolvedValue();
      const id = await create('agent', f.options);
      expect(sign).not.toHaveBeenCalled();
      await id.active();
      expect(sign).toHaveBeenCalledOnce();
      const saved = JSON.parse(Buffer.from(await f.options.store!.export(key)).toString());
      expect(saved.proof).toBeUndefined();
      expect(saved.phase).toBe('complete');
    });
  });

  it.each(['lost', 'reject-winner'] as const)('resumes accepted ISSUANCE after %s', async mode => {
    await withTemp(async root => {
      const f = await foundryFixture(root); f.submitMode = mode;
      const id = await create('agent', f.options);
      await id.active();
      expect(f.registry.submitPreparedEvent).toHaveBeenCalledTimes(mode === 'lost' ? 2 : 1);
      const saved = JSON.parse(Buffer.from(await f.options.store!.export(key)).toString());
      expect(saved.phase).toBe('complete');
      if (mode === 'reject-winner') {
        expect(saved.issuance.acceptance.source).toBe('verified-history');
        expect(saved.issuance.submission.state).toBe('rejected');
        expect(Buffer.from(f.acceptedBytes!).toString('base64url')).not.toBe(saved.issuance.entryBytes);
      }
      await expect(id.sign(new Uint8Array())).resolves.toHaveLength(64);
    });
  });

  it('retries indeterminate submissions with identical persisted bytes', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      vi.mocked(f.registry.submitPreparedEvent).mockRejectedValueOnce(new Error('lost before admission'));
      await (await create('agent', f.options)).active();
      const calls = vi.mocked(f.registry.submitPreparedEvent).mock.calls;
      expect(calls).toHaveLength(2);
      expect(calls[0]!.slice(0, 3)).toEqual(calls[1]!.slice(0, 3));
      expect(f.registry.prepareIssuance).toHaveBeenCalledOnce();
    });
  });

  it('preserves rejected bytes and wire code without preparing another issuance', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root); f.submitMode = 'rejected';
      const id = await create('agent', f.options);
      await expect(id.active()).rejects.toMatchObject({ category: 'resumable', resumable: true, code: 'TLOG_INVALID_ENTRY', httpStatus: 422 });
      await expect(id.sign(new Uint8Array())).rejects.toBeInstanceOf(SigningPaused);
      expect(f.registry.prepareIssuance).toHaveBeenCalledOnce();
      const saved = JSON.parse(Buffer.from(await f.options.store!.export(key)).toString());
      expect(saved.issuance.submission.errorCode).toBe('TLOG_INVALID_ENTRY');
    });
  });

  it.each([false, true])('rejects an empty provider without selecting or provisioning a key (saved=%s)', async saved => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      if (saved) await create('agent', f.options);
      vi.mocked(f.registry.registerLiveAgent).mockClear();
      vi.spyOn(f.provider, 'listKeyIds').mockResolvedValue([]);
      const signingKey = vi.spyOn(f.provider, 'signingKey');
      const generate = vi.spyOn(f.provider, 'generateKey');
      const activate = vi.spyOn(f.provider, 'activate');
      await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'KEY_MISSING', resumable: true, message: expect.stringContaining('create the key first') });
      expect(signingKey).not.toHaveBeenCalled();
      expect(generate).not.toHaveBeenCalled();
      expect(activate).not.toHaveBeenCalled();
      expect(f.registry.registerLiveAgent).not.toHaveBeenCalled();
    });
  });

  it.each(['cliDirectory', 'keyRef'])('reports a missing %s key before any registry call', async source => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      vi.spyOn(console, 'warn').mockImplementation(() => {});
      await expect(create('agent', { ...f.options, keyProvider: undefined,
        config: { ...f.options.config, keySource: { [source]: source === 'cliDirectory' ? root : join(root, 'missing.json') } },
      })).rejects.toMatchObject({ category: 'KEY_MISSING', resumable: true, cause: { cause: { code: 'ENOENT' } },
        message: expect.stringContaining('create the key first') });
      for (const method of Object.values(f.registry).filter(value => typeof value === 'function')) expect(method).not.toHaveBeenCalled();
    });
  });

  it('rejects a different provider key without generating or replacing anything', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      await create('agent', f.options);
      const other = await LocalKeyProvider.generate(); const generate = vi.spyOn(other, 'generateKey');
      await expect(create('agent', { ...f.options, keyProvider: other })).rejects.toMatchObject({ category: 'KEY_MISMATCH', identityId: 'agent-1', domain: DOMAIN,
        message: 'use the provider key this identity was created with; run one identity per cloud provider' });
      expect(generate).not.toHaveBeenCalled(); expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();
    });
  });

  it.each(['ERROR', 'REJECTED', 'CANCELLED', 'REVOKED', 'RETIRED'])('keeps %s name ownership and never creates a replacement', async status => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const id = await create('agent', f.options); f.registryStatus = status;
      await expect(id.active()).rejects.toMatchObject({ category: ['REVOKED', 'RETIRED'].includes(status) ? 'terminal' : 'workflow-outcome', registryStatus: status });
      await expect(create('agent', f.options)).rejects.toMatchObject({ registryStatus: status });
      expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();
      await expect(id.sign(new Uint8Array())).rejects.toBeInstanceOf(SigningPaused);
    });
  });

  it.each(['PENDING', 'UNRECOGNIZED'])('bounds waiting for registry %s and preserves it for diagnostics', async status => {
    await withTemp(async root => {
      const f = await foundryFixture(root); f.registryStatus = status;
      const id = await create('agent', f.options);
      await expect(id.active({ timeoutMs: 35 })).rejects.toMatchObject({ category: 'deadline', registryStatus: status, resumable: true });
      expect(id.state).toBeUndefined(); expect(f.registry.prepareIssuance).not.toHaveBeenCalled();
    });
  });

  it.each(['missing-dns', 'pending-status'])('READY without public ACTIVE cannot enable signing (%s)', async fault => {
    await withTemp(async root => {
      const f = await foundryFixture(root); const id = await create('agent', f.options);
      if (fault === 'missing-dns') f.dnsMissing = true; else f.publicState = 'PENDING';
      const controller = new AbortController();
      const verify = IdentityManager.prototype.verifyLocalPublication;
      const check = vi.spyOn(IdentityManager.prototype, 'verifyLocalPublication').mockImplementationOnce(async function (this: IdentityManager, options) {
        try { return await verify.call(this, options); }
        finally { controller.abort(new DOMException('public readiness deadline', 'TimeoutError')); }
      });
      await expect(id.active({ signal: controller.signal })).rejects.toMatchObject({ category: 'deadline', resumable: true });
      expect(check).toHaveBeenCalledOnce();
      check.mockRestore();
      await expect(id.sign(new Uint8Array())).rejects.toBeInstanceOf(SigningPaused);
      await expect(JoseProfile.fromIdentityManager(id.identityManager()).createJWT({ audience: DOMAIN })).rejects.toBeInstanceOf(SigningPaused);
      f.dnsMissing = false; f.publicState = 'ACTIVE'; await id.active();
      expect(f.registry.prepareIssuance).toHaveBeenCalledOnce();
      const submissions = vi.mocked(f.registry.submitPreparedEvent).mock.calls;
      for (const call of submissions) expect(call.slice(0, 3)).toEqual(submissions[0]!.slice(0, 3));
    });
  });

  it.each(['deadline', 'cancelled'])('keeps completed signing enabled when public refresh ends with %s', async category => {
    await withTemp(async root => {
      const f = await foundryFixture(root); const id = await create('agent', f.options); await id.active();
      const controller = new AbortController();
      const check = vi.spyOn(IdentityManager.prototype, 'verifyLocalPublication').mockImplementationOnce(async () => {
        controller.abort(category === 'deadline' ? new DOMException('budget expired', 'TimeoutError') : undefined);
        throw controller.signal.reason;
      });
      await expect(id.active({ signal: controller.signal })).rejects.toMatchObject({ category });
      expect(check).toHaveBeenCalledOnce();
      await expect(id.sign(new Uint8Array())).resolves.toHaveLength(64);
      await expect(JoseProfile.fromIdentityManager(id.identityManager()).createJWT({ audience: DOMAIN })).resolves.toBeTypeOf('string');
      const saved = JSON.parse(Buffer.from(await f.options.store!.export(key)).toString());
      expect(saved.phase).toBe('complete');
      expect(saved.signingPaused).not.toBe(true);
      await expect((await create('agent', f.options)).sign(new Uint8Array())).resolves.toHaveLength(64);
    });
  });

  it('refreshes complete state, pauses on a terminal public state, and retains it across restart', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root); const id = await create('agent', f.options); await id.active();
      f.publicState = 'RETIRED';
      await expect(id.active()).rejects.toMatchObject({ category: 'terminal' });
      expect(id.state).toBe('RETIRED');
      await expect(id.sign(new Uint8Array())).rejects.toBeInstanceOf(SigningPaused);
      await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'terminal' });
    });
  });

  it.each(['key', 'gi', 'log'])('fails public binding mismatch: %s', async fault => {
    await withTemp(async root => {
      const f = await foundryFixture(root); const id = await create('agent', f.options); await id.active();
      if (fault === 'key') f.publicKey = await (await LocalKeyProvider.generate()).signingKey();
      if (fault === 'gi') f.publicGovernance = 'other.example';
      if (fault === 'log') f.publicLog = f.publicLog.replace('log.example', 'other.example');
      await expect(id.active()).rejects.toMatchObject({ category: fault === 'key' ? 'KEY_MISMATCH' : 'binding' });
      await expect(id.sign(new Uint8Array())).rejects.toBeInstanceOf(SigningPaused);
      await expect((await create('agent', f.options)).sign(new Uint8Array())).rejects.toBeInstanceOf(SigningPaused);
    });
  });

  it.each(['publication', 'provider-key', 'onboarding', 'terminal'])('persists a signing pause for %s failure outside the public loop', async fault => {
    await withTemp(async root => {
      const f = await foundryFixture(root); const id = await create('agent', f.options); await id.active();
      if (fault === 'publication') {
        const read = vi.mocked(f.registry.getRegistration).getMockImplementation()!;
        vi.mocked(f.registry.getRegistration).mockImplementationOnce(async (...args) => {
          const registration = (await read(...args))!;
          return { ...registration, publicationConfig: { ...registration.publicationConfig!, logRef: registration.publicationConfig!.logRef.replace('log.example', 'other.example') } };
        });
      }
      const keyCheck = fault === 'provider-key'
        ? vi.spyOn(f.provider, 'signingKey').mockResolvedValue(await (await LocalKeyProvider.generate()).signingKey()) : undefined;
      if (fault === 'onboarding') f.organizationId = 'different-organization';
      if (fault === 'terminal') f.registryStatus = 'RETIRED';
      const category = fault === 'provider-key' ? 'KEY_MISMATCH' : fault === 'terminal' ? 'terminal' : 'binding';
      await expect(id.active()).rejects.toMatchObject({ category });
      await expect(id.sign(new Uint8Array())).rejects.toBeInstanceOf(SigningPaused);
      const saved = JSON.parse(Buffer.from(await f.options.store!.export(key)).toString());
      expect(saved.signingPaused).toBe(true);
      keyCheck?.mockRestore(); f.organizationId = ORG;
      if (fault === 'terminal') await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'terminal' });
      else {
        const reopened = await create('agent', f.options);
        await expect(reopened.sign(new Uint8Array())).rejects.toBeInstanceOf(SigningPaused);
        await reopened.active();
        await expect(reopened.sign(new Uint8Array())).resolves.toHaveLength(64);
      }
    });
  });

  it('uses isolated readiness without changing application acceptance policy', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root); f.options.config!.dnsid = { verification: { trustedEntities: [] } };
      const id = await create('agent', f.options); await id.active();
      expect(id.identityManager().config.verification.trustedEntities).toEqual([]);
      await expect(id.identityManager().verifyDomain(DOMAIN)).rejects.toMatchObject({ code: VerificationCode.CounterpartyNotAccepted });
    });
  });

  it.each([404, 405])('rejects unsupported onboarding HTTP %s before mutation', async httpStatus => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      vi.mocked(f.registry.getOrganizationOnboarding).mockRejectedValue(new RegistryRequestError(httpStatus, 'NOT_FOUND', 'no endpoint'));
      await expect(create('agent', f.options)).rejects.toMatchObject({ category: 'UnsupportedRegistry', httpStatus });
      expect(f.registry.registerLiveAgent).not.toHaveBeenCalled();
    });
  });

  it.each(['DNSID_DOMAIN', 'DNSID_GOVERNANCE_ID'])('rejects ordinary identity environment variable %s before any registry call', async variable => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      vi.stubEnv(variable, GI);
      await expect(create('agent', { ...f.options, config: undefined })).rejects.toMatchObject({
        cause: expect.any(ArgumentError), message: 'Foundry create does not accept ordinary identity selectors',
      });
      for (const method of Object.values(f.registry).filter(value => typeof value === 'function')) expect(method).not.toHaveBeenCalled();
    });
  });

  it.each(['wrong-org', 'not-ready', 'missing-fields', 'algorithm', 'selectors', 'empty-trust', 'managed-false-trust'])('rejects invalid setup before mutation: %s', async fault => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      if (fault === 'wrong-org') f.organizationId = 'OTHER';
      if (fault === 'not-ready') f.ready = false;
      if (fault === 'missing-fields') vi.mocked(f.registry.getOrganizationOnboarding).mockResolvedValue({ organizationId: ORG, ready: false });
      if (fault === 'algorithm') f.options.keyProvider = await LocalKeyProvider.generate('ES256');
      if (fault === 'selectors') f.options.config!.dnsid = { identity: { domain: DOMAIN } };
      if (fault === 'empty-trust') {
        f.options.logRegistry = undefined;
        f.options.config!.logTrust = {};
      }
      if (fault === 'managed-false-trust') {
        f.options.logRegistry = undefined;
        f.options.config!.logTrust = { managed: false };
      }
      await expect(create('agent', f.options)).rejects.toBeInstanceOf(fault === 'missing-fields' ? UnsupportedRegistry : FoundryError);
      expect(f.registry.registerLiveAgent).not.toHaveBeenCalled();
    });
  });

  it('defaults to managed logTrust without mutating caller config, persists binding, and enforces embedded catalog', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const callerConfig: LoadedConfig = Object.freeze({ ...f.options.config });
      expect('logTrust' in callerConfig).toBe(false);

      const id = await create('default-trust', { ...f.options, logRegistry: undefined, config: callerConfig });
      expect(id.domain).toBe(DOMAIN);
      expect('logTrust' in callerConfig).toBe(false);
      expect(callerConfig.logTrust).toBeUndefined();

      const operationKey = { registryUrl: f.registry.registryUrl, organizationId: ORG, name: 'default-trust' };
      const saved = await f.options.store!.withLock(operationKey, new Deadline(5000), tx => tx.load());
      expect(saved?.logTrust).toEqual({ managed: true });
      const exported = JSON.parse(Buffer.from(await f.options.store!.export(operationKey)).toString()) as Record<string, unknown>;
      expect(exported.logTrust).toEqual({ managed: true });

      // Reopening with omitted logTrust or explicit { managed: true } matches saved binding.
      await expect(create('default-trust', { ...f.options, logRegistry: undefined, config: callerConfig })).resolves.toMatchObject({ domain: DOMAIN });
      await expect(create('default-trust', { ...f.options, logRegistry: undefined, config: { ...callerConfig, logTrust: { managed: true } } })).resolves.toMatchObject({ domain: DOMAIN });
      expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();

      // Reopening with any conflicting explicit policy fails binding verification offline before mutation.
      for (const conflicting of [
        { discovery: true },
        { policyDocument: POLICY_DOCUMENT },
        { profiles: [TRUST_PROFILE] },
        { managed: true, profiles: [TRUST_PROFILE] },
      ] as LoadedConfig['logTrust'][]) {
        const err = await create('default-trust', {
          ...f.options, logRegistry: undefined, config: { ...callerConfig, logTrust: conflicting },
        }).catch(cause => cause);
        expect(err).toBeInstanceOf(FoundryError);
        expect(err).toMatchObject({ category: 'binding', resumable: false, message: 'saved log trust does not match configuration' });
      }
      expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();

      // Embedded managed trust catalog rejects the fixture's untrusted log stream before countersigning.
      const activeErr = await id.active().catch(cause => cause);
      expect(activeErr).toBeInstanceOf(FoundryError);
      expect(activeErr).toMatchObject({
        category: 'unsupported-contract',
        resumable: false,
        message: expect.stringContaining('unknown trust profile selector'),
      });
      expect(activeErr.cause).toBeInstanceOf(FoundryError);
      expect((activeErr.cause as FoundryError).cause).toBeInstanceOf(ArgumentError);
      expect(f.registry.prepareIssuance).not.toHaveBeenCalled();
      expect(f.registry.submitPreparedEvent).not.toHaveBeenCalled();
    });
  });

  it.each<readonly [string, NonNullable<LoadedConfig['logTrust']>, Record<string, unknown>]>([
    ['discovery', { discovery: true }, { discovery: true }],
    ['profiles', { profiles: [TRUST_PROFILE] }, { profiles: [TRUST_PROFILE] }],
    ['managed-with-profiles', { managed: true, profiles: [TRUST_PROFILE] }, { managed: true, profiles: [TRUST_PROFILE] }],
    ['policy-document', { policyDocument: POLICY_DOCUMENT }, { policyDocument: Buffer.from(POLICY_DOCUMENT).toString('base64url') }],
  ])('preserves explicit logTrust variant %s in saved recovery document', async (label, logTrust, expectedSaved) => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const name = `explicit-${label}`;
      const callerConfig: LoadedConfig = Object.freeze({ ...f.options.config, logTrust });
      const id = await create(name, { ...f.options, logRegistry: undefined, config: callerConfig });
      expect(id.domain).toBe(DOMAIN);

      const exported = JSON.parse(Buffer.from(await f.options.store!.export({
        registryUrl: f.registry.registryUrl, organizationId: ORG, name,
      })).toString()) as Record<string, unknown>;
      expect(exported.logTrust).toEqual(expectedSaved);

      // Reopening with the same explicit policy matches; reopening with omitted logTrust conflicts with { managed: true }.
      await expect(create(name, { ...f.options, logRegistry: undefined, config: callerConfig })).resolves.toMatchObject({ domain: DOMAIN });
      const conflict = await create(name, { ...f.options, logRegistry: undefined, config: { ...f.options.config } }).catch(cause => cause);
      expect(conflict).toBeInstanceOf(FoundryError);
      expect(conflict).toMatchObject({ category: 'binding', resumable: false });
      expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();
    });
  });

  it('reopens a legacy profile binding only with the same single pinned profile', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const open = (...profiles: typeof TRUST_PROFILE[]) => create('agent', {
        ...f.options, logRegistry: undefined, config: { ...f.options.config, logTrust: { profiles } },
      });
      await open(TRUST_PROFILE);
      await f.options.store!.withLock(key, new Deadline(5000), async tx => {
        await tx.save({ ...(await tx.load())!, logTrust: { profile: TRUST_PROFILE } });
      });
      const other = { ...TRUST_PROFILE, log_prefix: 'https://other.example',
        tlog_policy: TRUST_PROFILE.tlog_policy.replace('log.example+3db4ee08', 'other.example+e72986c2') };
      await expect(open(TRUST_PROFILE)).resolves.toMatchObject({ domain: DOMAIN });
      await expect(open(other)).rejects.toThrow('saved log trust does not match configuration');
      await expect(open(TRUST_PROFILE, other)).rejects.toThrow('saved log trust does not match configuration');
    });
  });

  it('encodes Node Buffer policyDocument as unpadded base64url and matches Uint8Array on reopen', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const name = 'buffer-policy';
      const id = await create(name, {
        ...f.options, logRegistry: undefined, config: Object.freeze({ ...f.options.config, logTrust: { policyDocument: Buffer.from(POLICY_DOCUMENT) } }),
      });
      expect(id.domain).toBe(DOMAIN);

      const exported = JSON.parse(Buffer.from(await f.options.store!.export({
        registryUrl: f.registry.registryUrl, organizationId: ORG, name,
      })).toString()) as Record<string, unknown>;
      expect(exported.logTrust).toEqual({ policyDocument: Buffer.from(POLICY_DOCUMENT).toString('base64url') });

      await expect(create(name, {
        ...f.options, logRegistry: undefined, config: Object.freeze({ ...f.options.config, logTrust: { policyDocument: new Uint8Array(POLICY_DOCUMENT) } }),
      })).resolves.toMatchObject({ domain: DOMAIN });
      expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();
    });
  });

  it('preserves explicit policyUrl in saved recovery document and enforces reopen binding', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const host = 'policy.example.test';
      const tls = generateSelfSignedCert(host);
      const caBundlePath = join(root, 'ca.pem');
      await writeFile(caBundlePath, tls.cert);
      vi.spyOn(dnsPromises.Resolver.prototype, 'resolve4').mockResolvedValue(['127.0.0.1']);
      vi.spyOn(dnsPromises.Resolver.prototype, 'resolve6').mockRejectedValue(Object.assign(new Error('ENODATA'), { code: 'ENODATA' }));
      const server = createServer(tls, (_req, res) => {
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' });
        res.end(Buffer.from(POLICY_DOCUMENT));
      });
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
      try {
        const port = (server.address() as { port: number }).port;
        const policyUrl = `https://${host}:${port}/policy`;
        const name = 'explicit-policy-url';
        const callerConfig: LoadedConfig = Object.freeze({
          ...f.options.config,
          dnsid: { transport: { dnsServer: '127.0.0.1:5353', caBundlePath, privateAddressHosts: [host] } },
          logTrust: { policyUrl },
        });

        const id = await create(name, { ...f.options, logRegistry: undefined, config: callerConfig });
        expect(id.domain).toBe(DOMAIN);

        const exported = JSON.parse(Buffer.from(await f.options.store!.export({
          registryUrl: f.registry.registryUrl, organizationId: ORG, name,
        })).toString()) as Record<string, unknown>;
        expect(exported.logTrust).toEqual({ policyUrl });

        await expect(create(name, { ...f.options, logRegistry: undefined, config: callerConfig })).resolves.toMatchObject({ domain: DOMAIN });
        const conflict = await create(name, { ...f.options, logRegistry: undefined, config: { ...f.options.config } }).catch(cause => cause);
        expect(conflict).toBeInstanceOf(FoundryError);
        expect(conflict).toMatchObject({ category: 'binding', resumable: false });
        expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();
      } finally {
        await new Promise<void>(resolve => server.close(() => resolve()));
      }
    });
  });

  it.each<readonly [string, LoadedConfig['logTrust']]>([
    ['empty-object', {}],
    ['null', null as unknown as LoadedConfig['logTrust']],
    ['array', [] as unknown as LoadedConfig['logTrust']],
    ['primitive', 'managed' as unknown as LoadedConfig['logTrust']],
    ['managed-false', { managed: false }],
    ['discovery-false', { discovery: false }],
    ['empty-profiles', { profiles: [] }],
    ['managed-empty-profiles', { managed: true, profiles: [] }],
    ['blank-policy-url', { policyUrl: '   ' }],
    ['non-https-policy-url', { policyUrl: 'http://policy.example/p' }],
    ['padded-policy-url', { policyUrl: ' https://policy.example/p ' }],
    ['control-char-policy-url', { policyUrl: 'https://policy.example/p\t1' }],
    ['trailing-hash-policy-url', { policyUrl: 'https://policy.example/p#' }],
    ['fragment-policy-url', { policyUrl: 'https://policy.example/p#frag' }],
    ['userinfo-policy-url', { policyUrl: 'https://user:pass@policy.example/p' }],
    ['empty-userinfo-policy-url', { policyUrl: 'https://@policy.example/p' }],
    ['empty-policy-document', { policyDocument: new Uint8Array(0) }],
    ['whitespace-policy-document', { policyDocument: new TextEncoder().encode(' \t\n') }],
    ['discovery-and-managed', { discovery: true, managed: true }],
    ['discovery-and-profiles', { discovery: true, profiles: [TRUST_PROFILE] }],
    ['managed-and-policy-url', { managed: true, policyUrl: 'https://policy.example' }],
    ['legacy-profile-with-managed', { managed: true, profile: TRUST_PROFILE } as unknown as LoadedConfig['logTrust']],
  ])('rejects explicit invalid logTrust (%s) with ArgumentError without falling back to managed', async (label, logTrust) => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const listKeys = vi.spyOn(f.provider, 'listKeyIds');
      const signing = vi.spyOn(f.provider, 'signingKey');
      const err = await create(`invalid-${label}`, {
        ...f.options, logRegistry: undefined, config: { ...f.options.config, logTrust },
      }).catch(cause => cause);
      expect(err).toBeInstanceOf(FoundryError);
      expect(err).toMatchObject({ category: 'unsupported-contract', resumable: false });
      expect(err.cause).toBeInstanceOf(ArgumentError);
      expect(listKeys).not.toHaveBeenCalled();
      expect(signing).not.toHaveBeenCalled();
      for (const method of Object.values(f.registry).filter(value => typeof value === 'function')) expect(method).not.toHaveBeenCalled();
    });
  });

  it.each([
    ['omitted', undefined],
    ['managed', { managed: true }],
    ['empty', {}],
    ['null', null as unknown as LoadedConfig['logTrust']],
    ['invalid-combo', { discovery: true, managed: true }],
  ] as const)('injected logRegistry takes precedence over %s config.logTrust and omits logTrust from recovery document', async (label, logTrust) => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const name = `injected-${label}`;
      const callerConfig: LoadedConfig = Object.freeze(logTrust === undefined ? { ...f.options.config } : { ...f.options.config, logTrust });
      const id = await create(name, { ...f.options, config: callerConfig });
      expect(id.domain).toBe(DOMAIN);
      await expect(id.active()).resolves.toBe(id);
      expect(id.state).toBe('ACTIVE');

      const exported = JSON.parse(Buffer.from(await f.options.store!.export({
        registryUrl: f.registry.registryUrl, organizationId: ORG, name,
      })).toString()) as Record<string, unknown>;
      expect('logTrust' in exported).toBe(false);
    });
  });

  it('rejects reopening an injected-logRegistry document without logRegistry and preserves saved logTrust when reopening with injected logRegistry', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      // (a) Created with injected logRegistry (no saved logTrust); reopening without logRegistry must fail binding verification.
      await create('injected-then-default', f.options);
      for (const reopenConfig of [
        { ...f.options.config },
        { ...f.options.config, logTrust: { managed: true } },
      ] as LoadedConfig[]) {
        const err = await create('injected-then-default', { ...f.options, logRegistry: undefined, config: reopenConfig }).catch(cause => cause);
        expect(err).toBeInstanceOf(FoundryError);
        expect(err).toMatchObject({ category: 'binding', resumable: false, message: 'saved log trust does not match configuration' });
      }
      expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();

      // (b) Created with defaulted { managed: true }; reopening and rewriting via injected logRegistry preserves saved logTrust.
      await create('default-then-injected', { ...f.options, logRegistry: undefined, config: { ...f.options.config } });
      const reopened = await create('default-then-injected', f.options);
      await expect(reopened.active()).resolves.toBe(reopened);
      expect(reopened.state).toBe('ACTIVE');

      const exported = JSON.parse(Buffer.from(await f.options.store!.export({
        registryUrl: f.registry.registryUrl, organizationId: ORG, name: 'default-then-injected',
      })).toString()) as Record<string, unknown>;
      expect(exported.phase).toBe('complete');
      expect(exported.logTrust).toEqual({ managed: true });
    });
  });

  it('defaults to managed logTrust on zero-config environment path when DNSID_LOG_* vars are absent', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      for (const envKey of Object.keys(process.env)) {
        if (envKey.startsWith('DNSID_')) vi.stubEnv(envKey, '');
      }
      for (const envKey of ['DNSID_DOMAIN', 'DNSID_GOVERNANCE_ID', 'DNSID_LOG_POLICY_URL', 'DNSID_LOG_POLICY_FILE', 'DNSID_LOG_TRUST_PROFILE_FILE']) {
        vi.stubEnv(envKey, '');
      }

      const id = await create('env-default', { ...f.options, config: undefined, logRegistry: undefined });
      expect(id.domain).toBe(DOMAIN);

      const exported = JSON.parse(Buffer.from(await f.options.store!.export({
        registryUrl: f.registry.registryUrl, organizationId: ORG, name: 'env-default',
      })).toString()) as Record<string, unknown>;
      expect(exported.logTrust).toEqual({ managed: true });
    });
  });

  it('keeps omitted logTrust absent in loaders and core constructIdentityManager while rejecting empty file logTrust', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      const envLoaded = await loadEnvironment({});
      expect('logTrust' in envLoaded).toBe(false);
      expect(envLoaded.logTrust).toBeUndefined();

      const omittedFile = join(root, 'omitted.json');
      await writeFile(omittedFile, JSON.stringify({ registry: { registryUrl: f.registry.registryUrl }, foundry: { organizationId: ORG, governanceId: GI } }));
      const loaded = await loadFile(omittedFile);
      expect('logTrust' in loaded).toBe(false);
      expect(loaded.logTrust).toBeUndefined();

      // Core constructIdentityManager does not apply Foundry's managed logTrust default.
      const idm = await constructIdentityManager(loaded, { dnsResolver: f.options.dnsResolver, fetchJson: f.options.fetchJson });
      const verifyErr = await idm.verifyDomain(DOMAIN).catch(cause => cause);
      expect(verifyErr).toBeInstanceOf(VerificationError);
      expect(verifyErr).toMatchObject({
        code: VerificationCode.LogError,
        message: "no LogReader registered for method 'c2sp-tlog'",
      });

      // Passing the same file-loaded config to Foundry applies the managed default without mutating loaded.
      await create('omitted-file-trust', { ...f.options, logRegistry: undefined, config: loaded });
      expect('logTrust' in loaded).toBe(false);
      const savedOmitted = JSON.parse(Buffer.from(await f.options.store!.export({
        registryUrl: f.registry.registryUrl, organizationId: ORG, name: 'omitted-file-trust',
      })).toString()) as Record<string, unknown>;
      expect(savedOmitted.logTrust).toEqual({ managed: true });

      // Explicit empty logTrust in a deployment file stays empty and fails closed in both core and Foundry.
      for (const method of Object.values(f.registry)) if (typeof method === 'function') vi.mocked(method).mockClear();
      const emptyTrustFile = join(root, 'empty-trust.json');
      await writeFile(emptyTrustFile, JSON.stringify({ registry: { registryUrl: f.registry.registryUrl }, foundry: { organizationId: ORG, governanceId: GI }, logTrust: {} }));
      const loadedEmpty = await loadFile(emptyTrustFile);
      expect(loadedEmpty.logTrust).toEqual({});
      await expect(constructIdentityManager(loadedEmpty, { dnsResolver: f.options.dnsResolver, fetchJson: f.options.fetchJson })).rejects.toBeInstanceOf(ArgumentError);
      const foundryErr = await create('empty-file-trust', { ...f.options, logRegistry: undefined, config: loadedEmpty }).catch(cause => cause);
      expect(foundryErr).toBeInstanceOf(FoundryError);
      expect(foundryErr).toMatchObject({ category: 'unsupported-contract', resumable: false });
      expect(foundryErr.cause).toBeInstanceOf(ArgumentError);
      for (const method of Object.values(f.registry).filter(value => typeof value === 'function')) expect(method).not.toHaveBeenCalled();
    });
  });

  it.each(['KEY_REVOKED', 'KEY_MISMATCH', 'IDEMPOTENCY_CONFLICT', 'IDEMPOTENCY_MISMATCH', 'FORBIDDEN'])('retains wire status and code %s without inferring revocation', async code => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      vi.mocked(f.registry.registerLiveAgent).mockRejectedValue(new RegistryRequestError(code === 'IDEMPOTENCY_MISMATCH' ? 422 : code === 'FORBIDDEN' ? 403 : 409, code, 'rejected'));
      await expect(create('agent', f.options)).rejects.toMatchObject({ code, category: ['KEY_REVOKED', 'KEY_MISMATCH'].includes(code) ? code : 'resumable' });
    });
  });

  it('checks deadlines around providers without changing their interface', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      vi.spyOn(f.provider, 'signingKey').mockImplementation(async () => { await new Promise(resolve => setTimeout(resolve, 50)); return f.operationalKey; });
      await expect(create('agent', { ...f.options, timeoutMs: 20 })).rejects.toMatchObject({ category: 'deadline' });
      expect(f.registry.registerLiveAgent).not.toHaveBeenCalled();
    });
  });

  it('cancels without cancelling the server identity and releases the named lock', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root); const id = await create('agent', f.options);
      const abort = new AbortController(); abort.abort();
      await expect(id.active({ signal: abort.signal })).rejects.toMatchObject({ category: 'cancelled' });
      await id.active(); expect(f.registry.registerLiveAgent).toHaveBeenCalledOnce();
    });
  });

  it('propagates a log trust failure during public readiness without scanning before preparation', async () => {
    await withTemp(async root => {
      const f = await foundryFixture(root);
      vi.mocked(f.reader.verifyBilateralBinding).mockRejectedValue(new VerificationError('bad checkpoint', { code: VerificationCode.LogError, transient: false }));
      const id = await create('agent', f.options);
      await expect(id.active()).rejects.toMatchObject({ category: 'binding' });
      expect(f.registry.prepareIssuance).toHaveBeenCalledOnce();
      expect(f.registry.submitPreparedEvent).toHaveBeenCalledOnce();
    });
  });
});
