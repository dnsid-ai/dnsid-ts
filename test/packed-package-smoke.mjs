import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const packages = ['protocol', 'http-signatures', 'jose', 'oidc', 'registry', 'transport', 'web-bot-auth', 'log-c2sp-tlog', 'sdk', 'key-aws', 'key-gcp', 'foundry', 'known-verify'];
const browserCapablePackages = ['protocol', 'http-signatures', 'jose', 'registry', 'web-bot-auth', 'log-c2sp-tlog', 'sdk', 'known-verify'];

for (const name of browserCapablePackages) {
  const manifest = JSON.parse(await readFile(path.join(root, 'packages', name, 'package.json'), 'utf8'));
  if (manifest.engines?.node) {
    throw new Error(`browser-capable package ${manifest.name} must not declare a package-wide Node.js engine requirement`);
  }
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: root,
    stdio: 'inherit',
    shell: process.platform === 'win32',
    timeout: 180_000,
    ...options,
  });
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} failed: ${result.error?.message ?? `exit ${result.status}`}`);
  }
}

const work = await mkdtemp(path.join(tmpdir(), 'dnsid-pack-smoke-'));
const tarballDir = path.join(work, 'tarballs');
const consumerDir = path.join(work, 'consumer');
await mkdir(tarballDir);
await mkdir(consumerDir);

run('npm', ['run', 'build']);

const canonicalNotice = await readFile(path.join(root, 'NOTICE.txt'), 'utf8');
const tarballs = [];
for (const name of packages) {
  const manifest = JSON.parse(await readFile(path.join(root, 'packages', name, 'package.json'), 'utf8'));
  if (manifest.author !== 'Known Systems AI, Inc.') throw new Error(`${manifest.name} must name Known Systems AI, Inc. as author`);
  if (manifest.license !== 'Apache-2.0') throw new Error(`${manifest.name} must declare the Apache-2.0 license`);

  const result = spawnSync('npm', ['pack', path.join(root, 'packages', name), '--json', '--pack-destination', tarballDir], {
    cwd: root,
    encoding: 'utf8',
    timeout: 180_000,
    stdio: ['ignore', 'pipe', 'inherit'],
    shell: process.platform === 'win32',
  });
  if (result.status !== 0) {
    throw new Error(`npm pack packages/${name} failed with exit code ${result.status}`);
  }
  const parsed = JSON.parse(result.stdout);
  const [packed] = Array.isArray(parsed) ? parsed : Object.values(parsed); // npm <=11: array; npm 12: {name: {...}}
  for (const file of ['LICENSE', 'NOTICE.txt']) {
    if (!packed.files.some((entry) => entry.path === file)) throw new Error(`${packed.name} tarball is missing ${file}`);
  }
  tarballs.push(path.join(tarballDir, packed.filename));
}

await writeFile(path.join(consumerDir, 'package.json'), JSON.stringify({ type: 'module', private: true }, null, 2));
run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline', '--fetch-retries=0', '--fetch-timeout=20000', '--package-lock=false', ...tarballs], { cwd: consumerDir });

for (const name of packages) {
  const installed = path.join(consumerDir, 'node_modules', '@dnsid-ai', name);
  const manifest = JSON.parse(await readFile(path.join(installed, 'package.json'), 'utf8'));
  if (manifest.author !== 'Known Systems AI, Inc.') throw new Error(`${name} packed author is incorrect`);
  const license = await readFile(path.join(installed, 'LICENSE'), 'utf8');
  if (!license.startsWith('Copyright 2026 Known Systems AI, Inc.\n')) throw new Error(`${name} packed copyright is incorrect`);
  const notice = await readFile(path.join(installed, 'NOTICE.txt'), 'utf8');
  if (notice !== canonicalNotice) throw new Error(`${name} packed NOTICE differs from the root notice`);
}

await writeFile(path.join(consumerDir, 'esm.mjs'), `
import { IdentityManager, LogRegistry } from '@dnsid-ai/protocol';
import { HttpSignaturesProfile } from '@dnsid-ai/http-signatures';
import { JoseProfile } from '@dnsid-ai/jose';
import { OIDCProfile, OIDCTokenMinter, createOIDCKeyProviderFromJWK, createOIDCTokenMinter, mintOIDCToken } from '@dnsid-ai/oidc';
import { RegistryClient, publishToRegistry } from '@dnsid-ai/registry';
import { createDnsidFetch } from '@dnsid-ai/transport';
import { WebBotAuthProfile } from '@dnsid-ai/web-bot-auth';
import { C2spTlogReader, createC2spTlogVerificationRegistry, registerC2spTlog, parsePreparedC2spTlogIssuance as parseRootIssuance } from '@dnsid-ai/log-c2sp-tlog';
import { parsePreparedC2spTlogEvent, parsePreparedC2spTlogIssuance } from '@dnsid-ai/log-c2sp-tlog/writer';
import { C2SP_TLOG_PROFILE_VERSION } from '@dnsid-ai/log-c2sp-tlog/version';
import {
  DNSSECState,
  DnsIdTxtRecord as RootDnsIdTxtRecord,
  IdentityManager as RootIdentityManager,
  JWKS_MAX_RESPONSE_BYTES,
  LogRegistry as RootLogRegistry,
  STATUS_MAX_RESPONSE_BYTES,
  createIdentityManager,
} from '@dnsid-ai/sdk';
import { LocalKeyProvider, createNodeIdentityManager } from '@dnsid-ai/sdk/node';
import { AwsKmsKeyProvider, AwsSdkKmsFacade } from '@dnsid-ai/key-aws';
import * as sdkNamespace from '@dnsid-ai/sdk';
import * as coreNamespace from '@dnsid-ai/protocol';
import { create as createFoundry, FileFoundryStore, SigningPaused } from '@dnsid-ai/foundry';
import { createKnownVerifier, KnownVerifier, UnregisteredError, REGISTRATION_URL } from '@dnsid-ai/known-verify';
import { GcpCloudKmsKeyProvider } from '@dnsid-ai/key-gcp';

for (const value of [IdentityManager, RootIdentityManager, LocalKeyProvider, LogRegistry, RootLogRegistry, RootDnsIdTxtRecord, HttpSignaturesProfile, JoseProfile, OIDCProfile, OIDCTokenMinter, createOIDCKeyProviderFromJWK, createOIDCTokenMinter, mintOIDCToken, RegistryClient, publishToRegistry, createDnsidFetch, WebBotAuthProfile, C2spTlogReader, createC2spTlogVerificationRegistry, registerC2spTlog, parsePreparedC2spTlogEvent, parsePreparedC2spTlogIssuance, parseRootIssuance, createIdentityManager, createNodeIdentityManager, AwsKmsKeyProvider, AwsSdkKmsFacade, GcpCloudKmsKeyProvider]) {
  if (typeof value !== 'function') throw new Error('expected ESM function export');
}
for (const value of [createFoundry, FileFoundryStore, SigningPaused]) if (typeof value !== 'function') throw new Error('expected Foundry ESM function export');
for (const value of [createKnownVerifier, KnownVerifier, UnregisteredError]) if (typeof value !== 'function') throw new Error('expected Known Verifier ESM function export');
if (REGISTRATION_URL !== 'https://knownsystems.ai/register') throw new Error('expected Known Verifier REGISTRATION_URL export');
for (const forbidden of ['createKnownVerifier', 'KnownVerifier', 'UnregisteredError', 'REGISTRATION_URL']) {
  if (forbidden in sdkNamespace) throw new Error('core @dnsid-ai/sdk ESM must not re-export ' + forbidden);
  if (forbidden in coreNamespace) throw new Error('core @dnsid-ai/protocol ESM must not re-export ' + forbidden);
}
if (DNSSECState.VALID !== 'VALID') throw new Error('expected root DNSSECState export');
if (JWKS_MAX_RESPONSE_BYTES !== 256 * 1024) throw new Error('expected root JWKS_MAX_RESPONSE_BYTES export');
if (STATUS_MAX_RESPONSE_BYTES !== 16 * 1024) throw new Error('expected root STATUS_MAX_RESPONSE_BYTES export');
if (C2SP_TLOG_PROFILE_VERSION !== 1) throw new Error('expected portable C2SP version export');
`);

await writeFile(path.join(consumerDir, 'cjs.cjs'), `
const core = require('@dnsid-ai/protocol');
const http = require('@dnsid-ai/http-signatures');
const jose = require('@dnsid-ai/jose');
const oidc = require('@dnsid-ai/oidc');
const registry = require('@dnsid-ai/registry');
const transport = require('@dnsid-ai/transport');
const webBotAuth = require('@dnsid-ai/web-bot-auth');
const c2spTlog = require('@dnsid-ai/log-c2sp-tlog');
const c2spTlogWriter = require('@dnsid-ai/log-c2sp-tlog/writer');
const c2spTlogVersion = require('@dnsid-ai/log-c2sp-tlog/version');
const sdk = require('@dnsid-ai/sdk');
const sdkNode = require('@dnsid-ai/sdk/node');
const keyAws = require('@dnsid-ai/key-aws');
const keyGcp = require('@dnsid-ai/key-gcp');
const foundry = require('@dnsid-ai/foundry');
const knownVerify = require('@dnsid-ai/known-verify');

for (const value of [core.IdentityManager, sdk.IdentityManager, sdkNode.LocalKeyProvider, core.LogRegistry, sdk.LogRegistry, sdk.DnsIdTxtRecord, http.HttpSignaturesProfile, jose.JoseProfile, oidc.OIDCProfile, oidc.OIDCTokenMinter, oidc.createOIDCKeyProviderFromJWK, oidc.createOIDCTokenMinter, oidc.mintOIDCToken, registry.RegistryClient, registry.publishToRegistry, transport.createDnsidFetch, webBotAuth.WebBotAuthProfile, c2spTlog.C2spTlogReader, c2spTlog.createC2spTlogVerificationRegistry, c2spTlog.registerC2spTlog, c2spTlogWriter.parsePreparedC2spTlogEvent, c2spTlogWriter.parsePreparedC2spTlogIssuance, c2spTlog.parsePreparedC2spTlogIssuance, sdk.createIdentityManager, sdkNode.createNodeIdentityManager, keyAws.AwsKmsKeyProvider, keyAws.AwsSdkKmsFacade, keyGcp.GcpCloudKmsKeyProvider]) {
  if (typeof value !== 'function') throw new Error('expected CJS function export');
}
for (const value of [foundry.create, foundry.FileFoundryStore, foundry.SigningPaused]) if (typeof value !== 'function') throw new Error('expected Foundry CJS function export');
for (const value of [knownVerify.createKnownVerifier, knownVerify.KnownVerifier, knownVerify.UnregisteredError]) if (typeof value !== 'function') throw new Error('expected Known Verifier CJS function export');
if (knownVerify.REGISTRATION_URL !== 'https://knownsystems.ai/register') throw new Error('expected Known Verifier CJS REGISTRATION_URL export');
if ('create' in sdk || 'FoundryIdentity' in sdk) throw new Error('core must not re-export Foundry');
if ('createKnownVerifier' in sdk || 'KnownVerifier' in sdk || 'UnregisteredError' in sdk || 'REGISTRATION_URL' in sdk) throw new Error('core @dnsid-ai/sdk CJS must not re-export Known Verifier');
if ('createKnownVerifier' in core || 'KnownVerifier' in core || 'UnregisteredError' in core || 'REGISTRATION_URL' in core) throw new Error('core @dnsid-ai/protocol CJS must not re-export Known Verifier');
if (sdk.DNSSECState.VALID !== 'VALID') throw new Error('expected root DNSSECState export');
if (sdk.JWKS_MAX_RESPONSE_BYTES !== 256 * 1024) throw new Error('expected root JWKS_MAX_RESPONSE_BYTES export');
if (sdk.STATUS_MAX_RESPONSE_BYTES !== 16 * 1024) throw new Error('expected root STATUS_MAX_RESPONSE_BYTES export');
if (c2spTlogVersion.C2SP_TLOG_PROFILE_VERSION !== 1) throw new Error('expected portable C2SP version export');
`);

const awsDeployment = JSON.parse(await readFile(path.join(root, 'examples/deployment-signing/deployment.aws-kms.json'), 'utf8'));
awsDeployment.dnsid.identity.logRef = 'c2sp-tlog:public:https://log.dev.dnsid.ai#0123456789abcdefghijkl';
awsDeployment.keySource.keyRef = 'arn:aws:kms:us-east-1:123456789012:key/00000000-0000-4000-8000-000000000001';
await writeFile(path.join(consumerDir, 'aws-deployment.json'), JSON.stringify(awsDeployment));
await writeFile(path.join(consumerDir, 'aws-loading.mjs'), `
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { KMSClient, GetPublicKeyCommand } from '@aws-sdk/client-kms';
import { IdentityManager, JWKS, jwkThumbprint } from '@dnsid-ai/sdk';
import { constructIdentityManager, loadFile } from '@dnsid-ai/sdk/node';

const loaded = await loadFile('./aws-deployment.json');
const keyRef = loaded.keySource.keyRef;
const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const publishedKey = { ...publicKey.export({ format: 'jwk' }), kid: keyRef, alg: 'ES256', use: 'sig' };
const originalSend = KMSClient.prototype.send;
const originalVerify = IdentityManager.prototype.verifyPublicationEvidence;
let kmsReads = 0;
let publicationChecks = 0;
try {
  // Only network boundaries are mocked; the packed SDK dynamically loads the real provider.
  KMSClient.prototype.send = async function(command) {
    assert(command instanceof GetPublicKeyCommand);
    assert.equal(command.input.KeyId, keyRef);
    assert.equal(await this.config.region(), 'us-east-1');
    kmsReads++;
    return {
      KeyId: keyRef, KeyUsage: 'SIGN_VERIFY', KeySpec: 'ECC_NIST_P256',
      SigningAlgorithms: ['ECDSA_SHA_256'],
      PublicKey: publicKey.export({ format: 'der', type: 'spki' }),
    };
  };
  IdentityManager.prototype.verifyPublicationEvidence = async function(domain) {
    assert.equal(domain, loaded.dnsid.identity.domain);
    publicationChecks++;
    return { jwks: new JWKS([publishedKey]) };
  };
  const idm = await constructIdentityManager(loaded);
  const selected = await idm.getKeyProvider().signingKey();
  assert.equal(selected.kid, keyRef);
  assert.equal(selected.alg, 'ES256');
  assert.equal(await jwkThumbprint(selected), await jwkThumbprint(publishedKey));
  assert.equal(kmsReads, 1);
  assert.equal(publicationChecks, 1);
  console.log('packed AWS deployment loading passed (real provider, mocked KMS network)');
} finally {
  KMSClient.prototype.send = originalSend;
  IdentityManager.prototype.verifyPublicationEvidence = originalVerify;
}
`);

// Same real-publication consumer assertions against installed tarballs, not source aliases.
for (const format of ['esm', 'cjs']) {
  const output = path.join(consumerDir, `gcp-consumer.${format === 'esm' ? 'mjs' : 'cjs'}`);
  run(path.join(root, 'node_modules', '.bin', 'esbuild'), [
    'test/helpers/gcp-consumer.ts', '--bundle', '--platform=node', `--format=${format}`,
    '--external:@dnsid-ai/*', '--external:@google-cloud/kms', `--outfile=${output}`,
  ]);
}
await writeFile(path.join(consumerDir, 'gcp-loading.mjs'), `
import { gcpConsumer } from './gcp-consumer.mjs';
await gcpConsumer();
console.log('packed GCP ESM real publication and public HTTP verification passed');
`);
await writeFile(path.join(consumerDir, 'gcp-loading.cjs'), `
const assert = require('node:assert/strict');
require('@dnsid-ai/sdk/node');
assert.equal(require.cache[require.resolve('@dnsid-ai/key-gcp')], undefined, 'base SDK must not eagerly require GCP');
require('./gcp-consumer.cjs').gcpConsumer().then(() => console.log('packed GCP CJS real publication and public HTTP verification passed')).catch(error => { console.error(error); process.exitCode = 1; });
`);

await writeFile(path.join(consumerDir, 'browser.mjs'), `
import {
  DomainLog,
  SDK_CONFORMANCE,
  createIdentityManager,
  issueManagedIdentity,
  rotateManagedOperationalKey,
} from '@dnsid-ai/sdk';
import {
  createKnownVerifier,
  KnownVerifier,
  UnregisteredError,
  REGISTRATION_URL,
} from '@dnsid-ai/known-verify';

globalThis.__dnsidBrowserExports = [
  DomainLog,
  SDK_CONFORMANCE,
  createIdentityManager,
  issueManagedIdentity,
  rotateManagedOperationalKey,
  createKnownVerifier,
  KnownVerifier,
  UnregisteredError,
  REGISTRATION_URL,
];
`);

run('node', ['esm.mjs'], { cwd: consumerDir });
run('node', ['cjs.cjs'], { cwd: consumerDir });
run('node', ['aws-loading.mjs'], { cwd: consumerDir });
// Explicit non-secret project avoids ambient project discovery/metadata probes.
const gcpSmokeOptions = { cwd: consumerDir, env: { ...process.env, GOOGLE_CLOUD_PROJECT: 'packed-test', METADATA_SERVER_DETECTION: 'none' } };
run('node', ['gcp-loading.mjs'], gcpSmokeOptions);
run('node', ['gcp-loading.cjs'], gcpSmokeOptions);
// Strip dependency comments without renaming identifiers, so mentions of Node globals cannot trigger the scan.
run(path.join(root, 'node_modules', '.bin', process.platform === 'win32' ? 'esbuild.cmd' : 'esbuild'), ['browser.mjs', '--bundle', '--platform=browser', '--format=esm', '--minify-whitespace', '--legal-comments=none', '--outfile=browser-bundle.mjs'], { cwd: consumerDir });

const browserBundle = await readFile(path.join(consumerDir, 'browser-bundle.mjs'), 'utf8');
for (const forbidden of [/\bnode:/, /\bBuffer\b/, /\bprocess\./]) {
  if (forbidden.test(browserBundle)) throw new Error(`browser bundle contains Node-only global: ${forbidden}`);
}

console.log(`packed-package smoke test passed (${work})`);
