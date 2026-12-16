/**
 * Configuration loading (design 12): loaders parse, constructors default.
 *
 * Each loader returns only the fields present in its source. Nothing here defaults, derives,
 * or reads a second source; {@link constructIdentityManager} hands the merged result to the
 * ordinary constructors, which apply every default and validation.
 */
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import {
  ArgumentError,
  DNSSECMode,
  normalizeFQDN,
  jwkThumbprint,
  parseJsonNoDuplicateMembers,
  validateDnsidConfig,
  type DnsidConfig,
  type IdentityConfig,
  type IdentityManagerDependencies,
  type KeyProvider,
  type LogRegistry,
  type TransportConfig,
} from '@dnsid-ai/protocol';
import {
  createC2spTlogVerificationRegistry,
  createDnsidManagedVerificationRegistry,
  parseC2spTlogTrustProfile,
  createDefaultC2spBoundedResourceFetcher,
} from '@dnsid-ai/log-c2sp-tlog';
import { RegistryClient, validateRegistryApi, type RegistryApi, type RegistryClientOptions } from '@dnsid-ai/registry';

import { LocalKeyProvider } from './local-key-provider.ts';
import { createNodeIdentityManager, validateInjectedTransport } from './node-identity-manager.ts';

export type EnvironmentSource = Readonly<Record<string, string | undefined>>;

/** Log trust for `deps.logRegistry`; exactly one variant is required at construction. */
export interface LogTrust {
  /** `true` selects the embedded DNSid-managed catalog. */
  managed?: boolean;
  /** Trust the advertised HTTPS log's current keys. Exclusive with all other variants. */
  discovery?: boolean;
  /** Exact log profiles, optionally in addition to managed roots. */
  profiles?: Record<string, unknown>[];
  /** Trusted C2SP `tlog-policy` bytes. */
  policyDocument?: Uint8Array;
  /** Trusted C2SP `tlog-policy` HTTPS URL. */
  policyUrl?: string;
}

export interface KeySource {
  provider?: 'file' | 'aws-kms' | 'google-kms' | 'azure-key-vault';
  /** Existing stable key reference; never combined with generation. */
  keyRef?: string;
  /** File generation locator; cloud factories without atomic discovery require keyRef. */
  generation?: { locator: string; algorithm: string };
  settings?: Record<string, unknown>;
  /** DNSid CLI identity directory; key files are located under the effective identity domain. */
  cliDirectory?: string;
  /** Accountable-entity private JWK file. */
  entityKeyPath?: string;
  /** `LocalKeyProvider` key-store file; used only when `cliDirectory` is absent. */
  keyStorePath?: string;
}

/** Optional Known Foundry account expectations, not identity selectors or acceptance policy. */
export interface FoundryConfig {
  organizationId?: string;
  governanceId?: string;
}

export interface ManagedRegistrationConfig {
  organizationId?: string;
  governanceId?: string;
  entityKeyUrl: string;
}

export interface LoadedRegistryConfig {
  registryUrl?: string;
  api?: RegistryApi;
}

/** `DnsidConfig` with a partial `identity`: sources may supply some publication fields and leave the rest to an overlay. */
export interface LoadedDnsidConfig extends Omit<DnsidConfig, 'identity'> {
  identity?: Partial<IdentityConfig>;
}

/** Partial configuration from one source. Every field is present only when sourced. */
export interface LoadedConfig {
  dnsid?: LoadedDnsidConfig;
  logTrust?: LogTrust;
  registry?: LoadedRegistryConfig;
  foundry?: FoundryConfig;
  /** Setup expectations only; never identity or counterparty acceptance defaults. */
  registration?: Partial<ManagedRegistrationConfig>;
  keySource?: KeySource;
}

// ---------------------------------------------------------------------------------------------
// Environment

const IDENTITY_VARIABLES: Record<string, keyof IdentityConfig> = {
  DNSID_DOMAIN: 'domain',
  DNSID_GOVERNANCE_ID: 'governanceId',
  DNSID_STATUS_URL: 'statusUrl',
  DNSID_LOG_REF: 'logRef',
  DNSID_EK_URL: 'ekUrl',
  DNSID_KU_URL: 'kuUrl',
  DNSID_PUBLISH_PROFILE: 'publishProfile',
  DNSID_CAPABILITIES_URL: 'capabilitiesUrl',
};

/** Reads configuration from `DNSID_*`. Secrets such as `DNSID_API_KEY` stay out of `LoadedConfig`. */
export async function loadEnvironment(env: EnvironmentSource = process.env): Promise<LoadedConfig> {
  const get = (name: string): string | undefined => {
    const value = env[name]?.trim();
    return value ? value : undefined;
  };

  const identity = compact(Object.fromEntries(
    Object.entries(IDENTITY_VARIABLES).map(([variable, field]) => [field, get(variable)]),
  ));
  const dnssecMode = get('DNSID_DNSSEC_MODE');
  if (dnssecMode !== undefined && !Object.values(DNSSECMode).includes(dnssecMode as DNSSECMode)) {
    throw new ArgumentError(`invalid DNSID_DNSSEC_MODE "${dnssecMode}"; expected one of: ${Object.values(DNSSECMode).join(', ')}`);
  }
  const hosts = get('DNSID_PRIVATE_HOSTS')?.split(',').map(h => h.trim()).filter(Boolean);
  const dnsid = compact({
    identity,
    verification: compact({ dnssecMode: dnssecMode as DNSSECMode | undefined }),
    transport: compact({
      dnsServer: get('DNSID_DNS_SERVER'),
      caBundlePath: get('DNSID_CA_BUNDLE'),
      privateAddressHosts: hosts?.length ? hosts : undefined,
    }),
  });

  const policyFile = get('DNSID_LOG_POLICY_FILE');
  const profileFile = get('DNSID_LOG_TRUST_PROFILE_FILE');
  const logTrust = compact({
    policyUrl: get('DNSID_LOG_POLICY_URL'),
    policyDocument: policyFile === undefined ? undefined : new Uint8Array(await fs.readFile(policyFile)),
    profiles: profileFile === undefined ? undefined : [jsonObject(await fs.readFile(profileFile), profileFile)],
  });

  return top({
    dnsid,
    logTrust,
    registry: compact({ registryUrl: get('DNSID_REGISTRY_URL'), api: get('DNSID_REGISTRY_API') === undefined ? undefined : validateRegistryApi(get('DNSID_REGISTRY_API')) }),
    keySource: compact({ cliDirectory: get('DNSID_CONFIG_DIR'), keyStorePath: get('DNSID_KEY_STORE') }),
  });
}

// ---------------------------------------------------------------------------------------------
// Deployment file

/**
 * Reads a JSON deployment file: `{ dnsid?, logTrust?, registry?, foundry?, registration?, keySource? }`. Unknown members, mistyped
 * values, and duplicate members are rejected; semantic `dnsid` validation stays with the constructor.
 */
export async function loadFile(filePath: string): Promise<LoadedConfig> {
  return loadDocument(jsonObject(await fs.readFile(filePath), filePath), filePath);
}

/**
 * Validates a decoded JSON deployment object using the same rules as {@link loadFile}.
 * The source label is for diagnostics only. Callers must check for duplicate members
 * when decoding JSON, before repeated names are lost.
 */
export function loadDocument(document: unknown, sourceLabel = 'deployment'): LoadedConfig {
  const root = object(document, sourceLabel);
  rejectUnknown(root, sourceLabel, ['dnsid', 'logTrust', 'registry', 'foundry', 'registration', 'keySource']);
  const loaded: LoadedConfig = {};
  if (root.dnsid !== undefined) loaded.dnsid = validateLoadedDnsidConfig(root.dnsid, `${sourceLabel}: dnsid`);
  if (root.logTrust !== undefined) {
    const trust = object(root.logTrust, `${sourceLabel}: logTrust`);
    rejectUnknown(trust, `${sourceLabel}: logTrust`, ['managed', 'profiles', 'discovery', 'policyUrl']);
    if (trust.profiles !== undefined && !Array.isArray(trust.profiles)) throw new ArgumentError('logTrust.profiles must be an array');
    loaded.logTrust = definedEntries({
      managed: optional(trust, 'managed', 'boolean', `${sourceLabel}: logTrust`),
      discovery: optional(trust, 'discovery', 'boolean', `${sourceLabel}: logTrust`),
      profiles: trust.profiles?.map(profile => object(profile, `${sourceLabel}: logTrust.profiles`)),
      policyUrl: optional(trust, 'policyUrl', 'string', `${sourceLabel}: logTrust`),
    });
  }
  if (root.registry !== undefined) {
    const registry = object(root.registry, `${sourceLabel}: registry`);
    rejectUnknown(registry, `${sourceLabel}: registry`, ['registryUrl', 'api']);
    loaded.registry = compact({ registryUrl: optional(registry, 'registryUrl', 'string', `${sourceLabel}: registry`),
      api: registry.api === undefined ? undefined : validateRegistryApi(registry.api) });
  }
  if (root.foundry !== undefined) {
    const foundry = object(root.foundry, `${sourceLabel}: foundry`);
    rejectUnknown(foundry, `${sourceLabel}: foundry`, ['organizationId', 'governanceId']);
    loaded.foundry = compact(Object.fromEntries(['organizationId', 'governanceId'].map(key => {
      const value = optional(foundry, key, 'string', `${sourceLabel}: foundry`);
      return [key, value?.trim() ? value : undefined];
    })));
  }
  if (root.registration !== undefined) {
    const registration = object(root.registration, `${sourceLabel}: registration`);
    rejectUnknown(registration, `${sourceLabel}: registration`, ['organizationId', 'governanceId', 'entityKeyUrl']);
    loaded.registration = compact({
      organizationId: optional(registration, 'organizationId', 'string', `${sourceLabel}: registration`),
      governanceId: optional(registration, 'governanceId', 'string', `${sourceLabel}: registration`),
      entityKeyUrl: optional(registration, 'entityKeyUrl', 'string', `${sourceLabel}: registration`),
    });
  }
  if (root.keySource !== undefined) {
    const source = { ...object(root.keySource, `${sourceLabel}: keySource`) };
    rejectUnknown(source, 'keySource', ['provider', 'keyRef', 'generation', 'settings', 'cliDirectory', 'keyStorePath', 'entityKeyPath']);
    for (const field of ['provider', 'keyRef', 'cliDirectory', 'keyStorePath', 'entityKeyPath']) {
      const value = optional(source, field, 'string', 'keySource');
      if (typeof value === 'string' && !value.trim()) delete source[field];
    }
    if (source.settings !== undefined) object(source.settings, 'keySource.settings');
    if (source.generation !== undefined) {
      const generation = object(source.generation, 'keySource.generation');
      rejectUnknown(generation, 'keySource.generation', ['locator', 'algorithm']);
      for (const field of ['locator', 'algorithm']) {
        if (typeof generation[field] !== 'string') throw new ArgumentError(`keySource.generation.${field} must be a string`);
      }
    }
    loaded.keySource = source as KeySource;
  }
  return loaded;
}

/** Shared partial-source shape validation; full identity validation remains constructor-owned. */
export function validateLoadedDnsidConfig(value: unknown, source = 'dnsid'): LoadedDnsidConfig {
  const raw = object(value, source);
  rejectUnknown(raw, source, ['identity', 'verification', 'transport']);
  if (raw.identity !== undefined) {
    const identity = object(raw.identity, `${source}.identity`);
    const keys = ['domain', 'governanceId', 'logRef', 'statusUrl', 'policyFlags', 'maxKeyAge', 'ekUrl', 'kuUrl', 'publishProfile', 'capabilitiesUrl'];
    rejectUnknown(identity, `${source}.identity`, keys);
    for (const key of keys) optional(identity, key, 'string', `${source}.identity`);
  }
  if (raw.verification !== undefined) {
    const verification = object(raw.verification, `${source}.verification`);
    rejectUnknown(verification, `${source}.verification`, ['statusCheckInterval', 'dnssecMode', 'trustedEntities']);
    if (verification.statusCheckInterval !== undefined
      && (typeof verification.statusCheckInterval !== 'number' || !Number.isFinite(verification.statusCheckInterval))) {
      throw new ArgumentError(`${source}.verification.statusCheckInterval must be a finite number`);
    }
    const mode = optional(verification, 'dnssecMode', 'string', `${source}.verification`);
    if (mode !== undefined && !Object.values(DNSSECMode).includes(mode as DNSSECMode)) {
      throw new ArgumentError(`${source}.verification.dnssecMode is invalid`);
    }
    if (verification.trustedEntities !== undefined) {
      if (!Array.isArray(verification.trustedEntities)) throw new ArgumentError(`${source}.verification.trustedEntities must be an array`);
      for (const [index, entry] of verification.trustedEntities.entries()) {
        const label = `${source}.verification.trustedEntities[${index}]`;
        const entity = object(entry, label);
        rejectUnknown(entity, label, ['governanceId', 'entityKeyThumbprints']);
        if (typeof entity.governanceId !== 'string') throw new ArgumentError(`${label}.governanceId must be a string`);
        if (entity.entityKeyThumbprints !== undefined
          && (!Array.isArray(entity.entityKeyThumbprints) || entity.entityKeyThumbprints.some(pin => typeof pin !== 'string'))) {
          throw new ArgumentError(`${label}.entityKeyThumbprints must be an array of strings`);
        }
      }
    }
  }
  if (raw.transport !== undefined) {
    const transport = object(raw.transport, `${source}.transport`);
    rejectUnknown(transport, `${source}.transport`, ['dnsServer', 'caBundlePath', 'privateAddressHosts']);
    for (const key of ['dnsServer', 'caBundlePath']) optional(transport, key, 'string', `${source}.transport`);
    if (transport.privateAddressHosts !== undefined
      && (!Array.isArray(transport.privateAddressHosts) || transport.privateAddressHosts.some(host => typeof host !== 'string'))) {
      throw new ArgumentError(`${source}.transport.privateAddressHosts must be an array of strings`);
    }
  }
  return raw as LoadedDnsidConfig;
}

// ---------------------------------------------------------------------------------------------
// DNSid CLI directory

const CLI_IDENTITY_FIELDS: Record<string, keyof IdentityConfig> = {
  domain: 'domain',
  governance_id: 'governanceId',
  status_url: 'statusUrl',
  log_ref: 'logRef',
  ek_url: 'ekUrl',
  ku_url: 'kuUrl',
  capabilities_url: 'capabilitiesUrl',
  publish_profile: 'publishProfile',
  max_key_age: 'maxKeyAge',
};

/**
 * Reads a DNSid CLI directory (`~/.dnsid` by default): `config.json`, following a root `domain`
 * pointer to `<domain>/config.json` when that file exists. Maps the snake_case publication fields
 * into `dnsid.identity` and records the directory (and resolved `entity_key_path`) as `keySource`.
 * Never consults `DNSID_CONFIG_DIR`.
 */
export async function loadCliDirectory(dnsidDir = path.join(os.homedir(), '.dnsid')): Promise<LoadedConfig> {
  let configPath = path.join(dnsidDir, 'config.json');
  let raw: Record<string, unknown>;
  try {
    raw = jsonObject(await fs.readFile(configPath), configPath);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    throw new Error(`${configPath} not found; run the DNSid CLI to register your domain first`);
  }
  if (typeof raw.domain === 'string' && raw.domain !== '') {
    const identityConfigPath = path.join(dnsidDir, normalizeFQDN(raw.domain, true), 'config.json');
    try {
      raw = jsonObject(await fs.readFile(identityConfigPath), identityConfigPath);
      configPath = identityConfigPath;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
  }
  const str = (key: string) => optional(raw, key, 'string', configPath) || undefined; // empty is absent
  const identity = compact(Object.fromEntries(
    Object.entries(CLI_IDENTITY_FIELDS).map(([key, field]) => [field, str(key)]),
  ));
  const entityKeyPath = str('entity_key_path');
  return top({
    dnsid: compact({ identity }),
    keySource: compact({
      cliDirectory: dnsidDir,
      entityKeyPath: entityKeyPath === undefined ? undefined : path.resolve(path.dirname(configPath), entityKeyPath),
    }),
  });
}

// ---------------------------------------------------------------------------------------------
// Merge

/**
 * Field-wise merge; presence wins, not truthiness. Lists replace. `logTrust` is replaced as a
 * whole section when `overlay` sets any variant. Operational key-source fields replace together;
 * `entityKeyPath` merges independently.
 */
export function mergeLoadedConfig(base: LoadedConfig, overlay: LoadedConfig): LoadedConfig {
  return top({
    dnsid: mergeDnsid(base.dnsid, overlay.dnsid),
    logTrust: overlay.logTrust ?? base.logTrust,
    registry: mergeSection(base.registry, overlay.registry),
    foundry: mergeSection(base.foundry, overlay.foundry),
    registration: mergeSection(base.registration, overlay.registration),
    keySource: mergeKeySource(base.keySource, overlay.keySource),
  });
}

function mergeKeySource(base?: KeySource, overlay?: KeySource): KeySource | undefined {
  if (!overlay) return base;
  const replacesOperational = ['provider', 'keyRef', 'generation', 'settings', 'cliDirectory', 'keyStorePath']
    .some(field => overlay[field as keyof KeySource] !== undefined);
  return mergeSection(replacesOperational ? compact({ entityKeyPath: base?.entityKeyPath }) : base, overlay);
}

function mergeDnsid(base?: LoadedDnsidConfig, overlay?: LoadedDnsidConfig): LoadedDnsidConfig | undefined {
  if (!base || !overlay) return overlay ?? base;
  return compact({
    identity: mergeSection(base.identity, overlay.identity),
    verification: mergeSection(base.verification, overlay.verification),
    transport: mergeSection(base.transport, overlay.transport),
  });
}

function mergeSection<T extends object>(base?: T, overlay?: T): T | undefined {
  if (!base || !overlay) return overlay ?? base;
  return { ...base, ...definedEntries(overlay) };
}

// ---------------------------------------------------------------------------------------------
// Construction

const MANAGED_DEFAULTS_MS = 10 * 60 * 1000;

/**
 * Fills `deps.logRegistry` from `logTrust` and key providers from `keySource` only when the caller
 * did not supply them, then calls {@link createNodeIdentityManager}. Adds no configuration values.
 * Configuration-selected operational keys must match verified local publication before return.
 * Initial setup injects its provider and owns its binding checks; missing publication fails closed.
 */
export async function constructIdentityManager(loaded: LoadedConfig, deps: IdentityManagerDependencies = {}) {
  const config = validateDnsidConfig(loaded.dnsid ?? {});
  validateInjectedTransport(config.transport ?? {}, deps);
  if (!config.identity && (deps.keyProvider || deps.entityKeyProvider)) {
    throw new ArgumentError('key providers have no consumer without config.identity');
  }
  if (config.identity && !deps.keyProvider) {
    const source = loaded.keySource;
    if (source) await validateKeySource(source);
    if (source?.generation) throw new ArgumentError('identity-manager construction opens existing keys only; use managed setup for generation');
    if (!source?.keyRef && !source?.cliDirectory && !source?.keyStorePath) {
      throw new ArgumentError('deps.keyProvider or a configured operational key source is required when config.identity is set');
    }
  }
  const entityKeyPath = loaded.dnsid?.identity && !deps.entityKeyProvider ? loaded.keySource?.entityKeyPath : undefined;
  if (entityKeyPath !== undefined && (typeof entityKeyPath !== 'string' || !entityKeyPath.trim())) {
    throw new ArgumentError('keySource.entityKeyPath must be nonempty');
  }
  const filled = { ...deps };
  if (!filled.logRegistry && loaded.logTrust !== undefined) {
    filled.logRegistry = await logRegistryFromTrust(loaded.logTrust, loaded.dnsid?.transport);
  }
  const identity = loaded.dnsid?.identity;
  if (identity && loaded.keySource) {
    if (!filled.keyProvider) filled.keyProvider = await operationalKeyProvider(loaded.keySource, identity.domain!);
    if (!filled.entityKeyProvider && loaded.keySource.entityKeyPath !== undefined) {
      filled.entityKeyProvider = await LocalKeyProvider.fromFile(loaded.keySource.entityKeyPath);
    }
  }
  const manager = await createNodeIdentityManager((loaded.dnsid ?? {}) as DnsidConfig, filled);
  // Injected providers are bound by their owning workflow; configuration-selected keys are not.
  if (identity && !deps.keyProvider && filled.keyProvider) {
    const verified = await manager.verifyLocalPublication();
    const selected = await filled.keyProvider!.signingKey();
    const published = verified.jwks.currentOperationalSigningKey();
    if (selected.kid !== published.kid || selected.alg !== published.alg
      || await jwkThumbprint(selected) !== await jwkThumbprint(published)) {
      throw new ArgumentError('configured operational key does not match the verified identity; use authorized key rotation');
    }
  }
  return manager;
}

/** Validates a configured {@link LogTrust} selection and rejects empty, unknown, or disallowed variants with `ArgumentError`. */
export function validateLogTrust(trust: LogTrust): void {
  if (!trust || typeof trust !== 'object' || Object.prototype.toString.call(trust) !== '[object Object]') {
    throw new ArgumentError('logTrust must be an object');
  }
  rejectUnknown(trust as Record<string, unknown>, 'logTrust', ['discovery', 'managed', 'profiles', 'policyDocument', 'policyUrl']);
  const variants = [trust.discovery, trust.managed ?? trust.profiles, trust.policyDocument, trust.policyUrl];
  if (variants.filter(value => value !== undefined).length !== 1) {
    throw new ArgumentError('logTrust requires exactly one of discovery, managed, profiles, policyDocument, policyUrl (managed may include profiles)');
  }
  if (trust.managed !== undefined && trust.managed !== true) throw new ArgumentError('logTrust.managed must be true when present');
  if (trust.discovery !== undefined && trust.discovery !== true) throw new ArgumentError('logTrust.discovery must be true when present');
  if (trust.profiles !== undefined && (!Array.isArray(trust.profiles) || !trust.profiles.length)) throw new ArgumentError('logTrust.profiles must be a nonempty array');
  if (trust.policyDocument !== undefined) {
    if (!(trust.policyDocument instanceof Uint8Array) || !trust.policyDocument.byteLength
      || !new TextDecoder().decode(trust.policyDocument).trim()) {
      throw new ArgumentError('logTrust.policyDocument must be a nonempty Uint8Array');
    }
  }
  if (trust.policyUrl !== undefined) validateLogTrustPolicyUrl(trust.policyUrl);
}

function validateLogTrustPolicyUrl(policyUrl: unknown): void {
  if (typeof policyUrl !== 'string' || !policyUrl || policyUrl.trim() !== policyUrl) {
    throw new ArgumentError('logTrust.policyUrl must be a nonempty HTTPS URL without surrounding whitespace');
  }
  for (let i = 0; i < policyUrl.length; i++) {
    const code = policyUrl.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      throw new ArgumentError('logTrust.policyUrl must not contain whitespace or control characters');
    }
  }
  if (policyUrl.includes('#')) {
    throw new ArgumentError('logTrust.policyUrl must not include a fragment');
  }
  if (!policyUrl.toLowerCase().startsWith('https://')) {
    throw new ArgumentError('logTrust.policyUrl must be an absolute HTTPS URL');
  }
  const afterScheme = policyUrl.slice('https://'.length);
  const authorityEnd = afterScheme.search(/[/?]/);
  const authority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (authority.includes('@')) {
    throw new ArgumentError('logTrust.policyUrl must not include userinfo');
  }
  let parsed: URL;
  try {
    parsed = new URL(policyUrl);
  } catch (cause) {
    throw new ArgumentError(`invalid logTrust.policyUrl: ${(cause as Error).message}`);
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) {
    throw new ArgumentError('logTrust.policyUrl must be an absolute HTTPS URL without userinfo');
  }
}

/** Builds a {@link LogRegistry} from a validated {@link LogTrust} selection and transport configuration. */
export async function logRegistryFromTrust(trust: LogTrust, transport: TransportConfig | undefined): Promise<LogRegistry> {
  validateLogTrust(trust);
  const profiles = trust.profiles?.map(profile => {
    try { return parseC2spTlogTrustProfile(new TextEncoder().encode(JSON.stringify(profile))); }
    catch (cause) { throw new ArgumentError(`invalid logTrust profile: ${(cause as Error).message}`); }
  });
  if (trust.managed) {
    return createDnsidManagedVerificationRegistry({
      additionalProfiles: profiles,
      resourceFetcher: createDefaultC2spBoundedResourceFetcher(transport),
    });
  }
  return createC2spTlogVerificationRegistry({
    discovery: trust.discovery,
    trustProfiles: profiles,
    policyDocument: trust.policyDocument,
    policyUrl: trust.policyUrl,
    transport,
    checkpointMaxAge: MANAGED_DEFAULTS_MS,
    maxBundleLifetimeMs: profiles || trust.discovery ? MANAGED_DEFAULTS_MS : undefined,
    allowedClockSkew: 0,
  });
}

/** `cliDirectory` wins over `keyStorePath`; neither leaves `deps.keyProvider` absent for the constructor to reject. */
export async function operationalKeyProvider(source: KeySource, domain: string,
  awsState?: { activeKeyId: string; retainedKeyIds: string[]; pendingKeyIds: string[] }): Promise<KeyProvider | undefined> {
  await validateKeySource(source);
  if (awsState !== undefined && source.provider !== 'aws-kms') throw new ArgumentError('AWS lifecycle state requires aws-kms');
  if (source.generation) throw new ArgumentError('identity-manager construction opens existing keys only; use managed setup for generation');
  if (source.provider === 'aws-kms') {
    const { createAwsKmsKeyProvider } = await import('@dnsid-ai/key-aws');
    return createAwsKmsKeyProvider(source.keyRef!, source.settings, awsState);
  }
  if (source.provider === 'google-kms') {
    const { GcpCloudKmsKeyProvider } = await import('@dnsid-ai/key-gcp');
    return GcpCloudKmsKeyProvider.load(undefined, { activeKeyVersion: source.keyRef!, algorithm: 'EC_SIGN_ED25519' });
  }
  if (source.keyRef !== undefined || source.cliDirectory !== undefined || source.keyStorePath !== undefined) {
    console.warn('Local private-key files are unsuitable for production. Configure keySource.provider/keyRef for cloud custody.');
  }
  if (source.keyRef !== undefined) return LocalKeyProvider.load(source.keyRef);
  if (source.cliDirectory !== undefined) {
    return LocalKeyProvider.fromDirectory(await identityKeyDir(source.cliDirectory, domain));
  }
  if (source.keyStorePath !== undefined) return LocalKeyProvider.load(source.keyStorePath);
  return undefined;
}

/** Validate selected-only availability before discovery or mutation; injected providers bypass this. */
export async function validateKeySource(source: KeySource = {}): Promise<void> {
  const provider = source.provider ?? 'file';
  if (!['file', 'aws-kms', 'google-kms', 'azure-key-vault'].includes(provider)) throw new ArgumentError(`unknown key provider: ${provider}`);
  for (const field of ['keyRef', 'keyStorePath', 'cliDirectory'] as const) {
    if (source[field] !== undefined && (typeof source[field] !== 'string' || !source[field]!.trim())) throw new ArgumentError(`keySource.${field} must be nonempty`);
  }
  if (source.settings !== undefined) object(source.settings, 'keySource.settings');
  if (source.keyRef && source.generation) throw new ArgumentError('keyRef and generation are mutually exclusive');
  if ((source.cliDirectory || source.keyStorePath) && (provider !== 'file' || source.keyRef || source.generation)) throw new ArgumentError('CLI/keyStorePath cannot combine with cloud, keyRef, or generation');
  if (source.generation && (typeof source.generation.locator !== 'string' || !source.generation.locator.trim()
    || !['EdDSA', 'ES256'].includes(source.generation.algorithm))) throw new ArgumentError('generation requires a stable locator and supported EdDSA or ES256 algorithm');
  if (provider === 'file') {
    if (source.settings && Object.keys(source.settings).length) throw new ArgumentError('file provider has no settings');
    return;
  }
  if (provider === 'google-kms') {
    if (!source.keyRef || source.generation || !/^projects\/[A-Za-z0-9._:-]+\/locations\/[A-Za-z0-9_-]+\/keyRings\/[A-Za-z0-9_-]+\/cryptoKeys\/[A-Za-z0-9_-]+\/cryptoKeyVersions\/[1-9][0-9]*$/.test(source.keyRef)) {
      throw new ArgumentError('google-kms requires an existing immutable CryptoKeyVersion keyRef');
    }
    if (source.settings && (Object.keys(source.settings).some(key => key !== 'algorithm')
      || (source.settings.algorithm !== undefined && source.settings.algorithm !== 'EdDSA'))) {
      throw new ArgumentError('google-kms settings allow only algorithm EdDSA; use ambient credentials');
    }
    try {
      const factory = await import('@dnsid-ai/key-gcp');
      if (typeof factory.GcpCloudKmsKeyProvider?.load !== 'function') throw new Error('provider unavailable');
    } catch {
      throw new ArgumentError('google-kms unavailable; install a compatible @dnsid-ai/key-gcp and include it in the build/bundle');
    }
    return;
  }
  if (provider !== 'aws-kms') throw new ArgumentError(`${provider} is unavailable; install/link a supported provider package (Azure factory is not implemented)`);
  if (!source.keyRef || source.generation) throw new ArgumentError('AWS KMS requires an existing keyRef; atomic generation discovery is not supported');
  try {
    const factory = await import('@dnsid-ai/key-aws');
    if (typeof factory.createAwsKmsKeyProvider !== 'function' || typeof factory.validateAwsKmsSettings !== 'function') throw new Error('provider factory unavailable');
    factory.validateAwsKmsSettings(source.settings);
  } catch (cause) {
    if (cause instanceof ArgumentError) throw cause;
    throw new ArgumentError('aws-kms unavailable; install a compatible @dnsid-ai/key-aws and include it in the build');
  }
}

async function identityKeyDir(dnsidDir: string, domain: string): Promise<string> {
  for (const filename of ['private.jwk', 'private.pem']) {
    try {
      await fs.access(path.join(dnsidDir, filename));
      return dnsidDir;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
  }
  return domain ? path.join(dnsidDir, normalizeFQDN(domain, true)) : dnsidDir;
}

// ---------------------------------------------------------------------------------------------
// Convenience constructors: Load → Merge → Construct, nothing else.

export function createNodeIdentityManagerFromEnvironment(env?: EnvironmentSource, overlay?: LoadedDnsidConfig, deps?: IdentityManagerDependencies) {
  return loadEnvironment(env).then(loaded => constructIdentityManager(mergeLoadedConfig(loaded, top({ dnsid: overlay })), deps));
}

export function createNodeIdentityManagerFromDnsid(dnsidDir?: string, overlay?: LoadedDnsidConfig, deps?: IdentityManagerDependencies) {
  return loadCliDirectory(dnsidDir).then(loaded => constructIdentityManager(mergeLoadedConfig(loaded, top({ dnsid: overlay })), deps));
}

export function createNodeIdentityManagerFromFile(filePath: string, overlay?: LoadedDnsidConfig, deps?: IdentityManagerDependencies) {
  return loadFile(filePath).then(loaded => constructIdentityManager(mergeLoadedConfig(loaded, top({ dnsid: overlay })), deps));
}

/** `RegistryClient` from `DNSID_REGISTRY_URL`, `DNSID_REGISTRY_API` and `DNSID_API_KEY`; explicit options win, including transport overrides. v1 defaults to the local registry; v2 requires an explicit URL. */
export async function createRegistryClientFromEnvironment(env?: EnvironmentSource, options: RegistryClientOptions = {}): Promise<RegistryClient> {
  const source = env ?? process.env;
  const loaded = await loadEnvironment(source);
  return new RegistryClient({ baseUrl: loaded.registry?.registryUrl, api: loaded.registry?.api, token: source.DNSID_API_KEY?.trim() || undefined, ...options });
}

// ---------------------------------------------------------------------------------------------

function definedEntries<T extends object>(value: T): Partial<T> {
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined)) as Partial<T>;
}

function top(value: { [K in keyof LoadedConfig]?: unknown }): LoadedConfig {
  return definedEntries(value) as LoadedConfig;
}

/** Drops undefined fields; returns undefined when nothing remains so absent sections stay absent. */
function compact<T extends object>(value: T): T | undefined {
  const defined = definedEntries(value);
  return Object.keys(defined).length > 0 ? defined as T : undefined;
}

function jsonObject(bytes: Uint8Array, source: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = parseJsonNoDuplicateMembers(bytes);
  } catch (e) {
    throw new ArgumentError(`${source}: ${(e as Error).message}`);
  }
  return object(value, source);
}

function object(value: unknown, source: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new ArgumentError(`${source} must be a JSON object`);
  return value as Record<string, unknown>;
}

function rejectUnknown(raw: Record<string, unknown>, source: string, allowed: string[]): void {
  for (const key of Object.keys(raw)) {
    if (!allowed.includes(key)) throw new ArgumentError(`${source} has unknown member "${key}"`);
  }
}

function optional<K extends 'string' | 'boolean'>(
  raw: Record<string, unknown>,
  key: string,
  type: K,
  source: string,
): (K extends 'string' ? string : boolean) | undefined {
  const value = raw[key];
  if (value === undefined) return undefined;
  if (typeof value !== type) throw new ArgumentError(`${source}.${key} must be a ${type}`);
  return value as never;
}
