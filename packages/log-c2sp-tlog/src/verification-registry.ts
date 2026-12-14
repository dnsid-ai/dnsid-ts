import { ArgumentError, LogRegistry, VerificationError, type TransportConfig } from '@dnsid-ai/protocol';
import { InMemoryTrustedC2spCheckpointStore, type TrustedC2spCheckpointStore } from './checkpoint-trust.ts';
import { C2spTlogError, C2spTlogParseError } from './errors.ts';
import { policyKeys, parseC2spPolicyFile } from './policy.ts';
import { discoveryReader } from './discovery.ts';
import { C2spTlogReader, migrationLimits, type C2spTlogReaderOptions } from './reader.ts';
import { parseC2spTlogLr } from './lr.ts';
import type { SignedNoteKey } from './signed-note.ts';
import { validateC2spBundleVerifierKeys, validateC2spTlogTrustProfile, type C2spTlogTrustProfile } from './trust-profile.ts';
import {
  createDefaultC2spBoundedResourceFetcher,
  DEFAULT_C2SP_MAX_CHECKPOINT_BYTES,
  DEFAULT_C2SP_MAX_ENTRY_BUNDLE_BYTES,
  DEFAULT_C2SP_MAX_TOTAL_ENTRY_BYTES,
  DEFAULT_C2SP_MAX_TREE_SIZE,
  DEFAULT_C2SP_REQUEST_TIMEOUT_MS,
  validateC2spResourceFetcher,
  type C2spBoundedResourceFetcher,
} from './stream-source.ts';

const DEFAULT_MAX_POLICY_BYTES = 1_048_576;

/** Resource limits for the complete standard tlog-tiles scan. Bundle geometry is fixed at 256 entries. */
export interface C2spScanLimits {
  /** Maximum accepted checkpoint tree size (default 1,000,000). */
  maxTreeSize?: number;
  /** Maximum checkpoint response size in bytes (default 1,048,576). */
  maxCheckpointBytes?: number;
  /** Maximum size of one entry-bundle response (default exactly 16,777,472 bytes). */
  maxEntryBundleBytes?: number;
  /** Maximum combined size of all entry bundles (default 268,435,456 bytes). */
  maxTotalEntryBytes?: number;
}

/**
 * Options for {@link createC2spTlogVerificationRegistry}. Exactly one of
 * discovery, a profile catalog, a policy document or a policy URL is required.
 */
export interface C2spTlogVerificationOptions {
  /** Trust current HTTPS roots advertised by authenticated records, without independent witness assurance. */
  discovery?: boolean;
  /** Independently distributed profiles selected by exact scope and prefix. */
  trustProfiles?: C2spTlogTrustProfile[];
  /** @deprecated Use trustProfiles with one entry. */
  trustProfile?: C2spTlogTrustProfile;
  /** Independently trusted C2SP `tlog-policy` bytes, parsed locally. */
  policyDocument?: Uint8Array;
  /** Independently trusted absolute HTTPS URL of a C2SP `tlog-policy` document. */
  policyUrl?: string;
  /** Bounded transport used for both policy and standard log resources. */
  resourceFetcher?: C2spBoundedResourceFetcher;
  /**
   * DNS server, CA bundle, and private-address exceptions for the default resource fetcher; pass
   * the same `DnsidConfig.transport` given to the IdentityManager when verifying against a private
   * registry such as `dnsid local`. Mutually exclusive with `resourceFetcher`.
   */
  transport?: TransportConfig;
  /** Optional overrides for the built-in complete scanner's secure limits. */
  scanLimits?: C2spScanLimits;
  /** Recursive migration limits: depth 8, 10,000 stitched events, 8 MiB cumulative responses. */
  migrationLimits?: C2spTlogReaderOptions['migrationLimits'];
  /** Dispatch for other log methods. C2SP predecessors always use this registry's trust configuration. */
  migrationReaderFactory?: C2spTlogReaderOptions['migrationReaderFactory'];
  /** Independently trusted bundle keys for policyDocument or policyUrl only. */
  bundleVerifierKeys?: SignedNoteKey[];
  /** Maximum bundle expiry distance from its witnessed checkpoint. Required with discovery or any bundle keys. */
  maxBundleLifetimeMs?: number;
  /** Maximum decoded stream-bundle response size (default 8 MiB). */
  maxStreamBundleBytes?: number;
  /** Maximum lifecycle events in one stream bundle (default 10,000). */
  maxStreamBundleEvents?: number;
  /** Fail instead of using the bounded raw scanner when the bundle endpoint is unavailable. */
  requireStreamBundle?: boolean;
  /**
   * Maximum accepted checkpoint age in milliseconds for fresh logged-state and
   * non-revocation checks. Omission intentionally makes those operations fail closed.
   */
  checkpointMaxAge?: number;
  /** Accepted timestamp clock skew in milliseconds (default zero). */
  allowedClockSkew?: number;
  /** Persistence for accepted checkpoints. The default is process-lifetime only. */
  trustedCheckpointStore?: TrustedC2spCheckpointStore;
  /** Maximum policy size in bytes (default 1,048,576). */
  maxPolicyBytes?: number;
  /** Finite timeout for each policy/log resource request (default 10 seconds). */
  requestTimeoutMs?: number;
  /** Cancels policy retrieval and later reads made by readers from this registry. */
  signal?: AbortSignal;
}

/**
 * Creates a {@link LogRegistry} ready to verify `c2sp-tlog` lifecycle
 * references. Only explicit discovery delegates root selection to the HTTPS log.
 *
 * The default resource fetcher rejects unsafe destinations and redirects,
 * connects through the validated DNS result, requires HTTP 200, bounds decoded
 * bodies while reading, and applies finite request deadlines. The default
 * checkpoint store is restart-ephemeral; inject durable storage when rollback
 * protection must survive process restarts.
 */
export async function createC2spTlogVerificationRegistry(
  options: C2spTlogVerificationOptions,
): Promise<LogRegistry> {
  if (!options || typeof options !== 'object') throw new ArgumentError('C2SP tlog verification options are required');
  options = { ...options };
  const variants = [options.discovery, options.trustProfiles, options.trustProfile, options.policyDocument, options.policyUrl];
  if (variants.filter(value => value !== undefined).length !== 1 || (options.discovery !== undefined && options.discovery !== true)) {
    throw new ArgumentError('exactly one of discovery: true, trustProfiles, policyDocument or policyUrl is required');
  }
  const profiles = options.trustProfile !== undefined ? [options.trustProfile] : options.trustProfiles;
  if (profiles !== undefined && (!Array.isArray(profiles) || !profiles.length)) throw new ArgumentError('trustProfiles must be a nonempty array');
  if ((profiles || options.discovery) && options.bundleVerifierKeys !== undefined) {
    throw new ArgumentError('profiles and discovery are mutually exclusive with direct bundleVerifierKeys');
  }
  if (options.bundleVerifierKeys !== undefined) validateDirectBundleVerifierKeys(options.bundleVerifierKeys);
  if (options.requireStreamBundle !== undefined && typeof options.requireStreamBundle !== 'boolean') throw new ArgumentError('requireStreamBundle must be boolean');
  try { if (options.migrationLimits) options.migrationLimits = migrationLimits(options.migrationLimits); }
  catch (cause) { throw new ArgumentError((cause as Error).message); }

  options.signal?.throwIfAborted();
  const maximum = positiveInteger(options.maxPolicyBytes ?? DEFAULT_MAX_POLICY_BYTES, 'maxPolicyBytes');
  const checkpointMaxAge = optionalPositiveInteger(options.checkpointMaxAge, 'checkpointMaxAge');
  const maxBundleLifetimeMs = optionalPositiveInteger(options.maxBundleLifetimeMs, 'maxBundleLifetimeMs');
  const maxStreamBundleBytes = optionalPositiveInteger(options.maxStreamBundleBytes, 'maxStreamBundleBytes');
  const maxStreamBundleEvents = optionalPositiveInteger(options.maxStreamBundleEvents, 'maxStreamBundleEvents');
  if ((options.discovery || options.bundleVerifierKeys?.length) && maxBundleLifetimeMs === undefined) {
    throw new ArgumentError('bundle verifier keys require positive maxBundleLifetimeMs for stream-bundle verification');
  }
  if (!profiles && !options.discovery && !options.bundleVerifierKeys?.length && (options.maxBundleLifetimeMs !== undefined || options.maxStreamBundleBytes !== undefined
    || options.maxStreamBundleEvents !== undefined || options.requireStreamBundle !== undefined)) {
    throw new ArgumentError('stream-bundle options require trusted bundle verifier keys');
  }
  const allowedClockSkew = nonNegativeInteger(options.allowedClockSkew ?? 0, 'allowedClockSkew');
  const requestTimeoutMs = positiveInteger(options.requestTimeoutMs ?? DEFAULT_C2SP_REQUEST_TIMEOUT_MS, 'requestTimeoutMs');
  const limits = validatedLimits(options.scanLimits);
  const policyUrl = options.policyUrl !== undefined ? validatePolicyUrl(options.policyUrl!) : undefined;

  if (options.resourceFetcher !== undefined && options.transport !== undefined) {
    throw new ArgumentError('transport is mutually exclusive with an injected resourceFetcher');
  }
  const resourceFetcher = options.resourceFetcher ?? createDefaultC2spBoundedResourceFetcher(options.transport);
  try {
    validateC2spResourceFetcher(resourceFetcher);
  } catch (cause) {
    throw new ArgumentError(cause instanceof Error ? cause.message : String(cause));
  }

  const trustedCheckpointStore = options.trustedCheckpointStore ?? new InMemoryTrustedC2spCheckpointStore();
  const registry = new LogRegistry();
  const migrationReaderFactory: NonNullable<C2spTlogReaderOptions['migrationReaderFactory']> =
    (previous, child) => !previous.startsWith('c2sp-tlog:') && options.migrationReaderFactory
      ? options.migrationReaderFactory(previous, child)
      : registry.newReader(previous, child);

  function readerOptions(document: Uint8Array, keys: SignedNoteKey[]): C2spTlogReaderOptions {
    const policy = parseC2spPolicyDocument(boundedPolicy(document, maximum));
    if (keys.length && !maxBundleLifetimeMs) throw new ArgumentError('bundle verifier keys require positive maxBundleLifetimeMs');
    if (!keys.length && options.requireStreamBundle) throw new ArgumentError('requireStreamBundle requires bundle verifier keys for every profile');
    if (keys.length) validateDirectBundleVerifierKeys(keys, policyKeys(policy));
    return {
      policy, resourceFetcher, trustedCheckpointStore, migrationReaderFactory,
      migrationLimits: options.migrationLimits,
      ...limits, checkpointMaxAge, allowedClockSkew, requestTimeoutMs,
      streamBundle: keys.length ? {
        policyDocument: document,
        bundleKeys: keys,
        maxBundleLifetimeMs: maxBundleLifetimeMs!,
        checkpointFreshnessMs: checkpointMaxAge ?? maxBundleLifetimeMs!,
        maxBundleBytes: maxStreamBundleBytes,
        maxEvents: maxStreamBundleEvents,
        required: options.requireStreamBundle,
      } : undefined,
    };
  }

  const catalog = new Map<string, C2spTlogReaderOptions>();
  let standalone: C2spTlogReaderOptions | undefined;
  if (profiles) {
    const origins = new Set<string>();
    for (const profile of profiles) {
      try {
        if (profile?.policyDocument instanceof Uint8Array) boundedPolicy(profile.policyDocument, maximum);
        const copy = structuredClone(profile);
        validateC2spTlogTrustProfile(copy);
        const { scope, logPrefix } = copy;
        const { origin } = parseC2spTlogLr(`c2sp-tlog:${scope}:${logPrefix}#catalog`);
        if (origins.has(origin)) throw new ArgumentError('duplicate trust selector or checkpoint origin');
        origins.add(origin);
        catalog.set(`${scope}:${logPrefix}`, readerOptions(copy.policyDocument, copy.bundleVerifierKeys));
      } catch (cause) {
        throw new ArgumentError(`invalid C2SP tlog trust profile: ${(cause as Error).message}`);
      }
    }
  } else if (!options.discovery) {
    let document = options.policyDocument;
    if (policyUrl) {
      try {
        document = await resourceFetcher.fetchBounded(policyUrl, maximum, { signal: options.signal, timeoutMs: requestTimeoutMs });
      } catch (cause) {
        if (cause instanceof VerificationError) throw cause;
        throw new C2spTlogError(`failed to fetch C2SP tlog policy ${policyUrl}`, { cause, transient: true });
      }
      if (!(document instanceof Uint8Array)) throw new C2spTlogParseError('C2SP policy resource fetcher returned a non-byte response');
    }
    if (!(document instanceof Uint8Array)) throw new ArgumentError('policyDocument must be a Uint8Array');
    standalone = readerOptions(new Uint8Array(boundedPolicy(document, maximum)), structuredClone(options.bundleVerifierKeys ?? []));
  }

  options.signal?.throwIfAborted();
  registry.register('c2sp-tlog', (lr, invocation) => {
    const reference = parseC2spTlogLr(lr);
    const signal = invocation?.signal && options.signal ? AbortSignal.any([invocation.signal, options.signal]) : invocation?.signal ?? options.signal;
    const revalidate = invocation?.revalidate;
    if (options.discovery) {
      return discoveryReader(reference, {
        resourceFetcher, trustedCheckpointStore, maximum, requestTimeoutMs, signal, revalidate,
        readerOptions, migrationReaderFactory,
      });
    }
    const selected = standalone ?? catalog.get(`${reference.scope}:${reference.logPrefix}`);
    if (!selected) throw new C2spTlogParseError('unknown trust profile selector');
    return new C2spTlogReader(lr, { ...selected, signal, revalidate });
  }, { isolated: options.discovery });
  return registry;
}

function validateDirectBundleVerifierKeys(keys: SignedNoteKey[], checkpointKeys?: SignedNoteKey[]): void {
  try {
    validateC2spBundleVerifierKeys(keys, checkpointKeys);
  } catch (cause) {
    throw new ArgumentError(`invalid bundleVerifierKeys: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
}

function parseC2spPolicyDocument(document: Uint8Array): ReturnType<typeof parseC2spPolicyFile> {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(document);
  } catch (cause) {
    throw new C2spTlogParseError('C2SP policy document must be valid UTF-8', cause);
  }
  return parseC2spPolicyFile(text);
}

function validatePolicyUrl(rawUrl: string): string {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch (cause) {
    throw new ArgumentError(`invalid C2SP tlog policy URL: ${(cause as Error).message}`);
  }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.hash) {
    throw new ArgumentError('C2SP tlog policy URL must be an absolute HTTPS URL without userinfo or fragment');
  }
  return url.toString();
}

function validatedLimits(limits: C2spScanLimits = {}): Required<C2spScanLimits> {
  if (!limits || typeof limits !== 'object' || (limits.maxEntryBundleBytes ?? 0) > DEFAULT_C2SP_MAX_ENTRY_BUNDLE_BYTES
    || ('entriesPerBundle' in limits && limits.entriesPerBundle !== 256)) {
    throw new ArgumentError('invalid entry bundle limit or geometry');
  }
  return {
    maxTreeSize: positiveInteger(limits.maxTreeSize ?? DEFAULT_C2SP_MAX_TREE_SIZE, 'scanLimits.maxTreeSize'),
    maxCheckpointBytes: positiveInteger(limits.maxCheckpointBytes ?? DEFAULT_C2SP_MAX_CHECKPOINT_BYTES, 'scanLimits.maxCheckpointBytes'),
    maxEntryBundleBytes: positiveInteger(limits.maxEntryBundleBytes ?? DEFAULT_C2SP_MAX_ENTRY_BUNDLE_BYTES, 'scanLimits.maxEntryBundleBytes'),
    maxTotalEntryBytes: positiveInteger(limits.maxTotalEntryBytes ?? DEFAULT_C2SP_MAX_TOTAL_ENTRY_BYTES, 'scanLimits.maxTotalEntryBytes'),
  };
}

function boundedPolicy(document: Uint8Array, maximum: number): Uint8Array {
  if (document.length > maximum) throw new C2spTlogParseError(`C2SP tlog policy exceeds configured byte maximum ${maximum}`);
  return document;
}

function positiveInteger(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new ArgumentError(`${name} must be a positive safe integer`);
  return value;
}

function optionalPositiveInteger(value: number | undefined, name: string): number | undefined {
  return value === undefined ? undefined : positiveInteger(value, name);
}

function nonNegativeInteger(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 0) throw new ArgumentError(`${name} must be a non-negative safe integer`);
  return value;
}
