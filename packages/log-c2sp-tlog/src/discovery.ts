import { waitForVerification, withVerificationBudget, type DnsIdJWK, type LogReader } from '@dnsid-ai/protocol';
import { DiscoveryCheckpoints, type TrustedC2spCheckpointStore } from './checkpoint-trust.ts';
import { C2spTlogParseError, c2spLogError } from './errors.ts';
import { parseC2spTlogLr, type ParsedC2spTlogLr } from './lr.ts';
import { C2spTlogReader, type C2spTlogReaderOptions } from './reader.ts';
import type { SignedNoteKey } from './signed-note.ts';
import type { C2spBoundedResourceFetcher } from './stream-source.ts';
import { parseC2spTlogTrustProfile } from './trust-profile.ts';

interface DiscoveryOptions {
  resourceFetcher: C2spBoundedResourceFetcher;
  trustedCheckpointStore: TrustedC2spCheckpointStore;
  maximum: number;
  requestTimeoutMs: number;
  signal?: AbortSignal;
  revalidate?: boolean;
  readerOptions(document: Uint8Array, keys: SignedNoteKey[]): C2spTlogReaderOptions;
  migrationReaderFactory: NonNullable<C2spTlogReaderOptions['migrationReaderFactory']>;
}

function requireHttps(reference: ParsedC2spTlogLr) {
  if (reference.entryIndex !== undefined) throw new C2spTlogParseError('discovery requires a bound log reference without an index');
  if (!reference.logPrefix.startsWith('https://')) throw new C2spTlogParseError('discovery requires an HTTPS log prefix');
}

async function fetchProfile(reference: ParsedC2spTlogLr, options: DiscoveryOptions, signal: AbortSignal) {
  const { maximum, requestTimeoutMs: timeoutMs, revalidate } = options;
  const url = `${reference.logPrefix}/dnsid-trust-profile`;
  let bytes: Uint8Array;
  try {
    bytes = await waitForVerification(() => options.resourceFetcher.fetchBounded(url, maximum, { signal, timeoutMs, revalidate }), signal);
  } catch (cause) {
    throw c2spLogError('failed to fetch advertised trust profile', cause, true);
  }
  signal.throwIfAborted();
  try {
    if (!(bytes instanceof Uint8Array) || bytes.length > maximum) throw new C2spTlogParseError('invalid or oversized trust profile response');
    const profile = parseC2spTlogTrustProfile(bytes);
    if (profile.scope !== reference.scope || profile.logPrefix !== reference.logPrefix) throw new C2spTlogParseError('advertised trust profile selector mismatch');
    return { ...options.readerOptions(profile.policyDocument, profile.bundleVerifierKeys), profileBytes: bytes.length };
  } catch (cause) {
    throw c2spLogError('invalid advertised trust profile', cause, false);
  }
}

/** Keep only the authenticated entity on a retained reader, never the operation's roots or history. */
export function discoveryReader(reference: ParsedC2spTlogLr, options: DiscoveryOptions): LogReader {
  requireHttps(reference);
  let entityKey: DnsIdJWK | undefined;

  async function open(signal: AbortSignal) {
    const store = new DiscoveryCheckpoints(options.trustedCheckpointStore);
    const snapshots = new Map<string, Awaited<ReturnType<typeof fetchProfile>>>();
    async function bind(target: ParsedC2spTlogLr, child: AbortSignal): Promise<C2spTlogReader> {
      requireHttps(target);
      const selector = `${target.scope}:${target.logPrefix}`;
      let snapshot = snapshots.get(selector);
      const cached = snapshot !== undefined;
      if (!snapshot) {
        snapshot = await fetchProfile(target, options, child);
        snapshots.set(selector, snapshot);
      }
      child.throwIfAborted();
      return new C2spTlogReader(target.lr, {
        ...snapshot, profileBytes: cached ? 0 : snapshot.profileBytes,
        entityKey, signal: child, revalidate: options.revalidate, trustedCheckpointStore: store,
        migrationReaderFactory: (lr, invocation) => lr.startsWith('c2sp-tlog:')
          ? bind(parseC2spTlogLr(lr), invocation?.signal ?? child)
          : options.migrationReaderFactory(lr, invocation),
      });
    }
    const reader = await bind(reference, signal);
    return { reader, pending: () => store.pending.size > 0, commit: (parent: AbortSignal) => store.commit(AbortSignal.any([parent, signal])) };
  }

  function direct<T>(operation: (reader: C2spTlogReader) => Promise<T>): Promise<T> {
    return withVerificationBudget(async signal => {
      const session = await open(signal);
      const result = await operation(session.reader);
      await session.commit(signal);
      return result;
    }, { signal: options.signal });
  }

  return {
    async beginLogVerification(entity, signal) {
      const session = await open(options.signal ? AbortSignal.any([signal, options.signal]) : signal);
      entityKey = entity;
      return session;
    },
    canonical: event => new C2spTlogReader(reference.lr, { policy: { origins: {} }, resourceFetcher: options.resourceFetcher }).canonical(event),
    async verifyBilateralBinding(record, entity, operational) {
      const result = await direct(reader => reader.verifyBilateralBinding(record, entity, operational));
      entityKey = entity as DnsIdJWK;
      return result;
    },
    verifyOperationalContinuity: (...args) => direct(reader => reader.verifyOperationalContinuity(...args)),
    verifyNonRevocation: (...args) => direct(reader => reader.verifyNonRevocation(...args)),
    keyTimestamp: (...args) => direct(reader => reader.keyTimestamp(...args)),
    readEvent: ref => direct(reader => reader.readEvent(ref)),
    rebuildHistory: domain => direct(reader => reader.rebuildHistory(domain)),
  };
}
