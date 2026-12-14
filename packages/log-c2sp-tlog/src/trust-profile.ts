import { bytesToHex } from '@noble/hashes/utils.js';
import { sha256 } from './merkle.ts';
import { equalBytes } from './bytes.ts';

import { parseJsonNoDuplicateMembers } from './canonical.ts';
import { C2spTlogParseError } from './errors.ts';
import { parseC2spTlogLr, type C2spTlogScope } from './lr.ts';
import { normalizedOriginPolicy, parseC2spPolicyFile, policyKeys } from './policy.ts';
import { parseSignedNoteVerifierKey, type SignedNoteKey } from './signed-note.ts';

const MEMBERS = ['bundle_verifier_keys', 'log_prefix', 'scope', 'tlog_policy', 'version'];

/** Independently distributed trust for one exact DNSid C2SP log. */
export interface C2spTlogTrustProfile {
  version: 1;
  scope: C2spTlogScope;
  logPrefix: string;
  policyDocument: Uint8Array;
  bundleVerifierKeys: SignedNoteKey[];
}

/** Parses and validates a `dnsid-c2sp-tlog-trust-profile@v1` JSON document. */
export function parseC2spTlogTrustProfile(bytes: Uint8Array): C2spTlogTrustProfile {
  const value = parseJsonNoDuplicateMembers(bytes);
  const object = exactObject(value);
  if (object.version !== 1 || typeof object.scope !== 'string' || typeof object.log_prefix !== 'string'
    || typeof object.tlog_policy !== 'string' || !Array.isArray(object.bundle_verifier_keys)) {
    throw new C2spTlogParseError('invalid C2SP tlog trust profile');
  }
  const policyDocument = new TextEncoder().encode(object.tlog_policy);
  if (object.bundle_verifier_keys.some(key => typeof key !== 'string' || key.length === 0)) {
    throw new C2spTlogParseError('invalid C2SP tlog trust profile bundle verifier key');
  }
  const keyStrings = object.bundle_verifier_keys as string[];
  if (new Set(keyStrings).size !== keyStrings.length) throw new C2spTlogParseError('C2SP tlog trust profile bundle verifier keys must be distinct');
  const bundleVerifierKeys = keyStrings.map(key => {
    if (key !== key.trim()) throw new C2spTlogParseError('invalid C2SP tlog trust profile bundle verifier key');
    const parsed = parseSignedNoteVerifierKey(key);
    validateBundleKey(parsed, 'dnsid-stream-bundle');
    return parsed;
  });
  const profile = {
    version: 1 as const,
    scope: object.scope as C2spTlogScope,
    logPrefix: object.log_prefix,
    policyDocument,
    bundleVerifierKeys,
  };
  validateC2spTlogTrustProfile(profile);
  return profile;
}

export function validateC2spTlogTrustProfile(profile: C2spTlogTrustProfile): void {
  if (!profile || typeof profile !== 'object' || Array.isArray(profile) || Object.keys(profile).length !== 5 || profile.version !== 1
    || typeof profile.scope !== 'string' || typeof profile.logPrefix !== 'string'
    || !(profile.policyDocument instanceof Uint8Array) || !Array.isArray(profile.bundleVerifierKeys)) {
    throw new C2spTlogParseError('invalid C2SP tlog trust profile');
  }
  const reference = parseC2spTlogLr(`c2sp-tlog:${profile.scope}:${profile.logPrefix}#trust-profile`);
  const text = new TextDecoder('utf-8', { fatal: true }).decode(profile.policyDocument);
  if (reference.scope !== profile.scope || reference.logPrefix !== profile.logPrefix) throw new C2spTlogParseError('invalid trust profile selector');
  const policy = parseC2spPolicyFile(text);
  const checkpointKeys = normalizedOriginPolicy(policy, reference.origin);
  if (reference.scope === 'public' && (checkpointKeys.quorum === 0 || checkpointKeys.logKeys.some(k => k.signatureType?.[0] !== 1))) {
    throw new C2spTlogParseError('public C2SP policy requires Ed25519 log keys and a witness quorum');
  }
  validateC2spBundleVerifierKeys(
    profile.bundleVerifierKeys,
    policyKeys(policy),
    'dnsid-stream-bundle',
  );
}

/** @internal Validates independently trusted stream-bundle signer keys. */
export function validateC2spBundleVerifierKeys(
  keys: SignedNoteKey[],
  checkpointKeys: SignedNoteKey[] = [],
  requiredName?: string,
): void {
  if (!Array.isArray(keys)) throw new C2spTlogParseError('C2SP tlog bundle verifier keys must be an array');
  for (const key of keys) validateBundleKey(key, requiredName);
  const ids = keys.map(key => `${key.name}+${bytesToHex(key.keyId!)}`);
  const publicKeys = keys.map(key => bytesToHex(key.keyBytes));
  if (new Set(ids).size !== ids.length || new Set(publicKeys).size !== publicKeys.length) {
    throw new C2spTlogParseError('C2SP tlog bundle verifier keys must have distinct public keys and key IDs');
  }
  const checkpointPublicKeys = new Set(checkpointKeys.map(key => bytesToHex(key.keyBytes)));
  if (publicKeys.some(key => checkpointPublicKeys.has(key))) {
    throw new C2spTlogParseError('C2SP tlog bundle signer must be independent of checkpoint policy keys');
  }
}

function validateBundleKey(key: SignedNoteKey, requiredName?: string): void {
  if (!key || typeof key !== 'object' || Array.isArray(key) || typeof key.name !== 'string' || !key.name
    || (requiredName !== undefined && key.name !== requiredName)
    || key.kind !== 'ed25519' || !(key.keyBytes instanceof Uint8Array) || key.keyBytes.length !== 32
    || !(key.keyId instanceof Uint8Array) || key.keyId.length !== 4
    || !(key.signatureType instanceof Uint8Array) || key.signatureType.length !== 1 || key.signatureType[0] !== 1) {
    throw new C2spTlogParseError('invalid C2SP tlog trust profile bundle verifier key');
  }
  const hash = sha256(new TextEncoder().encode(`${key.name}\n`), key.signatureType, key.keyBytes).subarray(0, 4);
  if (!equalBytes(hash, key.keyId)) throw new C2spTlogParseError('invalid C2SP tlog trust profile bundle verifier key hash');
}

function exactObject(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new C2spTlogParseError('C2SP tlog trust profile must be an object');
  const keys = Object.keys(value).sort();
  if (keys.length !== MEMBERS.length || keys.some((key, index) => key !== MEMBERS[index])) {
    throw new C2spTlogParseError('C2SP tlog trust profile has unsupported or missing members');
  }
  return value as Record<string, unknown>;
}
