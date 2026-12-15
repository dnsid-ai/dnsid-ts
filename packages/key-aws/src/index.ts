/**
 * AWS KMS-backed key provider for DNSid.
 *
 * `@dnsid-ai/key-aws` implements the `KeyProvider` contract from
 * `@dnsid-ai/protocol` on top of AWS KMS: private key material never
 * leaves KMS, while `AwsKmsKeyProvider` exposes public keys as DNSid JWKs, signs
 * through KMS, and manages the active/pending/retained key lifecycle. Callers persist
 * `stateSnapshot()` after lifecycle changes. `AwsSdkKmsFacade` adapts AWS SDK v3's
 * `KMSClient` to the narrow `AwsKmsFacade` interface this package depends on.
 *
 * @packageDocumentation
 */
import {
  CreateKeyCommand,
  KMSClient,
  GetPublicKeyCommand,
  MessageType,
  ScheduleKeyDeletionCommand,
  SignCommand,
} from '@aws-sdk/client-kms';
import type { DnsIdJWK, KeyProvider } from '@dnsid-ai/protocol';
import { ArgumentError, jwkThumbprint } from '@dnsid-ai/protocol';

/** Deployment-file settings use ambient AWS credentials; raw credentials are not accepted. */
export function validateAwsKmsSettings(settings: Record<string, unknown> = {}): void {
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)
    || Object.keys(settings).some(key => !['region', 'algorithm'].includes(key))) throw new ArgumentError('AWS KMS settings allow only region and algorithm; use ambient credentials');
  if (settings.region !== undefined && (typeof settings.region !== 'string' || !settings.region.trim())) throw new ArgumentError('AWS KMS region must be nonempty');
  if (settings.algorithm !== undefined && !['EdDSA', 'ES256'].includes(settings.algorithm as string)) throw new ArgumentError('AWS KMS algorithm must be EdDSA or ES256');
}

/** Opens an existing KMS key, without generation or private-key import. */
export async function createAwsKmsKeyProvider(keyRef: string, settings: Record<string, unknown> = {}): Promise<AwsKmsKeyProvider> {
  validateAwsKmsSettings(settings);
  if (!keyRef?.trim()) throw new ArgumentError('AWS KMS requires a stable existing keyRef');
  return AwsKmsKeyProvider.load(new AwsSdkKmsFacade(new KMSClient({ region: settings.region as string | undefined })), {
    activeKeyId: keyRef, algorithm: settings.algorithm === 'ES256' ? 'ECDSA_SHA_256' : 'ED25519_SHA_512',
  });
}

export type AwsKmsSigningAlgorithm = 'ECDSA_SHA_256' | 'ED25519_SHA_512';

export type AwsKmsKeySpec = 'ECC_NIST_P256' | 'ECC_NIST_EDWARDS25519';

const AWS_KMS_RAW_SIGN_LIMIT_BYTES = 4096;

/**
 * Mutable lifecycle state for `AwsKmsKeyProvider`.
 *
 * Persist the return value of `stateSnapshot()` after `generateKey()`,
 * `activate()`, or `supersede()`. These fields hold canonical AWS KMS key IDs/ARNs,
 * not the RFC 7638 public-key thumbprints used by `KeyProvider` methods and public JWKs.
 */
export interface AwsKmsKeyState {
  /** ARN, key ID, alias, or alias ARN of the currently active signing key. Aliases are resolved to canonical key IDs on load. */
  activeKeyId: string;
  /** KMS key IDs retained for verification of previous signatures. */
  retainedKeyIds?: string[];
  /** KMS key IDs generated but not yet active. */
  pendingKeyIds?: string[];
}

export interface AwsKmsConfig extends Partial<AwsKmsKeyState> {
  /**
   * Mutable state object for provider lifecycle. Prefer this over the legacy
   * top-level active/retained/pending fields when state must persist.
   */
  state?: AwsKmsKeyState;
  /** Legacy alias for activeKeyId kept for existing callers. */
  activeKeyArn?: string;
  /** Legacy alias for retainedKeyIds kept for existing callers. */
  retainedKeyArns?: string[];
  /** Legacy alias for pendingKeyIds kept for existing callers. */
  pendingKeyArns?: string[];
  /** KMS signing algorithm to request. Must match the key spec. */
  algorithm: AwsKmsSigningAlgorithm;
  /** KMS key spec to use when generateKey creates a new key. */
  keySpec?: AwsKmsKeySpec;
  /** Optional description passed to generated KMS keys. */
  description?: string;
  /** Optional tags passed to generated KMS keys. */
  tags?: Record<string, string>;
  /** Schedule deletion of retained KMS keys on purge. Default: false. */
  scheduleKeyDeletionOnPurge?: boolean;
  /** Waiting period for ScheduleKeyDeletion. AWS allows 7-30 days. Default: 30. */
  deletionWindowInDays?: number;
}

export interface AwsKmsCreateSigningKeyInput {
  keySpec: AwsKmsKeySpec;
  description?: string;
  tags?: Record<string, string>;
}

export interface AwsKmsGetPublicKeyInput {
  keyId: string;
}

export interface AwsKmsSignInput {
  keyId: string;
  message: Uint8Array;
  signingAlgorithm: AwsKmsSigningAlgorithm;
  messageType: 'RAW' | 'DIGEST';
}

export interface AwsKmsScheduleKeyDeletionInput {
  keyId: string;
  pendingWindowInDays: number;
}

export interface AwsKmsFacade {
  createSigningKey(input: AwsKmsCreateSigningKeyInput): Promise<{ keyId: string }>;
  /**
   * For newly created keys, including rotation through `generateKey()`, the response
   * must include a nonempty immutable `keyId` matching the created reference. A bare
   * key UUID may resolve to its matching canonical key ARN. Omitted or unrelated
   * IDs reject generation after remote creation and before pending-key insertion.
   * Response `keyId` remains optional when opening an existing key with `load()`.
   */
  getPublicKey(input: AwsKmsGetPublicKeyInput): Promise<{
    keyId?: string;
    publicKey: Uint8Array;
    keySpec?: AwsKmsKeySpec | string;
    keyUsage?: string;
    signingAlgorithms?: string[];
  }>;
  sign(input: AwsKmsSignInput): Promise<{
    keyId?: string;
    signature: Uint8Array;
    signingAlgorithm?: AwsKmsSigningAlgorithm | string;
  }>;
  scheduleKeyDeletion?(input: AwsKmsScheduleKeyDeletionInput): Promise<void>;
}

export type AwsSdkKmsClient = Pick<KMSClient, 'send'>;

/** Adapter from AWS SDK v3's KMSClient to the narrow facade used by AwsKmsKeyProvider. */
export class AwsSdkKmsFacade implements AwsKmsFacade {
  constructor(private readonly client: AwsSdkKmsClient) {}

  async createSigningKey(input: AwsKmsCreateSigningKeyInput): Promise<{ keyId: string }> {
    const output = await this.client.send(new CreateKeyCommand({
      KeyUsage: 'SIGN_VERIFY',
      KeySpec: input.keySpec,
      Description: input.description,
      Tags: input.tags ? Object.entries(input.tags).map(([TagKey, TagValue]) => ({ TagKey, TagValue })) : undefined,
    }));
    const keyId = output.KeyMetadata?.Arn ?? output.KeyMetadata?.KeyId;
    if (!keyId) throw new ArgumentError('AWS KMS CreateKey response did not include KeyMetadata.Arn or KeyMetadata.KeyId');
    return { keyId };
  }

  async getPublicKey(input: AwsKmsGetPublicKeyInput): Promise<{
    keyId?: string;
    publicKey: Uint8Array;
    keySpec?: string;
    keyUsage?: string;
    signingAlgorithms?: string[];
  }> {
    const output = await this.client.send(new GetPublicKeyCommand({ KeyId: input.keyId }));
    if (!output.PublicKey) throw new ArgumentError(`AWS KMS GetPublicKey response did not include PublicKey for ${input.keyId}`);
    if (/^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key\/[A-Za-z0-9-]+$/.test(input.keyId)
      && output.KeyId !== undefined && output.KeyId !== input.keyId) {
      throw new ArgumentError('AWS KMS public key reference mismatch');
    }
    return {
      keyId: output.KeyId,
      publicKey: output.PublicKey,
      keySpec: output.KeySpec,
      keyUsage: output.KeyUsage,
      signingAlgorithms: output.SigningAlgorithms,
    };
  }

  async sign(input: AwsKmsSignInput): Promise<{
    keyId?: string;
    signature: Uint8Array;
    signingAlgorithm?: string;
  }> {
    const output = await this.client.send(new SignCommand({
      KeyId: input.keyId,
      Message: input.message,
      MessageType: input.messageType === 'DIGEST' ? MessageType.DIGEST : MessageType.RAW,
      SigningAlgorithm: input.signingAlgorithm,
    }));
    if (!output.Signature) throw new ArgumentError(`AWS KMS Sign response did not include Signature for ${input.keyId}`);
    return {
      keyId: output.KeyId,
      signature: output.Signature,
      signingAlgorithm: output.SigningAlgorithm,
    };
  }

  async scheduleKeyDeletion(input: AwsKmsScheduleKeyDeletionInput): Promise<void> {
    await this.client.send(new ScheduleKeyDeletionCommand({
      KeyId: input.keyId,
      PendingWindowInDays: input.pendingWindowInDays,
    }));
  }
}

/**
 * AWS KMS-backed DNSid KeyProvider.
 *
 * AWS KMS owns private key material and signing. This provider owns DNSid's
 * active/pending/retained lifecycle state and exposes public keys as JWKs.
 * Public JWK `kid` values and the key IDs accepted or returned by `KeyProvider`
 * methods are RFC 7638 SHA-256 public-key thumbprints; canonical KMS key IDs/ARNs
 * remain internal and in `AwsKmsKeyState` / `stateSnapshot()`.
 */
export class AwsKmsKeyProvider implements KeyProvider {
  private readonly jwkCache = new Map<string, Readonly<DnsIdJWK>>();
  private readonly kmsKeyIds = new Map<string, string>();
  private readonly client: AwsKmsFacade;
  private readonly state: Required<AwsKmsKeyState>;
  private readonly signing = new Set<Promise<Uint8Array>>();
  private readonly superseding = new Set<string>();
  private activating = false;
  private readonly config: Required<Pick<AwsKmsConfig, 'algorithm' | 'keySpec' | 'scheduleKeyDeletionOnPurge' | 'deletionWindowInDays'>>
    & Pick<AwsKmsConfig, 'description' | 'tags'>;

  private constructor(client: AwsKmsFacade, config: AwsKmsConfig, initial = false) {
    if (!['ED25519_SHA_512', 'ECDSA_SHA_256'].includes(config.algorithm)) {
      throw new ArgumentError('unsupported AWS KMS signing algorithm');
    }
    const expectedKeySpec = defaultKeySpecForAlgorithm(config.algorithm);
    const keySpec = config.keySpec ?? expectedKeySpec;
    if (keySpec !== expectedKeySpec) {
      throw new ArgumentError(`AWS KMS key spec ${keySpec} does not match algorithm ${config.algorithm}`);
    }
    const state = initial ? { activeKeyId: '', retainedKeyIds: [], pendingKeyIds: [] } : stateFromConfig(config);
    this.client = client;
    this.state = state;
    this.config = {
      algorithm: config.algorithm,
      keySpec,
      description: config.description,
      tags: config.tags,
      scheduleKeyDeletionOnPurge: config.scheduleKeyDeletionOnPurge ?? false,
      deletionWindowInDays: config.deletionWindowInDays ?? 30,
    };

    if (!initial) validateKid(this.state.activeKeyId);
    for (const kid of [...(this.state.retainedKeyIds ?? []), ...(this.state.pendingKeyIds ?? [])]) validateKid(kid);
  }

  /**
   * Explicitly creates a native KMS signing key, locally pending until activate(kid).
   * Returns its RFC 7638 public-key thumbprint `kid` and canonical immutable KMS `keyRef`;
   * never writes state or imports private keys.
   * The caller owns the client and recovery of remote keys after ambiguous failures.
   * Normal load/configuration opening never creates keys.
   */
  static async create(
    client: AwsKmsFacade,
    config: Pick<AwsKmsConfig, 'algorithm' | 'keySpec' | 'description' | 'tags' | 'scheduleKeyDeletionOnPurge' | 'deletionWindowInDays'>,
  ): Promise<{ provider: AwsKmsKeyProvider; kid: string; keyRef: string }> {
    const provider = new AwsKmsKeyProvider(client, config, true);
    const kid = await provider.generateKey();
    return { provider, kid, keyRef: provider.kmsKeyIds.get(kid)! };
  }

  static async load(client: AwsKmsFacade, config: AwsKmsConfig): Promise<AwsKmsKeyProvider> {
    const provider = new AwsKmsKeyProvider(client, config);
    const activeKeyId = await provider.resolveKmsKeyId(provider.state.activeKeyId);
    const retainedKeyIds = await Promise.all(
      (provider.state.retainedKeyIds ?? []).map(ref => provider.resolveKmsKeyId(ref)),
    );
    const pendingKeyIds = await Promise.all(
      (provider.state.pendingKeyIds ?? []).map(ref => provider.resolveKmsKeyId(ref)),
    );
    const seenKeyIds = new Set<string>();
    const seenThumbprints = new Set<string>();
    for (const canonicalKeyId of [activeKeyId, ...retainedKeyIds, ...pendingKeyIds]) {
      if (seenKeyIds.has(canonicalKeyId)) {
        throw new ArgumentError(`AWS KMS state contains duplicate key ID: ${canonicalKeyId}`);
      }
      const kid = provider.jwkCache.get(canonicalKeyId)?.kid;
      if (!kid || seenThumbprints.has(kid)) {
        throw new ArgumentError('AWS KMS state contains duplicate public key');
      }
      seenKeyIds.add(canonicalKeyId);
      seenThumbprints.add(kid);
    }
    provider.state.activeKeyId = activeKeyId;
    provider.state.retainedKeyIds = retainedKeyIds;
    provider.state.pendingKeyIds = pendingKeyIds;
    return provider;
  }

  async signingKey(): Promise<DnsIdJWK> {
    if (!this.state.activeKeyId) throw new ArgumentError('AWS KMS has no active key');
    return { ...(await this.publicJwk(this.state.activeKeyId)) };
  }

  async jwk(kid: string): Promise<DnsIdJWK> {
    const trackedRefs = [this.state.activeKeyId, ...this.state.retainedKeyIds, ...this.state.pendingKeyIds].filter(Boolean);
    const keyRef = await this.findKeyRefByKid(trackedRefs, kid);
    if (!keyRef) {
      throw new ArgumentError(`key not found: ${kid}`);
    }
    return { ...(await this.publicJwk(keyRef)) };
  }

  async listKeyIds(): Promise<string[]> {
    const refs = [this.state.activeKeyId, ...this.state.retainedKeyIds].filter(Boolean);
    return Promise.all(refs.map(async ref => (await this.publicJwk(ref)).kid));
  }

  stateSnapshot(): AwsKmsKeyState {
    return {
      activeKeyId: this.state.activeKeyId,
      retainedKeyIds: [...this.state.retainedKeyIds],
      pendingKeyIds: [...this.state.pendingKeyIds],
    };
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    if (this.activating) throw new ArgumentError('key activation is in progress');
    if (!this.state.activeKeyId) throw new ArgumentError('AWS KMS has no active key');
    const activeKid = this.jwkCache.get(this.state.activeKeyId)?.kid
      ?? (await this.publicJwk(this.state.activeKeyId)).kid;
    return this.signKey(activeKid, payload);
  }

  async signKey(kid: string, payload: Uint8Array): Promise<Uint8Array> {
    if (this.activating) throw new ArgumentError('key activation is in progress');
    const operation = this.signWithKey(kid, payload);
    this.signing.add(operation);
    try { return await operation; }
    finally { this.signing.delete(operation); }
  }

  private async signWithKey(kid: string, payload: Uint8Array): Promise<Uint8Array> {
    const signingRefs = [this.state.activeKeyId, ...this.state.pendingKeyIds].filter(Boolean);
    const matchedRef = this.findCachedKeyRefByKid(signingRefs, kid) ?? await this.findKeyRefByKid(signingRefs, kid);
    if (!matchedRef) throw new ArgumentError(`key is not active or pending for signing: ${kid}`);
    const keyId = this.kmsKeyIds.get(kid) ?? matchedRef;
    const useDigest = payload.byteLength > AWS_KMS_RAW_SIGN_LIMIT_BYTES && this.config.algorithm === 'ECDSA_SHA_256';
    if (payload.byteLength > AWS_KMS_RAW_SIGN_LIMIT_BYTES && !useDigest) {
      throw new ArgumentError(`AWS KMS RAW signing payload exceeds ${AWS_KMS_RAW_SIGN_LIMIT_BYTES} bytes`);
    }
    const message = useDigest
      ? new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(payload)))
      : new Uint8Array(payload);
    const result = await this.client.sign({
      keyId,
      message,
      signingAlgorithm: this.config.algorithm,
      messageType: useDigest ? 'DIGEST' : 'RAW',
    });
    if (!result.signature) throw new ArgumentError('AWS KMS sign response did not include a signature');
    if (result.signingAlgorithm && result.signingAlgorithm !== this.config.algorithm) {
      throw new ArgumentError(
        `AWS KMS signing algorithm mismatch: expected ${this.config.algorithm}, got ${result.signingAlgorithm}`,
      );
    }
    if (result.keyId && result.keyId !== keyId) {
      const { canonicalKeyId, jwk } = await this.fetchPublicKey(result.keyId);
      if (canonicalKeyId !== keyId || jwk.kid !== kid) {
        throw new ArgumentError(`AWS KMS signed with unexpected key: expected ${keyId}, got ${result.keyId}`);
      }
    }
    return signatureBytesForJose(this.config.algorithm, result.signature);
  }

  async validateKeyGeneration(algorithm: string): Promise<void> {
    if (algorithm !== joseAlgForAws(this.config.algorithm)
      || this.config.keySpec !== defaultKeySpecForAlgorithm(this.config.algorithm)) {
      throw new ArgumentError(`AWS KMS generation settings do not support ${algorithm}`);
    }
  }

  async generateKey(algorithm?: string): Promise<string> {
    await this.validateKeyGeneration(algorithm ?? joseAlgForAws(this.config.algorithm));
    const result = await this.client.createSigningKey({
      keySpec: this.config.keySpec,
      description: this.config.description,
      tags: this.config.tags,
    });
    if (!result.keyId || result.keyId.startsWith('alias/') || result.keyId.includes(':alias/')) {
      throw new ArgumentError(`AWS KMS create key response requires an immutable key reference${result.keyId ? `: ${result.keyId}` : ''}`);
    }
    try {
      const jwk = await this.publicJwk(result.keyId, true);
      const canonicalKeyId = this.kmsKeyIds.get(jwk.kid)!;
      this.state.pendingKeyIds.push(canonicalKeyId);
      return jwk.kid;
    } catch (e) {
      const error = new ArgumentError(`created AWS KMS key ${result.keyId} but failed to load its public key: ${(e as Error).message}`);
      error.cause = e;
      throw error;
    }
  }

  async activate(kid: string): Promise<void> {
    if (this.activating) throw new ArgumentError('key activation is already in progress');
    if (this.state.pendingKeyIds.every(ref => this.jwkCache.has(ref))
      && !this.findCachedKeyRefByKid(this.state.pendingKeyIds, kid)) {
      throw new ArgumentError(`no pending key with kid "${kid}"`);
    }
    this.activating = true;
    try {
      await Promise.allSettled(this.signing);
      const pendingRef = this.findCachedKeyRefByKid(this.state.pendingKeyIds, kid)
        ?? await this.findKeyRefByKid(this.state.pendingKeyIds, kid);
      if (!pendingRef) throw new ArgumentError(`no pending key with kid "${kid}"`);
      const canonicalKeyId = this.kmsKeyIds.get(kid) ?? pendingRef;
      const idx = this.state.pendingKeyIds.indexOf(pendingRef);
      if (idx === -1) throw new ArgumentError(`no pending key with kid "${kid}"`);
      this.state.pendingKeyIds.splice(idx, 1);
      if (this.state.activeKeyId) this.state.retainedKeyIds.push(this.state.activeKeyId);
      this.state.activeKeyId = canonicalKeyId;
    } finally { this.activating = false; }
  }

  async supersede(kid: string): Promise<void> {
    if (this.activating) throw new ArgumentError('key activation is in progress');
    const activeKid = this.state.activeKeyId
      ? (this.jwkCache.get(this.state.activeKeyId)?.kid ?? (await this.publicJwk(this.state.activeKeyId)).kid)
      : '';
    if (this.activating) throw new ArgumentError('key activation is in progress');
    if (activeKid && activeKid === kid) {
      throw new ArgumentError('cannot supersede the active key; activate a replacement first');
    }
    const retainedRef = this.findCachedKeyRefByKid(this.state.retainedKeyIds, kid)
      ?? await this.findKeyRefByKid(this.state.retainedKeyIds, kid);
    if (this.activating) throw new ArgumentError('key activation is in progress');
    if (!retainedRef) throw new ArgumentError(`no retained key with kid "${kid}"`);
    const canonicalKeyId = this.kmsKeyIds.get(kid) ?? retainedRef;
    const idx = this.state.retainedKeyIds.indexOf(retainedRef);
    if (idx === -1) throw new ArgumentError(`no retained key with kid "${kid}"`);

    if (this.config.scheduleKeyDeletionOnPurge && !this.client.scheduleKeyDeletion) {
      throw new ArgumentError('scheduleKeyDeletionOnPurge requires an AWS KMS facade with scheduleKeyDeletion');
    }

    // Remove atomically before the deletion RPC so concurrent supersede(), listKeyIds(),
    // and jwk() cannot observe or double-delete the key; roll back if KMS rejects.
    const savedJwk = this.jwkCache.get(canonicalKeyId) ?? this.jwkCache.get(retainedRef);
    this.state.retainedKeyIds.splice(idx, 1);
    if (!this.isTrackedKeyRef(retainedRef) && !this.isTrackedKeyRef(canonicalKeyId)) {
      this.jwkCache.delete(retainedRef);
      this.jwkCache.delete(canonicalKeyId);
      this.kmsKeyIds.delete(kid);
    }

    if (this.config.scheduleKeyDeletionOnPurge) {
      this.superseding.add(canonicalKeyId);
      try {
        await this.client.scheduleKeyDeletion!({
          keyId: canonicalKeyId,
          pendingWindowInDays: this.config.deletionWindowInDays,
        });
      } catch (e) {
        if (!this.state.retainedKeyIds.includes(retainedRef)) {
          this.state.retainedKeyIds.splice(Math.min(idx, this.state.retainedKeyIds.length), 0, retainedRef);
        }
        if (savedJwk && (!this.kmsKeyIds.has(kid) || this.kmsKeyIds.get(kid) === canonicalKeyId)) {
          this.jwkCache.set(canonicalKeyId, savedJwk);
          this.kmsKeyIds.set(kid, canonicalKeyId);
        }
        throw e;
      } finally {
        this.superseding.delete(canonicalKeyId);
      }
    }
  }

  /** @deprecated Use supersede(). */
  async purge(kid: string): Promise<void> {
    await this.supersede(kid);
  }

  private findCachedKeyRefByKid(refs: readonly string[], kid: string): string | undefined {
    if (!kid) return undefined;
    const mapped = this.kmsKeyIds.get(kid);
    return mapped && refs.includes(mapped) ? mapped : undefined;
  }

  private async findKeyRefByKid(refs: readonly string[], kid: string): Promise<string | undefined> {
    if (!kid) return undefined;
    const cached = this.findCachedKeyRefByKid(refs, kid);
    if (cached) return cached;
    for (const ref of refs) {
      if ((await this.publicJwk(ref)).kid === kid) return ref;
    }
    return undefined;
  }

  private isTrackedKeyRef(keyRef: string): boolean {
    return keyRef === this.state.activeKeyId
      || this.state.retainedKeyIds.includes(keyRef)
      || this.state.pendingKeyIds.includes(keyRef);
  }

  private async resolveKmsKeyId(keyRef: string): Promise<string> {
    const jwk = await this.publicJwk(keyRef);
    return this.kmsKeyIds.get(jwk.kid)!;
  }

  private async fetchPublicKey(keyRef: string, exact = false): Promise<{ canonicalKeyId: string; jwk: Readonly<DnsIdJWK> }> {
    const result = await this.client.getPublicKey({ keyId: keyRef });
    if (!result.publicKey) throw new ArgumentError(`AWS KMS public key response did not include PublicKey for ${keyRef}`);
    if (result.keyUsage !== 'SIGN_VERIFY') throw new ArgumentError(`AWS KMS key ${keyRef} is not a SIGN_VERIFY key`);
    if (result.keySpec !== this.config.keySpec) {
      throw new ArgumentError(`AWS KMS key ${keyRef} spec mismatch: expected ${this.config.keySpec}, got ${result.keySpec ?? 'unknown'}`);
    }
    if (!result.signingAlgorithms?.includes(this.config.algorithm)) {
      throw new ArgumentError(`AWS KMS key ${keyRef} does not support ${this.config.algorithm}`);
    }

    const canonicalKeyId = result.keyId ?? keyRef;
    if (exact) {
      const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      const arnKeyId = result.keyId?.match(/^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key\/([0-9a-f-]+)$/)?.[1];
      if (!result.keyId || (result.keyId !== keyRef && !(uuid.test(keyRef) && arnKeyId === keyRef))) {
        throw new ArgumentError('AWS KMS public key reference mismatch');
      }
    }
    validateKid(canonicalKeyId);
    const jwk = await spkiToJwk(result.publicKey, this.config.algorithm, canonicalKeyId);
    return { canonicalKeyId, jwk };
  }

  private async publicJwk(keyRef: string, exact = false): Promise<Readonly<DnsIdJWK>> {
    if (!exact) {
      const cached = this.jwkCache.get(keyRef);
      if (cached) return cached;
    }

    const { canonicalKeyId, jwk } = await this.fetchPublicKey(keyRef, exact);
    if (exact && (this.isTrackedKeyRef(canonicalKeyId) || this.jwkCache.has(canonicalKeyId) || this.superseding.has(canonicalKeyId))) {
      throw new ArgumentError(`AWS KMS generated duplicate key ID: ${canonicalKeyId}`);
    }
    const existingJwk = this.jwkCache.get(canonicalKeyId);
    if (existingJwk && existingJwk.kid !== jwk.kid) {
      throw new ArgumentError(`AWS KMS key ${canonicalKeyId} public key changed unexpectedly`);
    }
    const existingKeyId = this.kmsKeyIds.get(jwk.kid);
    if (exact && existingKeyId !== undefined) {
      throw new ArgumentError('AWS KMS generated duplicate public key');
    }
    if (existingKeyId !== undefined && existingKeyId !== canonicalKeyId) {
      throw new ArgumentError('AWS KMS public key is already bound to a different KMS key ID');
    }
    this.jwkCache.set(canonicalKeyId, jwk);
    this.kmsKeyIds.set(jwk.kid, canonicalKeyId);
    return jwk;
  }
}

function stateFromConfig(config: AwsKmsConfig): Required<AwsKmsKeyState> {
  const source = config.state ?? {
    activeKeyId: config.activeKeyId ?? config.activeKeyArn,
    retainedKeyIds: config.retainedKeyIds ?? config.retainedKeyArns ?? [],
    pendingKeyIds: config.pendingKeyIds ?? config.pendingKeyArns ?? [],
  };
  if (!source.activeKeyId) throw new ArgumentError('AWS KMS key provider requires an active key ID');
  return source as Required<AwsKmsKeyState>;
}

function validateKid(kid: string): void {
  if (!kid) throw new ArgumentError('AWS KMS key ID must be non-empty');
  if (kid.includes('#')) throw new ArgumentError("AWS KMS key ID must not contain '#'");
}

function defaultKeySpecForAlgorithm(algorithm: AwsKmsSigningAlgorithm): AwsKmsKeySpec {
  switch (algorithm) {
    case 'ECDSA_SHA_256': return 'ECC_NIST_P256';
    case 'ED25519_SHA_512': return 'ECC_NIST_EDWARDS25519';
    default: throw new ArgumentError(`unsupported AWS KMS signing algorithm: ${String(algorithm)}`);
  }
}

function joseAlgForAws(algorithm: AwsKmsSigningAlgorithm): string {
  switch (algorithm) {
    case 'ECDSA_SHA_256': return 'ES256';
    case 'ED25519_SHA_512': return 'EdDSA';
    default: throw new ArgumentError(`unsupported AWS KMS signing algorithm: ${String(algorithm)}`);
  }
}

function spkiImportAlgorithm(algorithm: AwsKmsSigningAlgorithm): AlgorithmIdentifier | EcKeyImportParams {
  switch (algorithm) {
    case 'ECDSA_SHA_256': return { name: 'ECDSA', namedCurve: 'P-256' };
    case 'ED25519_SHA_512': return { name: 'Ed25519' } as AlgorithmIdentifier;
    default: throw new ArgumentError(`unsupported AWS KMS signing algorithm: ${String(algorithm)}`);
  }
}

async function spkiToJwk(spki: Uint8Array, algorithm: AwsKmsSigningAlgorithm, keyRef: string): Promise<Readonly<DnsIdJWK>> {
  try {
    const cryptoKey = await crypto.subtle.importKey(
      'spki',
      toArrayBuffer(spki),
      spkiImportAlgorithm(algorithm),
      true,
      ['verify'],
    );
    const raw = await crypto.subtle.exportKey('jwk', cryptoKey);
    const validType = algorithm === 'ECDSA_SHA_256'
      ? raw.kty === 'EC' && raw.crv === 'P-256' && typeof raw.x === 'string' && raw.x.length > 0 && typeof raw.y === 'string' && raw.y.length > 0
      : raw.kty === 'OKP' && raw.crv === 'Ed25519' && typeof raw.x === 'string' && raw.x.length > 0;
    if (!validType) {
      throw new Error('exported JWK does not match expected public key algorithm parameters');
    }
    const jwk: DnsIdJWK = {
      kty: raw.kty!,
      crv: raw.crv!,
      x: raw.x!,
      ...(algorithm === 'ECDSA_SHA_256' ? { y: raw.y! } : {}),
      kid: '',
      alg: joseAlgForAws(algorithm),
      use: 'sig',
    };
    jwk.kid = await jwkThumbprint(jwk);
    return Object.freeze(jwk);
  } catch (e) {
    throw new ArgumentError(`failed to import AWS KMS public key for ${keyRef}: ${(e as Error).message}`);
  }
}

function toArrayBuffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer && bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  return new Uint8Array(bytes);
}

function signatureBytesForJose(algorithm: AwsKmsSigningAlgorithm, signature: Uint8Array): Uint8Array {
  switch (algorithm) {
    case 'ECDSA_SHA_256': return derEcdsaSignatureToJose(signature, 32);
    case 'ED25519_SHA_512': return signature;
    default: throw new ArgumentError(`unsupported AWS KMS signing algorithm: ${String(algorithm)}`);
  }
}

function derEcdsaSignatureToJose(der: Uint8Array, partLength: number): Uint8Array {
  let offset = 0;
  if (der[offset++] !== 0x30) throw new ArgumentError('invalid ECDSA signature DER: expected sequence');
  const seqLength = readDerLength(der, offset);
  offset = seqLength.nextOffset;
  if (seqLength.length !== der.length - offset) throw new ArgumentError('invalid ECDSA signature DER: bad sequence length');
  const r = readDerInteger(der, offset);
  offset = r.nextOffset;
  const s = readDerInteger(der, offset);
  offset = s.nextOffset;
  if (offset !== der.length) throw new ArgumentError('invalid ECDSA signature DER: trailing bytes');

  const out = new Uint8Array(partLength * 2);
  out.set(integerToFixedUnsigned(r.value, partLength), 0);
  out.set(integerToFixedUnsigned(s.value, partLength), partLength);
  return out;
}

function readDerLength(der: Uint8Array, offset: number): { length: number; nextOffset: number } {
  const first = der[offset++];
  if (first === undefined) throw new ArgumentError('invalid DER: missing length');
  if ((first & 0x80) === 0) return { length: first, nextOffset: offset };
  const lenBytes = first & 0x7f;
  if (lenBytes === 0 || lenBytes > 2) throw new ArgumentError('invalid DER: unsupported length encoding');
  let length = 0;
  for (let i = 0; i < lenBytes; i++) {
    const b = der[offset++];
    if (b === undefined) throw new ArgumentError('invalid DER: truncated length');
    length = (length << 8) | b;
  }
  return { length, nextOffset: offset };
}

function readDerInteger(der: Uint8Array, offset: number): { value: Uint8Array; nextOffset: number } {
  if (der[offset++] !== 0x02) throw new ArgumentError('invalid ECDSA signature DER: expected integer');
  const len = readDerLength(der, offset);
  offset = len.nextOffset;
  const end = offset + len.length;
  if (end > der.length) throw new ArgumentError('invalid ECDSA signature DER: truncated integer');
  return { value: der.slice(offset, end), nextOffset: end };
}

function integerToFixedUnsigned(bytes: Uint8Array, length: number): Uint8Array {
  let value = bytes;
  while (value.length > 0 && value[0] === 0) value = value.slice(1);
  if (value.length > length) throw new ArgumentError('invalid ECDSA signature DER: integer too large');
  const out = new Uint8Array(length);
  out.set(value, length - value.length);
  return out;
}
