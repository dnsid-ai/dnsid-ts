import {
  bundleDigest, classifyCountersignatures, countersignV1SigningInput, decodeStrictJson, jcs,
  verifyBundle, verifyCountersignV1Signature,
  type CountersignCheck, type CountersignatureStamp,
} from '@action-state-group/agent-action-capsule';
import { fromBase64Url, type DnsIdJWK, type KeyProvider, type VerifiedDomain } from '@dnsid-ai/sdk';

export const MAX_RECEIPT_BYTES = 1_048_576;
type Bundle = Record<string, unknown>;
const hex = (bytes: Uint8Array) => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');

export function ed25519KeyHex(key: DnsIdJWK): string {
  if (key.kty !== 'OKP' || key.crv !== 'Ed25519' || key.alg !== 'EdDSA' || typeof key.x !== 'string') {
    throw new Error('Receipt countersigning requires an Ed25519 operational key.');
  }
  const bytes = fromBase64Url(key.x);
  if (bytes.length !== 32) throw new Error('Invalid Ed25519 public key.');
  return hex(bytes);
}

function identityKey(identity: VerifiedDomain): string {
  identity.assertFresh();
  const keys = identity.jwks.signingKeys();
  if (identity.cachedState() !== 'ACTIVE' || keys.length !== 1) {
    throw new Error('Expected an ACTIVE DNSid identity with one current operational key.');
  }
  return ed25519KeyHex(keys[0]);
}

function parseReceipt(bytes: Uint8Array): Bundle {
  if (bytes.byteLength > MAX_RECEIPT_BYTES) throw new Error('Receipt exceeds 1 MiB.');
  // Validate number spellings and duplicate members before converting integers to JS numbers.
  const parsed: unknown = JSON.parse(new TextDecoder().decode(jcs(decodeStrictJson(bytes))));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Select an Evidence Bundle JSON object.');
  const bundle = parsed as Bundle;
  if (!Array.isArray(bundle.records) || bundle.records.length < 1 || bundle.records.length > 256) {
    throw new Error('Expected a receipt containing 1–256 records.');
  }
  if (bundle.countersignatures !== undefined && (!Array.isArray(bundle.countersignatures) || bundle.countersignatures.length > 64)) {
    throw new Error('Expected at most 64 countersignatures in an array.');
  }
  if (bundle.extensions && typeof bundle.extensions === 'object' && 'composed/v1' in bundle.extensions) {
    throw new Error('This example accepts single-producer receipts, not composed bundles.');
  }
  return bundle;
}

export interface ReceiptReview {
  digest: string;
  root: unknown;
  records: number;
  producer: { domain: string; governanceId: string; key: string };
  witness: { domain: string; governanceId: string; key: string };
  checkpoint: unknown;
  verdict: string;
  claims: unknown;
  checks: CountersignCheck[];
  countersignatures: readonly CountersignatureStamp[];
  canCountersign: boolean;
  limitations: string[];
}

async function inspect(bundle: Bundle, producer: VerifiedDomain, witness: VerifiedDomain): Promise<ReceiptReview> {
  const producerKey = identityKey(producer), witnessKey = identityKey(witness);
  const result = await verifyBundle(bundle, { strict: true, requireSignature: true });
  const checkpoint = result.strict.signedCheckpoint;
  // shortcut: only one current producer key is authorized; add historical/multi-producer authorization before widening this.
  const bound = checkpoint?.key_id === producerKey && result.strict.records.length > 0
    && result.strict.records.every(record => record.keyId === producerKey);
  const digest = await bundleDigest(bundle);
  const entries = (bundle.countersignatures ?? []) as { signer?: { id?: unknown } }[];
  const countersignatures = (await classifyCountersignatures(
    entries, digest, [producerKey], [{ name: witness.domain, key_ids: [witnessKey] }],
  )).map((stamp, index): CountersignatureStamp => {
    // A key listing alone must not rename a statement signed for a different identity.
    if (stamp.kind === 'resolved' && entries[index]?.signer?.id !== witness.domain) {
      return { kind: 'unresolved-signer', keyId: stamp.keyId, statement: stamp.statement };
    }
    return stamp;
  });
  const checks: CountersignCheck[] = result.strict.claims.map(claim => ({
    name: claim.name, result: claim.status === 'pass' ? 'established' : claim.status === 'fail' ? 'failed' : 'not checked',
  }));
  checks.push({ name: 'producer DNSid current-key binding', result: bound ? 'established' : 'failed' });
  checks.push({ name: 'checkpoint witness receipts', result: result.strict.witnesses?.status === 'fail' ? 'failed' : 'not checked' });
  checks.push({ name: 'external action and business acceptance', result: 'not checked' });
  producer.assertFresh();
  witness.assertFresh();
  return {
    digest, root: bundle.root, records: result.strict.records.length,
    producer: { domain: producer.domain, governanceId: producer.record.gi, key: producerKey },
    witness: { domain: witness.domain, governanceId: witness.record.gi, key: witnessKey },
    checkpoint, verdict: result.strict.verdict, claims: result.strict.claims, checks, countersignatures,
    canCountersign: result.strict.verdict === 'VALID' && bound && producerKey !== witnessKey
      && countersignatures.length < 64 && !countersignatures.some(stamp => stamp.kind === 'invalid'),
    limitations: [
      'This attests to verification results, not business approval or an external event.',
      'Original request intent, extension semantics, and checkpoint witnessing are not established by this UI.',
      'The signing time is the browser clock; no transparency receipt is issued.',
      'Different keys do not prove independent operators. Compare the accountable entities.',
      'Only current DNSid keys are authorized; historical authorization after rotation is not supported.',
    ],
  };
}

export async function inspectReceipt(bytes: Uint8Array, producer: VerifiedDomain, witness: VerifiedDomain): Promise<ReceiptReview> {
  return inspect(parseReceipt(bytes), producer, witness);
}

/** Recompute from the original bytes under fresh identities, never sign a UI-supplied list of results. */
export async function countersignReceipt(
  bytes: Uint8Array, reviewed: ReceiptReview, producer: VerifiedDomain, witness: VerifiedDomain, provider: KeyProvider,
): Promise<{ bundle: Bundle; review: ReceiptReview; entry: Record<string, unknown> }> {
  const bundle = parseReceipt(bytes);
  const review = await inspect(bundle, producer, witness);
  const snapshot = (item: ReceiptReview) => new TextDecoder().decode(jcs({
    digest: item.digest, producer: item.producer, witness: item.witness, checks: item.checks,
  }));
  if (snapshot(review) !== snapshot(reviewed)) throw new Error('Receipt, identities, or checks changed. Verify and review again.');
  if (!review.canCountersign) throw new Error('Receipt cannot be countersigned: require valid evidence, producer binding, and a different witness key.');
  if (ed25519KeyHex(await provider.signingKey()) !== review.witness.key) {
    throw new Error('Saved key does not match the witness’s current DNSid operational key.');
  }
  const completeness = bundle.completeness as Record<string, unknown>;
  const entry = {
    type: 'countersign/v1', over: review.digest,
    signer: { id: witness.domain, key_id: review.witness.key },
    statement: {
      checks: review.checks, recomputed_at: new Date().toISOString(),
      scope: { ledger_id: (review.checkpoint as { log_id: string }).log_id, closure_depth: completeness.closure_depth ?? 2 },
    },
  };
  producer.assertFresh();
  witness.assertFresh();
  const signature = hex(await provider.sign(countersignV1SigningInput(entry)));
  if (!await verifyCountersignV1Signature(entry, review.witness.key, signature)) {
    throw new Error('Countersignature failed verification under the selected witness key.');
  }
  producer.assertFresh();
  witness.assertFresh();
  const signedEntry = { ...entry, signature };
  const signedBundle = { ...bundle, countersignatures: [...(bundle.countersignatures ?? []) as unknown[], signedEntry] };
  if (jcs(signedBundle).byteLength > MAX_RECEIPT_BYTES) throw new Error('Countersigned bundle exceeds the 1 MiB limit.');
  if (await bundleDigest(signedBundle) !== review.digest) throw new Error('Countersigning changed the original evidence digest.');
  return { bundle: signedBundle, review, entry: signedEntry };
}
