import type { DNSResolver } from './dns-resolver.ts';
import { ArgumentError } from './errors.ts';
import { DNSSECState, type TXTRecord } from './types.ts';
import { toBase64Url } from './utils.ts';

const MAX_RESPONSE_BYTES = 65_535;
const LOOKUP_TIMEOUT_MS = 10_000;
const LABEL = /^[a-z0-9_-]{1,63}$/;

interface Answer { owner: string; ttl: number; strings?: string[]; target?: string }
interface Reply { rcode: number; authenticated: boolean; answers: Answer[] }

const badResponse = () => new Error('invalid DNS TXT response');
const normalize = (name: string) => name.replace(/\.$/, '').toLowerCase();
const remainingTtl = (ttl: number) => ttl <= 0x7fffffff ? ttl : 0;

/**
 * RFC 8484 DNS-over-HTTPS TXT resolver using the runtime's `fetch` (browsers, Node, workers).
 *
 * The endpoint is trusted: its AD bit maps to DNSSEC `VALID` (there is no local DNSSEC
 * validation), and it observes every name looked up. Lookups reject redirects, omit
 * credentials, bypass HTTP caches, bound responses, and have a 10-second deadline.
 * CNAME chains follow the Node wire resolver: at most 8 hops, re-querying a target
 * the answer does not cover, with the smallest TTL in the chain. On Cloudflare Workers it needs
 * `compatibility_date` 2024-11-11 or later, which accepts the `cache` request option.
 *
 * There is no default endpoint. For suggested public endpoints, see "Choosing a DoH endpoint"
 * in docs/security.md, for example `createDohResolver('https://cloudflare-dns.com/dns-query')`.
 */
export function createDohResolver(endpoint: string): DNSResolver {
  let base: URL;
  try { base = new URL(endpoint); } catch { throw new ArgumentError('DoH endpoint must be an absolute HTTPS URL'); }
  if (base.protocol !== 'https:' || base.username || base.password || base.hash) {
    throw new ArgumentError('DoH endpoint must be an HTTPS URL without credentials or fragment');
  }
  return {
    async fetchTXT(name, options) {
      const signal = AbortSignal.any([...(options?.signal ? [options.signal] : []), AbortSignal.timeout(LOOKUP_TIMEOUT_MS)]);
      let owner = normalize(name);
      const seen = new Set([owner]);
      let hops = 0;
      let ttl = 86400;
      let authenticated = true;
      while (true) {
        const queried = owner;
        const reply = await query(base, owner, signal);
        // The chain is only as validated as its least-validated response.
        authenticated &&= reply.authenticated;
        const state = authenticated ? DNSSECState.VALID : DNSSECState.UNKNOWN;
        if (reply.rcode === 3) return [[], state];
        // SERVFAIL can be an ordinary upstream failure; it does not prove DNSSEC validation failed.
        if (reply.rcode !== 0) throw new Error(`DNS query failed: RCODE ${reply.rcode}`);
        // A recursive resolver can include part or all of the CNAME chain in a single answer.
        while (true) {
          const cnames = reply.answers.filter(a => a.target !== undefined && a.owner === owner);
          if (!cnames.length) break;
          if (cnames.length !== 1 || ++hops > 8) throw badResponse();
          ttl = Math.min(ttl, remainingTtl(cnames[0]!.ttl));
          owner = cnames[0]!.target!;
          if (seen.has(owner)) throw badResponse();
          seen.add(owner);
        }
        const txt = reply.answers.filter(a => a.strings !== undefined && a.owner === owner);
        if (txt.length) {
          ttl = Math.min(ttl, ...txt.map(a => remainingTtl(a.ttl)));
          return [txt.map((a): TXTRecord => ({ strings: a.strings!, ttl })), state];
        }
        if (owner === queried) return [[], state];
        // CNAME without an in-answer TXT: resolve the target, retaining the CNAME TTL.
      }
    },
  };
}

async function query(base: URL, name: string, signal: AbortSignal): Promise<Reply> {
  const labels = name.split('.');
  if (name.length > 253 || !labels.every(label => LABEL.test(label))) throw new Error(`invalid DNS owner name: ${name}`);
  const id = crypto.getRandomValues(new Uint16Array(1))[0]!;
  const qname = labels.flatMap(label => [label.length, ...Array.from(label, c => c.charCodeAt(0))]);
  // Header: RD and AD set (RFC 6840 §5.7: ask the resolver to report AD); one TXT/IN question.
  const message = new Uint8Array([id >> 8, id & 255, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 0, ...qname, 0, 0, 16, 0, 1]);
  const url = new URL(base);
  url.searchParams.set('dns', toBase64Url(message));
  const response = await fetch(url, {
    // 'manual', not 'error': Cloudflare Workers reject 'error'. A redirect then fails the 200 check below.
    signal, redirect: 'manual', credentials: 'omit', cache: 'no-store',
    headers: { Accept: 'application/dns-message' },
  });
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new Error(`DoH endpoint returned HTTP ${response.status}`);
  }
  return parseReply(await readBounded(response, MAX_RESPONSE_BYTES), id, name);
}

/** Reads a fetch body, cancelling it once it exceeds `maximum` bytes. */
export async function readBounded(response: Response, maximum: number): Promise<Uint8Array> {
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > maximum) {
        // Cleanup must not hide the already observed size violation.
        void reader.cancel().catch(() => {});
        throw new Error(`response exceeds ${maximum} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return bytes;
}

/** Parses an RFC 1035 response to one TXT/IN question. */
function parseReply(bytes: Uint8Array, id: number, expectedName: string): Reply {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const need = (offset: number, length: number) => { if (offset + length > bytes.length) throw badResponse(); };
  const u16 = (offset: number) => { need(offset, 2); return view.getUint16(offset); };
  const readName = (start: number): { name: string; end: number } => {
    let offset = start;
    let end: number | undefined;
    let size = 0;
    const labels: string[] = [];
    while (true) {
      need(offset, 1);
      const length = bytes[offset++]!;
      if ((length & 0xc0) === 0xc0) {
        need(offset, 1);
        const target = ((length & 0x3f) << 8) | bytes[offset]!;
        // Only strictly backward pointers: guarantees termination.
        if (target >= offset - 1) throw badResponse();
        end ??= offset + 1;
        offset = target;
        continue;
      }
      if (length & 0xc0) throw badResponse();
      if (length === 0) break;
      need(offset, length);
      size += length + 1;
      if (size > 254) throw badResponse();
      // Escape '.' and '\' so one label containing a dot never equals two labels; lowercase ASCII only.
      labels.push(Array.from(bytes.subarray(offset, offset + length), b =>
        b === 0x2e ? '\\.' : b === 0x5c ? '\\\\' : String.fromCharCode(b >= 0x41 && b <= 0x5a ? b + 0x20 : b)).join(''));
      offset += length;
    }
    return { name: labels.join('.'), end: end ?? offset };
  };

  const flags = u16(2);
  if (u16(0) !== id || !(flags & 0x8000) || (flags & 0x7800) || (flags & 0x0200) || u16(4) !== 1) throw badResponse();
  const question = readName(12);
  if (question.name !== expectedName || u16(question.end) !== 16 || u16(question.end + 2) !== 1) throw badResponse();
  let offset = question.end + 4;
  const answerCount = u16(6);
  const recordCount = answerCount + u16(8) + u16(10);
  const answers: Answer[] = [];
  const decoder = new TextDecoder('utf-8', { fatal: true });
  for (let i = 0; i < recordCount; i++) {
    const owner = readName(offset);
    offset = owner.end;
    need(offset, 10);
    const type = view.getUint16(offset);
    const klass = view.getUint16(offset + 2);
    const ttl = view.getUint32(offset + 4);
    const end = offset + 10 + view.getUint16(offset + 8);
    offset += 10;
    need(offset, end - offset);
    if (i < answerCount && klass === 1 && type === 16) {
      const strings: string[] = [];
      while (offset < end) {
        const length = bytes[offset++]!;
        if (offset + length > end) throw badResponse();
        strings.push(decoder.decode(bytes.subarray(offset, offset + length)));
        offset += length;
      }
      answers.push({ owner: owner.name, ttl, strings });
    } else if (i < answerCount && klass === 1 && type === 5) {
      const target = readName(offset);
      if (target.end !== end) throw badResponse();
      answers.push({ owner: owner.name, ttl, target: target.name });
    }
    offset = end;
  }
  if (offset !== bytes.length) throw badResponse();
  return { rcode: flags & 0x0f, authenticated: (flags & 0x0020) !== 0, answers };
}
