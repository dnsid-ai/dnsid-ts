import { DNSSECState, toBase64Url, type DNSResolver, type TXTRecord } from '@dnsid-ai/sdk';
import { fetchBytes } from './fetch.ts';

/** RFC 8484 GET requests; no JSON-DNS extension or Node globals. */
export function createDohResolver(endpoint: string): DNSResolver {
  const base = new URL(endpoint);
  if (base.protocol !== 'https:' || base.username || base.password || base.hash) throw new Error('Expected an HTTPS DoH endpoint');
  return {
    async fetchTXT(name, options) {
      const id = crypto.getRandomValues(new Uint16Array(1))[0]!;
      const labels = name.split('.');
      if (name.length > 253 || labels.some(label => !/^[a-z0-9_-]{1,63}$/i.test(label))) throw new Error('Invalid DNS owner name');
      const question = labels.flatMap(label => [label.length, ...new TextEncoder().encode(label)]);
      const query = new Uint8Array([id >> 8, id & 255, 1, 32, 0, 1, 0, 0, 0, 0, 0, 0, ...question, 0, 0, 16, 0, 1]);
      const url = new URL(base);
      url.searchParams.set('dns', toBase64Url(query));
      const bytes = await fetchBytes(url, 65535, { signal: options?.signal, headers: { Accept: 'application/dns-message' } });
      return decodeTXT(bytes, id, name);
    },
  };
}

function decodeTXT(bytes: Uint8Array, id: number, expectedName: string): [TXTRecord[], DNSSECState] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  function need(offset: number, length: number): void {
    if (offset < 0 || offset + length > bytes.length) throw new Error('Truncated DNS response');
  }
  function u16(offset: number): number { need(offset, 2); return view.getUint16(offset); }
  function nameAt(start: number): { name: string; end: number } {
    let offset = start;
    let end: number | undefined;
    const labels: string[] = [];
    const visited = new Set<number>();
    let size = 0;
    while (true) {
      need(offset, 1);
      if (visited.has(offset)) throw new Error('DNS compression loop');
      visited.add(offset);
      const length = bytes[offset++]!;
      if ((length & 192) === 192) {
        need(offset, 1);
        const target = ((length & 63) << 8) | bytes[offset]!;
        if (target >= offset - 1) throw new Error('Invalid DNS compression pointer');
        end ??= offset + 1;
        offset = target;
        continue;
      }
      if ((length & 192) !== 0) throw new Error('Invalid DNS label');
      if (length === 0) break;
      need(offset, length);
      size += length + 1;
      if (size > 254) throw new Error('DNS name exceeds bounds');
      labels.push(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(offset, offset + length)).toLowerCase());
      offset += length;
    }
    return { name: labels.join('.'), end: end ?? offset };
  }
  need(0, 12);
  const flags = u16(2);
  if (u16(0) !== id || !(flags & 0x8000) || (flags & 0x7800) || (flags & 0x0200) || u16(4) !== 1) {
    throw new Error('Unexpected or truncated DNS reply');
  }
  const question = nameAt(12);
  if (question.name !== expectedName.toLowerCase() || u16(question.end) !== 16 || u16(question.end + 2) !== 1) {
    throw new Error('DNS question does not match');
  }
  // AD is an assertion by the configured resolver, not local DNSSEC validation.
  const state = flags & 0x0020 ? DNSSECState.VALID : DNSSECState.UNKNOWN;
  const rcode = flags & 15;
  if (rcode !== 0 && rcode !== 3) throw new Error(`DNS resolver returned RCODE ${rcode}`);
  let offset = question.end + 4;
  const answers: Array<{ owner: string; ttl: number; strings?: string[]; target?: string }> = [];
  const answerCount = u16(6);
  const count = answerCount + u16(8) + u16(10);
  for (let i = 0; i < count; i++) {
    const owner = nameAt(offset);
    offset = owner.end;
    need(offset, 10);
    const type = u16(offset);
    const klass = u16(offset + 2);
    const ttl = view.getUint32(offset + 4);
    const length = u16(offset + 8);
    offset += 10;
    const end = offset + length;
    need(offset, length);
    if (i < answerCount && klass === 1 && type === 16) {
      const strings: string[] = [];
      while (offset < end) {
        const length = bytes[offset++]!;
        if (offset + length > end) throw new Error('Truncated TXT chunk');
        strings.push(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(offset, offset + length)));
        offset += length;
      }
      answers.push({ owner: owner.name, ttl, strings });
    } else if (i < answerCount && klass === 1 && type === 5) {
      const target = nameAt(offset);
      if (target.end !== end) throw new Error('Invalid CNAME data');
      answers.push({ owner: owner.name, ttl, target: target.name });
    }
    offset = end;
  }
  if (offset !== bytes.length) throw new Error('Trailing DNS data');
  if (rcode === 3) return [[], state];
  let owner = expectedName.toLowerCase();
  let ttl = 86400;
  const visited = new Set<string>();
  while (!visited.has(owner)) {
    visited.add(owner);
    const records = answers.filter(answer => answer.owner === owner && answer.strings !== undefined);
    const aliases = answers.filter(answer => answer.owner === owner && answer.target !== undefined);
    if (records.length) {
      if (aliases.length) throw new Error('DNS owner has both TXT and CNAME');
      return [records.map(record => ({ strings: record.strings!, ttl: Math.min(ttl, record.ttl) })), state];
    }
    if (aliases.length === 0) return [[], state];
    if (aliases.length !== 1) throw new Error('Multiple CNAME targets');
    ttl = Math.min(ttl, aliases[0]!.ttl);
    owner = aliases[0]!.target!;
  }
  throw new Error('CNAME loop');
}
