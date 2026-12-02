// Rechecks DoH endpoints against createDohResolver's requirements (docs/security.md, "Choosing a DoH endpoint").
// Usage: npm run build && node scripts/check-doh-endpoints.mjs [endpoint ...]
// Checks: Node fetch over HTTP/1.1 works, AD on a DNSSEC-signed name gives VALID, broken DNSSEC is
// rejected, and a cross-origin read is allowed (`Access-Control-Allow-Origin: *`). It does not check
// filtering or EDNS Client Subnet; take those from the provider's documentation.
import { createDohResolver, toBase64Url } from '@dnsid-ai/protocol';

const endpoints = process.argv.slice(2).length ? process.argv.slice(2) : [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/dns-query',
  'https://doh.dns.sb/dns-query',
];
// ietf.org is DNSSEC-signed; dnssec-failed.org is deliberately broken.
const query = toBase64Url(new Uint8Array([0, 0, 1, 32, 0, 1, 0, 0, 0, 0, 0, 0, 4, 105, 101, 116, 102, 3, 111, 114, 103, 0, 0, 16, 0, 1]));

let failed = false;
for (const endpoint of endpoints) {
  const resolver = createDohResolver(endpoint);
  const signed = await resolver.fetchTXT('ietf.org').then(([, state]) => state, error => `error: ${error.message}`);
  const broken = await resolver.fetchTXT('dnssec-failed.org').then(() => 'accepted', () => 'rejected');
  const cors = await fetch(`${endpoint}?dns=${query}`, { headers: { Accept: 'application/dns-message', Origin: 'https://example.com' } })
    .then(response => response.headers.get('access-control-allow-origin') ?? 'missing', error => `error: ${error.message}`);
  const ok = signed === 'VALID' && broken === 'rejected' && cors === '*';
  failed ||= !ok;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${endpoint}  signed=${signed}  brokenDnssec=${broken}  cors=${cors}`);
}
process.exitCode = failed ? 1 : 0;
