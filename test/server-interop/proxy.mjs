// Local TLS ingress only. Certificates and upstream responses come from this test's state.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { request } from 'node:http';
import { createServer } from 'node:https';
import { createSecureContext } from 'node:tls';

const v2 = process.env.DNSID_TEST_API === 'v2';
function certificate(host) {
  if (!v2 && !/^[a-z0-9.-]+\.test$/.test(host)) throw new Error('unexpected TLS host');
  const prefix = v2 ? '/state/tls' : `/state/data/certs/${createHash('sha256').update(host).digest('hex')}`;
  return { cert: readFileSync(`${prefix}.pem`), key: readFileSync(`${prefix}-key.pem`) };
}
createServer({
  ...certificate(v2 ? 'registry.test' : 'registry.dev.dnsid.test'),
  SNICallback: (host, callback) => {
    try { callback(null, createSecureContext(certificate(host))); } catch (error) { callback(error); }
  },
}, (incoming, outgoing) => {
  const upstream = request({ hostname: 'registry', port: 8080, path: incoming.url, method: incoming.method, headers: incoming.headers }, response => {
    outgoing.writeHead(response.statusCode, response.headers);
    response.pipe(outgoing);
  });
  upstream.on('error', error => { console.error(error); outgoing.writeHead(502).end(); });
  incoming.on('error', () => upstream.destroy());
  outgoing.on('close', () => upstream.destroy());
  incoming.pipe(upstream);
}).listen(443, '0.0.0.0');
