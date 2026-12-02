import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('./', import.meta.url));
const state = `${root}.local`;
const origin = 'https://registry.browser.test:18444';
const registryHost = 'registry.browser.test';
const action = process.argv[2];
function run(command, args, capture = false) {
  return execFileSync(command, args, { cwd: root, encoding: 'utf8', stdio: capture ? ['ignore', 'pipe', 'inherit'] : 'inherit' });
}
const compose = ['compose', '-p', 'dnsid-browser-demo', '-f', `${state}/browser.compose.yml`];
if (action === 'down') {
  if (existsSync(`${state}/browser.compose.yml`)) run('docker', [...compose, 'down']);
  if (existsSync(`${state}/compose.yml`)) run('dnsid', ['local', 'down', '--state', state]);
} else if (action === 'up') {
  run('dnsid', ['local', 'up', '--state', state, '--zone', 'browser.test',
    '--registry-port', '17755', '--dns-port', '17753', '--proxy-port', '443']);
  run('dnsid', ['local', 'agent', 'ensure', '--state', state,
    '--upstream', 'http://localhost:19999', '--format', 'json', 'demo'], true);
  run('dnsid', ['--server', 'http://127.0.0.1:17755', '--api-key', 'testnet',
    '--config-dir', `${state}/agents`, 'log', 'issue', '--domain', 'demo.browser.test',
    '--key', `${state}/agents/demo.browser.test/private.jwk`]);

  // Extend only the disposable local reverse proxy, not the server or cloud configuration.
  const paths = '/v1/status/* /.well-known/jwks.json /.well-known/dnsid-ek.json /dnsid-policy /checkpoint /tile/* /entries/* /streams/*';
  const cors = `\n\t@browserRead {\n\t\tmethod GET HEAD OPTIONS\n\t\tpath ${paths}\n\t\theader Origin null\n\t}\n\theader @browserRead {\n\t\t>Access-Control-Allow-Origin "null"\n\t\t>Access-Control-Allow-Methods "GET, HEAD, OPTIONS"\n\t\t>Access-Control-Allow-Headers "Accept, Content-Type, Cache-Control"\n\t}\n\t@browserPreflight {\n\t\tmethod OPTIONS\n\t\tpath ${paths}\n\t\theader Origin null\n\t}\n\trespond @browserPreflight 204\n`;
  const caddyPath = `${state}/caddy/Caddyfile`;
  const caddy = await readFile(caddyPath, 'utf8');
  if (caddy.includes('@browserRead')) throw new Error('Expected a freshly generated local Caddyfile; restart dnsid local before retrying setup');
  await writeFile(caddyPath, caddy.replace(/(\ttls [^\n]+\n)/g, `$1${cors}`));

  const ids = run('docker', ['ps', '--filter', 'label=com.docker.compose.service=registry', '--format', '{{.ID}}'], true).trim().split(/\s+/);
  const containers = JSON.parse(run('docker', ['inspect', ...ids], true));
  const registry = containers.find(container => container.Mounts.some(mount => mount.Source === state));
  if (!registry) throw new Error('Cannot locate the isolated local registry container');
  const network = Object.keys(registry.NetworkSettings.Networks)[0];
  const dnsId = run('docker', ['ps', '--filter', `label=com.docker.compose.project=${registry.Config.Labels['com.docker.compose.project']}`,
    '--filter', 'label=com.docker.compose.service=dns-host', '--format', '{{.ID}}'], true).trim();
  const [dns] = JSON.parse(run('docker', ['inspect', dnsId], true));
  const dnsAddress = dns.NetworkSettings.Networks[network].IPAddress;
  const proxyIds = run('docker', ['ps', '--filter', `label=com.docker.compose.project=${registry.Config.Labels['com.docker.compose.project']}`,
    '--filter', 'label=com.docker.compose.service=proxy', '--format', '{{.ID}}'], true).trim();
  run('docker', ['exec', proxyIds, 'caddy', 'reload', '--config', '/state/caddy/Caddyfile', '--adapter', 'caddyfile']);

  const policyResponse = await fetch('http://127.0.0.1:17755/dnsid-policy', { headers: { Host: registryHost } });
  if (!policyResponse.ok) throw new Error(`Cannot pin local log trust: HTTP ${policyResponse.status}`);
  const policy = await policyResponse.text();
  run('npm', ['run', 'build', '-w', '@dnsid-ai/log-c2sp-tlog']);
  await writeFile(`${state}/browser-config.json`, JSON.stringify({
    domain: 'demo.browser.test', dohUrl: `${origin}/dns-query`,
    logOrigin: 'https://registry.browser.test', policy,
  }, null, 2));
  run('node', ['build.mjs']);

  const cert = createHash('sha256').update(registryHost).digest('hex');
  await writeFile(`${state}/browser.Corefile`, `https://.:8053 {\n  errors\n  reload 2s\n  forward . ${dnsAddress}:53\n}\n`);
  await writeFile(`${state}/browser.Caddyfile`, `{
  auto_https off
}
${registryHost}:443 {
  tls /state/certs/${cert}.pem /state/certs/${cert}-key.pem
  header X-Content-Type-Options nosniff
  handle /dns-query {
    header {
      >Access-Control-Allow-Origin "null"
      >Access-Control-Allow-Methods "GET, OPTIONS"
      >Access-Control-Allow-Headers "Accept, Content-Type, Cache-Control"
    }
    @preflight method OPTIONS
    respond @preflight 204
    reverse_proxy browser-doh:8053
  }
  handle {
    respond 404
  }
}
`);
  await writeFile(`${state}/browser.compose.yml`, `services:
  browser-doh:
    image: coredns/coredns:1.12.0
    command: ["-conf", "/state/browser.Corefile"]
    volumes:
      - ${JSON.stringify(`${state}:/state:ro`)}
    networks: [local]
  browser-https:
    image: caddy:2
    command: ["caddy", "run", "--config", "/state/browser.Caddyfile", "--adapter", "caddyfile", "--watch"]
    ports: ["127.0.0.1:18444:443"]
    volumes:
      - ${JSON.stringify(`${state}:/state:ro`)}
    networks: [local]
networks:
  local:
    external: true
    name: ${JSON.stringify(network)}
`);
  run('docker', [...compose, 'up', '-d', '--wait', '--remove-orphans']);
  console.log(`\nOpen ${root}dist/index.html directly in Chrome (no page server).\nLocal CA: ${state}/certs/root-ca.pem\nMap registry.browser.test, demo.browser.test, and dnsid.browser.test to 127.0.0.1.\nFor interactive Chrome without system changes: npm run open\nFor an isolated Chrome check: npm run smoke\nStop this example: npm run down`);
} else {
  throw new Error('Usage: node local.mjs up|down');
}
