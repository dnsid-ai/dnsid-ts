#!/usr/bin/env bash
# Build pinned servers; run built SDK code with real local DNS and trusted TLS.
set -euo pipefail
sdk_dir="$(cd "$(dirname "$0")/.." && pwd)"
export INTEROP_API="${1:?usage: test-registry-servers.sh v1|v2 [server checkout]}"
case "$INTEROP_API" in
  v1) source_dir="${2:-$HOME/dnsid}"; revision=721b7a796c43ff55caf050c9c7f55c356db84cc0; package=./cmd/local-registry ;;
  v2) source_dir="${2:-$HOME/server}"; revision=ccc35be53e8caf2dd1bc1a835b758e5b3331ad24; package=./cmd/dnsid-server ;;
  *) echo 'API must be v1 or v2' >&2; exit 1 ;;
esac
baseline=fc228ded6aa927e5a3aa20ff9067226cb7b4e746
export INTEROP_WORK="$(mktemp -d)"
export INTEROP_SDK="$INTEROP_WORK/sdk"
project="sdk-registry-$(basename "$INTEROP_WORK" | tr '[:upper:].' '[:lower:]-')"
compose() { docker compose -p "$project" -f "$sdk_dir/test/server-interop/compose.yaml" "$@"; }
cleanup() {
  code=$?
  trap - EXIT
  if [ "$code" -ne 0 ]; then compose logs --no-color >&2 || true; fi
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  # Docker writes root-owned files on Linux. The mount is only this run's temporary directory.
  docker run --rm -v "$INTEROP_WORK:/state" node:24@sha256:cc20f01f0ea153efb1ec65804424f45637920784bba93874171d228c386fcb5f sh -c 'rm -rf /state/*' >/dev/null 2>&1 || true
  rm -rf "$INTEROP_WORK"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$INTEROP_WORK/server" "$INTEROP_SDK" "$INTEROP_WORK/data"
# CoreDNS is non-root; its bind mount must be traversable even under a private host umask.
chmod 755 "$INTEROP_WORK/data"
git -C "$source_dir" archive "$revision" | tar -x -C "$INTEROP_WORK/server"
echo "Server: $INTEROP_API $revision; SDK: $(git -C "$sdk_dir" rev-parse HEAD) plus working tree"
architecture="$(docker info --format '{{.Architecture}}')"
case "$architecture" in aarch64) architecture=arm64 ;; x86_64) architecture=amd64 ;; esac
(cd "$INTEROP_WORK/server" && GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="$architecture" go build -o "$INTEROP_WORK/registry" "$package")
# Copy the working tree without host node_modules, build outputs, or private configuration.
(cd "$sdk_dir" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf -) | tar -x -C "$INTEROP_SDK"
if [ "$INTEROP_API" = v2 ]; then
  cat >"$INTEROP_WORK/server.yaml" <<'YAML'
listen: 0.0.0.0:8080
data: /state/data
zone: test
entity: registry.test
external_url: https://registry.test
resume_interval: 100ms
auth:
  name: anonymous
store:
  name: sqlite
dns:
  name: zonefile
tlog:
  name: tessera
  config:
    scope: testnet
YAML
  printf 'exec /state/registry serve --config /state/server.yaml\n' >"$INTEROP_WORK/serve.sh"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=registry.test' \
    -addext 'subjectAltName=DNS:registry.test,DNS:v2-issued.test,DNS:v2-retired.test,DNS:v2-cancelled.test' \
    -keyout "$INTEROP_WORK/tls-key.pem" -out "$INTEROP_WORK/tls.pem" 2>/dev/null
  cp "$INTEROP_WORK/tls.pem" "$INTEROP_WORK/ca.pem"
else
  cat >"$INTEROP_WORK/server.yaml" <<'YAML'
zone: dev.dnsid.test
defaults:
  registryUrl: https://registry.dev.dnsid.test
  jwksPath: /.well-known/jwks.json
  statusPath: /.well-known/status.json
agents: {}
YAML
  printf 'exec /state/registry serve --config /state/server.yaml --state /state/data --listen 0.0.0.0:8080\n' >"$INTEROP_WORK/serve.sh"
  compose run --rm --no-deps registry /state/registry generate --config /state/server.yaml --state /state/data
  cp "$INTEROP_WORK/data/certs/root-ca.pem" "$INTEROP_WORK/ca.pem"
fi
compose up -d proxy
export PROXY_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(compose ps -q proxy)")"
if [ "$INTEROP_API" = v2 ]; then
  directory='/data/zones db.(.*) {1}'
else
  directory='/data/coredns compose.db.(.*) {1}'
fi
cat >"$INTEROP_WORK/Corefile" <<EOF
.:53 {
  errors
  hosts {
    $PROXY_IP registry.test
    fallthrough
  }
  auto {
    directory $directory
    reload 1s
  }
}
EOF
chmod 644 "$INTEROP_WORK/Corefile"
compose up -d registry dns
compose run --rm sdk node -e 'for(let i=0;i<100;i++){try{if((await fetch("http://127.0.0.1:8080/health")).ok)process.exit(0)}catch{}await new Promise(r=>setTimeout(r,100))}process.exit(1)'
run_sdk() { compose run --rm sdk sh -c 'npm ci --no-audit --no-fund >/dev/null && npm run build >/dev/null'; }
if [ "$INTEROP_API" = v1 ]; then
  mkdir "$INTEROP_WORK/baseline"
  git -C "$sdk_dir" archive "$baseline" | tar -x -C "$INTEROP_WORK/baseline"
  cp "$INTEROP_SDK/test/registry-server-local.mjs" "$INTEROP_WORK/baseline/test/"
  INTEROP_SDK="$INTEROP_WORK/baseline" run_sdk
  INTEROP_SDK="$INTEROP_WORK/baseline" compose run --rm -e DNSID_TEST_BASELINE=1 sdk node test/registry-server-local.mjs
fi
run_sdk
if [ "$INTEROP_API" = v1 ]; then
  compose run --rm -e DNSID_TEST_SELECTION=default sdk node test/registry-server-local.mjs
  # The production v1 create handler allows ten requests per organization per minute.
  echo 'Waiting 61 seconds for the v1 creation quota before the explicit-v1 pass'
  sleep 61
fi
compose run --rm -e DNSID_TEST_SELECTION="$INTEROP_API" sdk node test/registry-server-local.mjs
