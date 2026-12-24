#!/usr/bin/env bash
# Builds the image with Chrome and runs deploy/compose.yaml with a made-up web site, an attacker and a throwaway Vaultwarden.
# Needs Docker with Compose. Removes its containers, networks and image tag at the end.
set -euo pipefail
cd "$(dirname "$0")/.."

name="vaultwarden-mcp-test-$$"
TEST_DIR=$(mktemp -d)
export TEST_DIR VAULTWARDEN_MCP_DIR="$TEST_DIR" VAULTWARDEN_MCP_IMAGE="$name" VAULTWARDEN_MCP_SECCOMP="$PWD/deploy/seccomp.json"
VAULTWARDEN_MCP_UID=$(id -u) VAULTWARDEN_MCP_GID=$(id -g)
export VAULTWARDEN_MCP_UID VAULTWARDEN_MCP_GID VAULT_HOST=vault.example.test
compose() { docker compose --progress quiet -p "$name" -f deploy/compose.yaml -f deploy/compose.share.yaml -f scripts/container/compose.test.yaml "$@"; }
cleanup() {
  compose down -v --timeout 2 >/dev/null 2>&1 || true
  docker image rm "$name" >/dev/null 2>&1 || true
  rm -rf "$TEST_DIR"
}
trap cleanup EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }

if [ -n "${VAULTWARDEN_MCP_TEST_BUILT:-}" ]; then
  docker tag "$VAULTWARDEN_MCP_TEST_BUILT" "$name"
else
  docker build --quiet --target with-chrome -t "$name" . >/dev/null
fi
TEST_DRIVER=$(cargo test -p vaultwarden-mcp --test container --no-run --message-format=json 2>/dev/null |
  sed -n 's/.*"executable":"\([^"]*container-[^"]*\)".*/\1/p' | tail -n1)
export TEST_DRIVER
test -x "$TEST_DRIVER" || fail "the driver was not built"
cp deploy/config.example.toml "$TEST_DIR/example.toml"
manifest=deploy/kubernetes-with-browsers.yaml
TLS_IMAGE=$(sed -n 's/^ *image: \(nginx:.*\)/\1/p' "$manifest")
export TLS_IMAGE
awk '/^  nginx.conf: \|/ {on = 1; next} on && !/^    / {exit} on {print substr($0, 5)}' "$manifest" >"$TEST_DIR/nginx.conf"
PROBE=$(sed -n 's/^ *command: \[bash, -c, "\(.*\)"\]$/\1/p' "$manifest" | sed 's/\\\\/\\/g')
[ -n "$PROBE" ] || fail "no probe in the manifest"
grep -q ssl_certificate_key "$TEST_DIR/nginx.conf" || fail "no nginx.conf in the manifest"
mkdir "$TEST_DIR/tls"

echo "== the image"
in_image() { docker run --rm --read-only --cap-drop ALL --network none --entrypoint sh "$name" -c "$1"; }
[ "$(in_image 'id -u')" != 0 ] || fail "runs as root"
[ -z "$(in_image 'find / -xdev -perm /6000 -type f 2>/dev/null')" ] || fail "has programs that change the user"
# with Docker's own seccomp profile there is no namespace, and so no start
printf 'x' >"$TEST_DIR/master-password"
printf '0123456789abcdef0123456789abcdef' >"$TEST_DIR/token"
cp deploy/config.example.toml "$TEST_DIR/config.toml"
chmod 600 "$TEST_DIR"/{master-password,token,config.toml}
start() {
  docker run --rm --name "$name-start" --user "$VAULTWARDEN_MCP_UID:$VAULTWARDEN_MCP_GID" --read-only --cap-drop ALL --tmpfs /tmp \
    --security-opt no-new-privileges -v "$TEST_DIR/config.toml:/etc/vaultwarden-mcp/config.toml:ro" \
    -v "$TEST_DIR/master-password:/run/secrets/master-password:ro" -v "$TEST_DIR/token:/run/secrets/token:ro" "$@"
}
check=(vaultwarden-mcp check --config /etc/vaultwarden-mcp/config.toml)
if out=$(start "$name" "${check[@]}" 2>&1); then fail "started without a namespace"; fi
grep -q 'network namespace' <<<"$out" || fail "$out"
start --security-opt "seccomp=$VAULTWARDEN_MCP_SECCOMP" "$name" "${check[@]}"
rm "$TEST_DIR"/{master-password,token,config.toml}

echo "== sign-ins"
compose up -d --quiet-pull vaultwarden driver
for _ in $(seq 300); do [ -e "$TEST_DIR/ready" ] && break; sleep 0.2; done
[ -e "$TEST_DIR/ready" ] || { compose logs --no-log-prefix driver; fail "the driver is not ready"; }
compose up -d
status=$(timeout "${VAULTWARDEN_MCP_TEST_TIMEOUT:-150}" docker wait "$(compose ps -aq driver)") || status=timeout
compose logs --no-log-prefix driver
[ "$status" = 0 ] || { compose logs vaultwarden-mcp unfiltered; compose logs tls; fail "driver: $status"; }

echo "== what is left"
id=$(compose ps -q vaultwarden-mcp)
one=$(docker exec "$id" sh -c 'grep -E "^(Uid|CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/1/status' | tr -s '\t\n' ' ')
echo "$one"
grep -q 'CapEff: 0000000000000000 CapBnd: 0000000000000000 NoNewPrivs: 1 Seccomp: 2' <<<"$one" || fail "privileges"
# the readiness probe of the manifest, and the same for a port where nobody answers; and the TLS container over IPv6
docker exec "$id" bash -c "$PROBE" || fail "the probe"
if docker exec "$id" bash -c "${PROBE/8787/8788}" 2>/dev/null; then fail "the probe finds a daemon that is not there"; fi
docker exec "$id" bash -c '</dev/tcp/::1/8443' || fail "no TLS over IPv6"
docker exec "$id" unshare --user --net true || fail "no namespace"
for n in mount uts ipc cgroup time; do
  if docker exec "$id" unshare --user "--$n" true 2>/dev/null; then fail "seccomp allows the namespace $n"; fi
done
docker exec "$id" sh -c '! touch /usr/x 2>/dev/null' || fail "the root file system can be written"
docker exec "$id" sh -c '! ls -d /tmp/vaultwarden-mcp-* /proc/[0-9]*/exe 2>/dev/null | grep vaultwarden-mcp-' || fail "a profile was left"
processes=$(docker top "$id" -eo pid,stat,comm | tail -n +2)
[ "$(wc -l <<<"$processes")" = 2 ] || fail "processes: $processes"
logs=$(compose logs vaultwarden-mcp 2>&1)
echo "$logs" | grep -m1 hosts_refused || fail "refused hosts are not logged"
echo "$logs" | grep -m1 'address not allowed' || fail "refused addresses are not logged"
browser=$(compose ps -q agent-browser)
two=$(docker exec "$browser" sh -c 'grep -E "^(CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/1/status' | tr -s '\t\n' ' ')
grep -q 'CapEff: 0000000000000000 CapBnd: 0000000000000000 NoNewPrivs: 1 Seccomp: 2' <<<"$two" || fail "privileges: $two"
docker exec "$id" grep -q '^tmpfs /run/vaultwarden-mcp tmpfs' /proc/mounts || fail "the shared directory is not in memory"
docker exec "$browser" sh -c '! ls -d /run/vaultwarden-mcp 2>/dev/null' || fail "the agent's browser has the shared directory"
echo "$logs" | grep -m1 '"result":"signed"' || fail "signatures are not logged"
compose logs agent-browser 2>&1 | grep -m1 host_refused || fail "refused hosts of the agent's browser are not logged"
for s in $(grep -oP '(?<=const MASTER: &str = ")[^"]*' crates/vaultwarden-mcp/tests/common/mod.rs) test-token-0123456789; do
  if { echo "$logs"; docker inspect "$id"; docker history --no-trunc "$name"; } | grep -qF -- "$s"; then fail "a secret shows"; fi
done
echo "ok"
