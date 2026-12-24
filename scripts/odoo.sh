#!/usr/bin/env bash
# Runs the HTTP sign-in against throwaway Odoo servers in Docker, all versions side by side. Needs Docker, and Chrome or
# Chromium as the browser of the agent. Uses made-up data only. With VAULTWARDEN_MCP_TEST_ORCA=/path/to/orca, run from a workspace of
# Orca, it also opens tabs there, in profiles that it makes and removes.
#
#   scripts/odoo.sh              start, test, remove
#   scripts/odoo.sh keep         start, print the addresses, and leave everything running (see the last line it prints)
set -euo pipefail
cd "$(dirname "$0")/.."

versions=${VAULTWARDEN_MCP_TEST_ODOO:-19.0 20.0}
name="vaultwarden-mcp-test-odoo-$$"
work=$(mktemp -d)
cleanup() {
  docker ps -aq --filter "name=^$name-" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

export TEST_USER=agent-user@example.test TEST_SEED=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP
export TEST_PASSWORD='Fake&Site "Pass"<4821>'

docker network create "$name" >/dev/null
docker run -d --rm --name "$name-db" --network "$name" --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_USER=odoo -e POSTGRES_PASSWORD=odoo -e POSTGRES_DB=postgres postgres:17-alpine -c fsync=off >/dev/null
for _ in $(seq 100); do
  docker exec "$name-db" pg_isready -q -h 127.0.0.1 -U odoo && break
  sleep 0.2
done

prepare() { # one version: a database, a server on a free port of the loopback address, the users
  local v=$1 c="$name-$1" db="t${1%%.*}" port url
  local args=(-d "$db" --without-demo=all --max-cron-threads=0)
  docker run -d --rm --name "$c" --network "$name" -p 127.0.0.1::8069 -e HOST="$name-db" "odoo:$v" \
    odoo "${args[@]}" -i auth_totp,auth_passkey >/dev/null
  port=$(docker port "$c" 8069/tcp | head -n1 | sed 's/.*://')
  url="http://localhost:$port"
  for _ in $(seq 600); do
    curl -fsS -o /dev/null "$url/web/login" 2>/dev/null && break
    sleep 0.3
  done
  docker exec -i -e TEST_URL="$url" -e TEST_USER -e TEST_SEED -e TEST_PASSWORD "$c" \
    /entrypoint.sh odoo shell "${args[@]}" --no-http <scripts/odoo-setup.py >"$work/$v.out" 2>"$work/$v.err" || true
  sed -n "s|^.*PASSKEY {|{\"version\": \"$v\", \"url\": \"$url\", |p" "$work/$v.out" >"$work/$v.json"
  [ -s "$work/$v.json" ] || { tail -n 30 "$work/$v.err"; docker logs "$c" 2>&1 | tail -n 30; return 1; }
}
pids=()
for v in $versions; do
  prepare "$v" &
  pids+=($!)
done
[ "${1:-}" = keep ] || cargo test --quiet -p vaultwarden-mcp --test odoo --no-run
for p in "${pids[@]}"; do wait "$p"; done

for v in $versions; do cat "$work/$v.json"; done >"$work/servers"
if [ "${1:-}" = keep ]; then
  trap - EXIT
  cat "$work/servers"
  echo "user $TEST_USER, password $TEST_PASSWORD"
  echo "remove: docker rm -f \$(docker ps -aq --filter name=^$name-); docker network rm $name; rm -r $work"
  exit
fi
VAULTWARDEN_MCP_TEST_ODOO_SERVERS="$work/servers" timeout 300 \
  cargo test --quiet -p vaultwarden-mcp --test odoo -- --include-ignored --nocapture --test-threads=4
