#!/usr/bin/env bash
# Runs the browser tests against throwaway Vaultwarden servers in Docker and against the in-process fake, side by side.
# Needs Docker, Chrome or Chromium (VAULTWARDEN_MCP_TEST_BROWSER names another program), OpenSSH with sshd, git and curl. Uses made-up data only.
set -euo pipefail
cd "$(dirname "$0")/.."

image=${VAULTWARDEN_MCP_TEST_IMAGE:-vaultwarden/server:1.38.0}
name="vaultwarden-mcp-test-$$"
logs=$(mktemp -d)
cleanup() {
  docker rm -f "$name-e2e" "$name-passkey" "$name-client" "$name-share" "$name-accounts" "$name-webvault" >/dev/null 2>&1 || true
  rm -rf "$logs"
}
trap cleanup EXIT

cargo test --workspace --no-run --quiet

# One server for each suite: with its SQLite store, Vaultwarden refuses a write ("database is locked") when suites write at
# the same time. No volume: the data lives and dies with the container.
suites="e2e passkey client share accounts webvault"
for s in $suites; do
  docker run -d --rm --name "$name-$s" -p 127.0.0.1::80 --tmpfs /data \
    -e I_REALLY_WANT_VOLATILE_STORAGE=true -e SIGNUPS_ALLOWED=true \
    -e LOGIN_RATELIMIT_SECONDS=1 -e LOGIN_RATELIMIT_MAX_BURST=60000 -e UNAUTHENTICATED_RATELIMIT_SECONDS=1 -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=60000 "$image" >/dev/null
done
server() { # the address of the server of a suite, once it answers
  local url
  url="http://$(docker port "$name-$1" 80/tcp | head -n1)"
  for _ in $(seq 100); do
    curl -fsS -o /dev/null "$url/alive" 2>/dev/null && break
    sleep 0.2
  done
  curl -fsS -o /dev/null "$url/alive" && echo "$url"
}
e2e_url=$(server e2e)
passkey_url=$(server passkey)
client_url=$(server client)
share_url=$(server share)
accounts_url=$(server accounts)
webvault_url=$(server webvault)

# A few suites at a time: each one starts browsers, and some tests check that an answer comes in time. The limit for a suite is
# only there to end one that hangs.
at_once=${VAULTWARDEN_MCP_TEST_JOBS:-3}
run() { # name, then the command
  local n=$1
  shift
  while [ "$(jobs -rp | wc -l)" -ge "$at_once" ]; do wait -n || true; done
  { timeout "${VAULTWARDEN_MCP_TEST_TIMEOUT:-300}" "$@" >"$logs/$n" 2>&1 || echo "FAILED (status $?)" >>"$logs/$n"; } &
}
t="cargo test --quiet"
# The accounts are of version 2 of the encryption, the way clients make them now; with VWCLIENT_TEST_V1=1 of version 1.
old="env VWCLIENT_TEST_V1=1"
run webvault env VWCLIENT_TEST_URL="$webvault_url" $t -p vaultwarden-mcp --test webvault -- --include-ignored
run real-e2e env VWCLIENT_TEST_URL="$e2e_url" $t -p vaultwarden-mcp --test e2e -- --include-ignored --test-threads=4
run fake-e2e $old $t -p vaultwarden-mcp --test e2e -- --include-ignored --test-threads=4
run real-passkey env VWCLIENT_TEST_URL="$passkey_url" $t -p vaultwarden-mcp --test passkey -- --include-ignored --nocapture --test-threads=4
run real-client env VWCLIENT_TEST_URL="$client_url" $t -p vwclient --lib real
run real-accounts env VWCLIENT_TEST_URL="$accounts_url" $t -p vaultwarden-mcp --lib accounts
run real-share env VWCLIENT_TEST_URL="$share_url" $t -p vaultwarden-mcp --test share -- --include-ignored --test-threads=4
run fake-share $old $t -p vaultwarden-mcp --test share -- --include-ignored --test-threads=4
run connect $t -p vaultwarden-mcp --test connect -- --include-ignored
run http $t -p vaultwarden-mcp --test http -- --include-ignored --test-threads=4
wait
status=0
# every suite has to say that it passed
for n in webvault real-e2e fake-e2e real-passkey real-client real-accounts real-share fake-share http connect; do
  if grep -q '^FAILED (status' "$logs/$n" || ! grep -q '^test result: ok' "$logs/$n"; then status=1; fi
done
for f in "$logs"/*; do
  echo "== $(basename "$f")"
  cat "$f"
done
if [ "$status" != 0 ]; then
  echo "== errors of the server (refused sign-ins are part of the tests)"
  for s in $suites; do
    docker logs "$name-$s" 2>&1 | grep -E 'ERROR|WARN|locked' | tail -n 30 || true
  done
fi
docker exec "$name-e2e" /vaultwarden --version
exit $status
