#!/usr/bin/env bash
# Tries deploy/kubernetes: a real Kubernetes API server takes the manifests, a real Traefik reads them from there, and a throwaway Vaultwarden
# and Vaultwarden MCP share one host name behind it. Needs Docker, curl and openssl. Made-up data only. The API server has no
# node, so nothing runs with privileges: the two servers are plain containers, started with what the manifests say. What this cannot show is
# the NetworkPolicy at work.
#
#   scripts/kubernetes.sh                    builds the image first, unless VAULTWARDEN_MCP_TEST_BUILT names one
#   scripts/kubernetes.sh <directory>        other manifests, with the same names; VAULT_HOST is the host in them
set -euo pipefail
cd "$(dirname "$0")/.."
manifests=${1:-deploy/kubernetes}
host=${VAULT_HOST:-vault.example.com}
k3s=rancher/k3s:v1.37.2-k3s1@sha256:21ea6e0fac4e3930c2ce8aa40ddd41a8b18cb3e9a0222c030dc005e7e88c4332
traefik=traefik:v3.7.5@sha256:e4d98158c01ad752fc1071d4e9573788747230d902cdde00a772516e692d07c9
crds=https://raw.githubusercontent.com/traefik/traefik/v3.7.5/docs/content/reference/dynamic-configuration/kubernetes-crd-definition-v1.yml
crds_sum=cd2a9f0ac0575dab99cc0f1743e5177684e001122e2e12fa4afd700102f99def

name="vaultwarden-mcp-test-$$"
export TEST_DIR
TEST_DIR=$(mktemp -d)
image=${VAULTWARDEN_MCP_TEST_BUILT:-$name}
cleanup() {
  docker rm -f "$name-k3s" "$name-traefik" "$name-vault" "$name-mcp" "$name-connect" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  [ "$image" != "$name" ] || docker image rm "$name" >/dev/null 2>&1 || true
  rm -rf "$TEST_DIR"
}
trap cleanup EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
until_ok() { for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; "$@"; }

echo "== start"
ec=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2)
openssl req -x509 "${ec[@]}" -subj "/CN=test authority" -addext keyUsage=critical,keyCertSign -keyout "$TEST_DIR/ca.key" -out "$TEST_DIR/ca.crt" 2>/dev/null
openssl req -x509 "${ec[@]}" -subj "/CN=$host" -addext "subjectAltName=DNS:$host" -addext basicConstraints=critical,CA:FALSE \
  -CA "$TEST_DIR/ca.crt" -CAkey "$TEST_DIR/ca.key" -keyout "$TEST_DIR/tls.key" -out "$TEST_DIR/tls.crt" 2>/dev/null
docker network create "$name" >/dev/null
docker run -d --name "$name-k3s" --network "$name" --hostname k3s --tmpfs /run --tmpfs /var/lib/rancher "$k3s" server --disable-agent \
  --disable=traefik,servicelb,metrics-server,coredns,local-storage --disable-cloud-controller --disable-helm-controller --disable-network-policy \
  --tls-san "$name-k3s" >/dev/null
docker run -d --name "$name-vault" --network "$name" -p 127.0.0.1::80 --tmpfs /data -e I_REALLY_WANT_VOLATILE_STORAGE=true \
  -e SIGNUPS_ALLOWED=true -e DOMAIN="https://$host" "${VAULTWARDEN_MCP_TEST_IMAGE:-vaultwarden/server:1.38.0}" >/dev/null
[ "$image" != "$name" ] || docker build --quiet -t "$name" . >/dev/null
vault="http://$(docker port "$name-vault" 80/tcp | head -n1)"
until_ok curl -fsS "$vault/alive"
VWCLIENT_TEST_URL=$vault cargo test --quiet -p vaultwarden-mcp --test ingress -- --include-ignored >"$TEST_DIR/prepare" 2>&1 || { cat "$TEST_DIR/prepare"; fail "no vault account"; }

echo "== the manifests"
kube() { docker exec -i "$name-k3s" kubectl "$@"; }
until_ok kube get --raw /readyz
until_ok kube -n default get serviceaccount default
curl -fsSL -o "$TEST_DIR/crds" "$crds"
sha256sum --check --quiet <<<"$crds_sum  $TEST_DIR/crds"
kube apply --server-side -f - <"$TEST_DIR/crds" >/dev/null
kube wait --for=condition=Established crd/ingressroutes.traefik.io crd/middlewares.traefik.io --timeout=20s >/dev/null
sed "s/VAULT_HOST/$host/" scripts/kubernetes/vault.yaml | kube apply -f - >/dev/null
put() { docker exec -i "$name-k3s" sh -c "cat >/run/$1" <"$TEST_DIR/$1"; } # /run is in memory, where docker cp does not reach
put tls.crt
put tls.key
kube -n vaultwarden create secret tls vaultwarden-tls --cert=/run/tls.crt --key=/run/tls.key >/dev/null
for f in "$manifests"/*.yaml; do
  echo "---"
  sed "s/agent@example.com\|REPLACE_AGENT_EMAIL/$(cat "$TEST_DIR/email")/; s/00000000-0000-4000-8000-000000000001\|REPLACE_ITEM_ID/$(cat "$TEST_DIR/item")/; s/REPLACE_DIGEST/$(printf '0%.0s' {1..64})/; s/# connect = true/connect = true/" "$f"
done >"$TEST_DIR/all.yaml"
kube create namespace vaultwarden-mcp >/dev/null
openssl rand -hex 32 >"$TEST_DIR/token"
put token
kube -n vaultwarden-mcp create secret generic vaultwarden-mcp --from-file=master-password=/dev/stdin --from-file=token=/run/token \
  <"$TEST_DIR/master-password" >/dev/null
kube apply -f - <"$TEST_DIR/all.yaml" 2>&1 | grep -v "missing the kubectl.kubernetes.io/last-applied" || true
kube apply --dry-run=server -f - <"$TEST_DIR/all.yaml" >/dev/null || fail "refused"
get() { kube -n vaultwarden-mcp get "$1" vaultwarden-mcp -o "jsonpath=$2"; }
# the pod itself was let in by the "restricted" rules of the namespace
until_ok sh -c "docker exec $name-k3s kubectl -n vaultwarden-mcp get pods -o name | grep -q pod/"
[ "$(get deployment '{.spec.template.spec.containers[*].name}')" = vaultwarden-mcp ] || fail "more than one container"
[ "$(kube -n vaultwarden-mcp get secrets -o name)" = secret/vaultwarden-mcp ] || fail "another secret is needed"

echo "== the servers"
mkdir "$TEST_DIR/files"
get configmap '{.data.config\.toml}' >"$TEST_DIR/files/config.toml"
cp "$TEST_DIR/token" "$TEST_DIR/master-password" "$TEST_DIR/files/"
# like the volumes of a pod: files of root, for the group of the pod, and links to them
docker volume create "$name" >/dev/null
tar -C "$TEST_DIR/files" -c . | docker run --rm -i --network none -v "$name:/v" --entrypoint sh "$traefik" -c '
  mkdir -p /v/etc/..1 /v/run/..1; cd /v/run/..1; tar -x; mv config.toml ../../etc/..1/; chown -R 0:65532 /v; chmod 440 *; chmod 644 ../../etc/..1/*; chmod 755 /v /v/* /v/*/..1
  for d in etc run; do cd /v/$d; ln -s ..1 ..data; for f in ..1/*; do ln -s "..data/${f##*/}" .; done; done'
chmod 755 "$TEST_DIR"
chmod 644 "$TEST_DIR/ca.crt"
docker exec "$name-k3s" cat /etc/rancher/k3s/k3s.yaml >"$TEST_DIR/kubeconfig"
sed -i "s/127.0.0.1/$name-k3s/" "$TEST_DIR/kubeconfig"
# little memory, and no swap: whoever makes Traefik keep something ends it
docker create --name "$name-traefik" --network "$name" -p 127.0.0.1::443 --memory 1g --memory-swap 1g -e GOMEMLIMIT=921MiB -e KUBECONFIG=/kubeconfig "$traefik" \
  --providers.kubernetescrd --providers.kubernetescrd.allowEmptyServices=true --entryPoints.websecure.address=:443 --entryPoints.websecure.http.tls=true \
  --entryPoints.websecure.forwardedHeaders.trustedIPs=0.0.0.0/0 --accesslog=true --log.level=DEBUG >/dev/null
docker cp -q "$TEST_DIR/kubeconfig" "$name-traefik:/kubeconfig"
docker start "$name-traefik" >/dev/null
ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
start_mcp() {
  # what the pod gets: its user, read-only, no capability, Docker's own seccomp profile, arguments of the image
  docker run -d --name "$name-mcp" --network "$name" --add-host "$host:$(ip "$name-traefik")" --add-host site.example.test:127.0.0.1 --memory 512m \
    --user "$(get deployment '{.spec.template.spec.securityContext.runAsUser}'):$(get deployment '{.spec.template.spec.securityContext.fsGroup}')" --read-only --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=volume,src=$name,dst=/etc/vaultwarden-mcp,volume-subpath=etc,readonly" \
    --mount "type=volume,src=$name,dst=/run/secrets/vaultwarden-mcp,volume-subpath=run,readonly" \
    -v "$TEST_DIR/ca.crt:/etc/ssl/certs/ca-certificates.crt:ro" "$image" >/dev/null
}
start_mcp
until_ok sh -c "docker logs $name-mcp 2>&1 | grep -q listening" || { docker logs "$name-mcp"; fail "no daemon"; }
slice() { # namespace, address, name and number of the port: where the service leads to, as nothing runs in this cluster
  kube apply -f - >/dev/null <<<"{apiVersion: discovery.k8s.io/v1, kind: EndpointSlice, metadata: {name: test, namespace: $1, labels: {kubernetes.io/service-name: $1}},
    addressType: IPv4, endpoints: [{addresses: ['$2'], conditions: {ready: true}}], ports: [{name: $3, port: $4, protocol: TCP}]}"
}
slice vaultwarden "$(ip "$name-vault")" vaultwarden 80
slice vaultwarden-mcp "$(ip "$name-mcp")" http 8787

port=$(docker port "$name-traefik" 443/tcp | head -n1 | sed 's/.*://')
printf 'Authorization: Bearer %s\n' "$(cat "$TEST_DIR/token")" >"$TEST_DIR/auth"
# Trusts the authority of the vault's certificate only. So every answer of /mcp shows that Traefik finds it without being told.
web() { curl -sS --max-time 20 --cacert "$TEST_DIR/ca.crt" --connect-to "$host:443:127.0.0.1:$port" "$@"; }
mcp() { web -H 'Content-Type: application/json' "$@" "https://$host/mcp"; }
code() { "$@" -o /dev/null -w '%{http_code}'; }
call() { mcp -H @"$TEST_DIR/auth" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":${2:-{\}}}}"; }
until_ok sh -c "docker logs $name-traefik 2>&1 | grep -q vaultwarden-mcp"
for _ in $(seq 100); do [ "$(code mcp)" = 401 ] && break; sleep 0.2; done
want() { [ "$2" = "$3" ] || { docker logs "$name-traefik" 2>&1 | grep -v DBG | tail -n 20; fail "$1: $2, not $3"; }; }

echo "== the web vault is as before"
want "start page" "$(code web "https://$host/")" 200
web "https://$host/" | grep -qi '<app-root' || fail "no web vault"
web "https://$host/api/config" | grep -q "\"vault\":\"https://$host\"" || fail "no api"
for p in /mcp/ /mcp/x /mcpx /MCP /json/version /devtools/browser/x; do
  a=$(web -D - -o /dev/null "https://$host$p" | tr -d '\r' | tr '[:upper:]' '[:lower:]')
  if grep -q "sandbox$" <<<"$a" || grep -q ' 401' <<<"$a"; then fail "$p gets to Vaultwarden MCP: $a"; fi
done

echo "== /mcp"
want "status before" "$(call status | grep -o '"vault_unlocked":[a-z]*' | head -n1)" '"vault_unlocked":false'
harmless() { # what it is, wanted status, arguments for curl
  local what=$1 status=$2 a
  shift 2
  a=$(mcp -D - "$@" | tr -d '\r')
  judge "$what" "$status" "$a"
}
judge() {
  local what=$1 status=$2 a=$3
  want "$what" "$(sed -n '1s/^[^ ]* \([0-9]*\).*/\1/p' <<<"$a")" "$status"
  if grep -qiE '^(set-cookie|access-control-|location)|text/html|<html|<body' <<<"$a"; then fail "$what: $a"; fi
  # without a type, a browser that must not guess takes it for plain text
  if grep -i '^content-type:' <<<"$a" | grep -qvi 'application/json\|text/plain'; then fail "$what: $a"; fi
  [ "$(grep -ci '^x-content-type-options: nosniff$\|^cache-control: no-store$' <<<"$a")" = 2 ] || fail "$what: $a"
}
ping='{"jsonrpc":"2.0","id":1,"method":"ping"}'
harmless "no token" 401 -d "$ping"
harmless "wrong token" 401 -H 'Authorization: Bearer wrong' -d "$ping"
harmless "right token" 200 -H @"$TEST_DIR/auth" -d "$ping"
harmless "host with port" 200 -H @"$TEST_DIR/auth" -H "Host: $host:443" -d "$ping"
harmless "a web page of the vault" 403 -H @"$TEST_DIR/auth" -H "Origin: https://$host" -d "$ping"
harmless "a browser that asks first" 401 -X OPTIONS -H 'Access-Control-Request-Method: POST'
harmless "opened as a page" 405 -H @"$TEST_DIR/auth" -H 'Accept: text/html'
harmless "forwarded host" 200 -H @"$TEST_DIR/auth" -H 'X-Forwarded-Host: evil.test' -H 'X-Forwarded-For: 127.0.0.1' -d "$ping"
harmless "forwarded address instead of a token" 401 -H 'X-Forwarded-For: 127.0.0.1' -H 'X-Real-Ip: 127.0.0.1' -d "$ping"
head -c 70000 /dev/zero | tr '\0' x >"$TEST_DIR/big"
harmless "a large call" 413 -H @"$TEST_DIR/auth" -d @"$TEST_DIR/big"
want "status after strangers" "$(call status | grep -o '"vault_unlocked":[a-z]*' | head -n1)" '"vault_unlocked":false'
call find_items | grep -q '"name":"Fake site"' || fail "find_items: $(call find_items)"
login="{\"item_id\":\"$(cat "$TEST_DIR/item")\",\"url\":\"https://site.example.test/\"}"
want "web_login" "$(call web_login "$login" | grep -o '"error":"[a-z_]*"' | head -n1)" '"error":"no_browser"'

echo "== connect, through Traefik"
on=$(grep -c '^connect = true' "$TEST_DIR/files/config.toml" || true)
method() { mcp -H @"$TEST_DIR/auth" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"; }
a=$(method vaultwarden-mcp/login "${login%\}},\"protocol\":2}")
if [ "$on" = 1 ]; then grep -q '"error":"address_refused"' <<<"$a" || fail "login: $a"; else grep -q '"code":-32601' <<<"$a" || fail "login without connect: $a"; fi
(umask 077; cp "$TEST_DIR/token" "$TEST_DIR/own-token")
beside() { # connect as on the machine of a user; there is no browser at that address
  { for t in status find_items; do echo "{\"jsonrpc\":\"2.0\",\"id\":\"$t\",\"method\":\"tools/call\",\"params\":{\"name\":\"$t\"}}"; done
    sleep 3; } | docker run --rm -i --name "$name-connect" --network "$name" --add-host "$host:$(ip "$name-traefik")" --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
    -v "$TEST_DIR/own-token:/token:ro" "$@" "$image" connect --server "https://$host/mcp" --token-file /token --site https://site.example.test --devtools http://127.0.0.1:9222
}
a=$(beside -v "$TEST_DIR/ca.crt:/etc/ssl/certs/ca-certificates.crt:ro" 2>&1)
grep -q '"name":"Fake site"' <<<"$a" && grep -q '"browser":"none"' <<<"$a" || fail "connect: $a"
a=$(beside 2>&1) # with the authorities of the world only
grep -q server_certificate_refused <<<"$a" && ! grep -q 'Fake site' <<<"$a" || fail "connect with a certificate nobody vouches for: $a"

echo "== strangers in large numbers"
flood() { # a file with the header of each request
  local n=$1 h=$2 i
  for i in $(seq "$n"); do
    printf 'url = "https://%s/mcp"\nrequest = POST\nheader = "%s"\noutput = /dev/null\nwrite-out = "%%{http_code}\\n"\nnext\n' "$host" "${h/\#/$i}"
  done | sed '$d' >"$TEST_DIR/flood"
  # curl takes these options for every transfer only if they are in each part
  sed -i "s|^request.*|&\ncacert = $TEST_DIR/ca.crt\nconnect-to = $host:443:127.0.0.1:$port|" "$TEST_DIR/flood"
  curl -sS --parallel --parallel-max 60 --config "$TEST_DIR/flood" | sort | uniq -c | tr -s ' \n' ' '
}
(flood 3000 'Authorization: Bearer wrong-#'; flood 600 'Authorization: Bearer wrong') >"$TEST_DIR/strangers" &
bad=0 n=0
while kill -0 $! 2>/dev/null || [ "$n" -lt 10 ]; do
  [ "$(code mcp -H @"$TEST_DIR/auth" -d "$ping")" = 200 ] || bad=$((bad + 1))
  n=$((n + 1))
  sleep 0.12
done
echo "strangers: $(cat "$TEST_DIR/strangers"); the user meanwhile: $n calls, $bad refused"
[ "$bad" = 0 ] || fail "strangers got in the way"
flood 200 "$(cat "$TEST_DIR/auth")" >"$TEST_DIR/user"
grep -q ' 429' "$TEST_DIR/user" || fail "no limit for the right token: $(cat "$TEST_DIR/user")"
sleep 2
# the last of many answers, one after the other
a=$(web -D - -o /dev/null -H @"$TEST_DIR/auth" -d "$ping" "https://$host/mcp?[1-400]" | tr -d '\r')
grep -q '^HTTP/2 429' <<<"$a" || fail "no limit for one connection"
judge "too many" 429 "HTTP/2 429$(sed 's/.*HTTP\/2 429//' <<<"${a//$'\n'/$'\x01'}" | tr '\001' '\n' | sed '/^$/,$d')"

echo "== large headers, more than the memory of Traefik in all"
memory() { docker exec "$name-traefik" awk '/^anon /{print int($2 / 1048576)}' /sys/fs/cgroup/memory.stat; }
started=$(docker inspect -f '{{.State.StartedAt}}' "$name-traefik")
head -c 1000000 /dev/zero | tr '\0' A >"$TEST_DIR/long"
large() { # what it is, and how the headers of request $i are made from the text $long
  local what=$1 make=$2 begin jobs=() j most=0 now bad=0 n=0
  begin=$(memory)
  for j in $(seq 8); do
    (
      long=$(cat "$TEST_DIR/long")
      for i in $(seq "$j" 8 1600); do
        eval "$make" >"$TEST_DIR/large-$j"
        code mcp --http1.1 -H @"$TEST_DIR/large-$j" -d "$ping" 2>/dev/null || true
        echo
      done >"$TEST_DIR/codes-$j"
    ) &
    jobs+=($!)
  done
  while kill -0 "${jobs[@]}" 2>/dev/null; do
    [ "$(code mcp -H @"$TEST_DIR/auth" -d "$ping" || true)" = 200 ] || bad=$((bad + 1))
    n=$((n + 1))
    now=$(memory || echo 0)
    [ "$now" -le "$most" ] || most=$now
    sleep 0.2
  done
  echo "$what: $(cat "$TEST_DIR"/codes-* | sort | uniq -c | tr -s ' \n' ' '); Traefik $begin MiB before, $most at most, $(memory || echo gone) after; the user: $n calls, $bad refused"
  [ "$(docker inspect -f '{{.State.Running}} {{.State.OOMKilled}} {{.State.StartedAt}}' "$name-traefik")" = "true false $started" ] || fail "Traefik ended"
  [ "$most" -lt 600 ] && [ "$bad" = 0 ] || fail "$what"
}
large "one value for each request" 'printf "Authorization: Bearer %s%s\n" "$i" "$long"'
large "a second value, after or before one of the right form" 'one="Authorization: Bearer $(printf %064d "$i")" two="Authorization: Bearer $i$long"
  if [ $((i / 8 % 2)) = 0 ]; then printf "%s\n" "$one" "$two"; else printf "%s\n" "$two" "$one"; fi'
printf 'Authorization: Bearer x\n' | cat "$TEST_DIR/auth" - >"$TEST_DIR/two"
want "two headers, one with the right token" "$(code mcp -H @"$TEST_DIR/two" -d "$ping")" 401
want "restarts of Vaultwarden MCP" "$(docker inspect -f '{{.State.Running}} {{.State.OOMKilled}}' "$name-mcp")" "true false"

echo "== what is left"
pid=$(docker inspect -f '{{.State.Pid}}' "$name-mcp")
grep -E '^(Uid|CapEff|CapBnd|NoNewPrivs|Seccomp):' "/proc/$pid/status" | tr -s '\t\n' ' ' | tee "$TEST_DIR/privileges"
grep -q 'CapEff: 0000000000000000 CapBnd: 0000000000000000 NoNewPrivs: 1 Seccomp: 2' "$TEST_DIR/privileges" || fail "privileges"
if grep -q 'Uid: 0' "$TEST_DIR/privileges"; then fail "runs as root"; fi
docker stop -t 5 "$name-mcp" >/dev/null
want "a clean end" "$(docker inspect -f '{{.State.ExitCode}}' "$name-mcp")" 0
slice vaultwarden-mcp "$(ip "$name-vault")" http 8787 # nothing listens there
for _ in $(seq 50); do [ "$(code mcp --max-time 2 || true)" = 502 ] && break; sleep 0.2; done
harmless "no answer from the pod" 502
kube -n vaultwarden-mcp delete endpointslice test >/dev/null
for _ in $(seq 50); do [ "$(code mcp)" = 503 ] && break; sleep 0.2; done
harmless "no pod at all" 503
want "the vault goes on" "$(code web "https://$host/alive")" 200
for s in token master-password; do
  if { docker logs "$name-traefik"; docker logs "$name-mcp"; docker inspect "$name-mcp"; docker history --no-trunc "$image"; } 2>&1 | grep -qF -- "$(cat "$TEST_DIR/$s")"; then fail "the $s shows"; fi
done
docker logs "$name-traefik" 2>&1 | grep -q '"GET /alive ' || fail "Traefik has no access log here, so nothing was shown"
if docker logs "$name-traefik" 2>&1 | grep -q '"POST /mcp '; then fail "calls are in the access log"; fi
docker image inspect -f 'image: {{.Size}} bytes' "$image"
echo "ok"
