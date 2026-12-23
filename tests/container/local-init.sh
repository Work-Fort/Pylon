#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs local-init in the real image the way an orchestrator does: as root, with
# one volume per consumer, handing files to different UIDs. Then checks that a
# container on Pylon's network can't sign in without the secret. Needs Docker.
#
# Usage: tests/container/local-init.sh <pylon-image>
set -euo pipefail

image=${1:?usage: $0 <pylon-image>}
helper=alpine:3.21
curl=curlimages/curl:8.10.1
prefix=pylon-local-init-test-$$
db=/data/pylon.db
services=(sharkfin hive flow combine)
declare -A owner=([pylon]=10001 [sharkfin]=11001 [hive]=0 [flow]=11003 [combine]=11004 [scope]=11005
  [auth-keeper]=11006 [login-keeper]=11007)

cleanup() {
  docker rm -f "$prefix-daemon" >/dev/null 2>&1 || true
  docker network rm "$prefix-net" >/dev/null 2>&1 || true
  for v in "${!owner[@]}" reset; do docker volume rm -f "$prefix-$v" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

args=(local-init --db "$db" --seed-out /seed
  --issuer http://127.0.0.1:16180 --jwks-url http://pylon:18000/.well-known/jwks.json
  --user-name john.doe --services "$(IFS=,; echo "${services[*]}")")
port=16181
for s in "${services[@]}"; do
  args+=(--service-url "$s=http://127.0.0.1:$port" --probe-url "$s=http://$s:8080")
  [ "$s" = flow ] || args+=(--peer-url "$s=http://$s:8080" --worker-scopes "$s=a:read")
  port=$((port + 1))
done
args+=(--peer-url flow=http://flow:8080 --auth-keeper --login-keeper)
mounts=(-v "$prefix-pylon:/data")
for c in "${!owner[@]}"; do
  args+=(--owner "$c=${owner[$c]}:${owner[$c]}")
  [ "$c" = pylon ] || mounts+=(-v "$prefix-$c:/seed/$c")
done

docker run --rm --user 0:0 "${mounts[@]}" "$image" "${args[@]}" --app-gateway

for c in "${services[@]}" scope auth-keeper login-keeper; do
  uid=${owner[$c]}
  vol=$prefix-$c:/seed:ro
  got=$(docker run --rm -v "$vol" "$helper" stat -c '%u:%g %a' /seed /seed/seed.json | paste -sd' ')
  [ "$got" = "$uid:$uid 500 $uid:$uid 400" ] || fail "$c: owners and modes are $got"
  docker run --rm --user "$uid:$uid" -v "$vol" "$helper" grep -q "\"service\": \"$c\"" /seed/seed.json ||
    fail "$c cannot read its own seed"
  if docker run --rm --user 12000:12000 -v "$vol" "$helper" cat /seed/seed.json >/dev/null 2>&1; then
    fail "another user can read the $c seed"
  fi
done

# seed_keys <consumer> <prefix> prints the keys with that prefix in the seed.
seed_keys() {
  docker run --rm -v "$prefix-$1:/seed:ro" "$helper" sed -n "s/.*\"\($2_[0-9a-f]\{64\}\)\".*/\1/p" /seed/seed.json
}

# Hive and Flow, and nobody else, hold the key that Hive calls Flow with.
runtime_key() { seed_keys "$1" flk; }
key=$(runtime_key flow)
[ -n "$key" ] || fail "flow: no key for hive"
[ "$(runtime_key hive)" = "$key" ] || fail "hive: key for flow differs from the one in flow's seed"
for c in sharkfin combine scope auth-keeper login-keeper; do
  [ -z "$(runtime_key "$c")" ] || fail "$c: seed has a flow key"
done

# Hive and each keeper, and nobody else, hold that keeper's key. The keys differ.
declare -A keeper_key
for k in auth-keeper login-keeper; do
  keeper_key[$k]=$(seed_keys "$k" hvk)
  [[ ${keeper_key[$k]} =~ ^hvk_[0-9a-f]{64}$ ]] || fail "$k: want exactly one key for hive"
  hive_keys=$(seed_keys hive hvk)
  grep -qxF "${keeper_key[$k]}" <<<"$hive_keys" || fail "hive: the $k key is missing"
  for c in sharkfin flow combine scope; do
    other_keys=$(seed_keys "$c" hvk)
    ! grep -qxF "${keeper_key[$k]}" <<<"$other_keys" || fail "$c: seed has the $k key"
  done
done
[ "${keeper_key[auth-keeper]}" != "${keeper_key[login-keeper]}" ] || fail "the keepers share a key"
! grep -qxF "${keeper_key[login-keeper]}" <<<"$(seed_keys auth-keeper hvk)" || fail "auth-keeper: seed has the login keeper's key"
! grep -qxF "${keeper_key[auth-keeper]}" <<<"$(seed_keys login-keeper hvk)" || fail "login-keeper: seed has the auth keeper's key"

# Combine holds two keys: Flow's admin key and Pylon's own. Only Pylon's stays
# out of every other seed.
combine_key() {
  docker run --rm -v "$prefix-$1:/seed:ro" "$helper" sed -n 's/.*"\(cbk_[A-Za-z0-9_-]\{43\}\)".*/\1/p' /seed/seed.json
}
mapfile -t combine_keys < <(combine_key combine)
[ "${#combine_keys[@]}" = 2 ] || fail "combine: ${#combine_keys[@]} keys, want 2"
[ "${combine_keys[0]}" != "${combine_keys[1]}" ] || fail "combine: flow and pylon share a key"
gateway_key=
flow_keys=$(combine_key flow)
for k in "${combine_keys[@]}"; do
  grep -qxF "$k" <<<"$flow_keys" || gateway_key=$k
done
[ -n "$gateway_key" ] || fail "flow: seed has pylon's key for combine"
grep -qxF "${combine_keys[0]}" <<<"$flow_keys" || grep -qxF "${combine_keys[1]}" <<<"$flow_keys" ||
  fail "flow: no key for combine"
for c in sharkfin hive scope auth-keeper login-keeper; do
  [ -z "$(combine_key "$c")" ] || fail "$c: seed has a combine key"
done

# Opening the database writes to it, so this proves that the image's own user,
# which the daemon runs as, can use what root created.
out=$(docker run --rm "${mounts[@]}" "$image" "${args[@]}" 2>&1) || fail "rerun as the image's user: $out"
grep -q 'already initialized' <<<"$out" || fail "rerun printed: $out"

# A second container on Pylon's network, like an agent worker.
worker() {
  docker run --rm --network "$prefix-net" --add-host host.docker.internal:host-gateway "$curl" -s --max-time 10 "$@"
}

# signin <base URL> [secret] prints the status of the token request, or 000 if
# there was no connection. The verifier and challenge are those of RFC 7636.
signin() {
  local base=$1 client=(-H 'Host: 127.0.0.1:16180') redirect=http://127.0.0.1:16199/auth/callback location form
  location=$(worker "${client[@]}" -o /dev/null -w '%{redirect_url}' -G "$base/oauth2/authorize" \
    -d response_type=code -d client_id=workfort-app -d scope=openid --data-urlencode "redirect_uri=$redirect" \
    -d code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM -d code_challenge_method=S256) || { echo 000; return; }
  [[ $location == "$redirect?code="* ]] || { echo "no code: $location"; return; }
  form=(-d grant_type=authorization_code -d client_id=workfort-app --data-urlencode "redirect_uri=$redirect"
    -d "code=${location#*code=}" -d code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk)
  [ $# -lt 2 ] || form+=(-d "client_secret=$2")
  worker "${client[@]}" -o /dev/null -w '%{http_code}' "${form[@]}" "$base/oauth2/token" || true
}

docker network create "$prefix-net" >/dev/null
# Docker Desktop lets containers reach ports published on loopback through
# host.docker.internal. Publishing on the gateway address imitates that here.
gateway=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')
docker run -d --name "$prefix-daemon" --network "$prefix-net" --network-alias pylon -v "$prefix-pylon:/data" \
  -p 127.0.0.1:16180:18000 -p "$gateway:16180:18000" "$image" daemon --local-auth --db "$db" \
  --local-app-port 17000 --local-app-public-port 16190 >/dev/null
direct=http://pylon:18000
worker --retry 20 --retry-delay 1 --retry-all-errors -o /dev/null "$direct/v1/health" ||
  fail "the daemon does not answer: $(docker logs "$prefix-daemon" 2>&1 | tail -5)"

# The image's user can read the key, so apps are on, and their addresses don't
# reach the main listener.
logs=$(docker logs "$prefix-daemon" 2>&1)
! grep -q 'no key for Combine' <<<"$logs" || fail "the daemon found no key for combine"
got=$(worker -H 'Host: one.localhost:16190' -o /dev/null -w '%{http_code}' "$direct/v1/health")
[ "$got" = 404 ] || fail "main listener at an app's address: $got, want 404"

got=$(signin "$direct")
[ "$got" = 401 ] || fail "direct sign-in without the secret: $got, want 401"
got=$(signin http://host.docker.internal:16180)
echo "sign-in without the secret through host.docker.internal: $got"
[ "$got" = 401 ] || [ "$got" = 000 ] || fail "want 401 or no connection"

secret=$(docker run --rm -v "$prefix-scope:/seed:ro" "$helper" sed -n 's/.*"client_secret": "\(.*\)".*/\1/p' /seed/seed.json)
got=$(signin "$direct" "$secret")
[ "$got" = 200 ] || fail "sign-in with the secret: $got, want 200"

# Root replaces the secret while the daemon runs as its own user.
docker run --rm --user 0:0 -v "$prefix-pylon:/data" -v "$prefix-reset:/out" "$image" \
  local-secret reset --db "$db" --secret-out /out/client-secret --owner "${owner[scope]}:${owner[scope]}"
got=$(docker run --rm -v "$prefix-reset:/out:ro" "$helper" stat -c '%u:%g %a' /out/client-secret)
[ "$got" = "${owner[scope]}:${owner[scope]} 400" ] || fail "new secret: owner and mode are $got"
new=$(docker run --rm -v "$prefix-reset:/out:ro" "$helper" cat /out/client-secret)
got=$(signin "$direct" "$secret")
[ "$got" = 401 ] || fail "sign-in with the old secret: $got, want 401"
got=$(signin "$direct" "$new")
[ "$got" = 200 ] || fail "sign-in with the new secret: $got, want 200"
echo PASS
