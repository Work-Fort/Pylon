#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs local-init in the real image the way an orchestrator does: as root, with
# one volume per consumer, handing files to different UIDs. Needs Docker.
#
# Usage: tests/container/local-init.sh <pylon-image>
set -euo pipefail

image=${1:?usage: $0 <pylon-image>}
helper=alpine:3.21
prefix=pylon-local-init-test-$$
db=/data/pylon.db
services=(sharkfin hive flow combine)
declare -A owner=([pylon]=10001 [sharkfin]=11001 [hive]=0 [flow]=11003 [combine]=11004 [scope]=11005)

cleanup() {
  for v in "${!owner[@]}"; do docker volume rm -f "$prefix-$v" >/dev/null 2>&1 || true; done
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
mounts=(-v "$prefix-pylon:/data")
for c in "${!owner[@]}"; do
  args+=(--owner "$c=${owner[$c]}:${owner[$c]}")
  [ "$c" = pylon ] || mounts+=(-v "$prefix-$c:/seed/$c")
done

docker run --rm --user 0:0 "${mounts[@]}" "$image" "${args[@]}"

for c in "${services[@]}" scope; do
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

# Opening the database writes to it, so this proves that the image's own user,
# which the daemon runs as, can use what root created.
out=$(docker run --rm "${mounts[@]}" "$image" "${args[@]}" 2>&1) || fail "rerun as the image's user: $out"
grep -q 'already initialized' <<<"$out" || fail "rerun printed: $out"
echo PASS
