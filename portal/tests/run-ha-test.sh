#!/bin/sh
# High availability with two appliances (stage 6b): A is the primary (MariaDB), B joins as
# secondary with the pairing code, replicates (TLS, pinned certificate) and copies the RADIUS
# configuration; A keeps its settings and logins; logins through B work while A is up; A is stopped; B is promoted and answers
# with its own copy (replay protection, user group restrictions and RADIUS clients kept).
# Usage (from the repository root):  sh portal/tests/run-ha-test.sh
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${SOHOBOTP_TEST_IMAGE:-multiotp-portal-appliance:dev}" # another tag keeps a :dev image in use untouched
NET="sohobotp-ha-$$"
A="sohobotp-ha-a-$$"
B="sohobotp-ha-b-$$"
PREFIX="${SOHOBOTP_TEST_NET:-172.30.88}" # first three numbers of a free /24
IPA=$PREFIX.10
IPB=$PREFIX.11
docker build -q -t "$IMAGE" "$REPO" >/dev/null || exit 1
cleanup() { docker rm -f "$A" "$B" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
docker network create --subnet "$PREFIX.0/24" "$NET" >/dev/null || exit 1
docker run -d --name "$A" --network "$NET" --ip $IPA "$IMAGE" >/dev/null
docker run -d --name "$B" --network "$NET" --ip $IPB "$IMAGE" >/dev/null
ready() {
  for i in $(seq 1 90); do
    docker exec "$1" sh -c 'pidof freeradius >/dev/null && pidof nginx >/dev/null && pgrep -f "worker.php --loop" >/dev/null' 2>/dev/null && break
    sleep 2
  done
}
ready "$A"; ready "$B"
STATUS=0
node() { docker exec "$1" su -s /bin/sh www-data -c "php /usr/local/bin/multiotp/portal/tests/ha-node.php $2" || STATUS=1; }
# both appliances refuse a used code: tell the other one which code was used last
last_code() { docker cp -q "$1:/tmp/ha-last-step" "/tmp/$NET-step" && docker cp -q "/tmp/$NET-step" "$2:/tmp/ha-last-step"; rm -f "/tmp/$NET-step"; docker exec "$2" chown www-data /tmp/ha-last-step; }

echo "== primary A ($IPA)"
node "$A" "primary $IPA $IPB"
for f in ha-code ha-seed ha-seed-outsider ha-secret; do docker cp "$A:/tmp/$f" "/tmp/$NET-$f" && docker cp "/tmp/$NET-$f" "$B:/tmp/$f"; done
rm -f /tmp/$NET-*
docker exec "$B" chown www-data /tmp/ha-code /tmp/ha-seed /tmp/ha-seed-outsider /tmp/ha-secret

echo "== secondary B ($IPB) joins"
node "$B" join
node "$A" "settings after-join"
node "$B" "settings after-join"
node "$A" "login accepted"
last_code "$A" "$B"
node "$B" "check-replica ha.user"
node "$A" "add-user ha.later"
node "$B" "check-replica ha.later"
node "$B" "login accepted"
node "$B" "login rejected reuse"
node "$B" "outsider before"
docker exec "$A" php -r '$c = stream_context_create(["http" => ["ignore_errors" => true], "ssl" => ["verify_peer" => false, "verify_peer_name" => false]]); @file_get_contents("https://localhost/portal/ha.php", false, $c); echo $http_response_header[0] ?? "";' | grep -q 403 && echo "ok   ha.php refuses requests without the pairing key" || { echo "FAIL ha.php answered without the pairing key"; STATUS=1; }

echo "== the secondary saves settings, the primary restarts"
node "$B" save-settings
docker restart "$A" >/dev/null; ready "$A"
node "$A" "settings after-restart"
last_code "$B" "$A"
node "$A" "login accepted"
last_code "$A" "$B"

echo "== primary A stops"
docker stop "$A" >/dev/null
node "$B" "login rejected"
node "$B" promote
node "$B" "settings promoted"
node "$B" "login accepted"
node "$B" "login rejected reuse"
node "$B" "outsider promoted"
node "$B" after-promote
node "$B" "login accepted"

[ "$STATUS" = 0 ] && echo "All high-availability checks passed." || { echo "Some high-availability checks FAILED."; docker exec "$B" tail -n 20 /var/log/multiotp/portal-worker.log; }
exit $STATUS
