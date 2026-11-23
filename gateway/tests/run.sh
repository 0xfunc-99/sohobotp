#!/bin/sh
# Builds the gateway and tests it against a fake portal and a fake site (no real portal needed):
#   1. sites.json, one site per port (checks.php)
#   2. the website list from the portal, websites by host name, password + code, single sign-on (checks-sso.php)
#   sh gateway/tests/run.sh
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
NET=sohobotp-gw-test-$$
cleanup() { docker rm -f gw-portal gw-site gw-gateway gw-sso >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker build -q -t sohobotp-gateway:test "$HERE/.." >/dev/null
docker network create "$NET" >/dev/null
docker run -d --name gw-portal --network "$NET" --network-alias portal -v "$HERE":/t:ro php:8.4-cli php -S 0.0.0.0:8000 /t/fake-portal.php >/dev/null
docker run -d --name gw-site --network "$NET" --network-alias site -v "$HERE":/t:ro php:8.4-cli php -S 0.0.0.0:8000 /t/fake-site.php >/dev/null
wait_port() { # container port
  i=0; until docker exec "$1" sh -c "php -r 'exit(@fsockopen(\"127.0.0.1\", $2) ? 0 : 1);'" 2>/dev/null; do i=$((i+1)); [ $i -gt 40 ] && { docker logs "$1"; exit 1; }; sleep 0.5; done
}
wait_port gw-portal 8000
docker run --rm --network "$NET" -v "$HERE":/t:ro php:8.4-cli sh -c 'php -r "\$c=curl_init(\"http://portal:8000/test/config\"); curl_setopt_array(\$c,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>file_get_contents(\"/t/portal-config.json\"),CURLOPT_RETURNTRANSFER=>true]); curl_exec(\$c);"'
docker run -d --name gw-gateway --network "$NET" --network-alias gateway -v "$HERE/sites.json":/etc/sohobotp-gateway/sites.json:ro \
  -e SOHOBOTP_PORTAL=http://portal:8000 -e SOHOBOTP_API_KEY=sohob_testkey_0123456789 sohobotp-gateway:test >/dev/null
docker run -d --name gw-sso --network "$NET" --network-alias gw-sso \
  -e SOHOBOTP_PORTAL=http://portal:8000 -e SOHOBOTP_API_KEY=sohob_testkey_0123456789 -e SOHOBOTP_GATEWAY_SOURCE=portal -e SOHOBOTP_SYNC_SECONDS=2 \
  sohobotp-gateway:test >/dev/null
wait_port gw-gateway 8081
wait_port gw-sso 80
status=0
docker run --rm --network "$NET" -v "$HERE":/t:ro php:8.4-cli php /t/checks.php || status=$?
if [ $status -ne 0 ]; then echo "--- gateway log"; docker logs gw-gateway 2>&1 | tail -30; fi
echo
docker run --rm --network "$NET" -v "$HERE":/t:ro php:8.4-cli php /t/checks-sso.php || { status=1; echo "--- gateway (portal mode) log"; docker logs gw-sso 2>&1 | grep -v '" 30[23] \|" 200 \|" 204 \|" 404 ' | tail -40; }
exit $status
