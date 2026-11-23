#!/bin/sh
# SohobOTP login gateway: render the nginx configuration, then run PHP-FPM and nginx.
# SOHOBOTP_GATEWAY_SOURCE=portal: the website list comes from the portal and is refreshed every
# minute (sync.php); otherwise from /etc/sohobotp-gateway/sites.json.
set -eu
mkdir -p /data
if [ ! -s /data/gateway.key ]; then
  head -c 32 /dev/urandom > /data/gateway.key   # signs the session cookies; a new key signs everyone out
fi
touch /data/failures.json /data/tickets.json
chown www-data:www-data /data /data/gateway.key /data/failures.json /data/tickets.json
chmod 0700 /data
chmod 0600 /data/gateway.key
if [ "${SOHOBOTP_GATEWAY_SOURCE:-file}" = "portal" ]; then
  php /app/sync.php --boot
  (
    while sleep "${SOHOBOTP_SYNC_SECONDS:-60}"; do php /app/sync.php || true; done
  ) &
else
  php /app/render.php
fi
nginx -t -q
php-fpm -D
exec nginx -g 'daemon off;'
