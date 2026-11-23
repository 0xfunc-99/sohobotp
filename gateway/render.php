<?php
/**
 * Writes the gateway's nginx configuration and active.json (what gateway.php serves) from the
 * website list, and runtime.json (portal address, API key, CA) from the environment.
 *
 *   php render.php [--config=FILE] [--suffix=.new]
 *
 * The list is sites.json (a file the administrator writes) or, with SOHOBOTP_GATEWAY_SOURCE=portal,
 * what sync.php downloaded from the portal. Two forms (README.md):
 *   - a list of sites, each on its own port: [{"id", "name", "listen": 9091, "upstream", "allow", ...}]
 *   - an object {"login_host": "login.example.com", "hours": 8, "sites": [{"id", "name",
 *     "host": "crm.example.com", "upstream", "allow", "password", ...}]}: every site on the
 *     gateway's HTTPS port, chosen by its host name; sites may also have "listen" instead of "host".
 * A bad list is refused (exit 1) and nothing is written.
 */
declare(strict_types=1);

$dir = '/etc/sohobotp-gateway';
$opts = getopt('', ['config:', 'suffix:']);
$source = (string) ($opts['config'] ?? "$dir/sites.json");
$suffix = (string) ($opts['suffix'] ?? '');
$fromPortal = 'portal' === getenv('SOHOBOTP_GATEWAY_SOURCE');
$fail = static function (string $why) use ($source): never {
    fwrite(STDERR, 'sohobotp-gateway: ' . basename($source) . ": $why\n");
    exit(1);
};

$raw = json_decode((string) @file_get_contents($source), true);
if (is_array($raw) && array_is_list($raw)) {
    $raw = ['sites' => $raw];
}
if (!is_array($raw) || !is_array($raw['sites'] ?? null) || !array_is_list($raw['sites']) || ([] === $raw['sites'] && !$fromPortal)) {
    $fail('missing, not valid JSON, or no list of sites (see README.md)');
}

$tlsCert = (string) getenv('SOHOBOTP_TLS_CERT');
$tlsKey = (string) getenv('SOHOBOTP_TLS_KEY');
$tls = '' !== $tlsCert;
$httpPort = (int) (getenv('SOHOBOTP_HTTP_PORT') ?: 80);
$httpsPort = (int) (getenv('SOHOBOTP_HTTPS_PORT') ?: 443);
foreach (array_filter([$tlsCert, $tlsKey], 'strlen') as $f) {
    if (!is_readable($f)) {
        $fail("cannot read the certificate file $f (SOHOBOTP_TLS_CERT / SOHOBOTP_TLS_KEY)");
    }
}
if ($tls xor '' !== $tlsKey) {
    $fail('set both SOHOBOTP_TLS_CERT and SOHOBOTP_TLS_KEY');
}
$hostRe = '/^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/';
$loginHost = strtolower(trim((string) ($raw['login_host'] ?? '')));
if ('' !== $loginHost && !preg_match($hostRe, $loginHost)) {
    $fail('"login_host" must be a host name such as login.example.com');
}
$defaultHours = max(1, min(24, (int) ($raw['hours'] ?? 8)));

$ids = $ports = $hosts = [];
$sites = [];
foreach ($raw['sites'] as $n => $s) {
    $where = 'site ' . ($n + 1);
    if (!is_array($s)) {
        $fail("$where: not an object");
    }
    $id = (string) ($s['id'] ?? '');
    if (!preg_match('/^[a-z0-9][a-z0-9-]{0,30}$/', $id) || isset($ids[$id])) {
        $fail("$where: \"id\" must be unique, lower-case letters, digits and dashes");
    }
    $ids[$id] = true;
    $host = strtolower(trim((string) ($s['host'] ?? '')));
    $port = $s['listen'] ?? null;
    if ('' !== $host) {
        if (!preg_match($hostRe, $host) || isset($hosts[$host]) || $host === $loginHost) {
            $fail("$where: \"host\" must be a host name used by no other site (and not the login_host)");
        }
        $hosts[$host] = true;
        $port = null;
    } elseif (!is_int($port) || $port < 1 || $port > 65535 || isset($ports[$port]) || in_array($port, [$httpPort, $httpsPort], true)) {
        $fail("$where: give a \"host\", or a \"listen\" port that no other site (and not $httpPort/$httpsPort) uses");
    } else {
        $ports[$port] = true;
    }
    $up = rtrim((string) ($s['upstream'] ?? ''), '/');
    if (!preg_match('#^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._~/-]*)?$#', $up)) {
        $fail("$where: \"upstream\" must be http(s)://host:port of the site");
    }
    $name = trim((string) ($s['name'] ?? ''));
    $allow = array_values(array_filter(array_map(static fn ($a): string => trim((string) $a), (array) ($s['allow'] ?? [])), 'strlen'));
    if ('' === $name || [] === $allow) {
        $fail("$where: \"name\" and \"allow\" (user names, \"group:<name>\", or [\"*\"]) are required");
    }
    $header = (string) ($s['user_header'] ?? '');
    if ('' !== $header && !preg_match('/^[A-Za-z0-9-]{1,64}$/', $header)) {
        $fail("$where: \"user_header\" is not a header name");
    }
    foreach (array_filter([$s['tls_cert'] ?? '', $s['tls_key'] ?? '', $s['upstream_ca'] ?? ''], 'strlen') as $f) {
        if (!preg_match('#^/[A-Za-z0-9._/-]+$#', (string) $f) || !is_readable((string) $f)) {
            $fail("$where: cannot read $f");
        }
    }
    $sites[] = [
        'id' => $id, 'name' => $name, 'host' => $host, 'listen' => $port, 'upstream' => $up, 'allow' => $allow,
        'password' => !empty($s['password']), 'user_header' => $header, 'hours' => max(1, min(24, (int) ($s['hours'] ?? $defaultHours))),
        'tls_cert' => (string) ($s['tls_cert'] ?? ''), 'tls_key' => (string) ($s['tls_key'] ?? ''),
        'upstream_ca' => (string) ($s['upstream_ca'] ?? ''), 'verify_tls' => !empty($s['verify_tls']),
    ];
}

// nginx resolves an upstream host name when a request needs it (not once at start), so one
// website whose name does not resolve never stops the gateway: that needs a resolver.
$resolvers = [];
foreach (file('/etc/resolv.conf', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
    if (preg_match('/^\s*nameserver\s+([0-9a-fA-F:.]+)/', $line, $m)) {
        $resolvers[] = str_contains($m[1], ':') ? '[' . $m[1] . ']' : $m[1];
    }
}

$mainListen = $tls ? "listen $httpsPort ssl;\n    ssl_certificate $tlsCert;\n    ssl_certificate_key $tlsKey;\n    ssl_protocols TLSv1.2 TLSv1.3;\n" : "listen $httpPort;\n";
$fcgi = static fn (string $site, string $action): string => "include fastcgi_params;\n        fastcgi_pass 127.0.0.1:9000;\n"
    . "        fastcgi_param SCRIPT_FILENAME /app/gateway.php;\n        fastcgi_param SOHOBOTP_SITE $site;\n        fastcgi_param SOHOBOTP_ACTION $action;";
$security = "    add_header Referrer-Policy no-referrer always;\n";

$servers = '';
foreach ($sites as $s) {
    $up = $s['upstream'];
    $hasPath = (bool) preg_match('#^https?://[^/]+/#', $up);
    if ('' !== $s['host']) {
        $listen = $mainListen . "    server_name {$s['host']};\n";
    } else {
        $own = '' !== $s['tls_cert'];
        $listen = "listen {$s['listen']}" . ($own ? ' ssl' : '') . ";\n"
            . ($own ? "    ssl_certificate {$s['tls_cert']};\n    ssl_certificate_key {$s['tls_key']};\n    ssl_protocols TLSv1.2 TLSv1.3;\n" : '')
            . "    server_name _;\n";
    }
    // a variable upstream is resolved per request; an upstream with a path keeps the literal form
    $pass = $hasPath || [] === $resolvers ? "proxy_pass $up;\n" : "set \$sohobotp_upstream \"$up\";\n        proxy_pass \$sohobotp_upstream;\n";
    $tlsCheck = '';
    if (str_starts_with($up, 'https://')) {
        $ca = '' !== $s['upstream_ca'] ? $s['upstream_ca'] : ($s['verify_tls'] ? '/etc/ssl/certs/ca-certificates.crt' : '');
        $tlsCheck = "        proxy_ssl_server_name on;\n" . ('' !== $ca ? "        proxy_ssl_verify on;\n        proxy_ssl_trusted_certificate $ca;\n" : '');
    }
    $servers .= "server {\n    $listen"
        . "    absolute_redirect off;\n    client_max_body_size 200m;\n" . $security
        . "    location = /_sohobotp/check {\n        internal;\n        " . $fcgi($s['id'], 'check') . "\n        fastcgi_pass_request_body off;\n        fastcgi_param CONTENT_LENGTH \"\";\n    }\n"
        . "    location /_sohobotp/ {\n        " . $fcgi($s['id'], 'page') . "\n    }\n"
        . "    location @sohobotp_login {\n        return 302 /_sohobotp/login?next=\$request_uri;\n    }\n"
        . "    location / {\n"
        . "        auth_request /_sohobotp/check;\n"
        . "        auth_request_set \$sohobotp_user \$upstream_http_x_sohobotp_user;\n"
        . "        error_page 401 = @sohobotp_login;\n"
        . "        $pass"
        . "        proxy_http_version 1.1;\n"
        . "        proxy_set_header Upgrade \$http_upgrade;\n"
        . "        proxy_set_header Connection \$connection_upgrade;\n"
        . "        proxy_set_header Cookie \$sohobotp_other_cookies;\n"
        . "        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;\n"
        . "        proxy_set_header X-Forwarded-Proto \$scheme;\n"
        . "        proxy_set_header X-Forwarded-Host \$http_host;\n"
        . "        proxy_set_header X-SohobOTP-User \$sohobotp_user;\n"
        . ('' !== $s['user_header'] ? "        proxy_set_header {$s['user_header']} \$sohobotp_user;\n" : '')
        . $tlsCheck
        . "        proxy_read_timeout 3600s;\n        proxy_buffering off;\n"
        . "    }\n}\n";
}

$hostSites = array_filter($sites, static fn (array $s): bool => '' !== $s['host']);
$main = '';
if ([] !== $hostSites || '' !== $loginHost || $fromPortal) {
    // unknown host names on the main port get a plain 404, never a website
    $main .= "server {\n    " . str_replace("listen $httpsPort ssl;", "listen $httpsPort ssl default_server;", str_replace("listen $httpPort;", "listen $httpPort default_server;", $mainListen))
        . "    server_name _;\n    location / {\n        default_type text/plain;\n        return 404 \"No website at this address.\\n\";\n    }\n}\n";
    if ($tls) {
        $main .= "server {\n    listen $httpPort default_server;\n    server_name _;\n    location / {\n        return 301 https://\$host\$request_uri;\n    }\n}\n";
    }
}
if ('' !== $loginHost) {
    $main .= "server {\n    $mainListen    server_name $loginHost;\n    absolute_redirect off;\n" . $security
        . "    location /_sohobotp/ {\n        " . $fcgi('_login', 'page') . "\n    }\n"
        . "    location / {\n        " . $fcgi('_login', 'home') . "\n    }\n}\n";
}

$conf = "# generated by render.php: do not edit\n"
    . "server_names_hash_bucket_size 128;\nserver_names_hash_max_size 8192;\n"
    . ([] !== $resolvers ? 'resolver ' . implode(' ', $resolvers) . " valid=30s ipv6=off;\nresolver_timeout 5s;\n" : '')
    . "map \$http_upgrade \$connection_upgrade { default upgrade; '' close; }\n"
    // the gateway's own cookies are not passed to the site behind it
    . "map \$http_cookie \$sohobotp_cookies_1 {\n    default \$http_cookie;\n    \"~^(?<before>.*?)(?:^|;\\s*)sohobotp_[a-z0-9_-]+=[^;]*(?<after>.*)\$\" \"\$before\$after\";\n}\n"
    // twice: sites on the same host name (other ports) share cookies
    . "map \$sohobotp_cookies_1 \$sohobotp_other_cookies {\n    default \$sohobotp_cookies_1;\n    \"~^(?<before>.*?)(?:^|;\\s*)sohobotp_[a-z0-9_-]+=[^;]*(?<after>.*)\$\" \"\$before\$after\";\n}\n"
    . $main . $servers;

$publicPort = (string) getenv('SOHOBOTP_PUBLIC_PORT');
$active = [
    'login_host' => $loginHost, 'hours' => $defaultHours, 'tls' => $tls,
    'public_port' => ctype_digit($publicPort) ? (int) $publicPort : null, 'sites' => $sites,
];
file_put_contents("/etc/nginx/conf.d/sohobotp-gateway.conf$suffix", $conf);
file_put_contents("$dir/active.json$suffix", json_encode($active, JSON_UNESCAPED_SLASHES));

$runtime = [
    'portal' => (string) getenv('SOHOBOTP_PORTAL'),
    'api_key' => (string) getenv('SOHOBOTP_API_KEY'),
    'api_key_file' => (string) getenv('SOHOBOTP_API_KEY_FILE'),
    'ca' => (string) getenv('SOHOBOTP_CA'),
    'insecure' => '1' === getenv('SOHOBOTP_INSECURE'),
];
if ('' === $runtime['portal'] || ('' === $runtime['api_key'] && '' === $runtime['api_key_file'])) {
    fwrite(STDERR, "sohobotp-gateway: set SOHOBOTP_PORTAL and SOHOBOTP_API_KEY (or SOHOBOTP_API_KEY_FILE)\n");
    exit(1);
}
file_put_contents("$dir/runtime.json", json_encode($runtime, JSON_UNESCAPED_SLASHES));
@chmod("$dir/runtime.json", 0640);
@chgrp("$dir/runtime.json", 'www-data');
@chmod("$dir/active.json$suffix", 0644);
echo 'sohobotp-gateway: ' . count($sites) . ' site(s)' . ('' !== $loginHost ? ", single sign-on at $loginHost" : '') . ': '
    . implode(', ', array_map(static fn (array $s): string => $s['id'] . ' (' . ('' !== $s['host'] ? $s['host'] : 'port ' . $s['listen']) . ') -> ' . $s['upstream'], array_slice($sites, 0, 20)))
    . (count($sites) > 20 ? ', …' : '') . "\n";
