<?php
/**
 * SOHOBOTP_GATEWAY_SOURCE=portal: download the website list from the portal
 * (GET /v1/gateway/config) and switch nginx to it when it changed.
 *
 *   php sync.php --boot   at container start: download (or keep the last list in /data), render
 *   php sync.php          every minute (entrypoint.sh): download, render, test, reload
 *
 * A list that does not render, or an nginx configuration that does not pass "nginx -t", is not
 * used: the gateway keeps serving the previous one and logs why. The portal being unreachable
 * changes nothing either.
 */
declare(strict_types=1);

$boot = in_array('--boot', $argv, true);
$cache = '/data/portal-config.json';
$conf = '/etc/nginx/conf.d/sohobotp-gateway.conf';
$active = '/etc/sohobotp-gateway/active.json';
$log = static fn (string $line) => fwrite(STDERR, "sohobotp-gateway: $line\n");

[$config, $error] = download();
if (null === $config) {
    $log("cannot download the website list from the portal: $error" . ($boot ? (is_file($cache) ? ' (using the last one)' : ' (no websites until it works)') : ''));
    if (!$boot) {
        exit(0);
    }
    $config = is_file($cache) ? (string) file_get_contents($cache) : '{"sites": []}';
} elseif (!$boot && is_file($cache) && hash_equals(hash_file('sha256', $cache), hash('sha256', $config)) && is_file($active)) {
    exit(0); // unchanged
}

$candidate = "$cache.new";
file_put_contents($candidate, $config);
$out = [];
exec('php /app/render.php --config=' . escapeshellarg($candidate) . ' --suffix=.new 2>&1', $out, $rc);
if (0 !== $rc) {
    $log('the website list from the portal was not used: ' . implode(' ', $out));
    @unlink($candidate);
    if ($boot && !is_file($conf)) {
        // nothing usable at all: start with no websites, the next download may be good
        file_put_contents($candidate, '{"sites": []}');
        exec('php /app/render.php --config=' . escapeshellarg($candidate) . ' --suffix=.new 2>&1', $out, $rc);
        if (0 !== $rc) {
            exit(1);
        }
    } else {
        exit($boot ? 0 : 1);
    }
}

// try the new nginx configuration, keep the old one if nginx refuses it
$old = is_file($conf) ? (string) file_get_contents($conf) : null;
rename("$conf.new", $conf);
exec('nginx -t -q 2>&1', $test, $rc);
if (0 !== $rc) {
    $log('nginx refused the new configuration, keeping the previous one: ' . implode(' ', $test));
    null === $old ? @unlink($conf) : file_put_contents($conf, $old);
    @unlink("$active.new");
    @unlink($candidate);
    exit(1);
}
rename("$active.new", $active);
rename($candidate, $cache);
@chmod($cache, 0600);
if (!$boot) {
    exec('nginx -s reload 2>&1', $reload, $rc);
    $log(0 === $rc ? 'website list updated from the portal: ' . implode(' ', $out) : 'nginx reload failed: ' . implode(' ', $reload));
} else {
    echo implode("\n", $out), "\n";
}

/** @return array{0: ?string, 1: string} the configuration as JSON text, or why not */
function download(): array
{
    $portal = rtrim((string) getenv('SOHOBOTP_PORTAL'), '/');
    $key = (string) getenv('SOHOBOTP_API_KEY');
    if ('' === $key && '' !== (string) getenv('SOHOBOTP_API_KEY_FILE')) {
        $key = trim((string) @file_get_contents((string) getenv('SOHOBOTP_API_KEY_FILE')));
    }
    if ('' === $portal || '' === $key) {
        return [null, 'SOHOBOTP_PORTAL or the API key is not set'];
    }
    $ch = curl_init($portal . '/portal/api.php/v1/gateway/config');
    $options = [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20,
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $key, 'Accept: application/json']];
    if ('' !== (string) getenv('SOHOBOTP_CA')) {
        $options[CURLOPT_CAINFO] = (string) getenv('SOHOBOTP_CA');
    }
    if ('1' === getenv('SOHOBOTP_INSECURE')) {
        $options[CURLOPT_SSL_VERIFYPEER] = false;
        $options[CURLOPT_SSL_VERIFYHOST] = 0;
    }
    curl_setopt_array($ch, $options);
    $raw = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $error = curl_error($ch);
    curl_close($ch);
    if (false === $raw) {
        return [null, $error];
    }
    $data = json_decode((string) $raw, true);
    if (200 !== $status || !is_array($data) || !is_array($data['sites'] ?? null)) {
        return [null, "HTTP $status " . (is_array($data) ? trim((string) ($data['error'] ?? '') . ' ' . (string) ($data['message'] ?? '')) : substr((string) $raw, 0, 100))];
    }
    return [json_encode($data, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), ''];
}
