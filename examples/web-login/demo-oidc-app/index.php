<?php
/**
 * "Team Dashboard": a small web application that signs its users in with SohobOTP over
 * OpenID Connect, the way vCenter, Grafana or GitLab do (Sign-in apps page in the portal).
 *
 *   /           the dashboard, or a "Sign in with SohobOTP" button
 *   /login      sends the browser to the SohobOTP sign-in page (state, nonce, PKCE)
 *   /callback   swaps the one-time ticket for an ID token (server to server, client secret),
 *               checks its RS256 signature against the published keys, issuer, audience, nonce
 *   /logout     signs out here and at SohobOTP
 *
 * Environment:
 *   OIDC_ISSUER          https://sohobotp.example.com/portal/oidc.php (as the portal shows it)
 *   OIDC_INTERNAL_BASE   optional: how this server reaches the portal, if not by the issuer's
 *                        address (https://sohobotp in a Docker network)
 *   OIDC_CLIENT_ID, OIDC_CLIENT_SECRET_FILE   from the portal (secret in a file, never in the code)
 *   OIDC_REDIRECT_URI    http://localhost:8095/callback (registered in the portal)
 *   OIDC_INSECURE_TLS=1  lab only: accept the portal's self-signed certificate
 * Run: php -S 0.0.0.0:8000 index.php
 */
declare(strict_types=1);

session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
session_start();

$issuer = rtrim((string) getenv('OIDC_ISSUER'), '/');
$internal = rtrim((string) getenv('OIDC_INTERNAL_BASE'), '/');
$clientId = (string) getenv('OIDC_CLIENT_ID');
$secret = trim((string) @file_get_contents((string) getenv('OIDC_CLIENT_SECRET_FILE')));
$redirectUri = (string) getenv('OIDC_REDIRECT_URI');
$insecure = '1' === getenv('OIDC_INSECURE_TLS');

function h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function b64url(string $raw): string
{
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}

function b64url_decode(string $s): string
{
    return (string) base64_decode(strtr($s, '-_', '+/'), true);
}

/** A server-to-server call to the portal; the issuer's address is replaced by the internal one if set. */
function portal(string $url, ?array $form = null, array $headers = []): array
{
    global $issuer, $internal, $insecure;
    if ('' !== $internal) {
        $url = $internal . substr($url, strlen((string) parse_url($issuer, PHP_URL_SCHEME) . '://' . parse_url($issuer, PHP_URL_HOST)));
    }
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10, CURLOPT_HTTPHEADER => $headers,
        CURLOPT_SSL_VERIFYPEER => !$insecure, CURLOPT_SSL_VERIFYHOST => $insecure ? 0 : 2]);
    if (null !== $form) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($form));
    }
    $body = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    return [$status, json_decode($body, true) ?: ['error' => 'not JSON', 'body' => substr($body, 0, 200)]];
}

/** RSA public key (PEM) from a JWK's n and e. */
function jwk_pem(array $jwk): string
{
    $int = static function (string $bytes): string {
        if (ord($bytes[0]) > 0x7f) {
            $bytes = "\0" . $bytes;
        }
        return "\x02" . der_len(strlen($bytes)) . $bytes;
    };
    $rsa = $int(b64url_decode($jwk['n'])) . $int(b64url_decode($jwk['e']));
    $rsa = "\x30" . der_len(strlen($rsa)) . $rsa;
    $algo = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    $bits = "\x03" . der_len(strlen($rsa) + 1) . "\0" . $rsa;
    $spki = "\x30" . der_len(strlen($algo . $bits)) . $algo . $bits;
    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
}

function der_len(int $n): string
{
    if ($n < 0x80) {
        return chr($n);
    }
    $bytes = ltrim(pack('N', $n), "\0");
    return chr(0x80 | strlen($bytes)) . $bytes;
}

/** @return array{0: ?array, 1: string} claims, or null and why */
function verify_id_token(string $jwt, string $nonce): array
{
    global $issuer, $clientId;
    $parts = explode('.', $jwt);
    if (3 !== count($parts)) {
        return [null, 'not a JWT'];
    }
    $head = json_decode(b64url_decode($parts[0]), true) ?: [];
    $claims = json_decode(b64url_decode($parts[1]), true) ?: [];
    if ('RS256' !== ($head['alg'] ?? '')) {
        return [null, 'unexpected algorithm'];
    }
    [, $keys] = portal($issuer . '/jwks');
    $key = null;
    foreach ($keys['keys'] ?? [] as $jwk) {
        if (($jwk['kid'] ?? '') === ($head['kid'] ?? null)) {
            $key = $jwk;
        }
    }
    if (null === $key) {
        return [null, 'signing key not published'];
    }
    if (1 !== openssl_verify($parts[0] . '.' . $parts[1], b64url_decode($parts[2]), jwk_pem($key), OPENSSL_ALGO_SHA256)) {
        return [null, 'bad signature'];
    }
    return match (true) {
        ($claims['iss'] ?? '') !== $issuer => [null, 'wrong issuer'],
        ($claims['aud'] ?? '') !== $clientId => [null, 'wrong audience'],
        (int) ($claims['exp'] ?? 0) < time() => [null, 'expired'],
        !hash_equals($nonce, (string) ($claims['nonce'] ?? '')) => [null, 'wrong nonce'],
        default => [$claims, ''],
    };
}

function page(string $title, string $body): never
{
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . h($title) . '</title><style>'
        . 'body{margin:0;font:15px/1.5 system-ui,sans-serif;background:#f4f1ea;color:#1f2a1f}header{background:#22412f;color:#fff;padding:14px 28px;display:flex;justify-content:space-between;align-items:center}'
        . 'header b{font-size:18px}main{max-width:760px;margin:32px auto;padding:0 20px}.card{background:#fff;border:1px solid #ddd5c4;border-radius:10px;padding:22px 26px;margin-bottom:18px}'
        . 'a.btn,button{display:inline-block;background:#2f6b47;color:#fff;border:0;border-radius:6px;padding:10px 18px;text-decoration:none;font:inherit;cursor:pointer}'
        . 'header a{color:#fff}code{background:#f0ebe0;padding:1px 5px;border-radius:4px}table{border-collapse:collapse;width:100%}td{padding:6px 8px;border-bottom:1px solid #eee;vertical-align:top}.err{color:#a0281e}'
        . '</style></head><body><header><b>Team Dashboard</b>' . (isset($_SESSION['user']) ? '<span>' . h($_SESSION['user']['preferred_username']) . ' · <a href="/logout">Sign out</a></span>' : '') . '</header><main>' . $body . '</main></body></html>';
    exit;
}

$path = (string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);

if ('/login' === $path) {
    $_SESSION['oidc'] = ['state' => b64url(random_bytes(16)), 'nonce' => b64url(random_bytes(16)), 'verifier' => b64url(random_bytes(40))];
    $authorize = $issuer . '/.well-known/openid-configuration';
    [, $discovery] = portal($authorize);
    header('Location: ' . ($discovery['authorization_endpoint'] ?? '') . '?' . http_build_query([
        'response_type' => 'code', 'client_id' => $clientId, 'redirect_uri' => $redirectUri, 'scope' => 'openid profile email groups',
        'state' => $_SESSION['oidc']['state'], 'nonce' => $_SESSION['oidc']['nonce'],
        'code_challenge' => b64url(hash('sha256', $_SESSION['oidc']['verifier'], true)), 'code_challenge_method' => 'S256',
    ], '', '&', PHP_QUERY_RFC3986), true, 302);
    exit;
}

if ('/callback' === $path) {
    $pending = $_SESSION['oidc'] ?? null;
    unset($_SESSION['oidc']);
    if (isset($_GET['error'])) {
        page('Sign-in failed', '<div class="card"><p class="err">SohobOTP answered: ' . h((string) $_GET['error']) . '</p><a class="btn" href="/">Back</a></div>');
    }
    if (null === $pending || !hash_equals($pending['state'], (string) ($_GET['state'] ?? ''))) {
        page('Sign-in failed', '<div class="card"><p class="err">The sign-in did not start here (state mismatch).</p><a class="btn" href="/">Back</a></div>');
    }
    [, $discovery] = portal($issuer . '/.well-known/openid-configuration');
    [$status, $tokens] = portal((string) ($discovery['token_endpoint'] ?? ''), [
        'grant_type' => 'authorization_code', 'code' => (string) ($_GET['code'] ?? ''), 'redirect_uri' => $redirectUri, 'code_verifier' => $pending['verifier'],
    ], ['Authorization: Basic ' . base64_encode(rawurlencode($clientId) . ':' . rawurlencode($secret))]);
    if (200 !== $status) {
        page('Sign-in failed', '<div class="card"><p class="err">The ticket was refused: ' . h((string) ($tokens['error'] ?? $status)) . '</p><a class="btn" href="/">Back</a></div>');
    }
    [$claims, $why] = verify_id_token((string) ($tokens['id_token'] ?? ''), $pending['nonce']);
    if (null === $claims) {
        page('Sign-in failed', '<div class="card"><p class="err">The ID token was not accepted: ' . h($why) . '.</p><a class="btn" href="/">Back</a></div>');
    }
    session_regenerate_id(true);
    $_SESSION['user'] = $claims;
    $_SESSION['id_token'] = $tokens['id_token'];
    error_log('team-dashboard: ' . $claims['preferred_username'] . ' signed in with SohobOTP');
    header('Location: /', true, 303);
    exit;
}

if ('/logout' === $path) {
    $hint = (string) ($_SESSION['id_token'] ?? '');
    $_SESSION = [];
    session_destroy();
    [, $discovery] = portal($issuer . '/.well-known/openid-configuration');
    header('Location: ' . ($discovery['end_session_endpoint'] ?? '/') . '&' . http_build_query(['client_id' => $clientId, 'id_token_hint' => $hint,
        'post_logout_redirect_uri' => preg_replace('#/callback$#', '/', $redirectUri)]), true, 302);
    exit;
}

$user = $_SESSION['user'] ?? null;
if (null === $user) {
    page('Team Dashboard', '<div class="card"><h2>Welcome</h2><p>This dashboard uses your work account. You sign in on the SohobOTP page with your password and the code from your phone.</p>'
        . '<a class="btn" href="/login">Sign in with SohobOTP</a></div>');
}
$rows = '';
foreach (['preferred_username' => 'User name', 'name' => 'Name', 'email' => 'Email', 'groups' => 'Groups', 'amr' => 'Signed in with', 'auth_time' => 'Signed in at', 'iss' => 'Issuer'] as $claim => $label) {
    $value = $user[$claim] ?? '';
    $value = match (true) {
        is_array($value) => implode(', ', array_map(static fn ($v): string => 'pwd' === $v ? 'password' : ('otp' === $v ? 'SohobOTP code' : (string) $v), $value)),
        'auth_time' === $claim => gmdate('Y-m-d H:i', (int) $value) . ' UTC',
        default => (string) $value,
    };
    $rows .= '<tr><td>' . h($label) . '</td><td>' . h($value) . '</td></tr>';
}
page('Team Dashboard', '<div class="card"><h2>Hello, ' . h((string) ($user['name'] ?? $user['preferred_username'])) . '</h2>'
    . '<p>You are signed in with SohobOTP. This is what the dashboard received (from a signed ID token, checked here):</p><table>' . $rows . '</table></div>'
    . '<div class="card"><h3>Today</h3><p>3 deployments · 0 open incidents · 98.7% uptime</p></div>');
