<?php
/**
 * SohobOTP login gateway: a sign-in page in front of web sites that have no login of their own,
 * or none you can change (Prometheus, Grafana, a VMware console, an intranet application...).
 *
 * nginx asks this script about every request (auth_request, action "check"): a request with a
 * valid gateway session for this site goes through to the site; any other is sent to the sign-in
 * page (action "page": /_sohobotp/login). The sign-in checks the user with the portal's REST API:
 * directory password + code (POST /v1/auth/login) for a site with "password", the code alone
 * (POST /v1/auth/check) otherwise.
 *
 * Single sign-on (active.json "login_host"): a site with a host name and "password" sends people
 * to the sign-in address. Signed in there once (cookie "sohobotp_sso" on that host only), they get
 * a one-time ticket (60 s, for that site only) that the site exchanges for its own session cookie.
 * No cookie is ever shared between host names, so a website cannot read another one's session.
 *
 * Cookies: base64url(JSON claims) . "." . base64url(HMAC-SHA256 with /data/gateway.key). Claims:
 * k (kind: session|ticket), u (user), g (groups), p (password checked), s (site), e (expiry),
 * i (issued), x (end of the single sign-on session), n (ticket nonce). Nothing else is kept on
 * the server except used ticket nonces; a user removed from a site's allowed list, or a new
 * gateway key, ends the sessions.
 */
declare(strict_types=1);

const CONFIG_DIR = '/etc/sohobotp-gateway';
const DATA_DIR = '/data';
const MAX_FAILURES = 10;      // wrong sign-ins from one address ...
const FAILURE_WINDOW = 900;   // ... within 15 minutes: that address waits 15 minutes
const TICKET_SECONDS = 60;
const MAX_GROUPS = 40;        // kept in the cookie (size); only groups some site allows are kept

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

$runtime = json_decode((string) @file_get_contents(getenv('SOHOBOTP_GATEWAY_RUNTIME') ?: CONFIG_DIR . '/runtime.json'), true) ?: [];
$active = json_decode((string) @file_get_contents(getenv('SOHOBOTP_GATEWAY_ACTIVE') ?: CONFIG_DIR . '/active.json'), true) ?: [];
$sites = [];
foreach ((array) ($active['sites'] ?? []) as $s) {
    if (is_array($s) && isset($s['id'])) {
        $sites[(string) $s['id']] = $s;
    }
}
$loginHost = (string) ($active['login_host'] ?? '');
$siteId = (string) ($_SERVER['SOHOBOTP_SITE'] ?? '');
$action = (string) ($_SERVER['SOHOBOTP_ACTION'] ?? '');
$path = (string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
$ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');

if ('_login' === $siteId && '' !== $loginHost) {
    login_host($runtime, $active, $sites, $action, $path, $ip);
}
$site = $sites[$siteId] ?? null;
if (null === $site) {
    http_response_code(404);
    page(['name' => 'SohobOTP'], 'Not found', '<p>No website at this address.</p>');
}
$cookieName = 'sohobotp_' . $site['id'];

if ('check' === $action) {
    $user = session_user($site, $cookieName);
    if (null === $user) {
        http_response_code(401);
        exit;
    }
    header('X-SohobOTP-User: ' . $user);
    http_response_code(204);
    exit;
}

security_headers();
$sso = uses_sso($site, $loginHost);

if ('/_sohobotp/logout' === $path) {
    set_cookie($cookieName, '', 1, '/');
    if ($sso) {
        redirect(login_base($active) . '/_sohobotp/logout');
    }
    page($site, 'Signed out', '<p>You are signed out of <strong>' . e($site['name']) . '</strong>.</p><p><a href="/">Sign in again</a></p>');
}

if ('/_sohobotp/callback' === $path && $sso) {
    // the one-time ticket from the sign-in address
    $claims = verify((string) ($_GET['t'] ?? ''));
    $next = safe_path((string) ($_GET['next'] ?? '/'));
    if (null === $claims || 'ticket' !== ($claims['k'] ?? null) || ($claims['s'] ?? null) !== $site['id'] || !is_int($claims['e'] ?? null)
        || $claims['e'] <= time() || !is_string($claims['n'] ?? null) || !use_nonce($claims['n'], $claims['e'])
        || !allowed($site, (string) ($claims['u'] ?? ''), (array) ($claims['g'] ?? [])) || ($site['password'] && empty($claims['p']))) {
        log_line("refused ticket for {$site['id']} from $ip");
        redirect('/_sohobotp/login?next=' . $next);
    }
    $now = time();
    $expires = min((int) ($claims['x'] ?? 0), $now + 3600 * (int) $site['hours']);
    set_cookie($cookieName, sign(['k' => 'session', 'u' => $claims['u'], 'g' => $claims['g'], 'p' => !empty($claims['p']), 's' => $site['id'], 'e' => $expires, 'i' => $now]), $expires, '/');
    redirect($next);
}

if ('/_sohobotp/login' !== $path) {
    http_response_code(404);
    page($site, 'Not found', '<p>Nothing here.</p>');
}

$next = safe_next((string) ($_SERVER['QUERY_STRING'] ?? ''));
if (null !== session_user($site, $cookieName)) {
    redirect($next); // already signed in (e.g. a second tab)
}
if ($sso) {
    redirect(login_base($active) . '/_sohobotp/login?site=' . rawurlencode($site['id']) . '&next=' . rawurlencode($next));
}

// this site's own sign-in page
$message = '';
$csrfName = 'sohobotp_csrf_' . $site['id'];
if ('POST' === ($_SERVER['REQUEST_METHOD'] ?? '')) {
    [$who, $message] = sign_in_post($runtime, $csrfName, $ip, $site['password'], $site);
    if (null !== $who) {
        $now = time();
        $expires = $now + 3600 * (int) $site['hours'];
        set_cookie($cookieName, sign(['k' => 'session', 'u' => $who['user'], 'g' => $who['groups'], 'p' => $site['password'], 's' => $site['id'], 'e' => $expires, 'i' => $now]), $expires, '/');
        set_cookie($csrfName, '', 1, '/_sohobotp/');
        redirect($next);
    }
}
sign_in_form($site, $site['name'] . ' is protected by SohobOTP.', $csrfName, '/_sohobotp/login?next=' . $next, $site['password'], $message);

// ---------------------------------------------------------------------------------------------
// The sign-in address (single sign-on)
// ---------------------------------------------------------------------------------------------

function login_host(array $runtime, array $active, array $sites, string $action, string $path, string $ip): never
{
    security_headers();
    $here = ['name' => 'SohobOTP sign-in'];
    $hours = max(1, min(24, (int) ($active['hours'] ?? 8)));
    $session = verify((string) ($_COOKIE['sohobotp_sso'] ?? ''));
    if (null === $session || 'session' !== ($session['k'] ?? null) || '_login' !== ($session['s'] ?? null) || !is_int($session['e'] ?? null) || $session['e'] <= time()) {
        $session = null;
    }

    if ('/_sohobotp/logout' === $path) {
        set_cookie('sohobotp_sso', '', 1, '/');
        page($here, 'Signed out', '<p>You are signed out. Websites you opened sign you out when their session ends, or with <code>/_sohobotp/logout</code> on each.</p><p><a href="/">Sign in again</a></p>');
    }

    $targetId = (string) ($_GET['site'] ?? '');
    $target = '' !== $targetId ? ($sites[$targetId] ?? null) : null;
    if (null !== $target && !uses_sso($target, (string) $active['login_host'])) {
        $target = null;
    }
    $next = safe_path((string) ($_GET['next'] ?? '/'));

    if ('home' === $action || '/_sohobotp/login' !== $path) {
        if (null === $session) {
            redirect('/_sohobotp/login');
        }
        // signed in: the websites this user may open
        $links = '';
        foreach ($sites as $s) {
            if (uses_sso($s, (string) $active['login_host']) && allowed($s, $session['u'], $session['g'])) {
                $links .= '<li><a href="' . e(site_base($active, $s)) . '/">' . e($s['name']) . '</a></li>';
            }
        }
        page($here, 'Signed in', '<p>Signed in as <strong>' . e($session['u']) . '</strong> until ' . e(gmdate('H:i', $session['e'])) . ' UTC.</p>'
            . ('' !== $links ? '<ul class="sites">' . $links . '</ul>' : '<p>No website is open to you.</p>')
            . '<p><a href="/_sohobotp/logout">Sign out</a></p>');
    }

    if (null !== $session) {
        null !== $target ? go_to_site($active, $target, $session, $next, false) : redirect('/');
    }

    $message = '';
    if ('POST' === ($_SERVER['REQUEST_METHOD'] ?? '')) {
        [$who, $message] = sign_in_post($runtime, 'sohobotp_csrf_login', $ip, true, $target);
        if (null !== $who) {
            $now = time();
            $session = ['k' => 'session', 'u' => $who['user'], 'g' => $who['groups'], 'p' => true, 's' => '_login', 'e' => $now + 3600 * $hours, 'i' => $now];
            set_cookie('sohobotp_sso', sign($session), $session['e'], '/');
            set_cookie('sohobotp_csrf_login', '', 1, '/_sohobotp/');
            if (null === $target) {
                redirect('/');
            }
            go_to_site($active, $target, $session, $next, true);
        }
    }
    $intro = null !== $target ? 'Sign in to open <strong>' . e($target['name']) . '</strong>. You stay signed in for every website you may open.' : 'Sign in once for the websites protected by SohobOTP.';
    $action = '/_sohobotp/login' . (null !== $target ? '?site=' . rawurlencode($target['id']) . '&next=' . rawurlencode($next) : '');
    sign_in_form($here + ['intro_html' => true], $intro, 'sohobotp_csrf_login', $action, true, $message);
}

/** Send a signed-in person to a website with a one-time ticket, or say they may not open it. */
function go_to_site(array $active, array $target, array $session, string $next, bool $afterForm): never
{
    if (!allowed($target, $session['u'], $session['g'])) {
        log_line("refused (not allowed on this site): {$session['u']} to {$target['id']}");
        page(['name' => 'SohobOTP sign-in'], 'Not allowed', '<p>You are signed in as <strong>' . e($session['u']) . '</strong>, but you are not allowed to open '
            . '<strong>' . e($target['name']) . '</strong>. Ask your administrator.</p><p><a href="/">Your websites</a> · <a href="/_sohobotp/logout">Sign out</a></p>');
    }
    $now = time();
    $nonce = b64u(random_bytes(18));
    $ticket = sign(['k' => 'ticket', 'u' => $session['u'], 'g' => $session['g'], 'p' => !empty($session['p']), 's' => $target['id'],
        'e' => $now + TICKET_SECONDS, 'x' => $session['e'], 'n' => $nonce]);
    $url = site_base($active, $target) . '/_sohobotp/callback?t=' . rawurlencode($ticket) . '&next=' . rawurlencode($next);
    if (!$afterForm) {
        redirect($url);
    }
    // after the form: a page that moves on (a redirect would count as the form's target for form-action)
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=' . e($url) . '"><title>Signed in</title></head>'
        . '<body><p>Signed in. Opening <a href="' . e($url) . '">' . e($target['name']) . '</a>…</p></body></html>';
    exit;
}

// ---------------------------------------------------------------------------------------------

/**
 * Check a posted sign-in form.
 * @return array{0: ?array{user: string, groups: list<string>}, 1: string} who signed in, or the message to show
 */
function sign_in_post(array $runtime, string $csrfName, string $ip, bool $withPassword, ?array $site): array
{
    $sent = (string) ($_POST['csrf'] ?? '');
    $user = trim(mb_substr((string) ($_POST['user'] ?? ''), 0, 128));
    $password = mb_substr((string) ($_POST['password'] ?? ''), 0, 512);
    $code = preg_replace('/\s+/', '', (string) ($_POST['code'] ?? '')) ?? '';
    $where = null !== $site ? $site['id'] : 'sign-in';
    if ('' === $sent || !hash_equals((string) ($_COOKIE[$csrfName] ?? ''), $sent)) {
        return [null, 'The page expired. Please try again.'];
    }
    if (blocked($ip)) {
        return [null, 'Too many failed sign-ins from your address. Wait 15 minutes, then try again.'];
    }
    if ('' === $user || !preg_match('/^[0-9]{6,8}$/', $code) || ($withPassword && '' === $password)) {
        return [null, $withPassword ? 'Type your user name, your password and the 6-digit code from your authenticator app.' : 'Type your user name and the 6-digit code from your authenticator app.'];
    }
    [$answer, $error] = $withPassword
        ? portal_call($runtime, '/v1/auth/login', ['user' => $user, 'password' => $password, 'code' => $code])
        : portal_call($runtime, '/v1/auth/check', ['user' => $user, 'code' => $code, 'code_only' => true]);
    if (null !== $error) {
        log_line("portal error: $error");
        return [null, 'SohobOTP could not check the sign-in right now. Try again in a minute; if it goes on, tell your administrator.'];
    }
    $result = $answer['result'];
    $canonical = mb_strtolower((string) ($answer['user'] ?? $user));
    if ('accepted' === $result) {
        $groups = relevant_groups((array) ($answer['groups'] ?? []));
        failures($ip, false);
        if (null !== $site && !allowed($site, $canonical, $groups)) {
            log_line("refused (not allowed on this site): $canonical from $ip to $where");
            return [null, 'You signed in correctly, but you are not allowed to open ' . $site['name'] . '. Ask your administrator.'];
        }
        log_line("signed in: $canonical from $ip to $where");
        return [['user' => $canonical, 'groups' => $groups], ''];
    }
    failures($ip, true);
    log_line("refused ($result): $user from $ip to $where");
    return [null, match ($result) {
        'locked' => 'Too many wrong codes for this user: it is locked for a while (or an administrator unlocks it).',
        'disabled' => 'This user is disabled in SohobOTP.',
        default => $withPassword ? 'Wrong user name, password or code.' : 'Wrong user name or code.', // never tells which part
    }];
}

function sign_in_form(array $site, string $intro, string $csrfName, string $action, bool $withPassword, string $message): never
{
    $csrf = b64u(random_bytes(24));
    set_cookie($csrfName, $csrf, 0, '/_sohobotp/');
    page($site, 'Sign in', ('' !== $message ? '<div class="msg" role="alert">' . e($message) . '</div>' : '')
        . '<p>' . (!empty($site['intro_html']) ? $intro : e($intro)) . ' ' . ($withPassword ? 'Use your usual user name and password, and the code from your authenticator app.' : 'Sign in with your user name and the code from your authenticator app.') . '</p>'
        . '<form method="post" action="' . e($action) . '">'
        . '<input type="hidden" name="csrf" value="' . e($csrf) . '">'
        . '<label for="user">User name</label><input type="text" id="user" name="user" autocomplete="username" required autofocus value="' . e((string) ($_POST['user'] ?? '')) . '">'
        . ($withPassword ? '<label for="password">Password</label><input type="password" id="password" name="password" autocomplete="current-password" required>' : '')
        . '<label for="code">Code</label><input type="text" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required>'
        . '<button type="submit">Sign in</button></form>');
}

function e(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function b64u(string $s): string
{
    return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
}

function data_dir(): string
{
    return getenv('SOHOBOTP_GATEWAY_DATA') ?: DATA_DIR;
}

function gateway_key(): string
{
    static $key = null;
    if (null !== $key) {
        return $key;
    }
    $file = data_dir() . '/gateway.key';
    $raw = @file_get_contents($file);
    if (false === $raw || 32 !== strlen($raw)) {
        http_response_code(500);
        exit('Gateway: key missing (' . $file . ').');
    }
    return $key = $raw;
}

function sign(array $claims): string
{
    $payload = b64u((string) json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    return $payload . '.' . b64u(hash_hmac('sha256', $payload, gateway_key(), true));
}

/** The claims of a value signed by this gateway, or null. */
function verify(string $value): ?array
{
    if (!preg_match('/^([A-Za-z0-9_-]{10,3500})\.([A-Za-z0-9_-]{43})$/', $value, $m)
        || !hash_equals(b64u(hash_hmac('sha256', $m[1], gateway_key(), true)), $m[2])) {
        return null;
    }
    $claims = json_decode((string) base64_decode(strtr($m[1], '-_', '+/'), true), true);
    if (!is_array($claims) || !is_string($claims['u'] ?? null) || !is_array($claims['g'] ?? [])) {
        return null;
    }
    $claims['g'] = array_values(array_map('strval', (array) ($claims['g'] ?? [])));
    return $claims;
}

/** The user of a valid session for this site, or null. */
function session_user(array $site, string $cookieName): ?string
{
    $claims = verify((string) ($_COOKIE[$cookieName] ?? ''));
    if (null === $claims || 'session' !== ($claims['k'] ?? 'session') || ($claims['s'] ?? null) !== $site['id'] || !is_int($claims['e'] ?? null)
        || $claims['e'] <= time() || !allowed($site, $claims['u'], $claims['g']) || (!empty($site['password']) && empty($claims['p']))) {
        return null;
    }
    return $claims['u'];
}

/** "allow": user names, "group:<name>" (the user's SohobOTP/AD groups), or "*" for every SohobOTP user. */
function allowed(array $site, string $user, array $groups): bool
{
    $user = mb_strtolower($user);
    $mine = array_map(static fn ($g): string => mb_strtolower(trim((string) $g)), $groups);
    foreach ((array) ($site['allow'] ?? []) as $entry) {
        $entry = mb_strtolower(trim((string) $entry));
        if ('*' === $entry || $user === $entry || (str_starts_with($entry, 'group:') && in_array(trim(substr($entry, 6)), $mine, true))) {
            return true;
        }
    }
    return false;
}

/** The user's groups that some site's "allow" names (a person may be in hundreds of AD groups; the cookie stays small). */
function relevant_groups(array $groups): array
{
    global $sites;
    $wanted = [];
    foreach ($sites as $s) {
        foreach ((array) ($s['allow'] ?? []) as $entry) {
            $entry = mb_strtolower(trim((string) $entry));
            if (str_starts_with($entry, 'group:')) {
                $wanted[trim(substr($entry, 6))] = true;
            }
        }
    }
    $kept = [];
    foreach ($groups as $g) {
        $g = mb_substr(trim((string) $g), 0, 128);
        if ('' !== $g && isset($wanted[mb_strtolower($g)])) {
            $kept[mb_strtolower($g)] = $g;
        }
    }
    return array_slice(array_values($kept), 0, MAX_GROUPS);
}

/** A site signs in through the sign-in address: it has a host name and asks for the password. */
function uses_sso(array $site, string $loginHost): bool
{
    return '' !== $loginHost && '' !== (string) ($site['host'] ?? '') && !empty($site['password']);
}

function public_base(array $active, string $host): string
{
    $port = $active['public_port'] ?? null;
    $tls = !empty($active['tls']);
    return ($tls ? 'https://' : 'http://') . $host . (null !== $port && $port !== ($tls ? 443 : 80) ? ':' . $port : '');
}

function login_base(array $active): string
{
    return public_base($active, (string) $active['login_host']);
}

function site_base(array $active, array $site): string
{
    return public_base($active, (string) $site['host']);
}

/** Where to go after signing in: a path on this site only (no other host, no scheme). */
function safe_next(string $query): string
{
    return safe_path(str_starts_with($query, 'next=') ? substr($query, 5) : '/'); // the request URI as nginx got it (kept encoded)
}

function safe_path(string $next): string
{
    if (!str_starts_with($next, '/') || str_starts_with($next, '//') || str_contains($next, '\\') || preg_match('/[\x00-\x20\x7f]/', $next)
        || str_starts_with($next, '/_sohobotp/') || strlen($next) > 4000) {
        return '/';
    }
    return $next;
}

/** A ticket is used once: remember its nonce until it expires. */
function use_nonce(string $nonce, int $expires): bool
{
    $h = fopen(data_dir() . '/tickets.json', 'c+');
    if (false === $h) {
        return false;
    }
    flock($h, LOCK_EX);
    $now = time();
    $used = array_filter(json_decode((string) stream_get_contents($h), true) ?: [], static fn ($t): bool => is_int($t) && $t > $now);
    $fresh = !isset($used[$nonce]);
    $used[$nonce] = $expires;
    ftruncate($h, 0);
    rewind($h);
    fwrite($h, (string) json_encode($used));
    flock($h, LOCK_UN);
    fclose($h);
    return $fresh;
}

/** @return array{0: ?array, 1: ?string} the portal's answer (with a known "result"), or an error */
function portal_call(array $runtime, string $call, array $body): array
{
    $portal = rtrim((string) ($runtime['portal'] ?? ''), '/');
    $key = (string) ($runtime['api_key'] ?? '');
    if ('' !== (string) ($runtime['api_key_file'] ?? '') && '' === $key) {
        $key = trim((string) @file_get_contents((string) $runtime['api_key_file']));
    }
    if ('' === $portal || '' === $key) {
        return [null, 'SOHOBOTP_PORTAL or the API key is not set'];
    }
    $ch = curl_init($portal . '/portal/api.php' . $call);
    $options = [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($body),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 15,
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $key, 'Content-Type: application/json', 'Accept: application/json'],
    ];
    if ('' !== (string) ($runtime['ca'] ?? '')) {
        $options[CURLOPT_CAINFO] = (string) $runtime['ca'];
    }
    if (!empty($runtime['insecure'])) {
        $options[CURLOPT_SSL_VERIFYPEER] = false;
        $options[CURLOPT_SSL_VERIFYHOST] = 0;
    }
    curl_setopt_array($ch, $options);
    $raw = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);
    if (false === $raw) {
        return [null, 'connection: ' . $curlError];
    }
    $answer = json_decode((string) $raw, true);
    $result = is_array($answer) ? (string) ($answer['result'] ?? '') : '';
    if (200 !== $status || !in_array($result, ['accepted', 'rejected', 'locked', 'disabled', 'unknown'], true)) {
        return [null, "$call: HTTP $status " . (is_array($answer) ? (string) ($answer['error'] ?? '') . ' ' . (string) ($answer['message'] ?? '') : substr((string) $raw, 0, 100))];
    }
    return [$answer, null];
}

/** Failed sign-ins per address (data/failures.json, locked while changed). */
function failures(string $ip, bool $failed): void
{
    $h = fopen(data_dir() . '/failures.json', 'c+');
    if (false === $h) {
        return;
    }
    flock($h, LOCK_EX);
    $data = json_decode((string) stream_get_contents($h), true) ?: [];
    $now = time();
    $data = array_filter($data, static fn ($list): bool => is_array($list) && [] !== array_filter($list, static fn ($t): bool => $t > $now - FAILURE_WINDOW));
    if ($failed) {
        $data[$ip][] = $now;
        $data[$ip] = array_slice(array_values(array_filter($data[$ip], static fn ($t): bool => $t > $now - FAILURE_WINDOW)), -MAX_FAILURES);
    } else {
        unset($data[$ip]);
    }
    ftruncate($h, 0);
    rewind($h);
    fwrite($h, (string) json_encode($data));
    flock($h, LOCK_UN);
    fclose($h);
}

function blocked(string $ip): bool
{
    $data = json_decode((string) @file_get_contents(data_dir() . '/failures.json'), true) ?: [];
    $recent = array_filter((array) ($data[$ip] ?? []), static fn ($t): bool => $t > time() - FAILURE_WINDOW);
    return count($recent) >= MAX_FAILURES;
}

function set_cookie(string $name, string $value, int $expires, string $path): void
{
    setcookie($name, $value, [
        'expires' => $expires, 'path' => $path, 'httponly' => true, 'samesite' => 'Lax',
        'secure' => 'https' === ($_SERVER['REQUEST_SCHEME'] ?? '') || !empty($_SERVER['HTTPS']),
    ]);
}

function security_headers(): void
{
    header('X-Frame-Options: DENY');
    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
}

function redirect(string $to): never
{
    header('Location: ' . $to, true, 303);
    exit;
}

function log_line(string $line): void
{
    error_log('sohobotp-gateway: ' . $line);
}

function page(array $site, string $title, string $body): never
{
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>' . e($title . ' · ' . $site['name']) . '</title><style>'
        . ':root{--bg:#f4f6fb;--card:#fff;--text:#172033;--muted:#5b6478;--accent:#1b5fd1;--bad:#b42318}'
        . '@media (prefers-color-scheme:dark){:root{--bg:#0f1420;--card:#182031;--text:#e7ebf3;--muted:#9aa4b8;--accent:#5b8ff0;--bad:#ff8a80}}'
        . '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text);padding:16px}'
        . 'main{width:100%;max-width:380px;background:var(--card);border-radius:14px;padding:28px;box-shadow:0 2px 10px rgba(0,0,0,.08)}'
        . 'h1{font-size:20px;margin:0 0 4px}.site{color:var(--muted);margin:0 0 16px}label{display:block;margin:14px 0 4px;font-weight:600}'
        . 'input{width:100%;padding:10px 12px;border:1px solid #c8cfdc;border-radius:8px;font:inherit;background:var(--card);color:var(--text)}'
        . 'button{margin-top:18px;width:100%;padding:11px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer}'
        . '.msg{padding:10px 12px;border-radius:8px;background:rgba(180,35,24,.1);color:var(--bad);margin-bottom:12px}a{color:var(--accent)}'
        . '.sites{padding-left:20px;max-height:60vh;overflow:auto}'
        . '</style></head><body><main><h1>' . e($title) . '</h1><p class="site">' . e($site['name']) . '</p>' . $body . '</main></body></html>';
    exit;
}
