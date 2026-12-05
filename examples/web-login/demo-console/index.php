<?php
/**
 * Demo "virtual infrastructure console": a stand-in for a web application that has its own
 * AD/LDAP login, like vSphere with an Active Directory identity source.
 *
 *  - the login page checks the AD user name and password with an LDAP bind (LDAPS)
 *  - only users listed in users.json may use the console (like roles given to AD users)
 *  - behind the SohobOTP login gateway the AD login must be the same person who entered the
 *    SohobOTP code (X-SohobOTP-User header), so one person cannot pass the code for another
 *
 * Test/demo only. Run: php -S 0.0.0.0:8000 index.php
 * Environment: LDAP_URI (ldaps://dc.sohob.test), LDAP_DOMAIN (sohob.test), LDAP_BASE_DN,
 *              CONSOLE_USERS (path of users.json), LDAP_CA (CA file; empty: certificate not checked)
 */
declare(strict_types=1);

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
if ('/favicon.ico' === $path) {
    http_response_code(404);
    return;
}

session_name('console_session');
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'path' => '/']);
session_start();
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; form-action 'self'");
header('Referrer-Policy: same-origin');

$domain = (string) (getenv('LDAP_DOMAIN') ?: 'sohob.test');
$gatewayUser = strtolower(trim((string) ($_SERVER['HTTP_X_SOHOBOTP_USER'] ?? '')));
$users = json_decode((string) @file_get_contents((string) (getenv('CONSOLE_USERS') ?: __DIR__ . '/users.json')), true) ?: [];
$users = array_change_key_case($users, CASE_LOWER);

function e(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function csrf(): string
{
    return $_SESSION['csrf'] ??= bin2hex(random_bytes(16));
}

/** DOMAIN\user, user@domain or user -> user */
function account(string $input): string
{
    $input = trim($input);
    if (str_contains($input, '\\')) {
        $input = substr($input, strrpos($input, '\\') + 1);
    }
    if (str_contains($input, '@')) {
        $input = substr($input, 0, strpos($input, '@'));
    }
    return strtolower($input);
}

/** @return array{0: bool, 1: string, 2: string} ok, reason, display name */
function ad_login(string $user, string $password, string $domain): array
{
    if ('' === $user || '' === $password || !preg_match('/^[a-z0-9._-]{1,64}$/', $user)) {
        return [false, 'bad', ''];
    }
    $ca = (string) getenv('LDAP_CA');
    ldap_set_option(null, LDAP_OPT_X_TLS_REQUIRE_CERT, '' === $ca ? LDAP_OPT_X_TLS_NEVER : LDAP_OPT_X_TLS_DEMAND);
    if ('' !== $ca) {
        ldap_set_option(null, LDAP_OPT_X_TLS_CACERTFILE, $ca);
    }
    $ldap = @ldap_connect((string) (getenv('LDAP_URI') ?: 'ldaps://dc.sohob.test'));
    if (false === $ldap) {
        return [false, 'unreachable', ''];
    }
    ldap_set_option($ldap, LDAP_OPT_PROTOCOL_VERSION, 3);
    ldap_set_option($ldap, LDAP_OPT_REFERRALS, 0);
    ldap_set_option($ldap, LDAP_OPT_NETWORK_TIMEOUT, 5);
    if (!@ldap_bind($ldap, $user . '@' . $domain, $password)) {
        $errno = ldap_errno($ldap);
        return [false, -1 === $errno ? 'unreachable' : 'bad', ''];
    }
    $name = $user;
    $base = (string) (getenv('LDAP_BASE_DN') ?: 'DC=' . str_replace('.', ',DC=', $domain));
    $found = @ldap_search($ldap, $base, '(sAMAccountName=' . ldap_escape($user, '', LDAP_ESCAPE_FILTER) . ')', ['displayName', 'cn']);
    if (false !== $found) {
        $entry = ldap_get_entries($ldap, $found);
        $name = (string) ($entry[0]['displayname'][0] ?? $entry[0]['cn'][0] ?? $user);
    }
    ldap_unbind($ldap);
    return [true, '', $name];
}

$error = null;
if ('/logout' === $path) {
    $_SESSION = [];
    session_destroy();
    // behind the gateway: also end the SohobOTP session
    header('Location: ' . ('' !== $gatewayUser ? '/_sohobotp/logout' : '/'), true, 303);
    return;
}
if ('POST' === ($_SERVER['REQUEST_METHOD'] ?? '') && '/login' === $path) {
    if (!hash_equals(csrf(), (string) ($_POST['csrf'] ?? ''))) {
        $error = 'The page expired. Try again.';
    } else {
        $user = account((string) ($_POST['user'] ?? ''));
        [$ok, $reason, $name] = ad_login($user, (string) ($_POST['password'] ?? ''), $domain);
        if (!$ok) {
            $error = 'unreachable' === $reason ? 'The directory server cannot be reached.' : 'Wrong user name or password.';
        } elseif ('' !== $gatewayUser && $gatewayUser !== $user) {
            $error = 'You confirmed your SohobOTP code as ' . $gatewayUser . '. Sign in with that account.';
        } elseif (!isset($users[$user])) {
            $error = 'Your AD account is valid, but it has no permission on this console. Ask an administrator.';
        } else {
            session_regenerate_id(true);
            $_SESSION['user'] = $user;
            $_SESSION['name'] = $name;
            $_SESSION['role'] = (string) $users[$user];
            error_log("console: $user signed in (AD password checked)");
            header('Location: /', true, 303);
            return;
        }
        error_log('console: sign-in refused for ' . $user . ($error ? " ($error)" : ''));
    }
}
$me = $_SESSION['user'] ?? null;
// the gateway session and the console session must belong to the same person
if (null !== $me && '' !== $gatewayUser && $gatewayUser !== $me) {
    $_SESSION = [];
    $me = null;
}

$vms = [
    ['web-01', 'Powered on', 'Ubuntu 24.04', 4, 8, 'esx-01', '10.10.1.21'],
    ['web-02', 'Powered on', 'Ubuntu 24.04', 4, 8, 'esx-02', '10.10.1.22'],
    ['db-01', 'Powered on', 'Windows Server 2025', 8, 32, 'esx-01', '10.10.2.10'],
    ['dc-01', 'Powered on', 'Windows Server 2025', 2, 8, 'esx-03', '10.10.0.5'],
    ['backup-01', 'Powered off', 'Debian 12', 2, 4, 'esx-03', '—'],
    ['monitor-01', 'Powered on', 'Rocky Linux 9', 2, 4, 'esx-02', '10.10.3.15'],
];
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Infra Console</title>
<style>
  :root { --bg:#f3f5f7; --panel:#fff; --ink:#1d2733; --muted:#5d6b7a; --line:#dde3ea; --top:#22303f; --accent:#0e8a7d; --bad:#b42318; }
  * { box-sizing:border-box; } body { margin:0; font:14px/1.5 system-ui, sans-serif; color:var(--ink); background:var(--bg); }
  .top { background:var(--top); color:#fff; display:flex; align-items:center; gap:16px; padding:0 20px; height:48px; }
  .top b { font-weight:600; letter-spacing:.3px; } .top .sp { flex:1; } .top a { color:#cfe; text-decoration:none; }
  .login { max-width:380px; margin:10vh auto; background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:28px; }
  .login h1 { font-size:20px; margin:0 0 4px; } .login p { color:var(--muted); margin:0 0 18px; }
  label { display:block; margin:12px 0 4px; font-weight:500; } input { width:100%; padding:9px 10px; border:1px solid var(--line); border-radius:6px; font:inherit; }
  button { margin-top:18px; width:100%; padding:10px; border:0; border-radius:6px; background:var(--accent); color:#fff; font:inherit; font-weight:600; cursor:pointer; }
  .err { background:#fdecea; color:var(--bad); border-radius:6px; padding:8px 10px; margin-bottom:8px; }
  .note { font-size:12px; color:var(--muted); margin-top:14px; }
  .wrap { display:grid; grid-template-columns:240px 1fr; min-height:calc(100vh - 48px); }
  nav { background:var(--panel); border-right:1px solid var(--line); padding:16px; } nav div { padding:4px 0; } nav .l2 { padding-left:16px; } nav .l3 { padding-left:32px; color:var(--muted); }
  main { padding:24px; } h2 { margin:0 0 16px; font-size:20px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:14px; } .card .n { font-size:24px; font-weight:600; }
  table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:8px; overflow:hidden; }
  th, td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--line); } th { background:#eef2f6; font-weight:600; }
  .on { color:var(--accent); } .off { color:var(--muted); }
</style>
</head>
<body>
<div class="top"><b>Infra Console</b><span class="sp"></span>
<?php if (null !== $me): ?><span><?= e($_SESSION['name']) ?> (<?= e($me) ?>@<?= e($domain) ?>) · <?= e($_SESSION['role']) ?></span> <a href="/logout">Sign out</a><?php endif; ?>
</div>
<?php if (null === $me): ?>
<form class="login" method="post" action="/login">
  <h1>Sign in</h1>
  <p>Use your Active Directory account (<?= e(strtoupper(explode('.', $domain)[0])) ?>).</p>
  <?php if (null !== $error): ?><div class="err" role="alert"><?= e($error) ?></div><?php endif; ?>
  <input type="hidden" name="csrf" value="<?= e(csrf()) ?>">
  <label for="u">User name</label><input id="u" name="user" autocomplete="username" value="<?= e('' !== $gatewayUser ? $gatewayUser : '') ?>" placeholder="user or <?= e($domain) ?>\user" required>
  <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required autofocus>
  <button type="submit">Sign in</button>
  <?php if ('' !== $gatewayUser): ?><div class="note">SohobOTP code already confirmed for <?= e($gatewayUser) ?>.</div><?php endif; ?>
</form>
<?php else: ?>
<div class="wrap">
  <nav><div><b>Datacenter-Main</b></div><div class="l2">Cluster-Prod</div><div class="l3">esx-01</div><div class="l3">esx-02</div><div class="l3">esx-03</div></nav>
  <main>
    <h2>Virtual machines</h2>
    <div class="cards">
      <div class="card"><div>Hosts</div><div class="n">3</div></div>
      <div class="card"><div>Virtual machines</div><div class="n"><?= count($vms) ?></div></div>
      <div class="card"><div>Powered on</div><div class="n"><?= count(array_filter($vms, fn ($v) => 'Powered on' === $v[1])) ?></div></div>
      <div class="card"><div>Signed in as</div><div class="n" style="font-size:16px"><?= e($me) ?></div></div>
    </div>
    <table>
      <tr><th>Name</th><th>State</th><th>Guest OS</th><th>CPU</th><th>Memory</th><th>Host</th><th>IP address</th></tr>
      <?php foreach ($vms as [$n, $s, $os, $cpu, $mem, $host, $ip]): ?>
      <tr><td><?= e($n) ?></td><td class="<?= 'Powered on' === $s ? 'on' : 'off' ?>"><?= e($s) ?></td><td><?= e($os) ?></td><td><?= $cpu ?> vCPU</td><td><?= $mem ?> GB</td><td><?= e($host) ?></td><td><?= e($ip) ?></td></tr>
      <?php endforeach; ?>
    </table>
  </main>
</div>
<?php endif; ?>
</body>
</html>
