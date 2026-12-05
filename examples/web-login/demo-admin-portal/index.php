<?php
/**
 * Demo admin portal that signs people in over RADIUS, like VMware Horizon, Citrix or a firewall
 * portal: the user types the AD user name and password on this page; SohobOTP answers with a
 * RADIUS Access-Challenge, and the page shows a pop-up asking for the code; the code goes back
 * with the challenge State. Only users listed in users.json may use the portal after that.
 *
 * Test/demo only. Run: php -S 0.0.0.0:8000 index.php
 * Environment: RADIUS_SERVER (sohobotp), RADIUS_PORT (1812), RADIUS_SECRET_FILE, PORTAL_USERS,
 *              NAS_ID (admin-portal-test)
 */
declare(strict_types=1);

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
if ('/favicon.ico' === $path) {
    http_response_code(404);
    return;
}
session_name('admin_portal_session');
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'path' => '/']);
session_start();
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; form-action 'self'");
header('Referrer-Policy: same-origin');
header('Cache-Control: no-store');

const CHALLENGE_SECONDS = 120;
$users = array_change_key_case(json_decode((string) @file_get_contents((string) (getenv('PORTAL_USERS') ?: __DIR__ . '/users.json')), true) ?: [], CASE_LOWER);

function e(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function csrf(): string
{
    return $_SESSION['csrf'] ??= bin2hex(random_bytes(16));
}

/** DOMAIN\user or user@domain -> user (what SohobOTP knows) */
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

/**
 * One RADIUS PAP Access-Request (RFC 2865), with Message-Authenticator (RFC 3579).
 * @return array{code: int, message: string, state: ?string}  code 2 accept, 3 reject, 11 challenge, 0 no answer
 */
function radius(string $user, string $password, ?string $state): array
{
    $secret = trim((string) @file_get_contents((string) getenv('RADIUS_SECRET_FILE')));
    if ('' === $secret) {
        return ['code' => 0, 'message' => 'RADIUS secret missing', 'state' => null];
    }
    $id = random_int(0, 255);
    $auth = random_bytes(16);
    // User-Password: padded to 16 bytes, XOR with MD5(secret + previous block)
    $pw = str_pad(substr($password, 0, 128), (int) (ceil(max(1, strlen($password)) / 16) * 16), "\0");
    $hidden = '';
    $prev = $auth;
    for ($i = 0; $i < strlen($pw); $i += 16) {
        $block = substr($pw, $i, 16) ^ md5($secret . $prev, true);
        $hidden .= $block;
        $prev = $block;
    }
    $attr = static fn (int $type, string $value): string => chr($type) . chr(strlen($value) + 2) . $value;
    $attrs = $attr(1, $user) . $attr(2, $hidden) . $attr(32, (string) (getenv('NAS_ID') ?: 'admin-portal-test')) . $attr(61, pack('N', 5));
    if (null !== $state) {
        $attrs .= $attr(24, $state);
    }
    $attrs .= $attr(80, str_repeat("\0", 16));
    $packet = chr(1) . chr($id) . pack('n', 20 + strlen($attrs)) . $auth . $attrs;
    $packet = substr($packet, 0, -16) . hash_hmac('md5', $packet, $secret, true);

    $sock = @stream_socket_client('udp://' . (getenv('RADIUS_SERVER') ?: 'sohobotp') . ':' . (getenv('RADIUS_PORT') ?: '1812'), $errno, $errstr, 3);
    if (false === $sock) {
        return ['code' => 0, 'message' => "RADIUS server unreachable ($errstr)", 'state' => null];
    }
    stream_set_timeout($sock, 5);
    $reply = '';
    for ($try = 0; $try < 2 && '' === $reply; $try++) {
        fwrite($sock, $packet);
        $reply = (string) fread($sock, 4096);
    }
    fclose($sock);
    if (strlen($reply) < 20 || ord($reply[1]) !== $id) {
        return ['code' => 0, 'message' => 'no answer from the RADIUS server', 'state' => null];
    }
    $len = unpack('n', substr($reply, 2, 2))[1];
    // Response Authenticator = MD5(Code + ID + Length + Request Authenticator + Attributes + Secret)
    if (!hash_equals(md5(substr($reply, 0, 4) . $auth . substr($reply, 20, $len - 20) . $secret, true), substr($reply, 4, 16))) {
        return ['code' => 0, 'message' => 'RADIUS answer with a wrong signature (shared secret?)', 'state' => null];
    }
    $out = ['code' => ord($reply[0]), 'message' => '', 'state' => null];
    for ($p = 20; $p + 2 <= $len;) {
        $t = ord($reply[$p]);
        $l = ord($reply[$p + 1]);
        if ($l < 2) {
            break;
        }
        $v = substr($reply, $p + 2, $l - 2);
        if (18 === $t) {
            $out['message'] .= $v;
        } elseif (24 === $t) {
            $out['state'] = $v;
        }
        $p += $l;
    }
    return $out;
}

function signed_in(string $user, array $users): ?string
{
    if (!isset($users[$user])) {
        return 'Your account is valid, but it has no role on this portal. Ask an administrator.';
    }
    session_regenerate_id(true);
    unset($_SESSION['pending']);
    $_SESSION['user'] = $user;
    $_SESSION['role'] = (string) $users[$user];
    error_log("admin-portal: $user signed in (AD password + SohobOTP code over RADIUS)");
    header('Location: /', true, 303);
    exit;
}

$error = null;
if ('/logout' === $path) {
    $_SESSION = [];
    session_destroy();
    header('Location: /', true, 303);
    return;
}
if ('POST' === ($_SERVER['REQUEST_METHOD'] ?? '')) {
    if (!hash_equals(csrf(), (string) ($_POST['csrf'] ?? ''))) {
        $error = 'The page expired. Try again.';
    } elseif ('/login' === $path) {
        // step 1: AD user name and password
        unset($_SESSION['pending']);
        $user = account((string) ($_POST['user'] ?? ''));
        $password = (string) ($_POST['password'] ?? '');
        if ('' === $user || '' === $password || !preg_match('/^[a-z0-9._-]{1,64}$/', $user)) {
            $error = 'Type your user name and password.';
        } else {
            $r = radius($user, $password, null);
            if (11 === $r['code'] && null !== $r['state']) {
                $_SESSION['pending'] = ['user' => $user, 'state' => base64_encode($r['state']), 'message' => $r['message'], 'until' => time() + CHALLENGE_SECONDS];
            } elseif (2 === $r['code']) {
                $error = signed_in($user, $users); // a server without challenge accepted it outright
            } else {
                $error = 0 === $r['code'] ? 'Sign-in is not available: ' . $r['message'] . '.' : 'Wrong user name or password.';
            }
        }
    } elseif ('/code' === $path) {
        // step 2: the code, with the State of the challenge
        $pending = $_SESSION['pending'] ?? null;
        unset($_SESSION['pending']); // one try per challenge, as RADIUS servers expect
        $code = preg_replace('/\s+/', '', (string) ($_POST['code'] ?? '')) ?? '';
        if (null === $pending || $pending['until'] < time()) {
            $error = 'The code request expired. Sign in again.';
        } elseif (!preg_match('/^[0-9]{6,8}$/', $code)) {
            $error = 'The code has 6 digits. Sign in again.';
        } else {
            $r = radius($pending['user'], $code, base64_decode($pending['state']));
            $error = 2 === $r['code'] ? signed_in($pending['user'], $users) : (0 === $r['code'] ? 'Sign-in is not available: ' . $r['message'] . '.' : 'Wrong code. Sign in again.');
        }
    }
}
$me = $_SESSION['user'] ?? null;
$pending = $_SESSION['pending'] ?? null;
if (null !== $pending && $pending['until'] < time()) {
    unset($_SESSION['pending']);
    $pending = null;
}
$servers = [
    ['esx-01.lab', 'Connected', 'ESXi 8.0 U3', 14, '62%', '48%'],
    ['esx-02.lab', 'Connected', 'ESXi 8.0 U3', 11, '41%', '55%'],
    ['esx-03.lab', 'Maintenance', 'ESXi 8.0 U3', 0, '0%', '3%'],
];
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lab Admin Portal</title>
<style>
  :root { --bg:#eef1f4; --panel:#fff; --ink:#18212b; --muted:#5b6876; --line:#d9e0e7; --top:#14324d; --accent:#1f6fb2; --bad:#b42318; }
  * { box-sizing:border-box; } body { margin:0; font:14px/1.5 system-ui, sans-serif; color:var(--ink); background:var(--bg); }
  .top { background:var(--top); color:#fff; display:flex; align-items:center; gap:16px; padding:0 20px; height:50px; }
  .top b { font-weight:600; } .top .sp { flex:1; } .top a { color:#bfe0ff; text-decoration:none; }
  .login { max-width:400px; margin:9vh auto; background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:30px; }
  .login h1 { font-size:21px; margin:0 0 4px; } .login p { color:var(--muted); margin:0 0 18px; }
  label { display:block; margin:12px 0 4px; font-weight:500; } input { width:100%; padding:9px 10px; border:1px solid var(--line); border-radius:6px; font:inherit; }
  button { margin-top:18px; width:100%; padding:10px; border:0; border-radius:6px; background:var(--accent); color:#fff; font:inherit; font-weight:600; cursor:pointer; }
  .err { background:#fdecea; color:var(--bad); border-radius:6px; padding:8px 10px; margin-bottom:8px; }
  .overlay { position:fixed; inset:0; background:rgba(10,20,30,.55); display:flex; align-items:center; justify-content:center; }
  .modal { width:min(360px, calc(100% - 32px)); background:var(--panel); border-radius:12px; padding:24px; box-shadow:0 12px 40px rgba(0,0,0,.25); }
  .modal h2 { margin:0 0 6px; font-size:18px; } .modal p { margin:0 0 6px; color:var(--muted); }
  .modal input { font-size:22px; letter-spacing:6px; text-align:center; } .modal a { display:block; text-align:center; margin-top:12px; color:var(--muted); }
  .wrap { padding:24px; max-width:1100px; margin:0 auto; } h2.t { margin:0 0 16px; font-size:20px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:14px; } .card .n { font-size:24px; font-weight:600; }
  table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); }
  th, td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--line); } th { background:#e8eef4; font-weight:600; }
</style>
</head>
<body>
<div class="top"><b>Lab Admin Portal</b><span class="sp"></span>
<?php if (null !== $me): ?><span><?= e($me) ?> · <?= e($_SESSION['role']) ?></span> <a href="/logout">Sign out</a><?php endif; ?>
</div>
<?php if (null === $me): ?>
<form class="login" method="post" action="/login">
  <h1>Sign in</h1>
  <p>Use your Active Directory account.</p>
  <?php if (null !== $error): ?><div class="err" role="alert"><?= e($error) ?></div><?php endif; ?>
  <input type="hidden" name="csrf" value="<?= e(csrf()) ?>">
  <label for="u">User name</label><input id="u" name="user" autocomplete="username" placeholder="SOHOB\user" required <?= null === $pending ? 'autofocus' : '' ?> value="<?= e(null !== $pending ? $pending['user'] : '') ?>">
  <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>
<?php if (null !== $pending): ?>
<div class="overlay" role="dialog" aria-modal="true" aria-labelledby="mt">
  <form class="modal" method="post" action="/code">
    <h2 id="mt">Verification code</h2>
    <p><?= e('' !== $pending['message'] ? $pending['message'] : 'Enter the code from your authenticator app') ?></p>
    <input type="hidden" name="csrf" value="<?= e(csrf()) ?>">
    <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required autofocus aria-label="Code">
    <button type="submit">Verify</button>
    <a href="/logout">Cancel</a>
  </form>
</div>
<?php endif; ?>
<?php else: ?>
<div class="wrap">
  <h2 class="t">Hosts</h2>
  <div class="cards">
    <div class="card"><div>Hosts</div><div class="n">3</div></div>
    <div class="card"><div>Running VMs</div><div class="n">25</div></div>
    <div class="card"><div>Signed in as</div><div class="n" style="font-size:16px"><?= e($me) ?></div></div>
    <div class="card"><div>Sign-in</div><div class="n" style="font-size:16px">AD password + SohobOTP</div></div>
  </div>
  <table>
    <tr><th>Host</th><th>State</th><th>Version</th><th>VMs</th><th>CPU</th><th>Memory</th></tr>
    <?php foreach ($servers as [$h, $s, $v, $n, $cpu, $mem]): ?>
    <tr><td><?= e($h) ?></td><td><?= e($s) ?></td><td><?= e($v) ?></td><td><?= $n ?></td><td><?= e($cpu) ?></td><td><?= e($mem) ?></td></tr>
    <?php endforeach; ?>
  </table>
</div>
<?php endif; ?>
</body>
</html>
