<?php
/**
 * End-to-end checks against a running portal (plain HTTP test server).
 *   php portal/tests/e2e.php http://127.0.0.1:8080 SUPERADMIN_TEMP_PASSWORD
 * Expects a fresh data folder with one super administrator "root" (created by the CLI).
 */
declare(strict_types=1);

if ('cli' !== PHP_SAPI) {
    exit;
}
define('PORTAL_ROOT', dirname(__DIR__));
require PORTAL_ROOT . '/src/bootstrap.php';

use Portal\Totp;

[$_, $base, $rootTemp] = $argv + [null, null, null];
$failures = 0;
$count = 0;
function check(string $name, bool $ok, string $detail = ''): void
{
    global $failures, $count;
    $count++;
    if (!$ok) {
        $failures++;
    }
    echo ($ok ? 'ok   ' : 'FAIL ') . $name . ($ok || '' === $detail ? '' : "  [$detail]") . "\n";
}

/** Minimal browser: cookie jar per instance, no automatic redirects. */
final class Browser
{
    public array $cookies = [];
    public ?string $bind = null; // source address (e.g. 127.0.0.5) for agent requests
    public int $status = 0;
    public array $headers = [];
    public string $body = '';

    public function __construct(private string $base)
    {
    }

    public function get(string $path, array $extraHeaders = []): self
    {
        return $this->request('GET', $path, null, $extraHeaders);
    }

    public function post(string $path, array $fields, array $extraHeaders = [], bool $withCsrf = true): self
    {
        if ($withCsrf && !isset($fields['_csrf'])) {
            $fields['_csrf'] = $this->csrf();
        }
        return $this->request('POST', $path, http_build_query($fields), $extraHeaders + ['Content-Type' => 'application/x-www-form-urlencoded']);
    }

    /** multipart/form-data POST with one file (and the CSRF token) */
    public function postFile(string $path, array $fields, string $fileField, string $file, string $fileName): self
    {
        $fields['_csrf'] ??= $this->csrf();
        $boundary = '----e2e' . bin2hex(random_bytes(8));
        $body = '';
        foreach ($fields as $name => $value) {
            $body .= "--$boundary\r\nContent-Disposition: form-data; name=\"$name\"\r\n\r\n$value\r\n";
        }
        $body .= "--$boundary\r\nContent-Disposition: form-data; name=\"$fileField\"; filename=\"$fileName\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            . file_get_contents($file) . "\r\n--$boundary--\r\n";
        return $this->request('POST', $path, $body, ['Content-Type' => 'multipart/form-data; boundary=' . $boundary]);
    }

    /** @param array<string, array{0: string, 1: string}> $files field => [path, file name] */
    public function postFiles(string $path, array $fields, array $files): self
    {
        $fields['_csrf'] ??= $this->csrf();
        $boundary = '----e2e' . bin2hex(random_bytes(8));
        $body = '';
        foreach ($fields as $name => $value) {
            $body .= "--$boundary\r\nContent-Disposition: form-data; name=\"$name\"\r\n\r\n$value\r\n";
        }
        foreach ($files as $field => [$file, $fileName]) {
            $body .= "--$boundary\r\nContent-Disposition: form-data; name=\"$field\"; filename=\"$fileName\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                . file_get_contents($file) . "\r\n";
        }
        return $this->request('POST', $path, $body . "--$boundary--\r\n", ['Content-Type' => 'multipart/form-data; boundary=' . $boundary]);
    }

    public function raw(string $method, string $path, ?string $body, array $headers): self
    {
        return $this->request($method, $path, $body, $headers);
    }

    public function csrf(): string
    {
        return preg_match('/name="_csrf" value="([0-9a-f]+)"/', $this->body, $m) ? $m[1] : '';
    }

    public function location(): string
    {
        return $this->headers['location'][0] ?? '';
    }

    private function request(string $method, string $path, ?string $body, array $headers): self
    {
        $ch = curl_init($this->base . $path);
        $lines = [];
        foreach ($headers as $name => $value) {
            $lines[] = "$name: $value";
        }
        if ([] !== $this->cookies) {
            $lines[] = 'Cookie: ' . implode('; ', array_map(static fn ($k, $v) => "$k=$v", array_keys($this->cookies), $this->cookies));
        }
        $this->headers = [];
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER     => $lines,
            CURLOPT_HEADERFUNCTION => function ($ch, string $line): int {
                if (str_contains($line, ':')) {
                    [$name, $value] = explode(':', $line, 2);
                    $this->headers[strtolower(trim($name))][] = trim($value);
                }
                return strlen($line);
            },
        ]);
        if (null !== $body) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        if (null !== $this->bind) {
            curl_setopt($ch, CURLOPT_INTERFACE, $this->bind);
        }
        $this->body = (string) curl_exec($ch);
        $this->status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        foreach ($this->headers['set-cookie'] ?? [] as $cookie) {
            [$pair] = explode(';', $cookie, 2);
            [$name, $value] = explode('=', $pair, 2);
            if ('' === $value || 'deleted' === $value) {
                unset($this->cookies[$name]);
            } else {
                $this->cookies[$name] = $value;
            }
        }
        return $this;
    }
}

function base32_decode(string $text): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split(strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $text))) as $char) {
        $bits .= str_pad(decbin(strpos($alphabet, $char)), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (8 === strlen($byte)) {
            $out .= chr(bindec($byte));
        }
    }
    return $out;
}

/** Wait until the next TOTP step so a fresh (never used) code is available. */
function next_code(string $secret, ?int &$lastStep): string
{
    while (null !== $lastStep && intdiv(time(), 30) <= $lastStep) {
        usleep(250_000);
    }
    $lastStep = intdiv(time(), 30);
    return Totp::code($secret, $lastStep);
}

/** A code that is wrong now and stays wrong: the engine also accepts the codes of the next and last 10 minutes. */
function wrong_code(string $secret): string
{
    $near = array_map(static fn (int $step): string => Totp::code($secret, intdiv(time(), 30) + $step), range(-30, 30));
    for ($code = '000000'; in_array($code, $near, true); $code = sprintf('%06d', (int) $code + 1));
    return $code;
}

/** Password -> enrol -> forced password change. Returns the TOTP secret. */
function first_sign_in(Browser $b, string $user, string $temp, string $newPassword, ?int &$step): string
{
    $b->get('/portal/index.php');
    $b->post('/portal/index.php?r=login', ['username' => $user, 'password' => $temp]);
    check("$user: password step redirects to enrolment", 303 === $b->status && str_contains($b->location(), 'r=enroll'), (string) $b->status);
    $b->get('/portal/index.php?r=enroll');
    check("$user: enrolment shows QR code", str_contains($b->body, 'data:image/svg+xml;base64,'));
    preg_match('/<p class="secret"><code>([A-Z2-7 ]+)<\/code>/', $b->body, $m);
    $secret = base32_decode($m[1] ?? '');
    check("$user: enrolment shows manual key", 20 === strlen($secret));
    $b->post('/portal/index.php?r=enroll', ['code' => '000000' === Totp::code($secret, intdiv(time(), 30)) ? '111111' : '000000']);
    check("$user: wrong enrolment code refused", 401 === $b->status);
    $b->post('/portal/index.php?r=enroll', ['code' => next_code($secret, $step)]);
    check("$user: enrolment completes, password change forced", 303 === $b->status && str_contains($b->location(), 'r=password'), $b->location());
    $b->get('/portal/index.php?r=dashboard');
    check("$user: other pages blocked until password changed", 303 === $b->status && str_contains($b->location(), 'r=password'));
    $b->get('/portal/index.php?r=password');
    $b->post('/portal/index.php?r=password', ['current_password' => $temp, 'new_password' => 'short', 'confirm_password' => 'short']);
    check("$user: weak password refused", 200 === $b->status && str_contains($b->body, 'at least'));
    $b->post('/portal/index.php?r=password', ['current_password' => $temp, 'new_password' => $newPassword, 'confirm_password' => $newPassword]);
    check("$user: password changed", 303 === $b->status && str_contains($b->location(), 'r=dashboard'), $b->location());
    return $secret;
}

$rootStep = null;
$helperStep = null;

// ---------------------------------------------------------------- basics
$root = new Browser($base);
$root->get('/portal/index.php');
check('login page served', 200 === $root->status && str_contains($root->body, 'name="password"'));
$csp = $root->headers['content-security-policy'][0] ?? '';
check('CSP forbids inline script and framing', str_contains($csp, "script-src 'self'") && str_contains($csp, "frame-ancestors 'none'"));
check('nosniff, DENY, no-store headers', ($root->headers['x-content-type-options'][0] ?? '') === 'nosniff'
    && ($root->headers['x-frame-options'][0] ?? '') === 'DENY' && ($root->headers['cache-control'][0] ?? '') === 'no-store');
$cookie = implode(' ', $root->headers['set-cookie'] ?? []);
check('session cookie HttpOnly + SameSite=Strict', str_contains($cookie, 'HttpOnly') && str_contains($cookie, 'SameSite=Strict'), $cookie);

$attacker = new Browser($base);
$attacker->cookies['motp_portal'] = 'attackerchosensessionid0123456789abcdef';
$attacker->get('/portal/index.php');
check('unknown session id refused (strict mode)', ($attacker->cookies['motp_portal'] ?? '') !== 'attackerchosensessionid0123456789abcdef');

$root->post('/portal/index.php?r=login', ['username' => 'root', 'password' => $rootTemp], [], false);
check('POST without CSRF token refused', 400 === $root->status);
$root->get('/portal/index.php');
$root->post('/portal/index.php?r=login', ['username' => 'root', 'password' => $rootTemp], ['Origin' => 'https://evil.example']);
check('POST from foreign origin refused', 400 === $root->status);
$root->get('/portal/index.php');
$root->post('/portal/index.php?r=login', ['username' => 'root', 'password' => 'wrong password here']);
check('wrong password refused with generic message', 401 === $root->status && str_contains($root->body, 'Sign-in failed'));
$root->post('/portal/index.php?r=login', ['username' => 'nobody', 'password' => 'whatever']);
check('unknown user gets the same message', 401 === $root->status && str_contains($root->body, 'Sign-in failed'));

// ---------------------------------------------------------------- root first sign-in
$before = $root->cookies['motp_portal'] ?? '';
$rootSecret = first_sign_in($root, 'root', $rootTemp, 'Superuser portal passphrase 2026', $rootStep);
check('session id changed after sign-in', ($root->cookies['motp_portal'] ?? '') !== $before);
$root->get('/portal/index.php?r=dashboard');
check('dashboard shows multiOTP counts', 200 === $root->status && str_contains($root->body, 'Active users') && !str_contains($root->body, 'could not be read'));
check('super admin sees Administrators menu', str_contains($root->body, 'r=admins'));

// ---------------------------------------------------------------- create helpdesk admin
$root->get('/portal/index.php?r=admin-new');
$root->post('/portal/index.php?r=admin-new', ['username' => 'helper', 'display_name' => 'Help <b>Desk</b>', 'email' => '', 'role' => 'helpdesk', 'mfa' => 'enroll']);
preg_match('/<p class="secret"><code>([A-Za-z2-9-]+)<\/code>/', $root->body, $m);
$helperTemp = $m[1] ?? '';
check('admin created, temporary password shown once', 200 === $root->status && '' !== $helperTemp);
$root->get('/portal/index.php?r=admins');
check('display name is HTML-escaped', str_contains($root->body, 'Help &lt;b&gt;Desk&lt;/b&gt;'));
check('admin list shows helper', str_contains($root->body, '>helper</a>'));
$root->post('/portal/index.php?r=admin-new', ['username' => 'helper', 'role' => 'helpdesk', 'mfa' => 'enroll']);
check('duplicate admin refused', str_contains($root->body, 'already exists'));

// self-protection
$root->get('/portal/index.php?r=admins');
$rootAdmins = $root->body;
preg_match_all('/<a href="index.php\?r=admin-edit&amp;id=([0-9a-f]{16})">([a-z]+)<\/a>/', $rootAdmins, $rows, PREG_SET_ORDER);
$ids = [];
foreach ($rows as $row) {
    $ids[$row[2]] = $row[1];
}
$root->post('/portal/index.php?r=admin-action', ['id' => $ids['root'] ?? '', 'op' => 'disable']);
$root->get('/portal/index.php?r=admins');
check('cannot disable own account', str_contains($root->body, 'cannot disable your own account'));
$root->post('/portal/index.php?r=admin-edit&id=' . ($ids['root'] ?? ''), ['display_name' => '', 'email' => '', 'role' => 'auditor', 'mfa_user' => '']);
check('last super admin keeps its role', str_contains($root->body, 'last active super administrator'));

// ---------------------------------------------------------------- helpdesk permissions
$helper = new Browser($base);
$helperSecret = first_sign_in($helper, 'helper', $helperTemp, 'Helpdesk passphrase 2026!', $helperStep);
$helper->get('/portal/index.php?r=admins');
check('helpdesk cannot open Administrators', 403 === $helper->status);
$helper->get('/portal/index.php?r=audit');
check('helpdesk cannot open audit trail', 403 === $helper->status);
$helper->get('/portal/index.php?r=dashboard');
check('helpdesk menu hides Administrators', 200 === $helper->status && !str_contains($helper->body, 'r=admins'));
$helper->post('/portal/index.php?r=admin-action', ['id' => $ids['root'] ?? '', 'op' => 'reset-password']);
check('helpdesk cannot run admin actions', 403 === $helper->status);

// ---------------------------------------------------------------- lockout and unlock
$bad = new Browser($base);
for ($i = 0; $i < 5; $i++) {
    $bad->get('/portal/index.php');
    $bad->post('/portal/index.php?r=login', ['username' => 'helper', 'password' => 'not the password ' . $i]);
}
$bad->get('/portal/index.php');
$bad->post('/portal/index.php?r=login', ['username' => 'helper', 'password' => 'Helpdesk passphrase 2026!']);
check('account locked after 5 failures, even with right password', 401 === $bad->status);
$root->get('/portal/index.php?r=admins');
check('admin list shows lock', str_contains($root->body, '>locked</span>'));
$root->post('/portal/index.php?r=admin-action', ['id' => $ids['helper'] ?? '', 'op' => 'unlock']);
check('unlock accepted', 303 === $root->status);
$bad->get('/portal/index.php');
$bad->post('/portal/index.php?r=login', ['username' => 'helper', 'password' => 'Helpdesk passphrase 2026!']);
check('unlocked account reaches MFA step', 303 === $bad->status && str_contains($bad->location(), 'r=mfa'));
$bad->get('/portal/index.php?r=mfa');
$bad->post('/portal/index.php?r=mfa', ['code' => '12345']);
check('bad MFA code refused', 401 === $bad->status);

// ---------------------------------------------------------------- session revocation
$root->get('/portal/index.php?r=admins');
$root->post('/portal/index.php?r=admin-action', ['id' => $ids['helper'] ?? '', 'op' => 'revoke-sessions']);
check('revoke accepted', 303 === $root->status);
$helper->get('/portal/index.php?r=dashboard');
check('revoked session is signed out', str_contains($helper->body, 'name="password"') && str_contains($helper->body, 'signed out because'));

// ---------------------------------------------------------------- MFA replay on second sign-in
$again = new Browser($base);
$again->get('/portal/index.php');
$again->post('/portal/index.php?r=login', ['username' => 'root', 'password' => 'Superuser portal passphrase 2026']);
check('root second sign-in reaches MFA', 303 === $again->status && str_contains($again->location(), 'r=mfa'));
$again->get('/portal/index.php?r=mfa');
$again->post('/portal/index.php?r=mfa', ['code' => Totp::code($rootSecret, (int) $rootStep)]);
check('already used TOTP code refused', 401 === $again->status);
$again->post('/portal/index.php?r=mfa', ['code' => next_code($rootSecret, $rootStep)]);
check('fresh TOTP code accepted', 303 === $again->status && str_contains($again->location(), 'r=dashboard'), $again->location());

// ---------------------------------------------------------------- audit trail
$root->get('/portal/index.php?r=audit');
check('audit trail lists actions', 200 === $root->status && str_contains($root->body, 'admin.create') && str_contains($root->body, 'auth.mfa_enrolled'));
check('audit chain verified', str_contains($root->body, 'hash chain unbroken'));
check('audit records CSRF rejection', str_contains($root->body, 'security.csrf_rejected'));
check('no password in audit page', !str_contains($root->body, $helperTemp) && !str_contains($root->body, 'Helpdesk passphrase'));
$root->get('/portal/index.php?r=audit&result=denied');
check('audit filter by result', str_contains($root->body, 'access.denied') && !str_contains($root->body, '>success<'));

// ---------------------------------------------------------------- logout
$root->get('/portal/index.php?r=dashboard');
$root->post('/portal/index.php?r=logout', []);
$root->get('/portal/index.php?r=dashboard');
check('signed out after logout', 200 === $root->status && str_contains($root->body, 'name="password"'));

// ---------------------------------------------------------------- source files not served
foreach (['/portal/src/App.php', '/portal/templates/login.php', '/portal/bin/portal-admin.php'] as $path) {
    $probe = (new Browser($base))->get($path);
    check("$path does not execute or leak", !str_contains($probe->body, 'namespace Portal') && !str_contains($probe->body, 'Sign-in') && strlen(trim($probe->body)) < 200, (string) $probe->status);
}

// ---------------------------------------------------------------- legacy multiotp.server.php fixes
$legacy = (new Browser($base))->raw('POST', '/multiotp.server.php', '{"c":"getSalt","sid":"fixedbyattacker123"}', ['Prefer' => 'api=vuejs', 'Content-Type' => 'application/json', 'Origin' => 'https://evil.example']);
check('legacy API: foreign origin gets no CORS grant', !isset($legacy->headers['access-control-allow-origin']), json_encode($legacy->headers['access-control-allow-origin'] ?? []));
check('legacy API: client-supplied sid not adopted', ($legacy->cookies['cookid'] ?? '') !== '' && ($legacy->cookies['cookid'] ?? '') !== 'fixedbyattacker123', json_encode($legacy->cookies));

// =================================================================== STAGE 2
echo "\n-- stage 2: users, tokens, directory\n";

/** The multiOTP engine's own verdict for a login (0 = accepted), as RADIUS would get it. */
function engine_check(string $user, string $code): int
{
    Portal\MultiotpService::reset();
    $engine = Portal\MultiotpService::get();
    $engine->SetUser($user);
    return (int) $engine->CheckToken($code);
}

/** Wait for a background job (run by the worker) to finish; returns its final status. */
function wait_job(Browser $b, string $id, int $timeout = 90): string
{
    $until = time() + $timeout;
    do {
        $b->get('/portal/index.php?r=job-status&id=' . $id);
        $status = json_decode($b->body, true)['status'] ?? 'unknown';
        if (!in_array($status, ['queued', 'running'], true)) {
            return $status;
        }
        usleep(500_000);
    } while (time() < $until);
    return 'timeout';
}

function job_id(Browser $b): string
{
    return preg_match('/[?&]id=([0-9]{14}-[0-9a-f]{8})/', $b->location(), $m) ? $m[1] : '';
}

$admin = $again; // root, signed in

// ---------------------------------------------------------------- local user + software token
$admin->get('/portal/index.php?r=users');
check('users page served', 200 === $admin->status && str_contains($admin->body, 'New user'));
$admin->get('/portal/index.php?r=user-new');
$admin->post('/portal/index.php?r=user-new', ['user' => 'contractor.eve', 'display_name' => 'Eve <Contractor>', 'email' => 'eve@example.test', 'token_serial' => '']);
preg_match('/<p class="secret"><code>([A-Z2-7 ]+)<\/code>/', $admin->body, $m);
$eveSecret = base32_decode($m[1] ?? '');
Portal\MultiotpService::reset();
$eveUri = (string) Portal\MultiotpService::get()->GetUserTokenUrlLink('contractor.eve');
check('QR code: authenticator apps show SohobOTP, not multiOTP', str_starts_with($eveUri, 'otpauth://totp/SohobOTP:') && !str_contains(strtolower($eveUri), 'multiotp'), substr($eveUri, 0, 60));
check('user created, enrolment QR shown once', 200 === $admin->status && str_contains($admin->body, 'data:image/svg+xml;base64,') && 20 === strlen($eveSecret));
$eveStep = intdiv(time(), 30);
check('enrolled seed works in the multiOTP engine', 0 === engine_check('contractor.eve', Totp::code($eveSecret, $eveStep)));
check('same code refused a second time (engine replay protection)', 0 !== engine_check('contractor.eve', Totp::code($eveSecret, $eveStep)));
$admin->get('/portal/index.php?r=user&u=contractor.eve');
check('user detail page escapes data', 200 === $admin->status && str_contains($admin->body, 'Eve &lt;Contractor&gt;'));
check('user detail never shows the seed', !str_contains($admin->body, trim(Totp::base32($eveSecret))));
$admin->post('/portal/index.php?r=user-new', ['user' => 'contractor.eve', 'token_serial' => '']);
check('duplicate user refused', str_contains($admin->body, 'already exists'));
$admin->post('/portal/index.php?r=user-new', ['user' => '../etc/passwd', 'token_serial' => '']);
check('invalid username refused', str_contains($admin->body, 'Usernames are'));

// recovery codes
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'recovery-codes']);
preg_match_all('/<li><code>(\d{4}) (\d{4})<\/code><\/li>/', $admin->body, $codes, PREG_SET_ORDER);
check('10 recovery codes shown', 10 === count($codes));
$recovery = ($codes[0][1] ?? '') . ($codes[0][2] ?? '');
check('recovery code accepted by the engine', 0 === engine_check('contractor.eve', $recovery));
check('recovery code is single use', 0 !== engine_check('contractor.eve', $recovery));

// disable / enable / unlock
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'disable']);
$fresh = next_code($eveSecret, $eveStep);
check('disabled user refused by the engine', 0 !== engine_check('contractor.eve', $fresh));
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'enable']);
Portal\MultiotpService::reset();
Portal\MultiotpService::get()->LockUser('contractor.eve');
$admin->get('/portal/index.php?r=users&status=locked');
check('locked filter lists the locked user', str_contains($admin->body, '>contractor.eve</a>'));
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'unlock']);
check('unlocked user accepted again', 0 === engine_check('contractor.eve', next_code($eveSecret, $eveStep)));

// edit
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'save', 'display_name' => 'Eve Example', 'email' => 'eve@example.test', 'sms' => '', 'description' => 'Contractor', 'group' => '']);
$admin->get('/portal/index.php?r=user&u=contractor.eve');
check('user edited', str_contains($admin->body, 'value="Eve Example"'));

// ---------------------------------------------------------------- hardware tokens
$admin->get('/portal/index.php?r=tokens');
check('tokens page served', 200 === $admin->status && str_contains($admin->body, 'Import tokens'));
$csv = sys_get_temp_dir() . '/tokens-' . getmypid() . '.csv';
copy(PORTAL_ROOT . '/../oath/test-tokens.csv', $csv);
$ch = curl_init($base . '/portal/index.php?r=token-import');
curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true,
    CURLOPT_HTTPHEADER => ['Cookie: ' . implode('; ', array_map(static fn ($k, $v) => "$k=$v", array_keys($admin->cookies), $admin->cookies))],
    CURLOPT_POSTFIELDS => ['_csrf' => $admin->csrf(), 'password' => '', 'token_file' => new CURLFile($csv, 'text/csv', 'test-tokens.csv')]]);
curl_exec($ch);
$admin->get('/portal/index.php?r=tokens');
preg_match_all('/<td><code>([^<]+)<\/code><\/td>/', $admin->body, $serials);
check('token file imported', count($serials[1]) >= 1, (string) count($serials[1]));
$serial = $serials[1][0] ?? '';
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'assign-token', 'serial' => $serial]);
$admin->get('/portal/index.php?r=user&u=contractor.eve');
check('hardware token assigned', str_contains($admin->body, 'Hardware token <code>' . e($serial)));
$admin->get('/portal/index.php?r=tokens');
$admin->post('/portal/index.php?r=token-action', ['op' => 'delete', 'serial' => $serial]);
$admin->get('/portal/index.php?r=tokens');
check('assigned token cannot be deleted', str_contains($admin->body, 'Remove it from the user first'));
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'remove-token']);
$admin->get('/portal/index.php?r=user&u=contractor.eve');
check('hardware token removed', str_contains($admin->body, 'Software (TOTP)'));

// ---------------------------------------------------------------- bulk
$admin->get('/portal/index.php?r=user-new');
$admin->post('/portal/index.php?r=user-new', ['user' => 'temp.one', 'token_serial' => '']);
$admin->get('/portal/index.php?r=users');
check('users page: filter chips and the local accounts group', str_contains($admin->body, 'Needs setup <span class="chip-count">') && str_contains($admin->body, 'Local accounts'));
$admin->get('/portal/index.php?r=users&status=setup');
check('needs setup lists a user who never signed in, not one who did', str_contains($admin->body, '>temp.one</a>') && str_contains($admin->body, 'Not set up yet') && !str_contains($admin->body, '>contractor.eve</a>'));
$admin->get('/portal/index.php?r=users');
$admin->post('/portal/index.php?r=user-bulk', ['op' => 'disable', 'users' => ['temp.one', 'contractor.eve']]);
$admin->get('/portal/index.php?r=users&status=disabled');
check('bulk disable', str_contains($admin->body, '>temp.one</a>') && str_contains($admin->body, '>contractor.eve</a>'));
$admin->get('/portal/index.php?r=users');
check('"All" leaves disabled users out (they have their own chip)', !str_contains($admin->body, '>temp.one</a>') && str_contains($admin->body, 'Disabled <span class="chip-count">2</span>'));
$admin->post('/portal/index.php?r=user-bulk', ['op' => 'delete', 'users' => ['temp.one']]);
$admin->get('/portal/index.php?r=users');
check('bulk delete', !str_contains($admin->body, '>temp.one</a>'));

// ---------------------------------------------------------------- directory settings
$directoryForm = [
    'enabled' => '1', 'server_type' => '2', 'domain_controllers' => 'ldap', 'port' => '389', 'network_timeout' => '5',
    'tls_reqcert' => 'never', 'base_dn' => 'dc=example,dc=test', 'users_dn' => 'ou=people,dc=example,dc=test',
    'bind_dn' => 'cn=multiotp-sync,ou=service,dc=example,dc=test',
    'account_suffix' => '', 'in_groups' => '', 'ldap_filter' => '', 'without2fa_groups' => '', 'cn_identifier' => '',
    'group_attribute' => '', 'group_cn_identifier' => '', 'synced_user_attribute' => '', 'language_attribute' => '',
    'default_algorithm' => 'totp', 'delete_retention_days' => '30', 'schedule_minutes' => '60',
];
$admin->get('/portal/index.php?r=directory');
check('directory page served', 200 === $admin->status && str_contains($admin->body, 'Test connection'));
$admin->post('/portal/index.php?r=directory-save', ['bind_password' => 'wrong-password'] + $directoryForm);
check('directory settings saved', 303 === $admin->status);
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-test', []);
check('wrong service password: test fails and says why', str_contains($admin->body, 'alert-error') && str_contains($admin->body, 'bind failed') && str_contains($admin->body, 'wrong user name or password'));
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', ['bind_password' => 'sync-test-password'] + $directoryForm);
$admin->get('/portal/index.php?r=directory');
check('password field never echoes the password', !str_contains($admin->body, 'sync-test-password') && str_contains($admin->body, 'Stored encrypted'));
$admin->post('/portal/index.php?r=directory-test', []);
check('test connection succeeds', str_contains($admin->body, 'Connected and authenticated'));
// a full DN with an account suffix: the test used to bind as "<DN>@example.test" (wrong password)
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', ['account_suffix' => '@example.test'] + $directoryForm);
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-test', []);
check('test connection: the account suffix is not added to a full DN', str_contains($admin->body, 'Connected and authenticated') && str_contains($admin->body, 'cn=multiotp-sync,ou=service,dc=example,dc=test, on'), strip_tags(substr($admin->body, strpos($admin->body, 'alert') ?: 0, 300)));
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', $directoryForm);
$config = implode('', array_map('file_get_contents', glob(getenv('MULTIOTP_ETC_DIR') . '/config/*') ?: []));
check('service password not in multiOTP config', '' !== $config && !str_contains($config, 'sync-test-password'));
check('service password not in portal files in clear', !str_contains((string) file_get_contents(Portal\Config::dataDir() . '/directory.json'), 'sync-test'));

// preview through the worker
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-run', ['op' => 'preview']);
$previewId = job_id($admin);
check('preview queued', '' !== $previewId, $admin->location());
check('preview finished in the worker', 'succeeded' === wait_job($admin, $previewId));
$admin->get('/portal/index.php?r=job&id=' . $previewId);
check('preview shows 4 users to create, nothing changed', str_contains($admin->body, '4 user(s) found') && str_contains($admin->body, '<td>alice</td>'));
$admin->get('/portal/index.php?r=users&status=synced');
check('preview did not create users', !str_contains($admin->body, '>alice</a>'));

// sync through the worker
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-run', ['op' => 'sync']);
$syncId = job_id($admin);
check('sync finished in the worker', 'succeeded' === wait_job($admin, $syncId));
$admin->get('/portal/index.php?r=job&id=' . $syncId);
check('sync result lists created users', str_contains($admin->body, '<strong>Created:</strong> alice, bob, carol, dave'), strip_tags(substr($admin->body, strpos($admin->body, 'Created') ?: 0, 200)));
$admin->get('/portal/index.php?r=users&status=synced');
check('synced users listed as from directory', str_contains($admin->body, '>alice</a>') && str_contains($admin->body, '>dave</a>'));
check('directory users grouped under their domain', str_contains($admin->body, '<strong>example.test</strong>'));
$admin->get('/portal/index.php?r=user&u=alice');
check('synced user shows its DN', str_contains($admin->body, 'uid=alice,ou=people,dc=example,dc=test'));

// group lists crash the engine with generic LDAP: the portal refuses them
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', ['in_groups' => 'mfa-users'] + $directoryForm);
check('group list refused for generic LDAP', 200 === $admin->status && str_contains($admin->body, 'only supported for Active Directory'));

// narrow the scope to the mfa-users group: dave leaves the scope and must be disabled
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', ['ldap_filter' => '(&(objectClass=posixAccount)({cn_identifier}={username})(memberOf=cn=mfa-users,ou=groups,dc=example,dc=test))'] + $directoryForm);
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-run', ['op' => 'sync']);
$syncId = job_id($admin);
check('second sync finished', 'succeeded' === wait_job($admin, $syncId));
$admin->get('/portal/index.php?r=job&id=' . $syncId);
check('user out of scope disabled', str_contains($admin->body, '<strong>Disabled:</strong> dave'));
Portal\MultiotpService::reset();
check('engine agrees dave is disabled', 0 === (int) Portal\MultiotpService::get()->GetUserActivated('dave'));
$admin->get('/portal/index.php?r=directory');
check('directory page shows last sync', str_contains($admin->body, '1 disabled'));
$admin->get('/portal/index.php?r=dashboard');
check('dashboard shows directory sync', str_contains($admin->body, 'Directory synchronisation') && str_contains($admin->body, 'manual only'));

// a search AD/LDAP refuses (OU that does not exist, broken filter, wrong base DN): the test says
// which setting is wrong, and the sync stops with the directory's reason instead of crashing
// (ldap_parse_result(false)) or reading the refusal as "no users" and disabling everybody
$scopeFilter = '(&(objectClass=posixAccount)({cn_identifier}={username})(memberOf=cn=mfa-users,ou=groups,dc=example,dc=test))';
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', ['users_dn' => 'ou=nobody,dc=example,dc=test', 'ldap_filter' => $scopeFilter] + $directoryForm);
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-test', []);
check('test connection: a Users OU that does not exist is named', str_contains($admin->body, 'alert-error') && str_contains($admin->body, 'Users OU / DN &quot;ou=nobody,dc=example,dc=test&quot; does not exist'), strip_tags(substr($admin->body, strpos($admin->body, 'alert') ?: 0, 300)));
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-run', ['op' => 'sync']);
$syncId = job_id($admin);
check('sync with a refused user search fails', 'failed' === wait_job($admin, $syncId));
$admin->get('/portal/index.php?r=job&id=' . $syncId);
check('failed sync says what the directory answered, no PHP error', str_contains($admin->body, 'user search in') && str_contains($admin->body, 'ou=nobody') && !str_contains($admin->body, 'ldap_parse_result'), strip_tags(substr($admin->body, strpos($admin->body, 'alert') ?: 0, 400)));
Portal\MultiotpService::reset();
check('refused search disabled nobody', 1 === (int) Portal\MultiotpService::get()->GetUserActivated('alice') && 1 === (int) Portal\MultiotpService::get()->GetUserActivated('bob'));
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', ['ldap_filter' => '(&(objectClass=posixAccount'] + $directoryForm);
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-test', []);
check('test connection: a broken LDAP filter is named', str_contains($admin->body, 'LDAP filter is refused'), strip_tags(substr($admin->body, strpos($admin->body, 'alert') ?: 0, 300)));
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', ['base_dn' => 'dc=nowhere,dc=test', 'users_dn' => ''] + $directoryForm);
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-test', []);
check('test connection: a base DN that does not exist is named', str_contains($admin->body, 'base DN &quot;dc=nowhere,dc=test&quot; does not exist'), strip_tags(substr($admin->body, strpos($admin->body, 'alert') ?: 0, 300)));
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-save', ['ldap_filter' => $scopeFilter] + $directoryForm);
$admin->get('/portal/index.php?r=directory');
$admin->post('/portal/index.php?r=directory-test', []);
check('test connection: base DN, Users OU and filter accepted', str_contains($admin->body, 'Connected and authenticated') && str_contains($admin->body, 'the Users OU and the LDAP filter are accepted'), strip_tags(substr($admin->body, strpos($admin->body, 'alert') ?: 0, 300)));

// ---------------------------------------------------------------- self-service "Set up my code" (enrol.php)
$user = new Browser($base);
$user->get('/portal/enrol.php');
check('self-service: closed by default, says to ask IT', 200 === $user->status && str_contains($user->body, 'not open at the moment') && !str_contains($user->body, 'name="password"'));
$admin->get('/portal/index.php?r=self-service');
check('self-service: settings page, link shown', 200 === $admin->status && str_contains($admin->body, '/portal/enrol.php') && str_contains($admin->body, 'closed'));
$admin->post('/portal/index.php?r=self-service', ['enabled' => '1', 'days' => '0', 'networks' => '']);
check('self-service: 0 days refused', 200 === $admin->status && str_contains($admin->body, '1 to 90 days'));
$admin->get('/portal/index.php?r=self-service');
$admin->post('/portal/index.php?r=self-service', ['enabled' => '1', 'days' => '7', 'networks' => "10.99.0.0/16"]);
$user->get('/portal/enrol.php');
check('self-service: only from listed networks', str_contains($user->body, 'only available from the company network'));
$admin->get('/portal/index.php?r=self-service');
$admin->post('/portal/index.php?r=self-service', ['enabled' => '1', 'days' => '7', 'networks' => "127.0.0.0/8\n10.99.0.0/16"]);
check('self-service: opened (admin action audited)', 303 === $admin->status && str_contains((string) file_get_contents(Portal\Config::auditFile()), 'self_enrol.settings'));
$user->get('/portal/enrol.php');
check('self-service: sign-in form for users, own cookie (not the admin session)', str_contains($user->body, 'name="password"') && isset($user->cookies['sohobotp_enrol']) && !isset($user->cookies['motp_portal']));
$user->post('/portal/enrol.php', ['step' => 'login', 'username' => 'carol', 'password' => 'wrong-password']);
check('self-service: wrong directory password refused', 400 === $user->status && str_contains($user->body, 'not correct'));
$user->post('/portal/enrol.php', ['step' => 'login', 'username' => 'nobody-here', 'password' => 'x']);
check('self-service: unknown user gets the same message (no account probing)', 400 === $user->status && str_contains($user->body, 'not correct'));
$user->post('/portal/enrol.php', ['step' => 'login', 'username' => 'root', 'password' => (string) $rootTemp]);
check('self-service: a portal administrator account is not a directory user', 400 === $user->status && str_contains($user->body, 'not correct'));
$carolBefore = (new Portal\Users())->get('carol');
$user->post('/portal/enrol.php', ['step' => 'login', 'username' => 'EXAMPLE\\Carol', 'password' => 'carol-test-password']);
check('self-service: directory password accepted (domain prefix and case ignored)', 303 === $user->status);
$user->get('/portal/enrol.php');
preg_match('/<code>([A-Z2-7 ]{20,})<\/code>/', $user->body, $m);
$carolSeed = base32_decode($m[1] ?? '');
check('self-service: QR code and key shown, nothing changed yet', str_contains($user->body, 'class="qr"') && 20 === strlen($carolSeed)
    && (new Portal\Users())->get('carol') == $carolBefore);
$user->post('/portal/enrol.php', ['step' => 'confirm', 'code' => '000000' === Totp::code($carolSeed, intdiv(time(), 30)) ? '111111' : '000000']);
check('self-service: wrong first code refused, nothing changed', 400 === $user->status && str_contains($user->body, 'not correct') && (new Portal\Users())->get('carol') == $carolBefore);
$carolStep = null;
$carolCode = next_code($carolSeed, $carolStep);
$user->post('/portal/enrol.php', ['step' => 'confirm', 'code' => $carolCode]);
check('self-service: right code finishes the set-up', 200 === $user->status && str_contains($user->body, 'Your sign-in code is ready'), substr(strip_tags($user->body), 0, 300));
Portal\MultiotpService::reset();
$engine = Portal\MultiotpService::get();
$engine->SetUser('carol');
check('self-service: SohobOTP now has the seed the user scanned (TOTP, 6 digits)', strtolower(bin2hex($carolSeed)) === strtolower((string) $engine->GetUserTokenSeed()) && 'totp' === (string) $engine->GetUserAlgorithm());
check('self-service: the confirming code is marked as used (no replay)', (int) $engine->GetUserTokenLastLogin() >= $carolStep * 30);
$again = new Browser($base);
$again->get('/portal/enrol.php');
$again->post('/portal/enrol.php', ['step' => 'login', 'username' => 'carol', 'password' => 'carol-test-password']);
check('self-service: a second set-up is refused (stolen password not enough)', str_contains($again->body, 'already set up'));
$admin->get('/portal/index.php?r=self-service');
check('self-service: list shows who set up a code', str_contains($admin->body, '>carol</a>') && str_contains($admin->body, '1 by themselves'));
$admin->get('/portal/index.php?r=user&u=carol');
check('self-service: user page shows it, with "allow again"', str_contains($admin->body, 'done by the user') && str_contains($admin->body, 'Allow a new self-service set-up'));
$admin->post('/portal/index.php?r=user-action', ['u' => 'carol', 'op' => 'self-enrol-again']);
$again = new Browser($base);
$again->get('/portal/enrol.php');
$again->post('/portal/enrol.php', ['step' => 'login', 'username' => 'carol', 'password' => 'carol-test-password']);
check('self-service: allowed again by an administrator (new phone)', 303 === $again->status);
$again->get('/portal/enrol.php');
$again->post('/portal/enrol.php', ['step' => 'cancel']);
$audit = (string) file_get_contents(Portal\Config::auditFile());
check('self-service: audit has the set-up, never the password or the code', str_contains($audit, 'self_enrol.sign_in') && str_contains($audit, '"via":"self-service"')
    && !str_contains($audit, 'carol-test-password') && !str_contains($audit, $carolCode));
$admin->get('/portal/index.php?r=self-service');
$admin->post('/portal/index.php?r=self-service', ['networks' => '']);
$user->get('/portal/enrol.php');
check('self-service: closed again', str_contains($user->body, 'not open at the moment'));

// ---------------------------------------------------------------- helpdesk limits on stage 2 pages
$help = new Browser($base);
$help->get('/portal/index.php');
$help->post('/portal/index.php?r=login', ['username' => 'helper', 'password' => 'Helpdesk passphrase 2026!']);
$help->get('/portal/index.php?r=mfa');
$help->post('/portal/index.php?r=mfa', ['code' => next_code($helperSecret, $helperStep)]);
check('helpdesk signed in again', 303 === $help->status && str_contains($help->location(), 'r=dashboard'), $help->location());
// a user linked to a super administrator's second factor: only a super administrator changes it
(new Portal\Users())->create(['user' => 'boss.token', 'display_name' => 'Second factor of the boss', 'token_serial' => '']);
$bossId = (new Portal\AdminRepository())->create(['username' => 'boss', 'role' => 'superadmin', 'mfa_user' => 'boss.token'], 'Boss passphrase 2026! long', false, 'test')['id'];
check('admin MFA link: found for its user', 'boss' === ((new Portal\AdminRepository())->linkedToMfaUser('Boss.Token')['username'] ?? ''));
$help->get('/portal/index.php?r=user&u=boss.token');
$help->post('/portal/index.php?r=user-action', ['u' => 'boss.token', 'op' => 'recovery-codes']);
$helpCodes = 1 === preg_match('/<li><code>\d{4} \d{4}<\/code><\/li>/', $help->body);
$help->get('/portal/index.php?r=user&u=boss.token');
check('admin MFA link: help desk gets no recovery codes for a super administrator\'s second factor', !$helpCodes && str_contains($help->body, 'only a super administrator can change it'), substr(strip_tags($help->body), 0, 300));
$help->post('/portal/index.php?r=user-action', ['u' => 'boss.token', 'op' => 'enroll']);
check('admin MFA link: help desk cannot enrol a new authenticator for it', !str_contains($help->body, 'otpauth://'));
$help->get('/portal/index.php?r=dashboard');
$admin->get('/portal/index.php?r=user&u=boss.token');
$admin->post('/portal/index.php?r=user-action', ['u' => 'boss.token', 'op' => 'recovery-codes']);
check('admin MFA link: a super administrator still can', 1 === preg_match('/<li><code>\d{4} \d{4}<\/code><\/li>/', $admin->body));
(new Portal\JsonStore(Portal\Config::dataDir() . '/admins.json'))->update(static function (array &$data) use ($bossId): void { unset($data['admins'][$bossId]); });
(new Portal\Users())->delete('boss.token');
$help->get('/portal/index.php?r=users');
check('helpdesk sees users, no create, no bulk delete', 200 === $help->status && !str_contains($help->body, 'New user') && !str_contains($help->body, 'value="delete"') && str_contains($help->body, 'value="unlock"'));
$help->get('/portal/index.php?r=user-new');
check('helpdesk cannot create users', 403 === $help->status);
$help->get('/portal/index.php?r=user&u=alice');
check('helpdesk can enrol and resync, not delete', str_contains($help->body, 'Enrol new authenticator') && str_contains($help->body, 'Resync token') && !str_contains($help->body, 'Delete user'));
$help->post('/portal/index.php?r=user-action', ['u' => 'alice', 'op' => 'delete']);
check('helpdesk delete refused', 403 === $help->status);
$help->get('/portal/index.php?r=directory');
check('helpdesk has no directory access', 403 === $help->status);
$help->get('/portal/index.php?r=job-status&id=' . $syncId);
check('helpdesk cannot read job status', 403 === $help->status);

// ---------------------------------------------------------------- audit
$auditText = (string) file_get_contents(Portal\Config::auditFile());
foreach (['user.create', 'user.recovery_codes', 'user.token_assigned', 'token.import', 'directory.settings_update', 'directory.test', 'directory.sync', 'directory.preview'] as $action) {
    check("audit has $action", str_contains($auditText, '"action":"' . $action . '"'));
}
check('audit never contains seeds, codes or the service password', !str_contains($auditText, trim(Totp::base32($eveSecret))) && !str_contains($auditText, $recovery) && !str_contains($auditText, 'sync-test-password'));
check('audit records the scheduler or admin as sync actor', str_contains($auditText, '"actor":"root","role":"","ip":"local","action":"directory.sync"'));


// =================================================================== STAGE 3
echo "\n-- stage 3: RADIUS servers, groups, login formats\n";

$admin->get('/portal/index.php?r=radius');
check('RADIUS page served', 200 === $admin->status && str_contains($admin->body, 'Server groups'));
$admin->get('/portal/index.php?r=radius-client');
check('adding a server without a group redirects to group creation', 303 === $admin->status && str_contains($admin->location(), 'r=radius-group'));
$admin->get('/portal/index.php?r=radius-group');
$admin->post('/portal/index.php?r=radius-group', ['name' => 'VPN gateways', 'description' => '<b>Remote</b> access', 'challenge_response' => '1', 'text_token_challenge' => 'Code?', 'cache_timeout' => '3600']);
check('server group created', 303 === $admin->status);
$admin->get('/portal/index.php?r=radius');
check('group listed and escaped', str_contains($admin->body, 'VPN gateways') && str_contains($admin->body, '&lt;b&gt;Remote&lt;/b&gt; access') && str_contains($admin->body, 'Challenge-response'));
preg_match('/r=radius-client&amp;group=([0-9a-f]{12})/', $admin->body, $m);
$groupId = $m[1] ?? '';
$admin->get('/portal/index.php?r=radius-client&group=' . $groupId);
$admin->post('/portal/index.php?r=radius-client', ['name' => 'fw-paris', 'description' => 'Paris firewall', 'address' => '192.0.2.10', 'group_id' => $groupId, 'nas_type' => 'other', 'require_message_authenticator' => '1', 'secret' => '']);
preg_match('/<p class="secret"><code>([A-Za-z0-9]{24})<\/code>/', $admin->body, $m);
$fwSecret = $m[1] ?? '';
check('server added, secret shown once', '' !== $fwSecret);
$admin->get('/portal/index.php?r=radius');
check('server listed, secret not shown again', str_contains($admin->body, '192.0.2.10/32') && !str_contains($admin->body, $fwSecret));
check('pending changes banner', str_contains($admin->body, 'not yet active on FreeRADIUS'));
$admin->post('/portal/index.php?r=radius-client', ['name' => 'fw-bad', 'address' => '0.0.0.0/0', 'group_id' => $groupId, 'nas_type' => 'other', 'secret' => '']);
check('catch-all address refused', str_contains($admin->body, 'larger than /8'));
$admin->get('/portal/index.php?r=radius-client');
$admin->post('/portal/index.php?r=radius-client', ['name' => 'fw-quote', 'address' => '192.0.2.11', 'group_id' => $groupId, 'nas_type' => 'other', 'secret' => 'abcdefghijklmnop"; exec'] );
check('unsafe custom secret refused', str_contains($admin->body, 'Custom secrets need'));
$admin->get('/portal/index.php?r=radius');
$admin->post('/portal/index.php?r=radius-apply', []);
$applyId = job_id($admin);
check('apply runs in the worker', in_array(wait_job($admin, $applyId), ['succeeded', 'failed'], true));
$admin->get('/portal/index.php?r=job&id=' . $applyId);
check('apply without FreeRADIUS reports the missing helper', str_contains($admin->body, 'helper is not available') || str_contains($admin->body, 'Finished'));
$admin->get('/portal/index.php?r=radius-diagnostics');
check('diagnostics page served', 200 === $admin->status && str_contains($admin->body, 'Test login'));
$help->get('/portal/index.php?r=radius');
check('helpdesk has no RADIUS access', 403 === $help->status);
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('audit has RADIUS changes, never the secret', str_contains($auditText, '"action":"radius.client_create"') && str_contains($auditText, '"action":"radius.group_create"') && !str_contains($auditText, $fwSecret));

// Symantec VIP migration: settings, server group switch, users moved (FreeRADIUS itself: appliance-vip.php)
$admin->get('/portal/index.php?r=radius-vip');
check('Symantec VIP page served', 200 === $admin->status && str_contains($admin->body, 'Symantec VIP Enterprise Gateway') && str_contains($admin->body, 'Not configured'));
$admin->post('/portal/index.php?r=radius-vip', ['op' => 'save', 'address_1' => '192.0.2.70', 'port_1' => '1812', 'secret_1' => 'Vip"broken', 'response_window' => '15', 'message_authenticator' => 'auto']);
check('Symantec VIP: invalid secret refused, address kept in the form, secret not echoed', 200 === $admin->status && str_contains($admin->body, 'shared secret needs') && str_contains($admin->body, 'value="192.0.2.70"') && !str_contains($admin->body, 'Vip"broken') && !str_contains($admin->body, 'Vip&quot;broken'));
$admin->post('/portal/index.php?r=radius-vip', ['op' => 'save', 'address_1' => '192.0.2.70', 'port_1' => '1812', 'secret_1' => 'E2e-Vip-Secret-778899', 'response_window' => '5', 'message_authenticator' => 'auto']);
check('Symantec VIP servers saved', 303 === $admin->status);
$admin->get('/portal/index.php?r=radius');
check('RADIUS page shows Symantec VIP not applied yet', str_contains($admin->body, '192.0.2.70:1812') && str_contains($admin->body, 'not applied yet'));
$admin->get('/portal/index.php?r=radius-group&id=' . $groupId);
check('server group page offers forwarding and the user group restriction', str_contains($admin->body, 'name="vip_forward"') && str_contains($admin->body, 'name="allowed_groups"'));
$admin->post('/portal/index.php?r=radius-group&id=' . $groupId, ['name' => 'VPN gateways', 'description' => '<b>Remote</b> access', 'challenge_response' => '1', 'text_token_challenge' => 'Code?', 'cache_timeout' => '3600', 'vip_forward' => '1']);
check('forwarding switched on for a server group', 303 === $admin->status);
$seedJob = Portal\Jobs::latest('radius.vip_seed');
check('first forwarding: users already on SohobOTP are found in the worker', null !== $seedJob && 'succeeded' === wait_job($admin, $seedJob['id']));
$admin->get('/portal/index.php?r=users');
$admin->post('/portal/index.php?r=user-bulk', ['op' => 'to-vip', 'users' => ['bob', 'carol']]);
check('bulk: sent back to Symantec VIP', 303 === $admin->status && 'vip' === ((new Portal\VipMigration())->stateOf('bob')['state'] ?? '') && 'vip' === ((new Portal\VipMigration())->stateOf('carol')['state'] ?? ''));
$admin->get('/portal/index.php?r=users');
check('bulk menu offers the migration actions', str_contains($admin->body, 'Move to SohobOTP (Symantec VIP migration)'));
$admin->get('/portal/index.php?r=user&u=bob');
check('user page: still on Symantec VIP, with a move button', str_contains($admin->body, 'Still on Symantec VIP') && str_contains($admin->body, 'VPN gateways') && str_contains($admin->body, 'Move to SohobOTP'));
$admin->post('/portal/index.php?r=user-action', ['u' => 'bob', 'op' => 'vip-route', 'route' => 'sohobotp']);
$admin->get('/portal/index.php?r=user&u=bob');
check('user moved to SohobOTP', str_contains($admin->body, 'On SohobOTP') && str_contains($admin->body, 'Send back to Symantec VIP'));
$help->get('/portal/index.php?r=radius-vip');
check('helpdesk cannot open the Symantec VIP settings', 403 === $help->status);
$help->get('/portal/index.php?r=user&u=bob');
$help->post('/portal/index.php?r=user-action', ['u' => 'bob', 'op' => 'vip-route', 'route' => 'vip']);
check('helpdesk cannot move users between Symantec VIP and SohobOTP', 403 === $help->status && 'sohobotp' === ((new Portal\VipMigration())->stateOf('bob')['state'] ?? ''));
$admin->get('/portal/index.php?r=radius-vip');
$admin->post('/portal/index.php?r=radius-vip', ['op' => 'test', 'server' => '1', 'user' => 'nobody', 'password' => 'x']);
check('Symantec VIP test login reports an unreachable gateway', 200 === $admin->status && (str_contains($admin->body, 'timeout') || str_contains($admin->body, 'error')));
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('audit: Symantec VIP settings and moves recorded, never the secret', str_contains($auditText, '"action":"radius.vip_save"') && str_contains($auditText, '"action":"user.vip_route"') && !str_contains($auditText, 'E2e-Vip-Secret-778899'));
$admin->get('/portal/index.php?r=radius-group&id=' . $groupId);
$admin->post('/portal/index.php?r=radius-group&id=' . $groupId, ['name' => 'VPN gateways', 'description' => '<b>Remote</b> access', 'challenge_response' => '1', 'text_token_challenge' => 'Code?', 'cache_timeout' => '3600']);

// per-user login format: PIN + code for a local user
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'enable']);
// removing the hardware token earlier gave eve a new seed: enrol again to know it
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'enroll']);
preg_match('/<p class="secret"><code>([A-Z2-7 ]+)<\/code>/', $admin->body, $m);
$eveSecret = base32_decode($m[1] ?? '');
$eveStep = null;
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'login-format', 'format' => 'pin']);
preg_match('/<p class="secret"><code>(\d{6})<\/code>/', $admin->body, $m);
$evePin = $m[1] ?? '';
check('PIN shown once', '' !== $evePin);
$code = next_code($eveSecret, $eveStep);
check('code alone refused when a PIN is required', 0 !== engine_check('contractor.eve', $code));
check('PIN + code accepted', 0 === engine_check('contractor.eve', $evePin . next_code($eveSecret, $eveStep)));
$admin->get('/portal/index.php?r=user&u=contractor.eve');
$admin->post('/portal/index.php?r=user-action', ['u' => 'contractor.eve', 'op' => 'login-format', 'format' => 'directory']);
$admin->get('/portal/index.php?r=user&u=contractor.eve');
check('directory format refused for a local user', str_contains($admin->body, 'Only users synchronised from the directory'));

// directory password + code for a synced user
$admin->post('/portal/index.php?r=user-action', ['u' => 'alice', 'op' => 'enroll']);
preg_match('/<p class="secret"><code>([A-Z2-7 ]+)<\/code>/', $admin->body, $m);
$aliceSecret = base32_decode($m[1] ?? '');
$aliceStep = null;
$admin->get('/portal/index.php?r=user&u=alice');
$admin->post('/portal/index.php?r=user-action', ['u' => 'alice', 'op' => 'login-format', 'format' => 'directory']);
$admin->get('/portal/index.php?r=user&u=alice');
check('directory format set for synced user', str_contains($admin->body, '<option value="directory" selected'));
$directoryResult = engine_check('alice', 'alice-test-password' . next_code($aliceSecret, $aliceStep));
check('directory password + code accepted (generic LDAP)', 0 === $directoryResult, 'engine result ' . $directoryResult);
check('wrong directory password refused', 0 !== engine_check('alice', 'wrong-password' . next_code($aliceSecret, $aliceStep)));

// the same as the login gateway asks it: POST /v1/auth/login, password and code in their own fields
$gatewayAsk = static function (string $user, string $password, string $code): array {
    Portal\MultiotpService::reset();
    return Portal\Api::route('POST', '/v1/auth/login', ['user' => $user, 'password' => $password, 'code' => $code], ['name' => 'e2e', 'scopes' => ['auth.login']])[1];
};
$reply = $gatewayAsk('alice', 'wrong-password', next_code($aliceSecret, $aliceStep));
check('auth/login: wrong directory password refused (login format "directory": password checked by LDAP bind)', 'rejected' === ($reply['result'] ?? ''), json_encode($reply));
$reply = $gatewayAsk('alice@example.test', 'alice-test-password', next_code($aliceSecret, $aliceStep));
check('auth/login: user@domain, directory password and code accepted (login format "directory")', 'accepted' === ($reply['result'] ?? '') && 'alice' === ($reply['user'] ?? ''), json_encode($reply));
check('carol types something in front of the code for RADIUS: not asked on websites, as at the Windows sign-in', 'code' !== ((new Portal\Users())->get('carol')['login_format'] ?? 'code'), (string) ((new Portal\Users())->get('carol')['login_format'] ?? ''));
$reply = $gatewayAsk('carol', 'wrong-password', next_code($carolSeed, $carolStep));
check('auth/login: right code but wrong directory password refused', 'rejected' === ($reply['result'] ?? ''), json_encode($reply));
$reply = $gatewayAsk('carol', 'carol-test-password', next_code($carolSeed, $carolStep));
check('auth/login: directory password checked against LDAP, then the code: accepted', 'accepted' === ($reply['result'] ?? ''), json_encode($reply));
check('auth/login: audit says why, never the password', str_contains((string) file_get_contents(Portal\Config::auditFile()), 'wrong directory password')
    && !str_contains((string) file_get_contents(Portal\Config::auditFile()), 'carol-test-password'));
// a website with its own AD login behind the gateway: the gateway asks for the code alone
$codeAsk = static function (string $user, string $code, bool $codeOnly): array {
    Portal\MultiotpService::reset();
    return Portal\Api::route('POST', '/v1/auth/check', ['user' => $user, 'code' => $code] + ($codeOnly ? ['code_only' => true] : []), ['name' => 'e2e', 'scopes' => ['auth.check']])[1];
};
$reply = $codeAsk('carol', next_code($carolSeed, $carolStep), false);
check('auth/check: a synced user with a PIN prefix is not accepted on the code alone', 'accepted' !== ($reply['result'] ?? ''), json_encode($reply));
$reply = $codeAsk('carol', next_code($carolSeed, $carolStep), true);
check('auth/check with code_only (website checks the password itself): the code alone is accepted, as at the Windows sign-in', 'accepted' === ($reply['result'] ?? ''), json_encode($reply));

// ---------------------------------------------------------------- sign-in apps (OpenID Connect provider)
$admin->get('/portal/index.php?r=sign-in-apps');
check('sign-in apps page served', 200 === $admin->status && str_contains($admin->body, 'Add an application') && str_contains($admin->body, '/portal/oidc.php'));
$admin->get('/portal/index.php?r=sign-in-app');
$admin->post('/portal/index.php?r=sign-in-app', ['name' => 'Test console', 'redirect_uris' => 'http://evil.example/cb', 'users' => 'alice', 'password' => '1', 'enabled' => '1']);
check('sign-in app: plain http return address refused (except localhost)', str_contains($admin->body, 'not valid'));
$admin->post('/portal/index.php?r=sign-in-app', ['name' => 'Test console', 'redirect_uris' => 'https://app.example.test/callback', 'users' => 'alice', 'password' => '1', 'enabled' => '1']);
preg_match('/<p class="secret"><code>([A-Za-z0-9_-]+)<\/code>/', $admin->body, $m);
$oidcSecret = $m[1] ?? '';
preg_match('/<code>(sohob-[0-9a-f]+)<\/code>/', $admin->body, $m);
$oidcClient = $m[1] ?? '';
check('sign-in app added: client ID and secret shown once', '' !== $oidcClient && 43 === strlen($oidcSecret));
check('client secret stored only as a hash', !str_contains((string) file_get_contents(Portal\Config::dataDir() . '/sign-in-apps.json'), $oidcSecret));
$admin->get('/portal/index.php?r=sign-in-apps');
check('client secret not shown again', !str_contains($admin->body, $oidcSecret));

$oidc = new Browser($base);
$oidc->get('/portal/oidc.php/.well-known/openid-configuration');
$oidc_discovery = json_decode($oidc->body, true) ?: [];
check('discovery document', 200 === $oidc->status && str_ends_with((string) ($oidc_discovery['issuer'] ?? ''), '/portal/oidc.php')
    && str_ends_with((string) ($oidc_discovery['authorization_endpoint'] ?? ''), '/portal/signin.php') && ['S256'] === ($oidc_discovery['code_challenge_methods_supported'] ?? null), $oidc->body);
$oidc_verifier = rtrim(strtr(base64_encode(random_bytes(40)), '+/', '-_'), '=');
$oidc_challenge = rtrim(strtr(base64_encode(hash('sha256', $oidc_verifier, true)), '+/', '-_'), '=');
$oidc_authorize = static fn (array $extra = []): string => '/portal/signin.php?' . http_build_query($extra + ['response_type' => 'code', 'client_id' => $oidcClient,
    'redirect_uri' => 'https://app.example.test/callback', 'scope' => 'openid profile email groups', 'state' => 'st-123', 'nonce' => 'n-456',
    'code_challenge' => $oidc_challenge, 'code_challenge_method' => 'S256']);
$oidc_user = new Browser($base);
$oidc_user->get($oidc_authorize(['redirect_uri' => 'https://evil.example/callback']));
$oidc_cookie = implode("\n", $oidc_user->headers['set-cookie'] ?? []);
check('sign-in: an unregistered return address is refused on the page, never redirected to', 400 === $oidc_user->status && '' === $oidc_user->location());
$oidc_user->get($oidc_authorize(['scope' => 'profile']));
$oidc_cookie .= "\n" . implode("\n", $oidc_user->headers['set-cookie'] ?? []);
check('sign-in: without the openid scope the application gets invalid_scope', str_starts_with($oidc_user->location(), 'https://app.example.test/callback?error=invalid_scope') && str_contains($oidc_user->location(), 'state=st-123'));
$oidc_user->get($oidc_authorize());
check('sign-in: request kept, page reloads itself', 303 === $oidc_user->status && 'signin.php' === $oidc_user->location());
$oidc_cookie .= "\n" . implode("\n", $oidc_user->headers['set-cookie'] ?? []);
$oidc_user->get('/portal/signin.php');
check('sign-in page asks for the directory password, own Lax cookie', str_contains($oidc_user->body, 'name="password"') && str_contains($oidc_user->body, 'Sign in to Test console')
    && isset($oidc_user->cookies['sohobotp_signin']) && str_contains($oidc_cookie, 'sohobotp_signin=') && str_contains($oidc_cookie, 'SameSite=Lax'), $oidc_cookie);
$oidc_user->post('/portal/signin.php', ['step' => 'password', 'username' => 'alice', 'password' => 'wrong-password']);
check('sign-in: wrong directory password refused', 400 === $oidc_user->status && str_contains($oidc_user->body, 'not correct'), (string) $oidc_user->status);
$oidc_user->post('/portal/signin.php', ['step' => 'password', 'username' => 'EXAMPLE\\alice', 'password' => 'alice-test-password']);
$oidc_user->get('/portal/signin.php');
check('sign-in: right password (DOMAIN\\user accepted), then the code is asked', str_contains($oidc_user->body, 'name="code"') && str_contains($oidc_user->body, '<strong>alice</strong>'));
$oidc_user->post('/portal/signin.php', ['step' => 'code', 'code' => '000000']);
check('sign-in: wrong code refused', 400 === $oidc_user->status && str_contains($oidc_user->body, 'not correct'), (string) $oidc_user->status);
$oidc_user->post('/portal/signin.php', ['step' => 'code', 'code' => next_code($aliceSecret, $aliceStep)]);
check('sign-in: right code, page reloads itself (no form redirect to another site)', 303 === $oidc_user->status && 'signin.php' === $oidc_user->location());
$oidc_user->get('/portal/signin.php');
parse_str((string) parse_url($oidc_user->location(), PHP_URL_QUERY), $oidc_back);
check('sign-in: back to the application with a one-time ticket, the state and the issuer', 302 === $oidc_user->status && str_starts_with($oidc_user->location(), 'https://app.example.test/callback?')
    && 'st-123' === ($oidc_back['state'] ?? '') && '' !== ($oidc_back['code'] ?? '') && ($oidc_discovery['issuer'] ?? '') === ($oidc_back['iss'] ?? ''), $oidc_user->location());
$oidc_ticket = (string) ($oidc_back['code'] ?? '');
$oidc_exchange = static function (array $oidc_form, string $secret) use ($base, $oidcClient): array {
    $b = new Browser($base);
    $b->raw('POST', '/portal/oidc.php/token', http_build_query($oidc_form), ['Content-Type' => 'application/x-www-form-urlencoded',
        'Authorization' => 'Basic ' . base64_encode(rawurlencode($oidcClient) . ':' . rawurlencode($secret))]);
    return [$b->status, json_decode($b->body, true) ?: []];
};
$oidc_form = ['grant_type' => 'authorization_code', 'code' => $oidc_ticket, 'redirect_uri' => 'https://app.example.test/callback', 'code_verifier' => $oidc_verifier];
[$oidc_status, $oidc_reply] = $oidc_exchange($oidc_form, 'wrong-secret');
check('token: wrong client secret refused', 401 === $oidc_status && 'invalid_client' === ($oidc_reply['error'] ?? ''));
[$oidc_status, $oidc_reply] = $oidc_exchange($oidc_form, $oidcSecret);
check('token: ticket + secret + PKCE verifier give an ID token and an access token', 200 === $oidc_status && 'Bearer' === ($oidc_reply['token_type'] ?? '') && '' !== ($oidc_reply['access_token'] ?? ''), json_encode($oidc_reply));
[$oidc_head, $oidc_body, $oidc_sig] = array_pad(explode('.', (string) ($oidc_reply['id_token'] ?? '')), 3, '');
$oidc_claims = json_decode((string) base64_decode(strtr($oidc_body, '-_', '+/')), true) ?: [];
$oidc_key = json_decode((string) file_get_contents(Portal\Config::dataDir() . '/oidc-key.json'), true);
check('ID token signed RS256 with the published key', 1 === openssl_verify("$oidc_head.$oidc_body", (string) base64_decode(strtr($oidc_sig, '-_', '+/')), (string) ($oidc_key['public'] ?? ''), OPENSSL_ALGO_SHA256)
    && ($oidc_key['kid'] ?? '') === (json_decode((string) base64_decode(strtr($oidc_head, '-_', '+/')), true)['kid'] ?? null));
$oidc->get('/portal/oidc.php/jwks');
check('JWKS publishes the same key', str_contains($oidc->body, '"kid":"' . ($oidc_key['kid'] ?? '') . '"') && str_contains($oidc->body, '"kty":"RSA"'));
check('ID token: user, audience, nonce, password + code', 'alice' === ($oidc_claims['preferred_username'] ?? '') && $oidcClient === ($oidc_claims['aud'] ?? '')
    && 'n-456' === ($oidc_claims['nonce'] ?? '') && ['pwd', 'otp'] === ($oidc_claims['amr'] ?? null) && ($oidc_discovery['issuer'] ?? '') === ($oidc_claims['iss'] ?? '') && is_array($oidc_claims['groups'] ?? null), json_encode($oidc_claims));
$oidc_info = new Browser($base);
$oidc_info->get('/portal/oidc.php/userinfo', ['Authorization' => 'Bearer ' . ($oidc_reply['access_token'] ?? '')]);
check('userinfo with the access token', 200 === $oidc_info->status && 'alice' === (json_decode($oidc_info->body, true)['preferred_username'] ?? ''), $oidc_info->body);
$oidc_info->get('/portal/oidc.php/userinfo', ['Authorization' => 'Bearer forged']);
check('userinfo: unknown token refused', 401 === $oidc_info->status);
[$oidc_status, $oidc_reply] = $oidc_exchange($oidc_form, $oidcSecret);
check('token: a ticket works only once', 400 === $oidc_status && 'invalid_grant' === ($oidc_reply['error'] ?? ''));

$oidc_user->get($oidc_authorize(['state' => 'st-2']));
$oidc_user->get('/portal/signin.php');
parse_str((string) parse_url($oidc_user->location(), PHP_URL_QUERY), $oidc_back);
check('single sign-on: signed in once, the next request goes straight back with a ticket', 302 === $oidc_user->status && 'st-2' === ($oidc_back['state'] ?? '') && '' !== ($oidc_back['code'] ?? ''), $oidc_user->location());
[$oidc_status, $oidc_reply] = $oidc_exchange(['grant_type' => 'authorization_code', 'code' => (string) ($oidc_back['code'] ?? ''), 'redirect_uri' => 'https://app.example.test/callback', 'code_verifier' => 'wrong-verifier-wrong-verifier-wrong-verifier'], $oidcSecret);
check('token: wrong PKCE verifier refused', 400 === $oidc_status && 'invalid_grant' === ($oidc_reply['error'] ?? ''));
$oidc_user->get('/portal/signin.php?action=logout&client_id=' . $oidcClient . '&post_logout_redirect_uri=' . rawurlencode('https://evil.example/'));
check('sign-out: never back to an unregistered address', 200 === $oidc_user->status && '' === $oidc_user->location() && str_contains($oidc_user->body, 'signed out'));
$oidc_user->get($oidc_authorize(['state' => 'st-3']));
$oidc_user->get('/portal/signin.php');
check('after sign-out the password is asked again', 200 === $oidc_user->status && str_contains($oidc_user->body, 'name="password"'));

$oidc_other = new Browser($base);
$oidc_other->get($oidc_authorize(['state' => 'st-4']));
$oidc_other->get('/portal/signin.php');
$oidc_other->post('/portal/signin.php', ['step' => 'password', 'username' => 'carol', 'password' => 'carol-test-password']);
$oidc_other->get('/portal/signin.php');
$oidc_other->post('/portal/signin.php', ['step' => 'code', 'code' => next_code($carolSeed, $carolStep)]);
$oidc_other->get('/portal/signin.php');
check('sign-in: a user not allowed on the application gets no ticket', 200 === $oidc_other->status && '' === $oidc_other->location() && str_contains($oidc_other->body, 'may not use Test console'), $oidc_other->status . ' ' . $oidc_other->location() . ' ' . mb_substr(trim(preg_replace('/\s+/', ' ', strip_tags($oidc_other->body))), 0, 400));
$oidc_audit = (string) file_get_contents(Portal\Config::auditFile());
check('sign-in audit: who and which application, never passwords, codes or secrets', str_contains($oidc_audit, 'signin.app') && str_contains($oidc_audit, 'not in the users or groups allowed')
    && !str_contains($oidc_audit, 'alice-test-password') && !str_contains($oidc_audit, 'carol-test-password') && !str_contains($oidc_audit, $oidcSecret) && !str_contains($oidc_audit, $oidc_ticket));

// ---------------------------------------------------------------- sign-in apps: vCenter (PingFederate type, SCIM push)
$scimState = sys_get_temp_dir() . '/fake-scim-' . bin2hex(random_bytes(4)) . '.json';
file_put_contents($scimState, json_encode(['Users' => [], 'Groups' => ['scim-g0' => ['id' => 'scim-g0', 'displayName' => 'mfa-users', 'members' => []]], 'log' => [], 'next' => 1]));
$scimServer = proc_open([PHP_BINARY, '-S', '127.0.0.1:8099', __DIR__ . '/fake-scim.php'], [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'a'], 2 => ['file', '/dev/null', 'a']], $scimPipes, null, ['FAKE_SCIM_STATE' => $scimState] + getenv());
usleep(500_000);
$scim = static fn (): array => json_decode((string) file_get_contents($scimState), true) ?: [];
$vcForm = ['kind' => 'vcenter', 'name' => 'vCenter lab', 'redirect_uris' => 'https://vc.example.test/federation/t/CUSTOMER/auth/response/oauth2',
    'groups' => 'mfa-users', 'users' => '', 'domain' => 'example.test', 'scim_url' => 'http://127.0.0.1:8099/usergroup/t/CUSTOMER/scim/v2',
    'scim_token' => 'scim-test-token-123', 'password_grant' => '1', 'enabled' => '1'];
$admin->get('/portal/index.php?r=sign-in-app');
$admin->post('/portal/index.php?r=sign-in-app', ['domain' => 'not a domain'] + $vcForm);
check('vCenter app: a wrong domain name refused', str_contains($admin->body, 'Domain Name'));
$admin->post('/portal/index.php?r=sign-in-app', $vcForm);
preg_match('/<p class="secret"><code>([A-Za-z0-9_-]+)<\/code>/', $admin->body, $m);
$vcSecret = $m[1] ?? '';
preg_match('/<code>(sohob-[0-9a-f]+)<\/code>/', $admin->body, $m);
$vcClient = $m[1] ?? '';
$vcApp = (new Portal\SignInApps())->byClientId($vcClient) ?? [];
check('vCenter app added, with the vCenter instructions', '' !== $vcSecret && 'vcenter' === ($vcApp['kind'] ?? '')
    && str_contains($admin->body, 'PingFederate') && str_contains($admin->body, '/.well-known/openid-configuration'), substr(strip_tags($admin->body), 0, 400));
check('SCIM token stored encrypted, never in the audit trail', !str_contains((string) file_get_contents(Portal\Config::dataDir() . '/sign-in-apps.json'), 'scim-test-token-123')
    && !str_contains((string) file_get_contents(Portal\Config::auditFile()), 'scim-test-token-123'));
$admin->get('/portal/index.php?r=sign-in-app&id=' . ($vcApp['id'] ?? ''));
check('SCIM token not shown on the page', 200 === $admin->status && !str_contains($admin->body, 'scim-test-token-123') && str_contains($admin->body, 'Send users to vCenter now'));
$admin->post('/portal/index.php?r=sign-in-app-push', ['id' => $vcApp['id'] ?? '']);
$pushJob = job_id($admin);
check('SCIM push finished in the worker', 'succeeded' === wait_job($admin, $pushJob), $pushJob);
$state = $scim();
$scimUsers = [];
foreach ($state['Users'] ?? [] as $u) {
    $scimUsers[$u['userName']] = $u;
}
$scimGroup = $state['Groups']['scim-g0'] ?? [];
check('SCIM: the group members sent as users (user@domain, directory id as externalId)', isset($scimUsers['alice@example.test'], $scimUsers['bob@example.test'], $scimUsers['carol@example.test'])
    && 1 === preg_match('/^[0-9a-f-]{36}$/', (string) ($scimUsers['alice@example.test']['externalId'] ?? '')) && true === ($scimUsers['alice@example.test']['active'] ?? null)
    && 'alice@example.test' === ($scimUsers['alice@example.test']['emails'][0]['value'] ?? ''), json_encode(array_keys($scimUsers)));
$memberIds = array_column($scimGroup['members'] ?? [], 'value');
sort($memberIds);
$expected = [$scimUsers['alice@example.test']['id'] ?? 'x', $scimUsers['bob@example.test']['id'] ?? 'x', $scimUsers['carol@example.test']['id'] ?? 'x'];
sort($expected);
check('SCIM: the existing group found by name and updated with the members\' SCIM ids', $expected === $memberIds && 1 === count($state['Groups'] ?? []), json_encode($scimGroup));
check('SCIM: every request carries the token', [] !== ($state['log'] ?? []) && [] === array_filter($state['log'], static fn (array $r): bool => 'Bearer scim-test-token-123' !== $r['auth']));
$aliceGuid = (string) ($scimUsers['alice@example.test']['externalId'] ?? '');
$admin->get('/portal/index.php?r=sign-in-app&id=' . ($vcApp['id'] ?? ''));
$admin->post('/portal/index.php?r=sign-in-app-push', ['id' => $vcApp['id'] ?? '']);
wait_job($admin, job_id($admin));
$last = Portal\ScimPush::lastResult($vcApp['id'] ?? '') ?? [];
check('SCIM: a second push updates, creates nobody twice', 0 === ($last['created'] ?? -1) && 3 === ($last['updated'] ?? 0) && 3 === count($scim()['Users'] ?? []), json_encode($last));

$admin->get('/portal/index.php?r=sign-in-app&id=' . ($vcApp['id'] ?? ''));
$admin->post('/portal/index.php?r=sign-in-app&id=' . ($vcApp['id'] ?? ''), ['groups' => '', 'users' => 'alice', 'scim_token' => ''] + $vcForm);
$vcApp = (new Portal\SignInApps())->byClientId($vcClient) ?? [];
check('saving without a new SCIM token keeps the old one', '' !== (string) ($vcApp['scim_token'] ?? '') && ['alice'] === ($vcApp['users'] ?? null));
$admin->get('/portal/index.php?r=sign-in-app&id=' . ($vcApp['id'] ?? ''));
$admin->post('/portal/index.php?r=sign-in-app-push', ['id' => $vcApp['id'] ?? '']);
check('SCIM push after narrowing the users', 'succeeded' === wait_job($admin, job_id($admin)));
$active = [];
foreach ($scim()['Users'] ?? [] as $u) {
    $active[$u['userName']] = $u['active'] ?? null;
}
check('SCIM: users no longer allowed are disabled in vCenter, not deleted', ['alice@example.test' => true, 'bob@example.test' => false, 'carol@example.test' => false] === array_intersect_key($active, ['alice@example.test' => 1, 'bob@example.test' => 1, 'carol@example.test' => 1]), json_encode($active));

// sign-in through the browser: sub = directory id, userName = user@domain, access token is a JWT
$vcUser = new Browser($base);
$vcUser->get('/portal/signin.php?' . http_build_query(['response_type' => 'code', 'client_id' => $vcClient, 'redirect_uri' => $vcForm['redirect_uris'], 'scope' => 'openid profile email', 'state' => 'vc-1', 'nonce' => 'vn']));
$vcUser->get('/portal/signin.php');
$vcUser->post('/portal/signin.php', ['step' => 'password', 'username' => 'alice', 'password' => 'alice-test-password']);
$vcUser->get('/portal/signin.php');
$vcUser->post('/portal/signin.php', ['step' => 'code', 'code' => next_code($aliceSecret, $aliceStep)]);
$vcUser->get('/portal/signin.php');
parse_str((string) parse_url($vcUser->location(), PHP_URL_QUERY), $vcBack);
check('vCenter sign-in: back to vCenter with a ticket', 302 === $vcUser->status && 'vc-1' === ($vcBack['state'] ?? '') && '' !== ($vcBack['code'] ?? ''), $vcUser->location() . ' ' . substr(strip_tags($vcUser->body), 0, 300));
$vcToken = static function (array $form) use ($base, $vcClient, $vcSecret): array {
    $b = new Browser($base);
    $b->raw('POST', '/portal/oidc.php/token', http_build_query($form), ['Content-Type' => 'application/x-www-form-urlencoded',
        'Authorization' => 'Basic ' . base64_encode(rawurlencode($vcClient) . ':' . rawurlencode($vcSecret))]);
    return [$b->status, json_decode($b->body, true) ?: []];
};
$jwt = static function (string $token) use ($oidc_key): ?array {
    [$h, $p, $s] = array_pad(explode('.', $token), 3, '');
    if (1 !== openssl_verify("$h.$p", (string) base64_decode(strtr($s, '-_', '+/')), (string) ($oidc_key['public'] ?? ''), OPENSSL_ALGO_SHA256)) {
        return null;
    }
    return json_decode((string) base64_decode(strtr($p, '-_', '+/')), true);
};
[$st, $reply] = $vcToken(['grant_type' => 'authorization_code', 'code' => (string) ($vcBack['code'] ?? ''), 'redirect_uri' => $vcForm['redirect_uris']]);
$idClaims = $jwt((string) ($reply['id_token'] ?? '')) ?? [];
$atClaims = $jwt((string) ($reply['access_token'] ?? '')) ?? [];
check('vCenter ID token: sub = the directory id sent over SCIM, user@domain', 200 === $st && '' !== $aliceGuid && $aliceGuid === ($idClaims['sub'] ?? '') && 'alice@example.test' === ($idClaims['userName'] ?? ''), json_encode($idClaims));
check('vCenter access token: signed JWT with aud, iss, exp, userName', $vcClient === ($atClaims['aud'] ?? '') && ($oidc_discovery['issuer'] ?? '') === ($atClaims['iss'] ?? '')
    && 'alice@example.test' === ($atClaims['userName'] ?? '') && ($atClaims['exp'] ?? 0) > time() && $aliceGuid === ($atClaims['sub'] ?? ''), json_encode($atClaims));
$oidc_info->get('/portal/oidc.php/userinfo', ['Authorization' => 'Bearer ' . ($reply['access_token'] ?? '')]);
check('userinfo accepts the JWT access token', 200 === $oidc_info->status && $aliceGuid === (json_decode($oidc_info->body, true)['sub'] ?? ''), $oidc_info->body);
$refresh = (string) ($reply['refresh_token'] ?? '');
[$st, $again] = $vcToken(['grant_type' => 'refresh_token', 'refresh_token' => $refresh]);
check('refresh token gives new tokens', 200 === $st && $aliceGuid === (($jwt((string) ($again['access_token'] ?? '')) ?? [])['sub'] ?? '') && '' !== ($again['refresh_token'] ?? '') && $refresh !== ($again['refresh_token'] ?? ''), json_encode($again));
[$st, $reply] = $vcToken(['grant_type' => 'refresh_token', 'refresh_token' => $refresh]);
check('a refresh token works only once', 400 === $st && 'invalid_grant' === ($reply['error'] ?? ''));
[$st, $reply] = $oidc_exchange(['grant_type' => 'refresh_token', 'refresh_token' => (string) ($again['refresh_token'] ?? '')], $oidcSecret);
check('another application cannot use the refresh token', 400 === $st && 'invalid_grant' === ($reply['error'] ?? ''));

// password grant: password immediately followed by the code
[$st, $reply] = $vcToken(['grant_type' => 'password', 'username' => 'alice@example.test', 'password' => 'alice-test-password', 'scope' => 'openid']);
check('password grant without a code refused', 400 === $st && 'invalid_grant' === ($reply['error'] ?? ''));
[$st, $reply] = $vcToken(['grant_type' => 'password', 'username' => 'alice@example.test', 'password' => 'wrong-password' . next_code($aliceSecret, $aliceStep), 'scope' => 'openid']);
check('password grant with a wrong password refused', 400 === $st && 'invalid_grant' === ($reply['error'] ?? ''), json_encode($reply));
[$st, $reply] = $vcToken(['grant_type' => 'password', 'username' => 'alice@example.test', 'password' => 'alice-test-password' . next_code($aliceSecret, $aliceStep), 'scope' => 'openid profile']);
check('password grant: password + code give vCenter tokens', 200 === $st && $aliceGuid === (($jwt((string) ($reply['id_token'] ?? '')) ?? [])['sub'] ?? '') && '' !== ($reply['refresh_token'] ?? ''), json_encode($reply));
[$st, $reply] = $vcToken(['grant_type' => 'password', 'username' => 'carol', 'password' => 'carol-test-password' . next_code($carolSeed, $carolStep), 'scope' => 'openid']);
check('password grant: a user not allowed on the application refused', 400 === $st && 'invalid_grant' === ($reply['error'] ?? ''), json_encode($reply));
[$st, $reply] = $oidc_exchange(['grant_type' => 'password', 'username' => 'alice', 'password' => 'alice-test-password000000'], $oidcSecret);
check('password grant refused for an application without it', 400 === $st && 'unauthorized_client' === ($reply['error'] ?? ''));
$vcAudit = (string) file_get_contents(Portal\Config::auditFile());
check('vCenter audit: pushes and token requests recorded, no passwords, tokens or secrets', str_contains($vcAudit, 'signin_app.scim_push') && str_contains($vcAudit, '"grant":"password"')
    && !str_contains($vcAudit, 'alice-test-password') && !str_contains($vcAudit, 'scim-test-token-123') && !str_contains($vcAudit, $vcSecret) && !str_contains($vcAudit, $refresh));
$admin->get('/portal/index.php?r=sign-in-certificate');
check('portal certificate download answers (404 when there is none, as here)', in_array($admin->status, [200, 404], true));
// stop pushing to the fake server: the worker would retry every hour
$admin->get('/portal/index.php?r=sign-in-app&id=' . ($vcApp['id'] ?? ''));
$admin->post('/portal/index.php?r=sign-in-app-delete', ['id' => $vcApp['id'] ?? '']);
proc_terminate($scimServer);
@unlink($scimState);


// ---------------------------------------------------------------- stage 4: endpoints, enrolment, agent API
require __DIR__ . '/AgentSim.php';
$admin->get('/portal/index.php?r=endpoints');
check('endpoints page served, empty', 200 === $admin->status && str_contains($admin->body, 'No endpoints yet'));
$admin->get('/portal/index.php?r=endpoint-enrol');
check('enrolment without a group redirects to group creation', 303 === $admin->status && str_contains($admin->location(), 'r=endpoint-group'));
$radiusGroupId = '';
foreach ((new Portal\Radius())->groups() as $g) {
    $radiusGroupId = 'VPN gateways' === $g['name'] ? $g['id'] : $radiusGroupId;
}
$admin->get('/portal/index.php?r=endpoint-group');
$groupForm = [
    'name' => 'Linux servers', 'description' => '<i>ops</i> machines', 'checkin_interval' => '60',
    'linux_enabled' => '1', 'linux_radius_group_id' => $radiusGroupId, 'linux_radius_servers' => 'radius.example.test',
    'linux_timeout' => '5', 'linux_services' => ['sshd', 'sudo'], 'linux_excluded_users' => '', 'linux_excluded_groups' => 'mfa-breakglass',
    'linux_ssh_keys_need_code' => '1', 'win_cpus_logon' => '0e', 'win_cpus_unlock' => '0e', 'win_cpus_credui' => '0e',
    'win_excluded_account' => '', 'win_cache_days' => '7', 'win_timeout_unlock' => '0', 'win_server_timeout' => '5',
];
$admin->post('/portal/index.php?r=endpoint-group', ['linux_radius_group_id' => ''] + $groupForm);
check('group without RADIUS group refused with a message', 200 === $admin->status && str_contains($admin->body, 'Choose the RADIUS server group'));
$admin->post('/portal/index.php?r=endpoint-group', $groupForm);
check('endpoint group created', 303 === $admin->status && str_contains($admin->location(), 'r=endpoint-groups'));
$admin->get('/portal/index.php?r=endpoint-groups');
check('group list escapes the description', str_contains($admin->body, '&lt;i&gt;ops&lt;/i&gt;') && !str_contains($admin->body, '<i>ops</i>'));
preg_match('/r=endpoint-group&amp;id=([0-9a-f]{12})/', $admin->body, $m);
$endpointGroupId = $m[1] ?? '';
$admin->get('/portal/index.php?r=endpoint-enrol');
$pinShown = preg_match('/Portal key pin[^<]*<code>([0-9a-f ]+)<\/code>/', $admin->body, $m) ? str_replace(' ', '', $m[1]) : '';
$admin->post('/portal/index.php?r=endpoint-enrol', ['op' => 'create', 'group_id' => $endpointGroupId, 'label' => 'e2e rollout', 'hours' => '1', 'max_uses' => '2']);
preg_match('/<p class="secret"><code>([0-9a-f]{12}\.[A-Za-z0-9_-]{32})<\/code>/', $admin->body, $m);
$enrolToken = $m[1] ?? '';
check('enrolment token shown once with install commands', '' !== $enrolToken && str_contains($admin->body, 'sohobotp-agent install --portal') && str_contains($admin->body, '--pin ' . $pinShown));

$agentHttp = new Browser($base);
$agentHttp->bind = '127.0.0.5';
$agentCall = static function (string $action, array $request, ?AgentSim $signer = null) use ($agentHttp): array {
    $body = json_encode($request);
    $uri = '/portal/agent.php?a=' . $action;
    $headers = ['Content-Type' => 'application/json'];
    if (null !== $signer) {
        foreach ($signer->headers('POST', $uri, $body) as $name => $value) {
            $headers[$name] = $value;
        }
    }
    $agentHttp->raw('POST', $uri, $body, $headers);
    return json_decode($agentHttp->body, true) ?? [];
};
$agentHttp->get('/portal/agent.php?a=enroll');
check('agent API refuses GET', 405 === $agentHttp->status);
$linux = new AgentSim();
$inventory = ['hostname' => 'web-01', 'os' => 'linux', 'os_name' => 'Debian GNU/Linux', 'os_version' => '12', 'ips' => ['127.0.0.5'], 'agent_version' => '0.1.0', 'component' => ['name' => 'pam_radius', 'version' => '2.0.0']];
$reply = $agentCall('enroll', $linux->enrollRequest(substr($enrolToken, 0, 13) . str_repeat('x', 32), $inventory));
check('agent API: wrong token refused', 401 === $agentHttp->status && 'bad_token' === ($reply['error'] ?? ''));
$reply = $agentCall('enroll', $linux->enrollRequest($enrolToken, $inventory));
$linux->id = $reply['endpoint_id'] ?? null;
$portalKeyHttp = (string) base64_decode((string) ($reply['portal_key'] ?? ''), true);
check('agent API: enrolment accepted', 200 === $agentHttp->status && null !== $linux->id, $agentHttp->body);
check('agent API: portal key matches the pin shown to the admin', hash('sha256', $portalKeyHttp) === $pinShown);
$reply = $agentCall('checkin', ['inventory' => $inventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $linux);
$pushed = null;
try {
    $pushed = $linux->openConfig($reply['config'] ?? [], $portalKeyHttp, 0, 'linux');
} catch (Throwable $error) {
    check('agent API: config opens', false, $error->getMessage() . ' ' . $agentHttp->body);
}
$endpointRecord = (new Portal\Endpoints())->endpoint((string) $linux->id);
$linuxClient = (new Portal\Radius())->client((string) ($endpointRecord['radius_client_id'] ?? ''));
check('agent API: signed check-in returns the config', null !== $pushed && [['host' => 'radius.example.test', 'port' => 1812]] === $pushed['policy']['radius_servers']);
check('agent API: endpoint became RADIUS client at its address', null !== $linuxClient && '127.0.0.5/32' === $linuxClient['address']);
check('agent API: RADIUS secret delivered sealed', null !== $pushed && $pushed['secrets']['radius_secret'] === (new Portal\Radius())->clientSecret($linuxClient['id'] ?? ''));
$body = json_encode(['applied' => ['version' => 1, 'status' => 'applied', 'error' => '', 'at' => time()]]);
$replayHeaders = ['Content-Type' => 'application/json'] + $linux->headers('POST', '/portal/agent.php?a=checkin', $body);
$agentHttp->raw('POST', '/portal/agent.php?a=checkin', $body, $replayHeaders);
$checkinReply = json_decode($agentHttp->body, true) ?? [];
check('agent API: applied config not resent', 200 === $agentHttp->status && array_key_exists('config', $checkinReply) && null === $checkinReply['config'], $agentHttp->body);
$agentHttp->raw('POST', '/portal/agent.php?a=checkin', $body, $replayHeaders);
check('agent API: replayed request refused', 401 === $agentHttp->status && str_contains($agentHttp->body, 'replay'));
$agentHttp->raw('POST', '/portal/agent.php?a=checkin', $body . ' ', $linux->headers('POST', '/portal/agent.php?a=checkin', $body) + ['Content-Type' => 'application/json']);
check('agent API: tampered body refused', 401 === $agentHttp->status && str_contains($agentHttp->body, 'bad_signature'));

$windows = new AgentSim();
$windowsInventory = ['hostname' => '<b>PC-07</b>', 'os' => 'windows', 'os_name' => 'Windows 11 Pro', 'domain' => 'EXAMPLE', 'component' => ['name' => 'multiotp-cp', 'version' => '5.10.4.1']];
$windows->id = $agentCall('enroll', $windows->enrollRequest($enrolToken, $windowsInventory))['endpoint_id'] ?? null;
check('agent API: second machine enrolled with the same token (2 uses)', null !== $windows->id);
$reply = $agentCall('enroll', (new AgentSim())->enrollRequest($enrolToken, $windowsInventory));
check('agent API: token used up after 2 machines', 'bad_token' === ($reply['error'] ?? ''));

$admin->get('/portal/index.php?r=endpoints');
check('endpoint list shows machines, host names escaped', str_contains($admin->body, 'web-01') && str_contains($admin->body, '&lt;b&gt;PC-07&lt;/b&gt;') && !str_contains($admin->body, '<b>PC-07</b>'));
$admin->get('/portal/index.php?r=endpoint&id=' . $linux->id);
check('endpoint page shows inventory and RADIUS client', 200 === $admin->status && str_contains($admin->body, 'Debian GNU/Linux') && str_contains($admin->body, '127.0.0.5/32'));
$admin->post('/portal/index.php?r=endpoint&id=' . $linux->id, ['op' => 'disable']);
$reply = $agentCall('checkin', ['applied' => ['version' => 1, 'status' => 'applied', 'error' => '', 'at' => time()]], $linux);
check('disabled endpoint refused by the API', 403 === $agentHttp->status && 'disabled' === ($reply['error'] ?? ''));
check('disabled endpoint lost its RADIUS client', null === (new Portal\Radius())->client($linuxClient['id'] ?? ''));
// the filter of the Computers list, and the activity log
$admin->get('/portal/index.php?r=endpoints&health=disabled');
check('computers filter: by state', str_contains($admin->body, 'r=endpoint&amp;id=' . $linux->id) && !str_contains($admin->body, 'r=endpoint&amp;id=' . $windows->id) && str_contains($admin->body, 'value="disabled" selected'));
$admin->get('/portal/index.php?r=endpoints&health=pending');
check('computers filter: nothing matches', str_contains($admin->body, 'No endpoint matches the filter'));
check('computers filter: applies when a list is changed', str_contains($admin->body, 'data-auto-submit') && str_contains((string) file_get_contents(__DIR__ . '/../assets/portal.js'), 'form[data-auto-submit] select'));
$linuxLog = Portal\AgentLog::of((string) $linux->id);
$linuxTexts = implode("\n", array_column($linuxLog, 'text'));
check('activity log: enrolment, check-in, settings sent and in use', str_contains($linuxTexts, 'Enrolled with the policy "Linux servers"') && str_contains($linuxTexts, 'Checked in')
    && str_contains($linuxTexts, 'Settings version 1 sent') && str_contains($linuxTexts, 'Settings version 1 is in use'), $linuxTexts);
check('activity log: refused requests with the reason', str_contains($linuxTexts, 'This request was already received.') && str_contains($linuxTexts, 'Invalid request signature.') && str_contains($linuxTexts, 'disabled in the portal'), $linuxTexts);
check('activity log: ordinary check-ins are counted on one line', [2] === array_values(array_column(array_filter($linuxLog, static fn (array $l): bool => 'checkin' === $l['kind']), 'count')), json_encode($linuxLog));
$admin->get('/portal/index.php?r=endpoint-log');
check('activity log page: all computers, host names escaped', 200 === $admin->status && str_contains($admin->body, 'web-01') && str_contains($admin->body, '&lt;b&gt;PC-07&lt;/b&gt;') && !str_contains($admin->body, '<b>PC-07</b>')
    && str_contains($admin->body, 'Invalid, expired or used-up enrolment token.'));
$admin->get('/portal/index.php?r=endpoint-log&id=' . $linux->id . '&result=problem');
check('activity log page: filtered by computer and result', str_contains($admin->body, 'Invalid request signature.') && !str_contains($admin->body, 'Settings version 1 sent') && !str_contains($admin->body, 'used-up enrolment token'));
$admin->get('/portal/index.php?r=endpoint&id=' . $linux->id);
check('computer page shows its activity', str_contains($admin->body, 'id="activity"') && str_contains($admin->body, 'Settings version 1 sent'));
$help->get('/portal/index.php?r=endpoint-log');
check('helpdesk has no access to the activity log', 403 === $help->status);
$logText = implode('', array_map('file_get_contents', glob(Portal\Config::dataDir() . '/endpoint-log/*.json') ?: []));
check('activity log never holds tokens or secrets', '' !== $logText && !str_contains($logText, substr($enrolToken, 13)) && !str_contains($logText, (string) ($pushed['secrets']['radius_secret'] ?? 'no-secret')));
$help->get('/portal/index.php?r=endpoints');
check('helpdesk has no endpoint access', 403 === $help->status);
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('audit has enrolment and token events, never the token or secrets', str_contains($auditText, '"action":"endpoint.enroll"') && str_contains($auditText, '"action":"endpoint.token_create"')
    && str_contains($auditText, '"action":"endpoint.disable"') && !str_contains($auditText, substr($enrolToken, 13)) && !str_contains($auditText, (string) ($pushed['secrets']['radius_secret'] ?? 'no-secret')));

// ---------------------------------------------------------------- stage 4: approval of new machines, AD rules page
$admin->get('/portal/index.php?r=endpoint-enrol');
check('enrol page offers approval modes', str_contains($admin->body, 'name="approval"') && str_contains($admin->body, 'value="directory" selected'));
$admin->post('/portal/index.php?r=endpoint-enrol', ['op' => 'create', 'group_id' => $endpointGroupId, 'label' => 'needs approval', 'hours' => '1', 'max_uses' => '1', 'approval' => 'manual']);
preg_match('/<p class="secret"><code>([0-9a-f]{12}\.[A-Za-z0-9_-]{32})<\/code>/', $admin->body, $m);
$approvalToken = $m[1] ?? '';
$waiting = new AgentSim();
$agentHttp->bind = '127.0.0.7';
$waiting->id = $agentCall('enroll', $waiting->enrollRequest($approvalToken, ['hostname' => 'new-laptop', 'os' => 'linux']))['endpoint_id'] ?? null;
$reply = $agentCall('checkin', ['inventory' => ['hostname' => 'new-laptop', 'os' => 'linux'], 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $waiting);
check('machine from an approval token waits: no configuration', 200 === $agentHttp->status && 'pending' === ($reply['state'] ?? '') && array_key_exists('config', $reply) && null === $reply['config'], $agentHttp->body);
$admin->get('/portal/index.php?r=endpoints');
check('endpoint list shows the machine waiting for approval', str_contains($admin->body, 'Waiting for approval') && str_contains($admin->body, 'new-laptop'));
$admin->get('/portal/index.php?r=endpoint&id=' . $waiting->id);
check('endpoint page offers approve and reject', str_contains($admin->body, 'Approve this machine?') && str_contains($admin->body, 'value="approve"'));
$admin->post('/portal/index.php?r=endpoint&id=' . $waiting->id, ['op' => 'approve']);
$reply = $agentCall('checkin', ['applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $waiting);
check('approved machine gets its configuration', 'active' === ($reply['state'] ?? '') && is_array($reply['config'] ?? null), $agentHttp->body);
$admin->get('/portal/index.php?r=endpoint-groups');
check('AD rules section shown, AD not configured hint', str_contains($admin->body, 'Assignment from Active Directory') && str_contains($admin->body, 'Configure Active Directory'));
$admin->post('/portal/index.php?r=endpoint-rules', ['op' => 'add', 'type' => 'ou', 'value' => 'OU=Laptops,DC=example,DC=test', 'group_id' => $endpointGroupId]);
$admin->get('/portal/index.php?r=endpoint-groups');
check('AD rule added and listed', str_contains($admin->body, 'OU=Laptops,DC=example,DC=test'));
$help->post('/portal/index.php?r=endpoint-rules', ['op' => 'add', 'type' => 'ou', 'value' => 'OU=Evil,DC=example,DC=test', 'group_id' => $endpointGroupId]);
check('helpdesk cannot add AD rules', 403 === $help->status);
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('audit has approval and rule events', str_contains($auditText, '"action":"endpoint.approve"') && str_contains($auditText, '"action":"endpoint.rule_add"'));

// ---------------------------------------------------------------- stage 4c: Credential Provider gateway (portal/cp.php)
// The CP's own client is the multiOTP engine in client mode: a second engine with its own
// folders plays the Windows machine.
$winReply = $agentCall('checkin', ['inventory' => $windowsInventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $windows);
$winConfig = null;
try {
    $winConfig = $windows->openConfig($winReply['config'] ?? [], $portalKeyHttp, 0, 'windows');
} catch (Throwable $error) {
    check('Windows config opens', false, $error->getMessage() . ' ' . $agentHttp->body);
}
$gatewayUrl = str_replace('https://', 'http://', (string) ($winConfig['policy']['server_url'] ?? ''));
check('Windows config points the CP at its own gateway URL', str_contains($gatewayUrl, '/portal/cp.php?e=' . $windows->id));
$cpUsers = new Portal\Users();
$cpCreated = $cpUsers->create(['user' => 'cp.tester', 'display_name' => 'CP tester', 'token_serial' => '']);
parse_str((string) parse_url((string) $cpCreated['otpauth'], PHP_URL_QUERY), $cpQuery);
$cpSeed = base32_decode((string) ($cpQuery['secret'] ?? ''));
$cpStep = null;
$cpClient = static function (string $url, string $secret, string $folder): Multiotp {
    @mkdir($folder . '/config', 0700, true);
    foreach (['users', 'tokens', 'devices', 'groups', 'log', 'cache'] as $sub) {
        @mkdir("$folder/$sub", 0700, true);
    }
    $client = new Multiotp('LaptopKey', false, '', $folder . '/config');
    $client->ForceNoDisplayLog();
    foreach (['Config' => 'config', 'Users' => 'users', 'Tokens' => 'tokens', 'Devices' => 'devices', 'Groups' => 'groups', 'Cache' => 'cache', 'Log' => 'log'] as $kind => $sub) {
        $client->{"Set{$kind}Folder"}("$folder/$sub/");
    }
    $client->SetServerUrl($url);
    $client->SetServerSecret($secret);
    $client->SetServerTimeout(5);
    $client->SetServerCacheLevel(1); // the CP asks for cache data; the portal decides
    return $client;
};
$laptop = sys_get_temp_dir() . '/cp-laptop-' . bin2hex(random_bytes(4));
$cpSecret = (string) ($winConfig['secrets']['cp_shared_secret'] ?? '');
$result = $cpClient($gatewayUrl, $cpSecret, $laptop)->CheckUserTokenOnServer('cp.tester', next_code($cpSeed, $cpStep));
check('CP gateway: right code accepted with the endpoint secret', 0 === $result, "result $result");
check('CP gateway: offline cache off in this group, nothing cached on the laptop', !is_file("$laptop/users/cp.tester.db"));
$result = $cpClient($gatewayUrl, $cpSecret, $laptop)->CheckUserTokenOnServer('cp.tester', wrong_code($cpSeed));
check('CP gateway: wrong code refused', 0 !== $result && _MULTIOTP_SERVER_AUTH_FAILED_ !== $result, "result $result");
$result = $cpClient($gatewayUrl, 'ClientServerSecret', $laptop)->CheckUserTokenOnServer('cp.tester', next_code($cpSeed, $cpStep));
check('CP gateway: default/other secret refused', _MULTIOTP_SERVER_AUTH_FAILED_ === $result, "result $result");
$signInTexts = implode("\n", array_column(Portal\AgentLog::of((string) $windows->id), 'text'));
check('activity log: Windows sign-ins with their result', str_contains($signInTexts, 'cp.tester: code accepted') && str_contains($signInTexts, 'cp.tester: refused, wrong or missing code'), $signInTexts);
$linuxUrl = preg_replace('/e=[0-9a-f]+/', 'e=' . $linux->id, $gatewayUrl);
check('CP gateway: a Linux endpoint id is refused', 0 !== $cpClient($linuxUrl, $cpSecret, $laptop)->CheckUserTokenOnServer('cp.tester', next_code($cpSeed, $cpStep)));
$legacy = (new Browser($base))->post('/multiotp.server.php', ['data' => '<multiOTP version="4.0"><CheckUserExists><UserId>cp.tester</UserId></CheckUserExists></multiOTP>'], [], false);
check('legacy server: client mode refused with the default secret', 403 === $legacy->status && str_contains($legacy->body, 'default server secret'), $legacy->status . ' ' . substr($legacy->body, 0, 120));

// offline cache allowed by the group
$admin->get('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId);
$admin->post('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId, ['win_cache_enabled' => '1', 'win_cache_days' => '3'] + $groupForm);
check('group saved with offline cache', 303 === $admin->status);
$result = $cpClient($gatewayUrl, $cpSecret, $laptop)->CheckUserTokenOnServer('cp.tester', next_code($cpSeed, $cpStep));
$cached = (string) @file_get_contents("$laptop/users/cp.tester.db");
check('CP gateway: with offline cache, the laptop stores the user after a login', 0 === $result && str_contains($cached, 'token_seed'), "result $result");
preg_match('/^autolock_time=(\d+)/m', $cached, $m);
check('cached copy expires within the group lifetime (3 days)', isset($m[1]) && (int) $m[1] <= time() + 3 * 86400 + 60 && (int) $m[1] > time(), $m[1] ?? 'no autolock_time');

// ---------------------------------------------------------------- lost or stolen computer
// The laptop now holds an offline copy of cp.tester. Control: when the portal answers with a
// plain 403 (what a disabled computer gets), the CP client falls back to that copy and the
// right code signs in. A lost computer must get a refusal the client obeys instead.
$lostCode = next_code($cpSeed, $cpStep);
$result = $cpClient($linuxUrl, $cpSecret, $laptop)->CheckUserToken('cp.tester', $lostCode);
check('(control) a plain 403 makes Sign-in use its offline copy: the right code works', 0 === $result, "result $result");
$admin->get('/portal/index.php?r=endpoint&id=' . $windows->id);
check('lost: the computer page offers "Mark as lost or stolen"', str_contains($admin->body, 'Mark as lost or stolen'));
$admin->post('/portal/index.php?r=endpoint&id=' . $windows->id, ['op' => 'lost', 'note' => 'stolen from a car', 'sign_out' => '1']);
check('lost: marked', 303 === $admin->status);
$lostRecord = (new Portal\Endpoints())->endpoint($windows->id)['lost'] ?? null;
check('lost: order stored with the note and sign-out', is_array($lostRecord) && true === $lostRecord['sign_out'] && 'stolen from a car' === $lostRecord['note'] && 16 === strlen($lostRecord['id']));
$result = $cpClient($gatewayUrl, $cpSecret, $laptop)->CheckUserToken('cp.tester', $lostCode);
check('lost: the right code is refused, the offline copy is not used', Portal\CpGateway::LOST_ERROR === $result, "result $result");
check('lost: the refusal is signed (not "server auth failed")', Portal\CpGateway::LOST_ERROR === $cpClient($gatewayUrl, $cpSecret, $laptop)->CheckUserTokenOnServer('cp.tester', $lostCode));
check('lost: a request with another secret gets no signed answer', _MULTIOTP_SERVER_AUTH_FAILED_ <= $cpClient($gatewayUrl, 'ClientServerSecret', $laptop)->CheckUserTokenOnServer('cp.tester', $lostCode));
$enrolLost = (new Browser($base))->raw('POST', '/portal/cp.php?e=' . $windows->id . '&a=enrol', 'x', ['Content-Type' => 'text/plain']);
check('lost: no set-up of a code at the sign-in screen (403)', 403 === $enrolLost->status, (string) $enrolLost->status);
$lostState = (new Portal\Endpoints())->endpoint($windows->id)['lost'];
check('lost: sign-in attempts counted with user and address', $lostState['attempts'] >= 3 && 'cp.tester' === $lostState['last_attempt']['user']);
check('lost: one alert for the attempts of this user and address', 1 === count(array_filter(Portal\Endpoints::alerts((new Portal\Endpoints())->endpoint($windows->id)), static fn (array $a): bool => 'lost_signin' === $a['kind'])));
$applied = ['version' => (int) $winConfig['version'], 'status' => 'applied', 'error' => '', 'at' => time()];
$lostReply = $agentCall('checkin', ['inventory' => $windowsInventory, 'applied' => $applied], $windows);
$lostConfig = [];
try {
    $lostConfig = $windows->openConfig($lostReply['config'] ?? [], $portalKeyHttp, (int) $winConfig['version'], 'windows');
} catch (Throwable $error) {
    check('lost: a new configuration opens', false, $error->getMessage());
}
check('lost: the configuration turns the offline copy off and carries the order', false === ($lostConfig['policy']['cache_enabled'] ?? null)
    && ($lostConfig['policy']['lost'] ?? null) === ['id' => $lostRecord['id'], 'sign_out' => true]);
$agentCall('checkin', ['inventory' => $windowsInventory, 'applied' => ['version' => (int) ($lostConfig['version'] ?? 0)] + $applied,
    'events' => [['id' => bin2hex(random_bytes(8)), 'at' => time(), 'kind' => 'lost_done', 'detail' => 'order ' . $lostRecord['id'] . ': offline copy erased (2 files), 1 sessions signed out']]], $windows);
check('lost: the agent reported the order carried out', null !== ((new Portal\Endpoints())->endpoint($windows->id)['lost']['done_at'] ?? null));
$admin->get('/portal/index.php?r=endpoint&id=' . $windows->id);
check('lost: the computer page shows it lost, the order done and the attempts', str_contains($admin->body, 'Lost or stolen') && str_contains($admin->body, 'got the order') && str_contains($admin->body, 'stolen from a car'));
$admin->get('/portal/index.php?r=endpoints');
check('lost: the computer list marks it', str_contains($admin->body, 'lost or stolen'));
$admin->get('/portal/index.php?r=endpoint&id=' . $windows->id);
$admin->post('/portal/index.php?r=endpoint&id=' . $windows->id, ['op' => 'found']);
check('found: sign-ins allowed again', 303 === $admin->status && !isset((new Portal\Endpoints())->endpoint($windows->id)['lost']));
$result = $cpClient($gatewayUrl, $cpSecret, $laptop)->CheckUserTokenOnServer('cp.tester', next_code($cpSeed, $cpStep));
check('found: the right code is accepted again', 0 === $result, "result $result");
$foundReply = $agentCall('checkin', ['inventory' => $windowsInventory, 'applied' => ['version' => (int) ($lostConfig['version'] ?? 0)] + $applied], $windows);
$foundConfig = $windows->openConfig($foundReply['config'] ?? [], $portalKeyHttp, (int) ($lostConfig['version'] ?? 0), 'windows');
check('found: the configuration has no order and the group\'s offline cache again', !isset($foundConfig['policy']['lost']) && true === $foundConfig['policy']['cache_enabled']);
$auditText = (string) json_encode(Portal\Audit::default()->search([], 1, 200));
check('lost: marked, attempts, order done and found are in the audit trail', str_contains($auditText, 'endpoint.lost"') && str_contains($auditText, 'endpoint.lost_signin')
    && str_contains($auditText, 'endpoint.lost_done') && str_contains($auditText, 'endpoint.found'));

// ---------------------------------------------------------------- set-up of the code on the Windows sign-in screen (cp.php?a=enrol)
$cpEnrol = static function (string $secret, array $req, ?string $sealed = null) use ($base, $windows): array {
    $req += ['v' => 1, 't' => time(), 'n' => bin2hex(random_bytes(16))];
    $key = Portal\CpEnrol::key($secret);
    $sealed ??= Portal\CpEnrol::seal((string) json_encode($req), $key, (string) $windows->id);
    $b = (new Browser($base))->raw('POST', '/portal/cp.php?e=' . $windows->id . '&a=enrol', $sealed, ['Content-Type' => 'text/plain']);
    $plain = 200 === $b->status ? Portal\CpEnrol::open(trim($b->body), $key, $windows->id . '|' . $req['n']) : null;
    return [$b->status, null === $plain ? null : json_decode($plain, true), $sealed, $b->body];
};
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'bob', 'password' => 'bob-test-password']);
check('sign-in set-up: off unless the group allows it', 200 === $st && 'off' === ($ans['status'] ?? ''), "$st " . json_encode($ans));
$admin->get('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId);
$admin->post('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId, ['win_cache_enabled' => '1', 'win_cache_days' => '3', 'win_enrol_at_signin' => '1'] + $groupForm);
check('sign-in set-up: group setting saved', 303 === $admin->status);
$winPolicy = Portal\Endpoints::effectivePolicy((new Portal\Endpoints())->group($endpointGroupId)['policy'])['windows'];
check('sign-in set-up: in the policy sent to the agent', true === $winPolicy['enrol_at_signin']);
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'bob', 'password' => 'wrong-password']);
check('sign-in set-up: wrong directory password gives no QR code, and says the password is wrong', 'bad_password' === ($ans['status'] ?? ''));
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'cp.tester', 'password' => 'x']);
check('sign-in set-up: a user not from the directory gets no QR code', 'not_needed' === ($ans['status'] ?? ''));
[$st, , $sealedStart] = $cpEnrol('another-secret-0123456789abcdef', ['step' => 'start', 'user' => 'bob', 'password' => 'bob-test-password']);
check('sign-in set-up: request sealed with another secret refused', 400 === $st);
[$st, $ans, $sealedStart] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'EXAMPLE\\bob', 'password' => 'bob-test-password']);
$rows = (array) ($ans['qr'] ?? []);
check('sign-in set-up: right password gives the QR code (square module matrix) and the key', 'scan' === ($ans['status'] ?? '') && count($rows) >= 21
    && [] === array_filter($rows, static fn ($r): bool => !is_string($r) || strlen($r) !== count($rows) || !preg_match('/^[01]+$/', $r)), json_encode($ans));
$bobSeed = base32_decode((string) ($ans['secret'] ?? ''));
[$st] = $cpEnrol($cpSecret, ['step' => 'start'], $sealedStart);
check('sign-in set-up: a replayed request is refused', 409 === $st);
[$st] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'bob', 'password' => 'bob-test-password', 't' => time() - 900]);
check('sign-in set-up: an old request is refused', 400 === $st);
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'confirm', 'user' => 'bob', 'code' => '000000' === Totp::code($bobSeed, intdiv(time(), 30)) ? '111111' : '000000']);
check('sign-in set-up: wrong first code refused', 'wrong_code' === ($ans['status'] ?? ''));
$bobStep = null;
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'confirm', 'user' => 'bob', 'code' => next_code($bobSeed, $bobStep)]);
check('sign-in set-up: right first code: done', 'done' === ($ans['status'] ?? ''), json_encode($ans));
$setupTexts = implode("\n", array_column(Portal\AgentLog::of((string) $windows->id), 'text'));
check('activity log: QR code set-up, with the reason when there is none', str_contains($setupTexts, 'the computer policy does not allow set-up at sign-in') && str_contains($setupTexts, 'bob: no QR code, wrong Windows password')
    && str_contains($setupTexts, 'cp.tester: no QR code, not a user from the directory') && str_contains($setupTexts, 'bob: QR code shown') && str_contains($setupTexts, 'bob: authenticator set up'), $setupTexts);
check('activity log: no password, key or code from the set-up', !str_contains($setupTexts, 'bob-test-password') && !str_contains($setupTexts, 'wrong-password') && !str_contains($setupTexts, (string) ($ans['secret'] ?? 'no-key')));
Portal\MultiotpService::reset();
$engine = Portal\MultiotpService::get();
$engine->SetUser('bob');
check('sign-in set-up: SohobOTP now has the seed shown on the screen', strtolower(bin2hex($bobSeed)) === strtolower((string) $engine->GetUserTokenSeed()));
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'bob', 'password' => 'bob-test-password']);
check('sign-in set-up: only once (a stolen password gets no new QR code)', 'not_needed' === ($ans['status'] ?? ''));
$audit = (string) file_get_contents(Portal\Config::auditFile());
check('sign-in set-up: audited, without the password', str_contains($audit, '"via":"sign-in screen"') && !str_contains($audit, 'bob-test-password'));

// ---------------------------------------------------------------- users on each computer: who needs a code (option 1)
$previousBind = $agentHttp->bind;
$agentHttp->bind = '127.0.0.7'; // the approved Linux machine (the first one was disabled above)
$linuxAccounts = [['name' => 'root', 'kind' => 'local', 'admin' => true], ['name' => 'alice', 'kind' => 'local', 'admin' => true],
    ['name' => 'deploy', 'kind' => 'local', 'admin' => false], ['name' => 'bad;name', 'kind' => 'local', 'admin' => false], ['name' => "evil\nname", 'kind' => 'local']];
$agentCall('checkin', ['inventory' => ['accounts' => $linuxAccounts, 'hostname' => 'new-laptop', 'os' => 'linux'], 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $waiting);
$linuxRecord = (new Portal\Endpoints())->endpoint((string) $waiting->id);
check('computer users: accounts reported by the agent, bad names dropped', ['root', 'alice', 'deploy'] === array_column($linuxRecord['inventory']['accounts'] ?? [], 'name'));
$admin->get('/portal/index.php?r=endpoint&id=' . $waiting->id);
check('computer users: listed with a search box, two columns, root never needs a code, everyone else ticked', str_contains($admin->body, 'Users on this computer')
    && str_contains($admin->body, 'data-filter-table="accounts-table"') && str_contains($admin->body, 'Tick all at sign-in')
    && str_contains($admin->body, 'root never needs a code') && 2 === substr_count($admin->body, 'type="checkbox" name="needs_code[]"') && 2 === substr_count($admin->body, 'type="checkbox" name="needs_code_admin[]"')
    && 4 === preg_match_all('/name="needs_code(?:_admin)?\\[\\]" value="(?:alice|deploy)" checked>/', $admin->body));
check('computer users: deploy has no SohobOTP user (warned), alice links to hers', str_contains($admin->body, 'cannot sign in where it needs a code') && str_contains($admin->body, 'Create a SohobOTP user for deploy'));
$admin->post('/portal/index.php?r=endpoint&id=' . $waiting->id, ['op' => 'accounts', 'needs_code' => ['alice'], 'needs_code_admin' => ['alice', 'deploy']]);
check('computer users: deploy unticked (password only)', ['deploy'] === ((new Portal\Endpoints())->endpoint((string) $waiting->id)['code_exempt'] ?? null));
$reply = $agentCall('checkin', ['inventory' => ['accounts' => $linuxAccounts, 'hostname' => 'new-laptop', 'os' => 'linux'], 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $waiting);
$pushed = $waiting->openConfig($reply['config'] ?? [], $portalKeyHttp, 0, 'linux');
check('computer users: Linux config lets deploy sign in (SSH, console) without a code, sudo still asks',
    ['deploy'] === ($pushed['policy']['excluded_users_by_service']['sshd'] ?? null) && ['deploy'] === ($pushed['policy']['excluded_users_by_service']['login'] ?? null)
    && !isset($pushed['policy']['excluded_users_by_service']['sudo']) && !in_array('deploy', $pushed['policy']['excluded_users'] ?? [], true), json_encode($pushed['policy']['excluded_users_by_service'] ?? null));
$help->get('/portal/index.php?r=endpoint&id=' . $waiting->id);
$help->post('/portal/index.php?r=endpoint&id=' . $waiting->id, ['op' => 'accounts', 'needs_code' => []]);
check('computer users: the help desk cannot change who needs a code', ['deploy'] === ((new Portal\Endpoints())->endpoint((string) $waiting->id)['code_exempt'] ?? null));
$admin->get('/portal/index.php?r=endpoint&id=' . $waiting->id);
$admin->post('/portal/index.php?r=endpoint&id=' . $waiting->id, ['op' => 'create-user', 'account' => 'deploy']);
check('computer users: a SohobOTP user created for a local account, then its page to scan the QR code', 303 === $admin->status && str_contains($admin->location(), 'r=user') && (new Portal\Users())->exists('deploy'),
    $admin->status . ' ' . $admin->location() . ' ' . substr(strip_tags($admin->body), 0, 200));
$admin->get('/portal/index.php?r=endpoint&id=' . $waiting->id);
$admin->post('/portal/index.php?r=endpoint&id=' . $waiting->id, ['op' => 'accounts', 'needs_code' => ['alice', 'deploy'], 'needs_code_admin' => ['deploy']]);
$reply = $agentCall('checkin', ['inventory' => ['accounts' => $linuxAccounts, 'hostname' => 'new-laptop', 'os' => 'linux'], 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $waiting);
$pushed = $waiting->openConfig($reply['config'] ?? [], $portalKeyHttp, 0, 'linux');
check('computer users: alice needs a code at sign-in but not for sudo and su', ['alice'] === ($pushed['policy']['excluded_users_by_service']['sudo'] ?? null)
    && ['alice'] === ($pushed['policy']['excluded_users_by_service']['su'] ?? null) && !isset($pushed['policy']['excluded_users_by_service']['sshd']), json_encode($pushed['policy']['excluded_users_by_service'] ?? null));
$winAccounts = [['name' => 'Administrator', 'kind' => 'local', 'admin' => true], ['name' => 'svc-print', 'kind' => 'local'], ['name' => 'EXAMPLE\\carol', 'kind' => 'domain']];
$agentCall('checkin', ['inventory' => ['accounts' => $winAccounts] + $windowsInventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $windows);
$admin->get('/portal/index.php?r=endpoint&id=' . $windows->id);
check('computer users: Windows accounts listed, Active Directory user shown as such', str_contains($admin->body, 'EXAMPLE\\carol') && str_contains($admin->body, 'Active Directory'));
// the policy lets directory users set up their code at sign-in (QR), not local accounts
check('computer users: a directory user without a code is told about the QR at sign-in, a local account is warned',
    ((new Portal\Users())->exists('carol') || str_contains($admin->body, 'sets up a code with the QR at the first Windows sign-in'))
    && str_contains($admin->body, 'cannot sign in where it needs a code</span>'));
$admin->post('/portal/index.php?r=endpoint&id=' . $windows->id, ['op' => 'accounts', 'needs_code' => ['Administrator', 'EXAMPLE\\carol'], 'needs_code_admin' => ['Administrator']]);
$winReply = $agentCall('checkin', ['inventory' => ['accounts' => $winAccounts] + $windowsInventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $windows);
$winPushed = $windows->openConfig($winReply['config'] ?? [], $portalKeyHttp, 0, 'windows');
check('computer users: Windows config: svc-print without a code at sign-in; carol and svc-print without one in admin prompts',
    ['svc-print'] === ($winPushed['policy']['code_exempt'] ?? null) && ['example\\carol', 'svc-print'] === ($winPushed['policy']['code_exempt_admin'] ?? null), json_encode([$winPushed['policy']['code_exempt'] ?? null, $winPushed['policy']['code_exempt_admin'] ?? null]));

// SohobOTP Sign-in installed by the agent: the policy names the installers, a=package hands them out
check('sign-in packages: not in the policy while the group installs Sign-in by hand', !isset($winPushed['policy']['signin_packages']) && !isset($winPushed['policy']['vcredist']));
$installers = Portal\SigninPackages::all();
$x64Sha = $installers['signin/amd64']['sha256'] ?? '';
$agentCall('package', ['kind' => 'signin', 'arch' => 'amd64', 'sha256' => $x64Sha], $windows);
check('sign-in packages: download refused while the group does not install Sign-in', 404 === $agentHttp->status && '' !== $x64Sha, (string) $agentHttp->status);
$groupInput = static function (string $groupId, bool $auto): array {
    $g = (new Portal\Endpoints())->group($groupId);
    $form = ['name' => $g['name'], 'description' => $g['description']];
    foreach (Portal\Endpoints::policyToInput($g['policy']) as $key => $value) {
        $form[$key] = is_bool($value) ? ($value ? '1' : '') : $value;
    }
    $form['win_signin_auto'] = $auto ? '1' : '';
    return array_filter($form, static fn ($v): bool => '' !== $v);
};
$admin->get('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId);
check('sign-in packages: the switch is on the computer policy page, with the installers on this portal', str_contains($admin->body, 'name="win_signin_auto"')
    && str_contains($admin->body, 'SohobOTP Sign-in (Windows on ARM) 1.0.2.0'));
$admin->post('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId, $groupInput($endpointGroupId, true));
check('sign-in packages: "install automatically" saved', 303 === $admin->status && true === Portal\Endpoints::effectivePolicy((new Portal\Endpoints())->group($endpointGroupId)['policy'])['windows']['signin_auto'], (string) $admin->status);
$winReply = $agentCall('checkin', ['inventory' => ['accounts' => $winAccounts] + $windowsInventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $windows);
$autoPolicy = $windows->openConfig($winReply['config'] ?? [], $portalKeyHttp, 0, 'windows')['policy'] ?? [];
check('sign-in packages: the signed policy names both installers by version, size and SHA-256 (no VC++ runtime added)',
    ['amd64', 'arm64'] === array_keys((array) ($autoPolicy['signin_packages'] ?? [])) && '1.0.2.0' === ($autoPolicy['signin_packages']['arm64']['version'] ?? '')
    && $x64Sha === ($autoPolicy['signin_packages']['amd64']['sha256'] ?? '') && 300008 === ($autoPolicy['signin_packages']['amd64']['size'] ?? 0) && !isset($autoPolicy['vcredist']),
    json_encode($autoPolicy['signin_packages'] ?? null));
$autoVersion = (int) ($windows->openConfig($winReply['config'] ?? [], $portalKeyHttp, 0, 'windows')['version'] ?? 0);
$applied = ['version' => $autoVersion, 'status' => 'applied', 'error' => '', 'at' => time()];
$winReply = $agentCall('checkin', ['inventory' => ['accounts' => $winAccounts] + $windowsInventory, 'applied' => $applied], $windows);
check('sign-in packages: configuration applied, same Sign-in reported: nothing resent', $autoVersion > 0 && null === ($winReply['config'] ?? null), json_encode($winReply));
$winReply = $agentCall('checkin', ['inventory' => ['accounts' => $winAccounts, 'component' => ['name' => 'sohobotp-signin', 'version' => '1.0.1.0']] + $windowsInventory, 'applied' => $applied], $windows);
$resent = $windows->openConfig($winReply['config'] ?? [], $portalKeyHttp, 0, 'windows');
check('sign-in packages: the computer reports another Sign-in (e.g. agent updated afterwards): configuration resent, so its agent installs',
    ($resent['version'] ?? 0) > $autoVersion && isset($resent['policy']['signin_packages']['amd64']), json_encode($winReply['config'] ?? null));
$appliedAgain = ['version' => (int) $resent['version'], 'status' => 'applied', 'error' => '', 'at' => time()];
$winReply = $agentCall('checkin', ['inventory' => ['accounts' => $winAccounts, 'component' => ['name' => 'sohobotp-signin', 'version' => '1.0.1.0']] + $windowsInventory, 'applied' => $appliedAgain], $windows);
check('sign-in packages: no loop while the reported version stays the same', null === ($winReply['config'] ?? null));
$agentCall('checkin', ['inventory' => ['accounts' => $winAccounts] + $windowsInventory, 'applied' => $appliedAgain], $windows); // back to its own Sign-in version
$agentCall('package', ['kind' => 'signin', 'arch' => 'amd64', 'sha256' => $x64Sha], $windows);
check('sign-in packages: the agent downloads exactly the named installer', 200 === $agentHttp->status && $agentHttp->body === file_get_contents($installers['signin/amd64']['file']), (string) $agentHttp->status);
$agentCall('package', ['kind' => 'signin', 'arch' => 'amd64', 'sha256' => str_repeat('0', 64)], $windows);
check('sign-in packages: another SHA-256 refused (only what the policy names)', 404 === $agentHttp->status);
$agentCall('package', ['kind' => 'vcredist', 'arch' => 'amd64', 'sha256' => $x64Sha], $windows);
check('sign-in packages: an installer the portal does not have refused', 404 === $agentHttp->status);
$agentCall('package', ['kind' => 'signin', 'arch' => 'amd64', 'sha256' => $x64Sha]);
check('sign-in packages: unsigned request refused', in_array($agentHttp->status, [400, 401], true) && !str_contains($agentHttp->body, "\xD0\xCF\x11\xE0"), (string) $agentHttp->status);
$agentCall('package', ['kind' => 'signin', 'arch' => 'amd64', 'sha256' => $x64Sha], $linux);
check('sign-in packages: not for a Linux machine', in_array($agentHttp->status, [403, 404], true), (string) $agentHttp->status);
// the "Windows sign-in installers" page: what is on the portal, where it is used, upload
$admin->get('/portal/index.php?r=signin-packages');
check('installers page: lists the installers and the computers by Sign-in version, linked from Computers', 200 === $admin->status
    && str_contains($admin->body, 'SohobOTP Sign-in (Windows on ARM)') && str_contains($admin->body, '1.0.2.0') && str_contains($admin->body, 'Installed automatically for the computers in')
    && str_contains($admin->body, '5.10.4.1') && str_contains((string) $admin->get('/portal/index.php?r=endpoints')->body, 'r=signin-packages'));
$admin->get('/portal/index.php?r=signin-packages');
$upload = tempnam(sys_get_temp_dir(), 'msi');
file_put_contents($upload, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" . str_repeat("\x01", 320000));
$signPackage = static function (string $file, string $arch, string $version): string {
    $sig = tempnam(sys_get_temp_dir(), 'sig');
    file_put_contents($sig, (string) shell_exec('php ' . escapeshellarg(__DIR__ . '/sign-package.php') . ' ' . escapeshellarg($file) . " signin $arch " . escapeshellarg($version)));
    return $sig;
};
$admin->postFile('/portal/index.php?r=signin-packages', [], 'installer', $upload, 'SohobOTPSignIn.msi');
check('installers page: an installer without its signature file refused', 400 === $admin->status && str_contains($admin->body, 'signature file') && '1.0.2.0' === (Portal\SigninPackages::all()['signin/amd64']['version'] ?? ''), (string) $admin->status);
$admin->get('/portal/index.php?r=signin-packages');
$goodSig = $signPackage($upload, 'amd64', '1.0.3.0');
$admin->postFiles('/portal/index.php?r=signin-packages', [], ['installer' => [$upload, 'SohobOTPSignIn.msi'], 'signature' => [$goodSig, 'SohobOTPSignIn.msi.sig.json']]);
check('installers page: upload a newer Sign-in with its signature file from the browser', 303 === $admin->status && '1.0.3.0' === (Portal\SigninPackages::all()['signin/amd64']['version'] ?? '')
    && '' !== (Portal\SigninPackages::all()['signin/amd64']['signature'] ?? ''), (string) $admin->status);
unlink($goodSig);
$winReply = $agentCall('checkin', ['inventory' => ['accounts' => $winAccounts] + $windowsInventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $windows);
$offered = $windows->openConfig($winReply['config'] ?? [], $portalKeyHttp, 0, 'windows')['policy']['signin_packages']['amd64'] ?? [];
check('installers page: the computers are offered the newer one at their next check-in, with its release signature', '1.0.3.0' === ($offered['version'] ?? '')
    && ($offered['signature'] ?? '') === (Portal\SigninPackages::all()['signin/amd64']['signature'] ?? '-'));
$admin->get('/portal/index.php?r=signin-packages');
$badVersion = $signPackage($upload, 'amd64', '1.0 /qn');
$admin->postFiles('/portal/index.php?r=signin-packages', [], ['installer' => [$upload, 'SohobOTPSignIn.msi'], 'signature' => [$badVersion, 'SohobOTPSignIn.msi.sig.json']]);
unlink($badVersion);
check('installers page: a version that is not numbers refused', 400 === $admin->status && str_contains($admin->body, 'numbers and dots'));
$helper->get('/portal/index.php?r=signin-packages');
check('installers page: not for the help desk role', !str_contains($helper->body, 'name="installer"'));
unlink($upload);
$admin->get('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId);
$admin->post('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId, $groupInput($endpointGroupId, false));
check('sign-in packages: switched off again', false === Portal\Endpoints::effectivePolicy((new Portal\Endpoints())->group($endpointGroupId)['policy'])['windows']['signin_auto']);

// Local Windows accounts set up their code at sign-in: the computer checks the Windows password,
// the portal creates the SohobOTP user after the first right code
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'svc-print', 'password' => '', 'local' => true]);
check('local sign-in set-up: off unless the policy allows local accounts', 'not_needed' === ($ans['status'] ?? ''), json_encode($ans));
$localForm = $groupInput($endpointGroupId, false) + ['win_enrol_local' => '1'];
$admin->get('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId);
check('local sign-in set-up: the switch is on the computer policy page', str_contains($admin->body, 'name="win_enrol_local"'));
$admin->post('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId, $localForm);
check('local sign-in set-up: "also local Windows accounts" saved', 303 === $admin->status
    && true === Portal\Endpoints::effectivePolicy((new Portal\Endpoints())->group($endpointGroupId)['policy'])['windows']['enrol_local']);
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'ghost', 'password' => '', 'local' => true]);
check('local sign-in set-up: an account the computer did not report gets nothing (no user created)', 'not_needed' === ($ans['status'] ?? '') && !(new Portal\Users())->exists('ghost'));
$agentCall('checkin', ['inventory' => ['accounts' => array_merge($winAccounts, [['name' => 'carol', 'kind' => 'local']])] + $windowsInventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $windows);
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'carol', 'password' => '', 'local' => true]);
check('local sign-in set-up: never for a name that is a directory user (local carol, AD carol)', 'not_needed' === ($ans['status'] ?? ''));
(new Portal\Users())->create(['user' => 'vpn-new', 'display_name' => 'VPN user, QR code not used yet', 'token_serial' => '']);
$vpnEngine = Portal\MultiotpService::get();
$vpnEngine->SetUser('vpn-new');
$vpnSeedBefore = (string) $vpnEngine->GetUserTokenSeed();
$agentCall('checkin', ['inventory' => ['accounts' => array_merge($winAccounts, [['name' => 'carol', 'kind' => 'local'], ['name' => 'vpn-new', 'kind' => 'local']])] + $windowsInventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $windows);
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'vpn-new', 'password' => '', 'local' => true]);
Portal\MultiotpService::reset();
$vpnEngine = Portal\MultiotpService::get();
$vpnEngine->SetUser('vpn-new');
check('local sign-in set-up: never for an existing SohobOTP user, even one never used (its code is not taken over)', 'not_needed' === ($ans['status'] ?? '') && $vpnSeedBefore === (string) $vpnEngine->GetUserTokenSeed(), json_encode($ans));
(new Portal\Users())->delete('vpn-new');
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'OTPTEST\\svc-print', 'password' => '', 'local' => true]);
$svcSeed = base32_decode((string) ($ans['secret'] ?? ''));
check('local sign-in set-up: reported local account without a code gets its QR code, no password sent, no user yet', 'scan' === ($ans['status'] ?? '')
    && count((array) ($ans['qr'] ?? [])) >= 21 && 20 === strlen($svcSeed) && !(new Portal\Users())->exists('svc-print'), json_encode($ans));
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'confirm', 'user' => 'svc-print', 'code' => '000000' === Totp::code($svcSeed, intdiv(time(), 30)) ? '111111' : '000000']);
check('local sign-in set-up: wrong first code refused, still no user', 'wrong_code' === ($ans['status'] ?? '') && !(new Portal\Users())->exists('svc-print'));
$svcStep = null;
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'confirm', 'user' => 'svc-print', 'code' => next_code($svcSeed, $svcStep)]);
Portal\MultiotpService::reset();
$svcUser = (new Portal\Users())->exists('svc-print') ? (new Portal\Users())->get('svc-print') : null;
$engine = Portal\MultiotpService::get();
$engine->SetUser('svc-print');
check('local sign-in set-up: right first code: SohobOTP user created with the seed shown on the screen', 'done' === ($ans['status'] ?? '') && null !== $svcUser
    && str_starts_with((string) $svcUser['display_name'], 'svc-print on ') && strtolower(bin2hex($svcSeed)) === strtolower((string) $engine->GetUserTokenSeed()), json_encode($ans));
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'svc-print', 'password' => '', 'local' => true]);
check('local sign-in set-up: only once (no new QR code afterwards)', 'not_needed' === ($ans['status'] ?? ''));
// deleted by an administrator, then the same Windows name again (a computer installed from scratch)
Portal\MultiotpService::reset();
(new Portal\Users())->delete('svc-print');
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'start', 'user' => 'svc-print', 'password' => '', 'local' => true]);
$svcSeed2 = base32_decode((string) ($ans['secret'] ?? ''));
$svcStep = null;
[$st, $ans] = $cpEnrol($cpSecret, ['step' => 'confirm', 'user' => 'svc-print', 'code' => next_code($svcSeed2, $svcStep)]);
Portal\MultiotpService::reset();
$engine = Portal\MultiotpService::get();
$engine->SetUser('svc-print');
check('local sign-in set-up: a user deleted in the portal can set up a new code', 'done' === ($ans['status'] ?? '') && $svcSeed2 !== $svcSeed
    && strtolower(bin2hex($svcSeed2)) === strtolower((string) $engine->GetUserTokenSeed()), json_encode($ans));
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('local sign-in set-up: audited (user created via the sign-in screen)', str_contains($auditText, 'sign-in screen (local account)') && str_contains($auditText, 'local (password checked by the computer)'));
$admin->get('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId);
$admin->post('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId, array_diff_key($groupInput($endpointGroupId, false), ['win_enrol_local' => 1]));
$agentCall('checkin', ['inventory' => ['accounts' => $winAccounts] + $windowsInventory, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $windows);
check('local sign-in set-up: switched off again', false === Portal\Endpoints::effectivePolicy((new Portal\Endpoints())->group($endpointGroupId)['policy'])['windows']['enrol_local']);

$winPage = (string) $admin->get('/portal/index.php?r=endpoint&id=' . $windows->id)->body;
check('computer users: no reminder while the policy asks for a code in admin prompts', str_contains($winPage, 'Code for admin actions') && !str_contains($winPage, 'Credential prompts on this machine</strong> turned off'));
$admin->get('/portal/index.php?r=endpoint&id=' . $waiting->id);
$admin->post('/portal/index.php?r=endpoint&id=' . $waiting->id, ['op' => 'accounts', 'needs_code' => ['alice', 'deploy'], 'needs_code_admin' => ['alice', 'deploy']]);
$waitingRecord = (new Portal\Endpoints())->endpoint((string) $waiting->id);
check('computer users: ticked again, nobody without a code', [] === ($waitingRecord['code_exempt'] ?? null) && [] === ($waitingRecord['code_exempt_admin'] ?? null));
check('computer users: change audited', str_contains((string) file_get_contents(Portal\Config::auditFile()), 'endpoint.code_exempt'));
$agentHttp->bind = $previousBind;

$endpointRecord = (new Portal\Endpoints())->endpoint((string) $windows->id);
check('endpoint page data: last Credential Provider request recorded', null !== ($endpointRecord['cp_last_seen'] ?? null));
$admin->get('/portal/index.php?r=endpoint&id=' . $windows->id);
check('endpoint page shows the last Credential Provider request', str_contains($admin->body, 'last request'));
$admin->post('/portal/index.php?r=endpoint&id=' . $windows->id, ['op' => 'disable']);
check('CP gateway: disabled endpoint refused', 0 !== $cpClient($gatewayUrl, $cpSecret, $laptop)->CheckUserTokenOnServer('cp.tester', next_code($cpSeed, $cpStep)));
$signInRetries = new Browser($base);
$signInRetries->bind = '127.0.0.11';
for ($i = 0; $i < 25; $i++) { // users keep trying to sign in on the disabled machine
    $signInRetries->post('/portal/cp.php?e=' . $windows->id, ['data' => '<multiOTP/>'], [], false);
}
check('CP gateway: a disabled machine refused 25 times does not block its IP (NAT)', 403 === $signInRetries->status, (string) $signInRetries->status);

// ================================================================ P1 cases (tests/CATALOGUE.md)

// ---------------------------------------------------------------- CP gateway: ReadUserData never returns secrets
$reader = $cpClient(str_replace('e=' . $windows->id, 'e=' . $windows->id, $gatewayUrl), $cpSecret, $laptop);
$admin->get('/portal/index.php?r=endpoint&id=' . $windows->id);
$admin->post('/portal/index.php?r=endpoint&id=' . $windows->id, ['op' => 'enable']);
$readSecret = (new Portal\Endpoints())->cpSecret((string) $windows->id);
$reader = $cpClient($gatewayUrl, $readSecret, sys_get_temp_dir() . '/cp-reader-' . bin2hex(random_bytes(3)));
$readBack = (string) $reader->ReadUserDataOnServer('cp.tester');
check('CP ReadUserData: answers for a known user', str_contains($readBack, 'algorithm'), substr($readBack, 0, 80));
check('CP ReadUserData: never returns the token seed, PIN or recovery codes', !preg_match('/^(token_seed|user_pin|scratch_passwords|seed_password)\b/m', $readBack) && !str_contains($readBack, bin2hex($cpSeed)));
check('CP ReadUserData: no personal details (e-mail, phone, directory DN, last sign-in)', !preg_match('/^(email|sms|description|display_name|synchronized_dn|user_principal_name|last_login)\b/m', $readBack), substr($readBack, 0, 200));

// ---------------------------------------------------------------- directory down / wrong password: users untouched
$directory = new Portal\Directory();
$originalSettings = $directory->settings();
$states = static fn (): array => array_map(static fn (array $u): bool => $u['enabled'], Portal\Directory::snapshot());
$usersBefore = $states();
foreach (['unreachable directory server' => [['domain_controllers' => 'ldap-down.invalid'], null], 'wrong service password' => [[], 'wrong-password']] as $case => [$override, $password]) {
    $directory->save($override + $originalSettings, $password);
    $admin->get('/portal/index.php?r=directory');
    $admin->post('/portal/index.php?r=directory-run', ['op' => 'sync']);
    $status = wait_job($admin, job_id($admin));
    check("$case: sync reported as failed", 'failed' === $status, $status);
    check("$case: no user disabled, created or deleted", $states() === $usersBefore, json_encode(array_diff_assoc($states(), $usersBefore)));
}
$directory->save($originalSettings, 'sync-test-password');

// ---------------------------------------------------------------- per-IP blocking
$attacker = new Browser($base);
$attacker->bind = '127.0.0.9';
for ($i = 0; $i < 20; $i++) {
    $attacker->get('/portal/index.php');
    $attacker->post('/portal/index.php?r=login', ['username' => 'nobody-' . $i, 'password' => 'guess ' . $i]);
}
$attacker->get('/portal/index.php');
$attacker->post('/portal/index.php?r=login', ['username' => 'root', 'password' => 'Superuser portal passphrase 2026']);
check('admin sign-in: an IP with 20 failures is blocked, even with the right password', !str_contains($attacker->location(), 'r=mfa') && 303 !== $attacker->status);
$elsewhere = new Browser($base);
$elsewhere->get('/portal/index.php');
$elsewhere->post('/portal/index.php?r=login', ['username' => 'root', 'password' => 'Superuser portal passphrase 2026']);
check('admin sign-in: other addresses are not affected', 303 === $elsewhere->status && str_contains($elsewhere->location(), 'r=mfa'));

$prober = new Browser($base);
$prober->bind = '127.0.0.8';
for ($i = 0; $i < 21; $i++) { // 20 failures, then the 21st request is blocked
    $prober->raw('POST', '/portal/agent.php?a=enroll', json_encode((new AgentSim())->enrollRequest(str_repeat('0', 12) . '.' . str_repeat('x', 32), ['hostname' => 'probe', 'os' => 'linux'])), ['Content-Type' => 'application/json']);
}
check('agent API: after 20 bad tokens from one IP, 429', 429 === $prober->status && str_contains($prober->body, 'rate_limited'), $prober->status . ' ' . $prober->body);
$prober->raw('POST', '/portal/agent.php?a=checkin', '{}', ['Content-Type' => 'application/json'] + $waiting->headers('POST', '/portal/agent.php?a=checkin', '{}'));
check('agent API: a blocked IP is refused even with a valid signature', 429 === $prober->status);
$gatewayProber = new Browser($base);
$gatewayProber->bind = '127.0.0.10';
for ($i = 0; $i < 21; $i++) {
    $gatewayProber->post('/portal/cp.php?e=' . bin2hex(random_bytes(10)), ['data' => '<multiOTP/>'], [], false);
}
check('CP gateway: probing unknown endpoint ids is blocked (429)', 429 === $gatewayProber->status, (string) $gatewayProber->status);
// a deleted machine whose agent and SohobOTP Sign-in are still installed
$admin->get('/portal/index.php?r=endpoint-enrol');
$admin->post('/portal/index.php?r=endpoint-enrol', ['op' => 'create', 'group_id' => $endpointGroupId, 'label' => 'to delete', 'hours' => '1', 'max_uses' => '1']);
preg_match('/<p class="secret"><code>([0-9a-f]{12}\.[A-Za-z0-9_-]{32})<\/code>/', $admin->body, $m);
$gone = new AgentSim();
$previousBind = $agentHttp->bind;
$agentHttp->bind = '127.0.0.12';
$goneSignIn = new Browser($base);
$goneSignIn->bind = '127.0.0.12';
$gone->id = $agentCall('enroll', $gone->enrollRequest($m[1] ?? '', ['hostname' => 'retired-pc', 'os' => 'windows']))['endpoint_id'] ?? null;
check('machine to delete enrolled', is_string($gone->id) && '' !== $gone->id, $agentHttp->status . ' ' . $agentHttp->body);
if (is_string($gone->id) && '' !== $gone->id) {
    (new Portal\Endpoints())->deleteEndpoint($gone->id);
}
for ($i = 0; $i < 25; $i++) {
    $agentCall('checkin', ['applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $gone);
    $goneSignIn->post('/portal/cp.php?e=' . $gone->id, ['data' => '<multiOTP/>'], [], false);
}
$agentCall('checkin', ['applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $gone);
check('agent API: a deleted machine still checking in is refused but does not block its IP', 401 === $agentHttp->status && str_contains($agentHttp->body, 'unknown_endpoint'), $agentHttp->status . ' ' . $agentHttp->body);
check('CP gateway: SohobOTP Sign-in of a deleted machine refused, IP not blocked', 403 === $goneSignIn->status, (string) $goneSignIn->status);
$agentHttp->bind = $previousBind;
check('agent API: malformed request from a clean IP gets 400, not 429', 400 === $agentHttp->raw('POST', '/portal/agent.php?a=enroll', 'not json', ['Content-Type' => 'application/json'])->status);
check('agent API: unknown action 404, body over 256 KiB 413', 404 === $agentHttp->raw('POST', '/portal/agent.php?a=nope', '{}', [])->status
    && 413 === $agentHttp->raw('POST', '/portal/agent.php?a=enroll', str_repeat('x', 262145), ['Content-Type' => 'application/json'])->status);

// ---------------------------------------------------------------- every POST route: CSRF, origin, roles
$auditor = new Browser($base);
$admin->get('/portal/index.php?r=admin-new');
$admin->post('/portal/index.php?r=admin-new', ['username' => 'reader', 'display_name' => 'Read Only', 'email' => '', 'role' => 'auditor', 'mfa' => 'enroll']);
preg_match('/<p class="secret"><code>([^<]+)<\/code>/', $admin->body, $m);
$readerStep = null;
first_sign_in($auditor, 'reader', html_entity_decode($m[1] ?? ''), 'Auditor portal passphrase 2026', $readerStep);
$radiusClients = (new Portal\Radius())->clients();
$postRoutes = [
    'user-new' => [], 'user-action' => ['u' => 'cp.tester', 'op' => 'delete'], 'user-bulk' => ['op' => 'delete', 'users' => ['cp.tester']],
    'token-import' => [], 'token-action' => ['op' => 'delete', 'serial' => 'none'],
    'directory-save' => [], 'directory-test' => [], 'directory-run' => ['op' => 'sync'], 'job-cancel' => ['id' => 'none'],
    'radius-group' => ['name' => 'Evil'], 'radius-group-delete' => ['id' => 'none'], 'radius-client' => ['name' => 'evil'],
    'radius-client-action' => ['id' => $radiusClients[0]['id'] ?? 'none', 'op' => 'delete'], 'radius-apply' => [],
    'radius-diagnostics' => ['op' => 'disable-default-client'], 'radius-vip' => ['op' => 'save', 'address_1' => '192.0.2.99', 'secret_1' => 'Evil-Secret-12345'],
    'endpoint&id=' . $linux->id => ['op' => 'delete'], 'endpoint-group' => ['name' => 'Evil'], 'endpoint-group-delete' => ['id' => $endpointGroupId],
    'endpoint-rules' => ['op' => 'check'], 'endpoint-enrol' => ['op' => 'create', 'group_id' => $endpointGroupId],
    'api-keys' => ['op' => 'create', 'name' => 'evil', 'scopes' => ['users.write']], 'ha' => ['op' => 'promote'], 'database' => ['op' => 'local'], 'admin-new' => ['username' => 'evil', 'role' => 'superadmin'], 'admin-edit' => [], 'admin-action' => ['op' => 'delete'],
];
$deniedBefore = substr_count((string) file_get_contents(Portal\Config::auditFile()), '"action":"access.denied"');
foreach ($postRoutes as $route => $fields) {
    $admin->get('/portal/index.php?r=dashboard');
    $admin->post('/portal/index.php?r=' . $route, $fields, [], false);
    $noToken = $admin->status;
    $admin->get('/portal/index.php?r=dashboard');
    $admin->post('/portal/index.php?r=' . $route, $fields, ['Origin' => 'https://evil.example']);
    check("CSRF: $route refused without token ($noToken) and from a foreign origin ($admin->status)", 400 === $noToken && 400 === $admin->status);
    foreach (['helpdesk' => $help, 'auditor' => $auditor] as $role => $session) {
        $session->get('/portal/index.php?r=dashboard');
        $session->post('/portal/index.php?r=' . $route, $fields);
        check("roles: $role cannot POST $route", 403 === $session->status, (string) $session->status);
    }
}
$deniedAfter = substr_count((string) file_get_contents(Portal\Config::auditFile()), '"action":"access.denied"');
check('every refused POST is in the audit trail', $deniedAfter - $deniedBefore >= 2 * count($postRoutes), ($deniedAfter - $deniedBefore) . ' entries');
check('refused POSTs changed nothing (user, endpoint, group still there)', (new Portal\Users())->exists('cp.tester') && null !== (new Portal\Endpoints())->endpoint((string) $linux->id) && null !== (new Portal\Endpoints())->group($endpointGroupId));
foreach (['users', 'tokens', 'radius', 'endpoints', 'endpoint-groups', 'audit', 'directory', 'jobs'] as $page) {
    $auditor->get('/portal/index.php?r=' . $page);
    check("roles: auditor can read $page", 200 === $auditor->status, (string) $auditor->status);
}

// ---------------------------------------------------------------- XSS: a payload in every stored text field, every page crawled
$xss = '"><svg onload=alert(7)>';
$xssUsers = new Portal\Users();
$xssUsers->create(['user' => 'xss.user', 'display_name' => $xss, 'token_serial' => '']);
$xssRadius = (new Portal\Radius())->saveGroup(null, ['name' => 'XSS radius', 'description' => $xss, 'cache_timeout' => '3600']);
(new Portal\Radius())->createClient(['name' => 'xss-client', 'description' => $xss, 'address' => '192.0.2.200', 'group_id' => $xssRadius['id'], 'nas_type' => 'other', 'require_message_authenticator' => '1']);
$xssEndpoints = new Portal\Endpoints();
$xssGroup = $xssEndpoints->saveGroup(null, ['name' => 'XSS endpoints', 'description' => $xss, 'win_login_text' => $xss, 'win_otp_text' => $xss, 'win_default_prefix' => $xss] + array_diff_key($groupForm, ['name' => 1, 'description' => 1]));
[, $xssToken] = $xssEndpoints->createToken($xssGroup['id'], $xss, 1, 1, 'e2e');
$xssAgent = new AgentSim();
$xssInventory = ['os' => 'windows'];
foreach (['hostname', 'os_name', 'os_version', 'kernel', 'arch', 'domain', 'agent_version'] as $field) {
    $xssInventory[$field] = $xss;
}
$xssInventory['component'] = ['name' => $xss, 'version' => $xss];
$xssAgent->id = $xssEndpoints->enroll($xssAgent->enrollRequest($xssToken, $xssInventory), '192.0.2.201', 'portal.example.test')['endpoint_id'];
$xssEndpoints->checkin($xssAgent->id, ['inventory' => $xssInventory, 'applied' => ['version' => 0, 'status' => 'failed', 'error' => $xss, 'at' => time()]], '192.0.2.201');
$pages = ['dashboard', 'users', 'user&u=xss.user', 'tokens', 'radius', 'radius-group&id=' . $xssRadius['id'], 'radius-diagnostics',
    'endpoints', 'endpoint&id=' . $xssAgent->id, 'endpoint-groups', 'endpoint-group&id=' . $xssGroup['id'], 'endpoint-enrol',
    'directory', 'jobs', 'audit', 'admins', 'account'];
foreach ($pages as $page) {
    $admin->get('/portal/index.php?r=' . $page);
    check("XSS: $page escapes stored text", 200 === $admin->status && !str_contains($admin->body, '<svg onload=alert(7)>'), (string) $admin->status);
}

// ---------------------------------------------------------------- path tricks in ids
foreach (['endpoint&id=..%2F..%2Fportal.key', 'endpoint&id=../endpoints', 'user&u=..%2F..%2Fconfig%2Fmultiotp', 'job&id=..%2Fjobs',
    'radius-group&id=..%2Fradius', 'endpoint-group&id=..%2F..%2Fadmins', 'admin-edit&id=..%2Fadmins', 'radius-client&id=..%2F..'] as $probe) {
    $admin->get('/portal/index.php?r=' . $probe);
    check("path trick refused: $probe", in_array($admin->status, [404, 303], true) && !str_contains($admin->body, 'sb1:') && !str_contains($admin->body, 'password_hash'), (string) $admin->status);
}
$agentHttp->bind = '127.0.0.7';
$agentHttp->raw('POST', '/portal/agent.php?a=checkin', '{}', ['Content-Type' => 'application/json', 'X-Agent-Id' => '../../portal', 'X-Agent-Time' => (string) time(), 'X-Agent-Nonce' => base64_encode(random_bytes(16)), 'X-Agent-Signature' => base64_encode(random_bytes(64))]);
check('agent API: path in endpoint id refused (400)', 400 === $agentHttp->status);
check('CP gateway: path in endpoint id refused (403)', 403 === (new Browser($base))->post('/portal/cp.php?e=..%2F..%2Fportal', ['data' => '<multiOTP/>'], [], false)->status);

// ---------------------------------------------------------------- backup and restore
$etc = Portal\Config::etcDir();
$data = Portal\Config::dataDir();
$backup = sys_get_temp_dir() . '/backup-' . bin2hex(random_bytes(3));
mkdir($backup);
exec('cp -a ' . escapeshellarg($etc) . ' ' . escapeshellarg("$backup/etc") . ' && cp -a ' . escapeshellarg($data) . ' ' . escapeshellarg("$backup/portal"), $out, $rc);
check('backup copied', 0 === $rc);
exec('rm -rf ' . escapeshellarg($etc) . '/* ' . escapeshellarg($data) . '/*');
$lost = (new Browser($base))->get('/portal/index.php');
check('after data loss the portal no longer knows its admins', !str_contains((string) @file_get_contents("$data/admins.json"), 'root'));
exec('cp -a ' . escapeshellarg("$backup/etc") . '/. ' . escapeshellarg($etc) . ' && cp -a ' . escapeshellarg("$backup/portal") . '/. ' . escapeshellarg($data), $out, $rc);
Portal\MultiotpService::reset();
check('restore copied', 0 === $rc);
$restored = new Browser($base);
$restored->get('/portal/index.php');
$restored->post('/portal/index.php?r=login', ['username' => 'root', 'password' => 'Superuser portal passphrase 2026']);
check('restored: administrators can sign in', 303 === $restored->status && str_contains($restored->location(), 'r=mfa'));
$reply = $agentCall('checkin', ['applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $waiting);
$restoredConfig = null;
try {
    $restoredConfig = $waiting->openConfig($reply['config'] ?? [], $portalKeyHttp, 0, 'linux');
} catch (Throwable $error) {
}
check('restored: agents keep working, signing key and sealed secrets readable', null !== $restoredConfig && '' !== ($restoredConfig['secrets']['radius_secret'] ?? ''), $agentHttp->body);
check('restored: users and their codes still work', 0 === engine_check('cp.tester', next_code($cpSeed, $cpStep)));
@unlink("$data/portal.key");
$reply = $agentCall('checkin', ['applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $waiting);
check('restore without portal.key: sealed secrets cannot be used (server error, nothing leaked)', 500 === $agentHttp->status && !str_contains($agentHttp->body, 'secret'), $agentHttp->status . ' ' . $agentHttp->body);
copy("$backup/portal/portal.key", "$data/portal.key");

// ---------------------------------------------------------------- licences page (public), no third-party footer
$public = (new Browser($base))->get('/portal/index.php?r=licences');
check('licences page is public and lists the open-source parts', 200 === $public->status && str_contains($public->body, 'LGPL-3.0') && str_contains($public->body, 'phpseclib') && str_contains($public->body, 'Apache-2.0'));
// ---------------------------------------------------------------- REST API (stage 5)
$admin->get('/portal/index.php?r=api-keys');
check('API keys page served to the super administrator', 200 === $admin->status && str_contains($admin->body, 'New key'));
$newKey = static function (array $fields) use ($admin): string {
    $admin->get('/portal/index.php?r=api-keys');
    $admin->post('/portal/index.php?r=api-keys', $fields + ['op' => 'create', 'networks' => '', 'expires_days' => '30', 'rate' => '200']);
    return preg_match('/<p class="secret"><code>(sohob_[0-9a-f]{12}_[A-Za-z0-9_-]{32})<\/code>/', $admin->body, $m) ? $m[1] : '';
};
$apiKey = $newKey(['name' => 'HR onboarding', 'scopes' => ['users.read', 'users.write', 'tokens.write', 'auth.check']]);
check('API key created and shown once', '' !== $apiKey);
$admin->get('/portal/index.php?r=api-keys');
check('key listed without its secret', str_contains($admin->body, 'HR onboarding') && !str_contains($admin->body, substr($apiKey, 19)));
$api = new Browser($base);
$api->bind = '127.0.0.13';
$call = static function (string $method, string $path, ?array $body = null, ?string $key = null) use ($api, $apiKey): array {
    $headers = ['Content-Type' => 'application/json'];
    $key ??= $apiKey;
    if ('' !== $key) {
        $headers['Authorization'] = 'Bearer ' . $key;
    }
    $api->raw($method, '/portal/api.php' . $path, null === $body ? null : json_encode($body), $headers);
    return json_decode($api->body, true) ?? [];
};
$reply = $call('GET', '/v1/health', null, '');
check('API: health without a key', 200 === $api->status && 'ok' === ($reply['status'] ?? ''));
$call('GET', '/v1/users', null, '');
check('API: no key, 401', 401 === $api->status);
$call('GET', '/v1/users', null, 'sohob_000000000000_' . str_repeat('x', 32));
check('API: unknown key, 401', 401 === $api->status);
$reply = $call('GET', '/v1/me');
check('API: /v1/me shows the key and its permissions', 200 === $api->status && 'HR onboarding' === ($reply['name'] ?? '') && in_array('auth.check', $reply['scopes'] ?? [], true));
$reply = $call('POST', '/v1/users', ['user' => 'api.created', 'display_name' => 'Created by API', 'email' => 'api.created@example.test', 'group' => 'VPN-Users']);
check('API: user created, provisioning link returned', 201 === $api->status && str_starts_with((string) ($reply['provisioning_uri'] ?? ''), 'otpauth://') && 'VPN-Users' === ($reply['user']['group'] ?? ''), $api->status . ' ' . $api->body);
parse_str((string) parse_url((string) ($reply['provisioning_uri'] ?? ''), PHP_URL_QUERY), $apiQuery);
$apiSeed = base32_decode((string) ($apiQuery['secret'] ?? ''));
$call('POST', '/v1/users', ['user' => 'api.created']);
check('API: duplicate user, 409', 409 === $api->status);
$call('POST', '/v1/users', ['user' => 'bad user"name']);
check('API: invalid user name, 422', 422 === $api->status, $api->status . ' ' . $api->body);
$reply = $call('GET', '/v1/users/api.created');
check('API: read one user', 200 === $api->status && 'api.created@example.test' === ($reply['email'] ?? ''));
$reply = $call('GET', '/v1/users?q=api.created');
check('API: search users', 200 === $api->status && 1 === ($reply['total'] ?? 0) && 'api.created' === ($reply['users'][0]['user'] ?? ''));
$reply = $call('PATCH', '/v1/users/api.created', ['display_name' => 'Renamed', 'enabled' => false]);
check('API: user changed and disabled', 200 === $api->status && 'Renamed' === ($reply['display_name'] ?? '') && false === ($reply['enabled'] ?? null));
$reply = $call('POST', '/v1/auth/check', ['user' => 'api.created', 'code' => Portal\Totp::code($apiSeed, intdiv(time(), 30))]);
check('API: code check of a disabled user is not accepted', 200 === $api->status && 'accepted' !== ($reply['result'] ?? ''), $api->body);
$call('PATCH', '/v1/users/api.created', ['enabled' => true]);
$apiStep = null;
$reply = $call('POST', '/v1/auth/check', ['user' => 'api.created', 'code' => next_code($apiSeed, $apiStep)]);
check('API: right code accepted, with the user\'s groups', 'accepted' === ($reply['result'] ?? '') && ['VPN-Users'] === ($reply['groups'] ?? null), $api->body);
$reply = $call('POST', '/v1/auth/check', ['user' => 'api.created', 'code' => '000000' === Portal\Totp::code($apiSeed, intdiv(time(), 30)) ? '111111' : '000000']);
check('API: wrong code rejected', 'rejected' === ($reply['result'] ?? ''), $api->body);
$reply = $call('POST', '/v1/auth/check', ['user' => 'nobody.here', 'code' => '123456']);
check('API: unknown user reported as unknown', 'unknown' === ($reply['result'] ?? ''));
$reply = $call('POST', '/v1/users/api.created/route', ['route' => 'vip']);
check('API: user sent back to Symantec VIP', 200 === $api->status && 'vip' === ((new Portal\VipMigration())->stateOf('api.created')['state'] ?? ''));
$reply = $call('POST', '/v1/users/api.created/enroll');
check('API: new authenticator enrolled, user moved to SohobOTP', 200 === $api->status && str_starts_with((string) ($reply['provisioning_uri'] ?? ''), 'otpauth://') && (new Portal\VipMigration())->isOnSohobotp('api.created'));
$api->raw('POST', '/portal/api.php/v1/users', '{not json', ['Authorization' => 'Bearer ' . $apiKey]);
check('API: malformed JSON, 400', 400 === $api->status);
$call('GET', '/v1/nothing');
check('API: unknown call, 404', 404 === $api->status);
$api->raw('GET', '/portal/api.php?path=/v1/users/api.created', null, ['Authorization' => 'Bearer ' . $apiKey]);
check('API: ?path= works without PATH_INFO', 200 === $api->status && str_contains($api->body, '"user":"api.created"'));
$call('GET', '/v1/audit');
check('API: a call outside the key permissions, 403', 403 === $api->status && str_contains($api->body, 'audit.read'));
$readOnly = $newKey(['name' => 'Reporting', 'scopes' => ['users.read', 'audit.read']]);
$call('DELETE', '/v1/users/api.created', null, $readOnly);
check('API: read-only key cannot delete users', 403 === $api->status);
$reply = $call('GET', '/v1/audit?action=user.create&limit=20', null, $readOnly);
$apiAudit = json_encode($reply);
check('API: audit shows the API changes under the key name, never the key or seed', 200 === $api->status && str_contains($apiAudit, 'api:HR onboarding') && !str_contains($apiAudit, substr($apiKey, 19)) && !str_contains($apiAudit, (string) ($apiQuery['secret'] ?? 'no-seed')));
$fenced = $newKey(['name' => 'Fenced', 'scopes' => ['users.read'], 'networks' => '192.0.2.0/24']);
$call('GET', '/v1/users', null, $fenced);
check('API: key used outside its allowed networks, 403', 403 === $api->status);
$slow = $newKey(['name' => 'Throttled', 'scopes' => ['users.read'], 'rate' => '3']);
for ($i = 0; $i < 4; $i++) {
    $call('GET', '/v1/me', null, $slow);
}
check('API: rate limit per key, 429', 429 === $api->status);
$reply = $call('DELETE', '/v1/users/api.created');
check('API: user deleted', 200 === $api->status && null === (new Portal\Users())->get('api.created'));
$prober = new Browser($base);
$prober->bind = '127.0.0.14';
for ($i = 0; $i < 21; $i++) {
    $prober->raw('GET', '/portal/api.php/v1/users', null, ['Authorization' => 'Bearer sohob_' . bin2hex(random_bytes(6)) . '_' . str_repeat('y', 32)]);
}
check('API: guessing keys from one address is blocked (429)', 429 === $prober->status);
// ---------------------------------------------------------------- Websites (login gateway)
$admin->get('/portal/index.php?r=websites');
check('Websites page: empty list, and says no gateway key exists yet', 200 === $admin->status && str_contains($admin->body, 'No websites yet') && str_contains($admin->body, 'No login gateway can use this list yet'));
$siteForm = ['name' => 'CRM', 'host' => 'CRM.example.test', 'upstream' => 'http://10.0.0.15:8080/', 'everyone' => '', 'groups' => 'Finance, IT admins',
    'users' => "Alice\nbob", 'password' => '1', 'user_header' => 'X-WEBAUTH-USER', 'verify_tls' => '', 'enabled' => '1', 'description' => 'Sales'];
$admin->get('/portal/index.php?r=website');
$admin->post('/portal/index.php?r=website', $siteForm);
check('website added', 303 === $admin->status, $admin->status . ' ' . substr(strip_tags($admin->body), 0, 300));
$admin->get('/portal/index.php?r=website');
$admin->post('/portal/index.php?r=website', ['host' => 'https://crm.example.test/app'] + $siteForm);
check('website address with a scheme or path refused', 200 === $admin->status && str_contains($admin->body, 'Type an address such as crm.example.com'));
$admin->get('/portal/index.php?r=website');
$admin->post('/portal/index.php?r=website', ['name' => 'CRM copy'] + $siteForm);
check('two websites on one address refused', str_contains($admin->body, 'The website CRM already uses crm.example.test'));
$admin->get('/portal/index.php?r=website');
$admin->post('/portal/index.php?r=website', ['name' => 'Nobody', 'host' => 'nobody.example.test', 'groups' => '', 'users' => ''] + $siteForm);
check('a website nobody may open refused', str_contains($admin->body, 'Choose who may open the website'));
$admin->get('/portal/index.php?r=website');
$admin->post('/portal/index.php?r=website', ['name' => 'Old app', 'host' => 'old.example.test', 'upstream' => 'https://old.internal:8443', 'everyone' => '1', 'enabled' => ''] + $siteForm);
$admin->get('/portal/index.php?r=websites');
check('websites listed with address, sign-in and status', str_contains($admin->body, 'https://crm.example.test') && str_contains($admin->body, 'Password + code') && str_contains($admin->body, 'Groups: Finance, IT admins') && str_contains($admin->body, '>off</span>'));
$admin->get('/portal/index.php?r=websites&q=old.example');
check('websites search', str_contains($admin->body, 'old.example.test') && !str_contains($admin->body, 'crm.example.test</code>'));
$admin->get('/portal/index.php?r=websites');
$admin->post('/portal/index.php?r=websites', ['login_host' => 'crm.example.test', 'hours' => '10']);
check('sign-in address cannot be a website\'s address', str_contains($admin->body, 'already the address of the website CRM'));
$admin->get('/portal/index.php?r=websites');
$admin->post('/portal/index.php?r=websites', ['login_host' => 'Login.Example.Test', 'hours' => '10']);
check('single sign-on address and session length saved', 303 === $admin->status);
$admin->get('/portal/index.php?r=websites');
preg_match_all('/r=website&amp;id=([0-9a-f]{12})/', $admin->body, $siteIds);
$help->get('/portal/index.php?r=websites');
check('helpdesk cannot open Websites', 403 === $help->status);

$gatewayKey = $newKey(['name' => 'Login gateway', 'scopes' => ['auth.login', 'gateway.read']]);
$reply = $call('GET', '/v1/gateway/config', null, $gatewayKey);
$crmSite = $reply['sites'][0] ?? [];
check('API: gateway config, enabled websites only, allowed users and groups', 200 === $api->status && 'login.example.test' === ($reply['login_host'] ?? '') && 10 === ($reply['hours'] ?? 0)
    && 1 === count($reply['sites'] ?? []) && 'crm.example.test' === ($crmSite['host'] ?? '') && 'http://10.0.0.15:8080' === ($crmSite['upstream'] ?? '')
    && ['alice', 'bob', 'group:Finance', 'group:IT admins'] === ($crmSite['allow'] ?? null) && true === ($crmSite['password'] ?? null) && 'X-WEBAUTH-USER' === ($crmSite['user_header'] ?? ''), $api->body);
$call('GET', '/v1/gateway/config');
check('API: gateway config needs the gateway.read permission', 403 === $api->status);
$admin->get('/portal/index.php?r=websites');
check('Websites page: a gateway key exists now', !str_contains($admin->body, 'No login gateway can use this list yet'));
$call('POST', '/v1/auth/login', ['user' => 'x', 'code' => '123456'], $gatewayKey);
check('API: password + code check needs all three fields', 422 === $api->status);
$reply = $call('POST', '/v1/auth/login', ['user' => 'nobody.here', 'password' => 'x', 'code' => '123456'], $gatewayKey);
check('API: password + code, unknown user', 'unknown' === ($reply['result'] ?? ''));
$reply = $call('POST', '/v1/users', ['user' => 'local.only']);
parse_str((string) parse_url((string) ($reply['provisioning_uri'] ?? ''), PHP_URL_QUERY), $localQuery);
$localStep = null;
$reply = $call('POST', '/v1/auth/login', ['user' => 'local.only', 'password' => 'anything', 'code' => next_code(base32_decode((string) ($localQuery['secret'] ?? '')), $localStep)], $gatewayKey);
check('API: password + code refused for a user that is not from the directory', 200 === $api->status && 'rejected' === ($reply['result'] ?? ''), $api->body);
$call('POST', '/v1/auth/login', ['user' => 'local.only', 'password' => 'x', 'code' => '123456']);
check('API: password + code check needs the auth.login permission', 403 === $api->status);
$call('DELETE', '/v1/users/local.only');

$admin->get('/portal/index.php?r=website&id=' . ($siteIds[1][0] ?? ''));
$admin->post('/portal/index.php?r=website&id=' . ($siteIds[1][0] ?? ''), ['name' => 'CRM (sales)'] + $siteForm);
check('website changed', 303 === $admin->status);
foreach ($siteIds[1] as $id) {
    $admin->get('/portal/index.php?r=websites');
    $admin->post('/portal/index.php?r=website-delete', ['id' => $id]);
}
$reply = $call('GET', '/v1/gateway/config', null, $gatewayKey);
check('websites removed: the gateway list is empty', 200 === $api->status && [] === ($reply['sites'] ?? null));
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('audit: websites added, changed, removed; password + code checks with the reason, never the password',
    str_contains($auditText, '"action":"website.create"') && str_contains($auditText, '"action":"website.update"') && str_contains($auditText, '"action":"website.delete"')
    && str_contains($auditText, '"action":"website.settings"') && str_contains($auditText, 'not a directory user') && !str_contains($auditText, '"anything"'));

$admin->get('/portal/index.php?r=api-keys');
$keyIds = [];
preg_match_all('/name="id" value="([0-9a-f]{12})"/', $admin->body, $keyIds);
foreach ($keyIds[1] as $id) {
    $admin->get('/portal/index.php?r=api-keys');
    $admin->post('/portal/index.php?r=api-keys', ['op' => 'revoke', 'id' => $id]);
}
$call('GET', '/v1/me');
check('API: revoked key refused at once', 401 === $api->status);
$help->get('/portal/index.php?r=api-keys');
check('helpdesk cannot open API keys', 403 === $help->status);
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('audit: API keys created and revoked, never the key', str_contains($auditText, '"action":"api_key.create"') && str_contains($auditText, '"action":"api_key.revoke"') && !str_contains($auditText, substr($apiKey, 19)));

// ---------------------------------------------------------------- Database page (MariaDB itself: appliance-db.php)
$admin->get('/portal/index.php?r=database');
check('Database page: files now, MariaDB offered', 200 === $admin->status && str_contains($admin->body, 'Files on this appliance') && str_contains($admin->body, 'Use MariaDB on this appliance'));
$admin->post('/portal/index.php?r=database', ['op' => 'test', 'host' => '127.0.0.1', 'port' => '1', 'database' => 'sohobotp', 'user' => 'sohobotp', 'password' => 'Wrong-Password-123']);
check('Database: connection test reports an unreachable server, no move', 200 === $admin->status && str_contains($admin->body, 'Cannot connect') && 'files' === Portal\Database::current()['backend'], strip_tags(substr($admin->body, 0, 0)));
$admin->get('/portal/index.php?r=database');
$admin->post('/portal/index.php?r=database', ['op' => 'test', 'host' => 'bad host;', 'database' => 'x', 'user' => 'x', 'password' => 'x']);
check('Database: invalid server name refused', str_contains($admin->body, 'IP address or a host name'));
$help->get('/portal/index.php?r=database');
check('helpdesk cannot open the Database page', 403 === $help->status);
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('audit: database test recorded, never the password', str_contains($auditText, '"action":"database.test"') && !str_contains($auditText, 'Wrong-Password-123'));

// ---------------------------------------------------------------- High availability page (two appliances: run-ha-test.sh)
$admin->get('/portal/index.php?r=ha');
check('High availability page: not paired, MariaDB needed first', 200 === $admin->status && str_contains($admin->body, 'Not paired') && str_contains($admin->body, 'First move the data to MariaDB'));
$admin->post('/portal/index.php?r=ha', ['op' => 'join', 'code' => 'SOHOBOTP-HA-bm90IGEgY29kZQ']);
check('High availability: an invalid pairing code is refused', str_contains($admin->body, 'not a valid pairing code') && 'none' === (new Portal\Ha())->state()['role']);
$admin->get('/portal/index.php?r=ha');
$admin->post('/portal/index.php?r=ha', ['op' => 'pair', 'primary_ip' => '192.0.2.10', 'secondary_ip' => '192.0.2.11', 'portal_url' => 'https://192.0.2.10']);
check('High availability: pairing refused while the data is on files', str_contains($admin->body, 'First move the data to MariaDB'));
$haProbe = (new Browser($base))->raw('GET', '/portal/ha.php', null, ['X-HA-Time' => (string) time(), 'X-HA-Signature' => str_repeat('0', 64)]);
check('ha.php refuses requests without the pairing key', 403 === $haProbe->status);
$help->get('/portal/index.php?r=ha');
check('helpdesk cannot open High availability', 403 === $help->status);

$admin->get('/portal/index.php?r=dashboard');
check('footer shows the company only, no licences link, no third-party credit', str_contains($admin->body, '© Sohobcom') && !str_contains($admin->body, 'r=licences') && !str_contains($admin->body, 'Powered by'));
$admin->get('/portal/index.php?r=account');
check('open-source notices linked from My account', str_contains($admin->body, 'r=licences'));

// ---------------------------------------------------------------- engine key (security review)
Portal\MultiotpService::reset();
check('worker gave the engine a private key at start', !Portal\EngineKey::isPublic() && is_file(Portal\EngineKey::path()) && 64 === strlen(trim((string) file_get_contents(Portal\EngineKey::path()))));
$seedLine = '';
foreach (glob(Portal\Config::etcDir() . '/users/*.db') ?: [] as $userFile) {
    foreach (file($userFile) ?: [] as $line) {
        if (str_starts_with($line, 'token_seed:=')) {
            $seedLine = trim(substr($line, strlen('token_seed:=')));
            break 2;
        }
    }
}
$raw = (string) base64_decode($seedLine);
$guess = '';
for ($i = 0; $i < strlen($raw); $i++) {
    $guess .= chr(ord('DefaultCliEncryptionKey'[$i % 23]) ^ ord('token_seed'[$i % 10]) ^ ord($raw[$i]));
}
check('stored seeds cannot be decrypted with the public default key', '' !== $seedLine && !ctype_xdigit($guess));
check('engine-key is idempotent', false === Portal\EngineKey::protect()['changed']);
check('legacy admin password is not the default', !Portal\MultiotpService::get()->CheckAdminPassword(_MULTIOTP_DEFAULT_PASSWORD_));

// ---------------------------------------------------------------- Download agent: enrolment settings built into the program
$helper->get('/portal/index.php?r=agent-download');
check('download agent: not for the help desk role (no page, no permission)', !str_contains($helper->body, 'name="platform"') && !Portal\Roles::can('helpdesk', 'endpoints.manage'), (string) $helper->status);
$anonymous = (new Browser($base))->get('/portal/index.php?r=agent-download');
check('download agent: not without signing in', !str_contains($anonymous->body, 'name="platform"') && !str_contains($anonymous->body, Portal\AgentBundle::MAGIC));
$admin->get('/portal/index.php?r=agent-download');
check('download agent: page served, Linux available (program and .deb), Windows (Intel/AMD) not (no program)', 200 === $admin->status
    && 1 === preg_match('/value="linux\/amd64" class="button">/', $admin->body) && 1 === preg_match('/value="linux\/amd64\/deb" class="button-primary">/', $admin->body)
    && 1 === preg_match('/value="windows\/amd64" class="button-primary" disabled>/', $admin->body), (string) $admin->status);
check('download agent: in the sidebar', str_contains($admin->body, 'r=agent-download'));
$downloadForm = ['group_id' => $endpointGroupId, 'label' => 'e2e <b>download</b>', 'hours' => '2', 'max_uses' => '1', 'approval' => 'none', 'portal' => 'https://otp.example.test', 'ca_pem' => ''];
$admin->post('/portal/index.php?r=agent-download', $downloadForm + ['platform' => 'windows/amd64']);
check('download agent: platform without a program refused', 400 === $admin->status && str_contains($admin->body, 'no agent program'));
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=agent-download', ['portal' => 'http://otp.example.test'] + $downloadForm + ['platform' => 'linux/amd64']);
check('download agent: plain http portal address refused', 400 === $admin->status && str_contains($admin->body, 'must look like https://'));
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=agent-download', ['ca_pem' => 'not a certificate'] + $downloadForm + ['platform' => 'linux/amd64']);
check('download agent: bad CA certificate refused', 400 === $admin->status && str_contains($admin->body, 'PEM format'));
$tokensBefore = count((new Portal\Endpoints())->tokens());
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=agent-download', $downloadForm + ['platform' => 'linux/amd64'], [], false);
check('download agent: refused without the CSRF token', 400 === $admin->status && $tokensBefore === count((new Portal\Endpoints())->tokens()));
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=agent-download', $downloadForm + ['platform' => 'linux/amd64']);
$download = $admin->body;
$plainProgram = (string) file_get_contents(Portal\AgentBundle::programsDir() . '/sohobotp-agent-linux-amd64');
check('download agent: a file download, not cached', 200 === $admin->status && str_contains($admin->headers['content-disposition'][0] ?? '', 'attachment; filename="sohobotp-agent-')
    && 'no-store' === ($admin->headers['cache-control'][0] ?? '') && (int) ($admin->headers['content-length'][0] ?? 0) === strlen($download), $admin->status . ' ' . json_encode($admin->headers));
check('download agent: the agent program, unchanged, then the settings', str_starts_with($download, $plainProgram) && str_ends_with($download, Portal\AgentBundle::MAGIC));
$settingsLength = unpack('N', substr($download, -20, 4))[1];
$settingsRaw = substr($download, strlen($plainProgram), $settingsLength);
$built = json_decode($settingsRaw, true);
check('download agent: settings checksum, portal address and pin', hash('sha256', $settingsRaw, true) === substr($download, -52, 32)
    && 'https://otp.example.test' === ($built['portal'] ?? '') && $pinShown === ($built['pin'] ?? '') && !isset($built['ca_pem']) && 1 === ($built['v'] ?? 0), $settingsRaw);
$builtToken = (string) ($built['token'] ?? '');
$agentHttp->bind = '127.0.0.9';
$downloaded = new AgentSim();
$downloaded->id = $agentCall('enroll', $downloaded->enrollRequest($builtToken, ['hostname' => 'from-download', 'os' => 'linux']))['endpoint_id'] ?? null;
check('download agent: the built-in token enrols a machine', null !== $downloaded->id, $agentHttp->body);
$reply = $agentCall('enroll', (new AgentSim())->enrollRequest($builtToken, ['hostname' => 'second', 'os' => 'linux']));
check('download agent: and only as many machines as chosen (1)', 'bad_token' === ($reply['error'] ?? ''));
$admin->get('/portal/index.php?r=endpoint-enrol');
check('download agent: its token is in the token list (label escaped), where it can be revoked', str_contains($admin->body, 'e2e &lt;b&gt;download&lt;/b&gt;') && !str_contains($admin->body, $builtToken));
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('download agent: audit trail has the download, never the token', str_contains($auditText, 'endpoint.agent_download') && '' !== $builtToken && !str_contains($auditText, $builtToken));
$ownCa = '';
$caKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
openssl_x509_export(openssl_csr_sign(openssl_csr_new(['commonName' => 'e2e CA'], $caKey), null, $caKey, 1), $ownCa);
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=agent-download', ['ca_pem' => $ownCa] + $downloadForm + ['platform' => 'linux/amd64']);
$withCa = json_decode(substr($admin->body, strlen($plainProgram), unpack('N', substr($admin->body, -20, 4))[1]), true);
check('download agent: CA certificate built in, and a different token each time', trim($ownCa) . "\n" === ($withCa['ca_pem'] ?? '') && '' !== ($withCa['token'] ?? '') && $builtToken !== $withCa['token']);

// Windows on ARM: its own program and file name
$admin->get('/portal/index.php?r=agent-download');
check('download agent: Windows on ARM offered next to Windows (Intel/AMD)', str_contains($admin->body, 'value="windows/arm64"') && str_contains($admin->body, 'Download for Windows on ARM')
    && str_contains($admin->body, 'Debian/Ubuntu package (Intel/AMD)'));
$admin->post('/portal/index.php?r=agent-download', $downloadForm + ['platform' => 'windows/arm64']);
$armProgram = (string) file_get_contents(Portal\AgentBundle::programsDir() . '/sohobotp-agent-windows-arm64.exe');
check('download agent: Windows on ARM download is the ARM64 program plus settings', 200 === $admin->status && str_starts_with($admin->body, $armProgram) && str_ends_with($admin->body, Portal\AgentBundle::MAGIC)
    && (bool) preg_match('/filename="sohobotp-agent-[A-Za-z0-9]+-arm64\.exe"/', $admin->headers['content-disposition'][0] ?? ''), json_encode($admin->headers['content-disposition'] ?? null));

// An agent that reads installers in its download (0.3.5+): the Windows download carries SohobOTP Sign-in
$armFile = Portal\AgentBundle::programsDir() . '/sohobotp-agent-windows-arm64.exe';
file_put_contents($armFile, $armProgram . Portal\AgentBundle::PACKAGES_SUPPORT);
$armSignin = Portal\SigninPackages::all()['signin/arm64'] ?? null;
$admin->get('/portal/index.php?r=agent-download');
check('download agent: the page says the Windows download includes SohobOTP Sign-in', str_contains($admin->body, 'with SohobOTP Sign-in ' . ($armSignin['version'] ?? '?')));
$admin->post('/portal/index.php?r=agent-download', $downloadForm + ['platform' => 'windows/arm64']);
$withSignin = $admin->body;
$armPlain = $armProgram . Portal\AgentBundle::PACKAGES_SUPPORT;
$v2Raw = substr($withSignin, -52 - unpack('N', substr($withSignin, -20, 4))[1], unpack('N', substr($withSignin, -20, 4))[1]);
$v2 = json_decode($v2Raw, true);
$msiBytes = null !== $armSignin ? (string) file_get_contents($armSignin['file']) : '';
check('download agent: program, then the Sign-in installer for its processor, then settings version 2 naming it by size and SHA-256',
    null !== $armSignin && str_starts_with($withSignin, $armPlain) && substr($withSignin, strlen($armPlain), strlen($msiBytes)) === $msiBytes
    && 2 === ($v2['v'] ?? 0) && 'signin' === ($v2['packages'][0]['kind'] ?? '') && 'arm64' === ($v2['packages'][0]['arch'] ?? '')
    && $armSignin['sha256'] === ($v2['packages'][0]['sha256'] ?? '') && strlen($msiBytes) === ($v2['packages'][0]['size'] ?? 0)
    && strlen($withSignin) === strlen($armPlain) + strlen($msiBytes) + strlen($v2Raw) + 52 && (int) ($admin->headers['content-length'][0] ?? 0) === strlen($withSignin), substr($v2Raw, 0, 300));
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=agent-download', $downloadForm + ['platform' => 'linux/amd64']);
check('download agent: never for Linux', 1 === (json_decode(substr($admin->body, strlen($plainProgram), unpack('N', substr($admin->body, -20, 4))[1]), true)['v'] ?? 0));
file_put_contents($armFile, $armProgram);

// Debian package: ar archive (debian-binary, control.tar.gz, data.tar.gz) with the downloaded agent inside
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=agent-download', $downloadForm + ['platform' => 'linux/amd64/deb']);
$deb = $admin->body;
/** @return array<string, string> ar members */
$arMembers = static function (string $ar): array {
    $members = [];
    for ($at = 8; $at + 60 <= strlen($ar);) {
        $name = rtrim(substr($ar, $at, 16));
        $size = (int) trim(substr($ar, $at + 48, 10));
        $members[$name] = substr($ar, $at + 60, $size);
        $at += 60 + $size + ($size % 2);
    }
    return $members;
};
/** @return array<string, array{mode: int, type: string, data: string}> tar entries */
$tarEntries = static function (string $tar): array {
    $entries = [];
    for ($at = 0; $at + 512 <= strlen($tar) && "\0" !== $tar[$at];) {
        $header = substr($tar, $at, 512);
        $size = octdec(trim(substr($header, 124, 12), " \0"));
        $sum = array_sum(array_map('ord', str_split(substr_replace($header, str_repeat(' ', 8), 148, 8))));
        $entries[rtrim(substr($header, 0, 100), "\0")] = ['mode' => octdec(trim(substr($header, 100, 8), " \0")), 'type' => $header[156],
            'data' => substr($tar, $at + 512, $size), 'sum_ok' => $sum === octdec(trim(substr($header, 148, 8), " \0")),
            'owner' => rtrim(substr($header, 265, 32), "\0")];
        $at += 512 + (int) ceil($size / 512) * 512;
    }
    return $entries;
};
$members = str_starts_with($deb, "!<arch>\n") ? $arMembers($deb) : [];
check('debian package: a .deb download (ar archive, debian-binary 2.0 first)', 200 === $admin->status && ['debian-binary', 'control.tar.gz', 'data.tar.gz'] === array_keys($members)
    && "2.0\n" === $members['debian-binary'] && (bool) preg_match('/filename="sohobotp-agent-[A-Za-z0-9]+_amd64\.deb"/', $admin->headers['content-disposition'][0] ?? ''),
    json_encode([array_keys($members), $admin->headers['content-disposition'] ?? null]));
$control = $tarEntries((string) @gzdecode($members['control.tar.gz'] ?? ''));
$data = $tarEntries((string) @gzdecode($members['data.tar.gz'] ?? ''));
check('debian package: control fields (package, architecture, depends on systemd)', str_contains($control['./control']['data'] ?? '', "Package: sohobotp-agent\n")
    && str_contains($control['./control']['data'] ?? '', "Architecture: amd64\n") && str_contains($control['./control']['data'] ?? '', "Depends: systemd\n")
    && (bool) preg_match('/^Version: [0-9][0-9.]*$/m', $control['./control']['data'] ?? ''));
check('debian package: postinst enrols with the built-in settings then deletes them; prerm uninstalls',
    0755 === ($control['./postinst']['mode'] ?? 0) && str_contains($control['./postinst']['data'] ?? '', '/var/lib/sohobotp-agent/setup install')
    && str_contains($control['./postinst']['data'] ?? '', 'rm -f /var/lib/sohobotp-agent/setup') && str_contains($control['./prerm']['data'] ?? '', 'sohobotp-agent uninstall'));
$setup = $data['./var/lib/sohobotp-agent/setup'] ?? null;
$debSettings = null !== $setup ? json_decode(substr($setup['data'], strlen($plainProgram), unpack('N', substr($setup['data'], -20, 4))[1]), true) : null;
check('debian package: the downloaded agent inside, root only (0700), with a new token', null !== $setup && 0700 === $setup['mode'] && 0700 === ($data['./var/lib/sohobotp-agent/']['mode'] ?? 0)
    && str_starts_with($setup['data'], $plainProgram) && str_ends_with($setup['data'], Portal\AgentBundle::MAGIC) && '' !== ($debSettings['token'] ?? '')
    && $builtToken !== $debSettings['token'] && 'root' === $setup['owner']);
check('debian package: tar checksums valid', [] !== $data && [] === array_filter(array_merge($control, $data), static fn (array $entry): bool => !$entry['sum_ok']));

// ---------------------------------------------------------------- Tamper protection: policy switch, uninstall code, alerts
$admin->get('/portal/index.php?r=endpoint-group&id=' . $endpointGroupId);
check('tamper protection: the switch is on the computer policy page, off by default', str_contains($admin->body, 'name="tamper_protection" value="1">') && str_contains($admin->body, 'uninstall code'));
$admin->get('/portal/index.php?r=endpoint-group');
$admin->post('/portal/index.php?r=endpoint-group', ['name' => 'Guarded PCs', 'tamper_protection' => '1'] + $groupInput($endpointGroupId, true));
$guardedGroup = array_values(array_filter((new Portal\Endpoints())->groups(), static fn (array $g): bool => 'Guarded PCs' === $g['name']))[0] ?? null;
check('tamper protection: saved with a new computer policy', 303 === $admin->status && null !== $guardedGroup && true === Portal\Endpoints::effectivePolicy($guardedGroup['policy'])['tamper_protection'], (string) $admin->status);
$admin->get('/portal/index.php?r=endpoint-group&id=' . ($guardedGroup['id'] ?? ''));
check('tamper protection: shown ticked when the policy is opened again', str_contains($admin->body, 'name="tamper_protection" value="1" checked>'));
[, $guardedToken] = (new Portal\Endpoints())->createToken($guardedGroup['id'], 'tamper e2e', 1, 1, 'e2e');
$agentHttp->bind = '127.0.0.13';
$guardedPc = new AgentSim();
$guardedInv = ['hostname' => 'guarded-pc', 'os' => 'windows', 'arch' => 'amd64', 'agent_version' => '0.3.0', 'protected' => true];
$guardedPc->id = $agentCall('enroll', $guardedPc->enrollRequest($guardedToken, $guardedInv))['endpoint_id'] ?? null;
$reply = $agentCall('checkin', ['inventory' => $guardedInv, 'applied' => ['version' => 0, 'status' => 'none']], $guardedPc);
$guardedCode = (new Portal\Endpoints())->uninstallCode((string) $guardedPc->id);
$guardedConfig = null;
try {
    $guardedConfig = $guardedPc->openConfig($reply['config'] ?? [], (new Portal\Endpoints())->publicKey(), 0, 'windows');
} catch (\Throwable $error) {
    check('tamper protection: config opens', false, $error->getMessage() . ' ' . $agentHttp->body);
}
check('tamper protection: the computer gets the switch and the hash of its uninstall code over the agent API',
    true === ($guardedConfig['policy']['tamper_protection'] ?? null) && Portal\Endpoints::uninstallCodeHash((string) $guardedPc->id, $guardedCode) === ($guardedConfig['policy']['uninstall_code_hash'] ?? '')
    && !str_contains($agentHttp->body, $guardedCode));
$guardedUrl = '/portal/index.php?r=endpoint&id=' . $guardedPc->id;
$admin->get($guardedUrl);
check('computer page: protected, no alerts, the code is not on the page', str_contains($admin->body, '<h2>Tamper protection</h2>') && str_contains($admin->body, 'status-success">protected</span>')
    && str_contains($admin->body, 'No alerts from this computer') && !str_contains($admin->body, $guardedCode) && str_contains($admin->body, 'cannot update itself'));
$applied1 = ['version' => 1, 'status' => 'applied', 'error' => '', 'at' => time()];
$tamperEvents = [
    ['id' => '00000000000000e1', 'at' => time() - 60, 'kind' => 'uninstall_refused', 'detail' => 'someone tried to uninstall the agent: wrong uninstall code <script>alert(1)</script>'],
    ['id' => '00000000000000e2', 'at' => time() - 20, 'kind' => 'signin_removed', 'detail' => 'SohobOTP Sign-in had been removed; put back'],
];
$agentCall('checkin', ['inventory' => $guardedInv, 'applied' => $applied1, 'events' => $tamperEvents], $guardedPc);
$agentCall('checkin', ['inventory' => $guardedInv, 'applied' => $applied1, 'events' => $tamperEvents], $guardedPc);
$admin->get($guardedUrl);
check('computer page: the alerts, each once, newest first, escaped', 1 === substr_count($admin->body, 'wrong uninstall code &lt;script&gt;') && !str_contains($admin->body, '<script>alert(1)')
    && strpos($admin->body, 'SohobOTP Sign-in was removed from the computer') < strpos($admin->body, 'tried to uninstall the agent without the right code')
    && str_contains($admin->body, 'Alerts from this computer (2 new)') && str_contains($admin->body, 'Tamper alert (2 new)'), '');
$admin->get('/portal/index.php?r=endpoints&health=attention');
check('computers list: a computer with new alerts needs attention; protected shown', str_contains($admin->body, 'guarded-pc') && str_contains($admin->body, 'Tamper alert (2 new)') && str_contains($admin->body, '>protected</span>'));
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('tamper alerts: in the audit trail, once each', 2 === substr_count($auditText, '"action":"endpoint.tamper"') && str_contains($auditText, 'agent:' . $guardedPc->id));
$admin->get($guardedUrl);
$admin->post($guardedUrl, ['op' => 'uninstall-code']);
check('uninstall code: shown once after "Show the uninstall code", with the command, not cached', 200 === $admin->status && str_contains($admin->body, '<code class="secret-once">' . $guardedCode . '</code>')
    && str_contains($admin->body, 'sohobotp-agent.exe" uninstall --code ' . $guardedCode) && 'no-store' === ($admin->headers['cache-control'][0] ?? ''), (string) $admin->status);
$admin->get($guardedUrl);
check('uninstall code: gone when the page is opened again', !str_contains($admin->body, $guardedCode));
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('uninstall code: who looked at it is in the audit trail, the code is not', str_contains($auditText, 'endpoint.uninstall_code_view') && !str_contains($auditText, $guardedCode));
$helper->get($guardedUrl);
$helper->post($guardedUrl, ['op' => 'uninstall-code']);
check('uninstall code: not for the help desk role', !str_contains($helper->body, $guardedCode) && !str_contains($helper->body, 'secret-once'), (string) $helper->status);
$admin->get($guardedUrl);
$admin->post($guardedUrl, ['op' => 'uninstall-code'], [], false);
check('uninstall code: refused without the CSRF token', 400 === $admin->status && !str_contains($admin->body, $guardedCode));
$admin->get($guardedUrl);
$admin->post($guardedUrl, ['op' => 'alerts-seen']);
$admin->get($guardedUrl);
check('alerts: marked as seen, the computer no longer needs attention, the alerts stay listed', !str_contains($admin->body, 'Tamper alert') && !str_contains($admin->body, '(2 new)')
    && str_contains($admin->body, 'SohobOTP Sign-in was removed from the computer'));
$admin->post($guardedUrl, ['op' => 'uninstall-code-new']);
$guardedCode2 = (new Portal\Endpoints())->uninstallCode((string) $guardedPc->id);
check('uninstall code: "New code" replaces it and shows the new one', $guardedCode2 !== $guardedCode && str_contains($admin->body, $guardedCode2) && !str_contains($admin->body, $guardedCode));
$reply = $agentCall('checkin', ['inventory' => $guardedInv, 'applied' => $applied1], $guardedPc);
check('uninstall code: the computer gets the new hash at its next check-in', is_array($reply['config'] ?? null)
    && Portal\Endpoints::uninstallCodeHash((string) $guardedPc->id, $guardedCode2) === ($guardedPc->openConfig($reply['config'], (new Portal\Endpoints())->publicKey(), 1, 'windows')['policy']['uninstall_code_hash'] ?? ''));
$agentCall('checkin', ['inventory' => ['agent_version' => '0.2.0', 'protected' => false] + $guardedInv, 'applied' => ['version' => 2] + $applied1], $guardedPc);
$admin->get($guardedUrl);
check('computer page: an agent too old for tamper protection is called not protected', str_contains($admin->body, 'status-failure">not protected</span>') && str_contains($admin->body, 'is too old'));
$admin->get('/portal/index.php?r=endpoint&id=' . $downloaded->id);
check('computer page: tamper protection off for a policy without it, no code button', str_contains($admin->body, 'status-info">off</span>') && !str_contains($admin->body, 'value="uninstall-code"'));

// ---------------------------------------------------------------- Group Policy kit
$admin->get('/portal/index.php?r=agent-download');
check('Group Policy kit: offered on the Add a computer page', str_contains($admin->body, 'Group Policy kit') && str_contains($admin->body, 'r=gpo-kit'));
$kitForm = ['group_id' => $guardedGroup['id'], 'label' => 'e2e kit', 'days' => '90', 'max_uses' => '500', 'approval' => 'directory', 'portal' => 'https://otp.example.test', 'ca_pem' => ''];
$tokensBefore = count((new Portal\Endpoints())->tokens());
$admin->post('/portal/index.php?r=gpo-kit', $kitForm);
$kitZip = $admin->body;
check('Group Policy kit: a zip download, not cached', 200 === $admin->status && 'application/zip' === ($admin->headers['content-type'][0] ?? '') && str_starts_with($kitZip, "PK\x03\x04")
    && str_contains($admin->headers['content-disposition'][0] ?? '', 'attachment; filename="SohobOTP-GroupPolicy-') && 'no-store' === ($admin->headers['cache-control'][0] ?? '')
    && (int) ($admin->headers['content-length'][0] ?? 0) === strlen($kitZip), $admin->status . ' ' . json_encode($admin->headers));
check('Group Policy kit: holds the startup script, the read-me and the Windows agent program the portal has', str_contains($kitZip, 'SohobOTP-GroupPolicy/Install-SohobOTP.cmd')
    && str_contains($kitZip, 'SohobOTP-GroupPolicy/Install-SohobOTP.ps1') && str_contains($kitZip, 'SohobOTP-GroupPolicy/README.txt') && str_contains($kitZip, 'SohobOTP-GroupPolicy/sohobotp-agent-arm64.exe'));
$kitToken = array_values(array_filter((new Portal\Endpoints())->tokens(), static fn (array $t): bool => 'e2e kit' === $t['label']))[0] ?? null;
check('Group Policy kit: its own enrolment token, for 90 days and 500 computers, new computers approved through Active Directory', $tokensBefore + 1 === count((new Portal\Endpoints())->tokens())
    && null !== $kitToken && 500 === $kitToken['max_uses'] && 'directory' === $kitToken['approval'] && abs($kitToken['expires_at'] - time() - 90 * 86400) < 120);
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('Group Policy kit: download audited', str_contains($auditText, 'endpoint.gpo_kit'));
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=gpo-kit', ['days' => '400'] + $kitForm);
$admin->get('/portal/index.php?r=agent-download');
check('Group Policy kit: more than 365 days refused, with the reason', str_contains($admin->body, 'Group Policy kit: Validity must be 1 to 365 days.'));
$helper->get('/portal/index.php?r=endpoints');
$helper->post('/portal/index.php?r=gpo-kit', $kitForm);
check('Group Policy kit: not for the help desk role', !str_starts_with($helper->body, 'PK') && $tokensBefore + 1 === count((new Portal\Endpoints())->tokens()), (string) $helper->status);
check('Group Policy kit: opening its address without the form goes back to the page', in_array($admin->get('/portal/index.php?r=gpo-kit')->status, [200, 303], true) && !str_starts_with($admin->body, 'PK'));

// ---------------------------------------------------------------- Install links (Linux machine fetches its agent)
$admin->get('/portal/index.php?r=agent-download');
check('install link: offered for Linux, not for Windows', str_contains($admin->body, 'name="link" value="linux/amd64/deb"') && !str_contains($admin->body, 'name="link" value="windows/'));
$linkForm = ['group_id' => $endpointGroupId, 'label' => 'e2e link', 'hours' => '1', 'max_uses' => '1', 'approval' => 'none', 'portal' => 'https://otp.example.test', 'ca_pem' => $ownCa];
$admin->post('/portal/index.php?r=agent-download', $linkForm + ['link' => 'linux/amd64/deb']);
preg_match("#get\.php\?k=([A-Za-z0-9_-]{43})#", $admin->body, $lk);
preg_match("#echo &\#039;([0-9a-f]{64})  sohobotp-agent\.deb#", $admin->body, $lsha);
check('install link: shown once with the wget and SHA-256 commands, page not cached', 200 === $admin->status && isset($lk[1], $lsha[1]) && str_contains($admin->body, '--no-check-certificate')
    && str_contains($admin->body, 'else su -c &quot;apt install $PWD/sohobotp-agent.deb&quot;') && 'no-store' === ($admin->headers['cache-control'][0] ?? ''), (string) $admin->status);
$admin->get('/portal/index.php?r=agent-download');
check('install link: listed as not used yet, without its address', str_contains($admin->body, 'Install links not used yet') && str_contains($admin->body, 'e2e link') && !str_contains($admin->body, $lk[1] ?? 'none'));
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('install link: made is audited, never with its key', str_contains($auditText, 'endpoint.agent_link_create') && !str_contains($auditText, $lk[1] ?? 'none'));
$fetcher = new Browser($base);
$fetcher->bind = '127.0.0.21';
$fetcher->get('/portal/get.php?k=' . ($lk[1] ?? ''));
$linkDeb = $fetcher->body;
check('install link: anyone with the link gets the .deb once, matching the SHA-256 shown', 200 === $fetcher->status && str_starts_with($linkDeb, "!<arch>\n") && hash('sha256', $linkDeb) === ($lsha[1] ?? '')
    && str_contains($fetcher->headers['content-disposition'][0] ?? '', '_amd64.deb'), (string) $fetcher->status);
check('install link: the second time it is refused', 404 === $fetcher->get('/portal/get.php?k=' . ($lk[1] ?? ''))->status && str_contains($fetcher->body, 'already used'));
check('install link: use is audited', str_contains((string) file_get_contents(Portal\Config::auditFile()), 'endpoint.agent_link_used'));
$guesser = new Browser($base);
$guesser->bind = '127.0.0.22';
for ($i = 0; $i <= Portal\Config::ipMaxFailures(); $i++) {
    $guesser->get('/portal/get.php?k=' . rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='));
}
check('install link: guessing keys gets an address blocked', 429 === $guesser->status, (string) $guesser->status);
$admin->get('/portal/index.php?r=agent-download');
$admin->post('/portal/index.php?r=agent-download', $linkForm + ['link' => 'windows/amd64']);
check('install link: refused for Windows', 400 === $admin->status && str_contains($admin->body, 'Install links are for Linux'));
$helper->get('/portal/index.php?r=agent-download');
$helper->post('/portal/index.php?r=agent-download', $linkForm + ['link' => 'linux/amd64/deb']);
check('install link: not for the help desk role', !str_contains($helper->body, 'get.php?k='), (string) $helper->status);

// ---------------------------------------------------------------- Linux accounts set up their code at the first sign-in
$lxEndpoints = new Portal\Endpoints();
$lxForm = Portal\Endpoints::policyToInput($lxEndpoints->group($endpointGroupId)['policy']);
$lxRadius = (new Portal\Radius())->saveGroup(null, ['name' => 'Linux QR servers', 'cache_timeout' => '3600']);
$lxForm = ['name' => 'Linux QR', 'linux_enabled' => '1', 'linux_radius_group_id' => $lxRadius['id'], 'linux_radius_servers' => '', 'agent_version' => ''] + $lxForm;
$lxGroup = $lxEndpoints->saveGroup(null, $lxForm);
[, $lxToken] = $lxEndpoints->createToken($lxGroup['id'], 'e2e linux qr', 1, 2, 'e2e');
$lxMachine = static function (string $name, string $ip) use ($agentCall, $agentHttp, $lxToken): array {
    $sim = new AgentSim();
    $agentHttp->bind = $ip;
    $inv = ['hostname' => $name, 'os' => 'linux', 'agent_version' => '0.3.6', 'accounts' => array_map(static fn (string $u): array => ['name' => $u, 'kind' => 'local'], ['root', 'lina', 'nour', 'Lina2', 'alice'])];
    $sim->id = $agentCall('enroll', $sim->enrollRequest($lxToken, $inv))['endpoint_id'] ?? null;
    $agentCall('checkin', ['inventory' => $inv, 'applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $sim);
    return [$sim, $ip];
};
$lxAsk = static function (array $machine, string $user) use ($agentCall, $agentHttp): array {
    $agentHttp->bind = $machine[1];
    $reply = $agentCall('enrol', ['user' => $user], $machine[0]);
    if (isset($reply['sealed'])) {
        $reply += (array) json_decode((string) sodium_crypto_box_seal_open((string) base64_decode($reply['sealed'], true), $machine[0]->box), true);
    }
    Portal\MultiotpService::reset();
    return $reply;
};
$lxA = $lxMachine('lx-a', '127.0.0.31');
$lxB = $lxMachine('lx-b', '127.0.0.32');
$reply = $lxAsk($lxA, 'lina');
check('Linux QR: off unless the policy allows it', 'not_needed' === ($reply['status'] ?? '') && !(new Portal\Users())->exists('lina'), json_encode($reply));
$admin->get('/portal/index.php?r=endpoint-group&id=' . $lxGroup['id']);
check('Linux QR: the switch is on the computer policy page', str_contains($admin->body, 'name="linux_enrol_at_signin"'));
$lxPost = array_filter(['linux_enrol_at_signin' => '1'] + $lxForm, static fn ($v): bool => false !== $v);
$admin->post('/portal/index.php?r=endpoint-group&id=' . $lxGroup['id'], $lxPost);
check('Linux QR: switched on', true === Portal\Endpoints::effectivePolicy((new Portal\Endpoints())->group($lxGroup['id'])['policy'])['linux']['enrol_at_signin'], (string) $admin->status);
$agentHttp->bind = '127.0.0.31';
$reply = $agentCall('checkin', ['applied' => ['version' => 0, 'status' => 'none', 'error' => '', 'at' => null]], $lxA[0]);
$lxConfig = $lxA[0]->openConfig($reply['config'] ?? [], $portalKeyHttp, 0, 'linux');
check('Linux QR: in the policy sent to the agent', true === ($lxConfig['policy']['enrol_at_signin'] ?? null));
// agent updated after it applied the policy: it must get the policy once more
$lxCheckin = static fn (string $agent, int $version): array => $agentCall('checkin', ['inventory' => ['hostname' => 'lx-a', 'os' => 'linux', 'agent_version' => $agent, 'accounts' => [['name' => 'lina', 'kind' => 'local'], ['name' => 'nour', 'kind' => 'local'], ['name' => 'alice', 'kind' => 'local'], ['name' => 'Lina2', 'kind' => 'local']]], 'applied' => ['version' => $version, 'status' => 'applied', 'error' => '', 'at' => time()]], $lxA[0]);
$lxOld = $lxA[0]->openConfig($lxCheckin('0.3.5', (int) $lxConfig['version'])['config'] ?? [], $portalKeyHttp, 0, 'linux');
check('Linux QR: an older agent with its settings applied gets nothing more', null === ($lxCheckin('0.3.5', (int) $lxOld['version'])['config'] ?? null));
$reply = $lxCheckin('0.3.6', (int) $lxOld['version']);
$lxNew = is_array($reply['config'] ?? null) ? $lxA[0]->openConfig($reply['config'], $portalKeyHttp, (int) $lxOld['version'], 'linux') : [];
check('Linux QR: the updated agent gets its settings again, once', true === ($lxNew['policy']['enrol_at_signin'] ?? null) && null === ($lxCheckin('0.3.6', (int) ($lxNew['version'] ?? 0))['config'] ?? null), $agentHttp->body);
$agentCall('enrol', ['user' => 'lina']);
check('Linux QR: an unsigned request is refused', in_array($agentHttp->status, [400, 401], true) && !(new Portal\Users())->exists('lina'), (string) $agentHttp->status);
foreach (['ghost' => 'an account the computer did not report', 'alice' => 'a name that already has a SohobOTP user', 'Lina2' => 'a name with capital letters'] as $name => $what) {
    $reply = $lxAsk($lxA, $name);
    check("Linux QR: nothing for $what", ['status' => 'not_needed'] === $reply, json_encode($reply));
}
$first = $lxAsk($lxA, 'lina');
$lxSeed = base32_decode((string) ($first['secret'] ?? ''));
check('Linux QR: a reported account without a code gets it, sealed for its agent, and its user exists', 'scan' === ($first['status'] ?? '') && 20 === strlen($lxSeed)
    && 37 >= count((array) ($first['qr'] ?? [])) && (new Portal\Users())->exists('lina') && !str_contains($agentHttp->body, (string) ($first['secret'] ?? 'none')), json_encode($first));
check('Linux QR: the next sign-in gets the same code', ($lxAsk($lxA, 'lina')['secret'] ?? '') === $first['secret']);
check('Linux QR: another computer does not get to see it', ['status' => 'not_needed'] === $lxAsk($lxB, 'lina'));
$lxStep = null;
$engine = Portal\MultiotpService::get();
$engine->SetUser('lina');
$result = $engine->CheckToken(next_code($lxSeed, $lxStep));
Portal\MultiotpService::reset();
check('Linux QR: the first code is accepted by the engine', 0 === $result, (string) $result);
check('Linux QR: no QR code any more after the first right code, even before the worker ran', ['status' => 'not_needed'] === $lxAsk($lxA, 'lina'));
$lxAsk($lxA, 'nour');
Portal\LinuxEnrol::settle();
check('Linux QR: worker records the finished set-up, leaves the open one', null !== (new Portal\SelfEnrol())->record('lina') && null === (new Portal\SelfEnrol())->record('nour') && (new Portal\Users())->exists('nour'));
Portal\LinuxEnrol::settle(time() + Portal\LinuxEnrol::LIFETIME + 5);
Portal\MultiotpService::reset();
check('Linux QR: a set-up nobody finished is removed, the finished user stays', !(new Portal\Users())->exists('nour') && (new Portal\Users())->exists('lina'));
// an administrator gives the user another code while the set-up is open: the user is the administrator's now
$lxAsk($lxA, 'nour');
(new Portal\Users())->enrollSoftwareToken('nour');
Portal\MultiotpService::reset();
check('Linux QR: never after an administrator changed the user', ['status' => 'not_needed'] === $lxAsk($lxA, 'nour'));
Portal\LinuxEnrol::settle(time() + Portal\LinuxEnrol::LIFETIME + 5);
Portal\MultiotpService::reset();
check('Linux QR: and that user is not removed', (new Portal\Users())->exists('nour'));
(new Portal\Users())->delete('nour');
(new Portal\Radius())->saveGroup($lxRadius['id'], ['name' => 'Linux QR servers', 'cache_timeout' => '3600', 'allowed_groups' => 'admins']);
check('Linux QR: nobody gets one where only some user groups may sign in', ['status' => 'not_needed'] === $lxAsk($lxA, 'nour') && !(new Portal\Users())->exists('nour'));
$lxText = implode("\n", array_column(Portal\AgentLog::of((string) $lxA[0]->id), 'text'));
check('Linux QR: activity log gives the reasons', str_contains($lxText, 'lina: QR code shown') && str_contains($lxText, 'lina: authenticator set up') && str_contains($lxText, 'nour: set-up not finished') && str_contains($lxText, 'only some user groups'), $lxText);
$auditText = (string) file_get_contents(Portal\Config::auditFile());
check('Linux QR: audited, never with the key', str_contains($auditText, 'Linux sign-in (set-up started)') && str_contains($auditText, '"via":"Linux sign-in"')
    && !str_contains($auditText, str_replace(' ', '', $first['secret'])) && !str_contains($auditText, bin2hex($lxSeed)) && !str_contains((string) file_get_contents(Portal\Config::dataDir() . '/linux-enrol.json'), bin2hex($lxSeed)));
$admin->get('/portal/index.php?r=endpoint&id=' . $lxA[0]->id);
check('Linux QR: the computer page says who sets up a code at the first Linux sign-in', str_contains($admin->body, 'at the first Linux sign-in'));
$agentHttp->bind = $windows->id !== null ? '127.0.0.5' : null;
$agentCall('enrol', ['user' => 'lina'], $windows);
check('Linux QR: refused for a Windows computer', 403 === $agentHttp->status, (string) $agentHttp->status);

echo "\n" . ($count - $failures) . "/$count checks passed\n";
exit($failures > 0 ? 1 : 0);
