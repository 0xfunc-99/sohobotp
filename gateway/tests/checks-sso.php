<?php
// Runs inside the test network against the gateway in portal mode (gw-sso, port 80): websites
// chosen by host name, directory password + code, groups, single sign-on, list refreshed from
// the portal. Host names are sent in the Host header.
declare(strict_types=1);
$failed = 0;
$total = 0;
function check(string $name, bool $ok, string $detail = ''): void
{
    global $failed, $total;
    $total++;
    if (!$ok) {
        $failed++;
    }
    echo ($ok ? 'ok   ' : 'FAIL ') . $name . ($ok || '' === $detail ? '' : "  [$detail]") . "\n";
}
/** A request to http://<host><path> served by the gateway. */
function req(string $method, string $url, array $cookies = [], array $post = []): array
{
    $u = parse_url($url);
    $target = 'http://gw-sso' . ($u['path'] ?? '/') . (isset($u['query']) ? '?' . $u['query'] : '');
    $h = ['Host: ' . $u['host']];
    if ([] !== $cookies) {
        $h[] = 'Cookie: ' . implode('; ', array_map(static fn ($k, $v) => "$k=$v", array_keys($cookies), $cookies));
    }
    $out = [];
    $ch = curl_init($target);
    curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_HEADERFUNCTION => static function ($c, string $line) use (&$out): int {
            if (str_contains($line, ':')) {
                [$k, $v] = explode(':', $line, 2);
                $out[strtolower(trim($k))][] = trim($v);
            }
            return strlen($line);
        }] + ([] !== $post ? [CURLOPT_POSTFIELDS => http_build_query($post)] : []));
    $body = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return ['status' => $status, 'headers' => $out, 'body' => $body];
}
function cookies(array $r): array
{
    $c = [];
    foreach ($r['headers']['set-cookie'] ?? [] as $line) {
        [$pair] = explode(';', $line, 2);
        [$k, $v] = explode('=', $pair, 2) + [1 => ''];
        $c[$k] = $v;
    }
    return $c;
}
function location(array $r): string
{
    return $r['headers']['location'][0] ?? '';
}
/** The sign-in form at $url, then POST; returns the POST response. */
function sign_in(string $url, string $csrfCookie, array $fields, array $cookies = []): array
{
    $page = req('GET', $url, $cookies);
    $csrf = cookies($page)[$csrfCookie] ?? '';
    return req('POST', $url, $cookies + [$csrfCookie => $csrf], ['csrf' => $csrf] + $fields);
}
function set_config(array $config): void
{
    $ch = curl_init('http://portal:8000/test/config');
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($config), CURLOPT_RETURNTRANSFER => true]);
    curl_exec($ch);
    curl_close($ch);
}

// -- websites chosen by host name; the real site never reached without a session
$r = req('GET', 'http://crm.test/reports?y=2026');
check('website by host name: no session, sent to its sign-in', 302 === $r['status'] && '/_sohobotp/login?next=/reports?y=2026' === location($r), location($r));
$r = req('GET', 'http://crm.test/_sohobotp/login?next=/reports?y=2026');
$toLogin = location($r);
check('single sign-on: the website sends people to the sign-in address', 303 === $r['status'] && 'http://login.test/_sohobotp/login?site=w-crm&next=%2Freports%3Fy%3D2026' === $toLogin, $toLogin);
check('unknown host name: 404, no website', 404 === req('GET', 'http://nothing.test/')['status']);

$page = req('GET', $toLogin);
check('sign-in address: asks for the password and the code', 200 === $page['status'] && str_contains($page['body'], 'name="password"') && str_contains($page['body'], 'name="code"') && str_contains($page['body'], 'CRM'));
$r = sign_in($toLogin, 'sohobotp_csrf_login', ['user' => 'alice', 'password' => 'wrong', 'code' => '123456']);
check('wrong password refused, without telling which part was wrong', str_contains($r['body'], 'Wrong user name, password or code') && !isset(cookies($r)['sohobotp_sso']));
$r = sign_in($toLogin, 'sohobotp_csrf_login', ['user' => 'alice', 'password' => 'pw-alice', 'code' => '111111']);
check('wrong code refused', str_contains($r['body'], 'Wrong user name, password or code') && !isset(cookies($r)['sohobotp_sso']));
$r = sign_in($toLogin, 'sohobotp_csrf_login', ['user' => 'bob', 'password' => 'pw-bob', 'code' => '123456']);
check('right password and code, but not in an allowed group: refused', str_contains($r['body'], 'not allowed to open CRM') && !isset(cookies($r)['sohobotp_sso']));

$r = sign_in($toLogin, 'sohobotp_csrf_login', ['user' => 'CORP\\alice', 'password' => 'pw-alice', 'code' => '123456']);
$sso = cookies($r)['sohobotp_sso'] ?? '';
preg_match('/url=([^"]+)"/', $r['body'], $m);
$callback = html_entity_decode($m[1] ?? '');
check('DOMAIN\\user, password and code: signed in at the sign-in address', 200 === $r['status'] && '' !== $sso && str_starts_with($callback, 'http://crm.test/_sohobotp/callback?t='), substr($r['body'], 0, 300));
check('the sign-in cookie belongs to the sign-in address only (no Domain)', [] === preg_grep('/^sohobotp_sso=.*domain=/i', $r['headers']['set-cookie'] ?? []) && (bool) preg_grep('/^sohobotp_sso=.*HttpOnly/i', $r['headers']['set-cookie'] ?? []));

$r = req('GET', $callback);
$crm = cookies($r)['sohobotp_w-crm'] ?? '';
check('the ticket opens the website, back to the page asked for', 303 === $r['status'] && '/reports?y=2026' === location($r) && '' !== $crm, $r['status'] . ' ' . location($r));
$r = req('GET', 'http://crm.test/reports?y=2026', ['sohobotp_w-crm' => $crm]);
$seen = json_decode($r['body'], true) ?: [];
check('with the session: the real website is reached as alice', 200 === $r['status'] && 'alice' === ($seen['webauth'] ?? '') && '/reports?y=2026' === ($seen['path'] ?? ''), $r['status'] . ' ' . $r['body']);
check('the website never sees the gateway cookies', !str_contains($seen['cookie'] ?? '', 'sohobotp_'), $seen['cookie'] ?? '');
$r = req('GET', $callback);
check('a ticket works only once', 303 === $r['status'] && str_starts_with(location($r), '/_sohobotp/login') && !isset(cookies($r)['sohobotp_w-crm']), location($r));
$r = req('GET', str_replace('http://crm.test/', 'http://wiki.test/', $callback));
check('a ticket for one website does not open another', str_starts_with(location($r), '/_sohobotp/login') && !isset(cookies($r)['sohobotp_w-wiki']));
check('the session of one website does not open another', 302 === req('GET', 'http://wiki.test/', ['sohobotp_w-wiki' => $crm])['status']);

// -- single sign-on: a second website, no password or code asked again
$r = req('GET', 'http://wiki.test/_sohobotp/login?next=/');
$r = req('GET', location($r), ['sohobotp_sso' => $sso]);
$ticketUrl = location($r);
check('second website: signed in already, straight back with a ticket', 303 === $r['status'] && str_starts_with($ticketUrl, 'http://wiki.test/_sohobotp/callback?t='), $r['status'] . ' ' . $ticketUrl);
$r = req('GET', $ticketUrl);
$wiki = cookies($r)['sohobotp_w-wiki'] ?? '';
check('second website opens without a second sign-in', '' !== $wiki && 200 === req('GET', 'http://wiki.test/', ['sohobotp_w-wiki' => $wiki])['status']);
$home = req('GET', 'http://login.test/', ['sohobotp_sso' => $sso]);
check('sign-in address home: the websites alice may open', 200 === $home['status'] && str_contains($home['body'], 'http://crm.test/') && str_contains($home['body'], 'http://wiki.test/') && !str_contains($home['body'], 'code.test'));

// -- a code-only website signs in by itself
$r = sign_in('http://code.test/_sohobotp/login?next=/', 'sohobotp_csrf_w-code', ['user' => 'bob', 'code' => '123456']);
check('code-only website: its own sign-in, no password field, code accepted', 303 === $r['status'] && '' !== (cookies($r)['sohobotp_w-code'] ?? ''), $r['status'] . ' ' . substr($r['body'], 0, 200));

// -- sign-out
$r = req('GET', 'http://crm.test/_sohobotp/logout', ['sohobotp_w-crm' => $crm]);
check('sign-out on a website: its cookie cleared, then the sign-in address', 'http://login.test/_sohobotp/logout' === location($r) && (bool) preg_grep('/^sohobotp_w-crm=(deleted|);/', $r['headers']['set-cookie'] ?? []), location($r));
$r = req('GET', 'http://login.test/_sohobotp/logout', ['sohobotp_sso' => $sso]);
check('sign-out at the sign-in address clears the single sign-on', (bool) preg_grep('/^sohobotp_sso=(deleted|);/', $r['headers']['set-cookie'] ?? []));

// -- the list follows the portal
$config = json_decode((string) file_get_contents('/t/portal-config.json'), true);
$config['sites'][] = ['id' => 'w-new', 'name' => 'New app', 'host' => 'new.test', 'upstream' => 'http://site:8000', 'allow' => ['*'], 'password' => true];
set_config($config);
$seenNew = false;
for ($i = 0; $i < 30 && !$seenNew; $i++) {
    usleep(500000);
    $seenNew = 302 === req('GET', 'http://new.test/')['status'];
}
check('a website added in the portal is served within the refresh time', $seenNew);
$bad = $config;
$bad['sites'][] = ['id' => 'w-bad', 'name' => 'Bad', 'host' => 'bad.test', 'upstream' => 'ftp://nowhere', 'allow' => ['*']];
set_config($bad);
sleep(5);
check('a bad list from the portal is not used: the websites keep working', 302 === req('GET', 'http://new.test/')['status'] && 404 === req('GET', 'http://bad.test/')['status']);
$many = $config;
for ($i = 1; $i <= 500; $i++) {
    $many['sites'][] = ['id' => "w-app$i", 'name' => "App $i", 'host' => "app$i.apps.test", 'upstream' => "http://app$i.internal.invalid:8080", 'allow' => ['group:Finance'], 'password' => true];
}
set_config($many);
$ok500 = false;
for ($i = 0; $i < 40 && !$ok500; $i++) {
    usleep(500000);
    $ok500 = 302 === req('GET', 'http://app500.apps.test/')['status'];
}
check('500 more websites (names that do not resolve yet): served, the others keep working', $ok500 && 302 === req('GET', 'http://app1.apps.test/')['status'] && 200 === req('GET', 'http://wiki.test/', ['sohobotp_w-wiki' => $wiki])['status']);

echo "\n" . ($total - $failed) . "/$total checks passed\n";
exit($failed > 0 ? 1 : 0);
