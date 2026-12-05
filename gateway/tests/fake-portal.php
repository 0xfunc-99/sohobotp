<?php
// Test double of the portal's REST API for the gateway:
//   POST /v1/auth/check  alice and bob, code 123456; 999999 = locked
//   POST /v1/auth/login  the same, password "pw-<user>"; "ALICE@corp" and "CORP\alice" are alice
//   GET  /v1/gateway/config  the website list (POST /test/config replaces it: the test changes it)
// alice is in the group "Finance", bob in "IT".
header('Content-Type: application/json');
$path = (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$store = sys_get_temp_dir() . '/gateway-config.json';
if ('/test/config' === $path && 'POST' === $_SERVER['REQUEST_METHOD']) {
    file_put_contents($store, (string) file_get_contents('php://input'));
    exit('{"ok":true}');
}
if (($_SERVER['HTTP_AUTHORIZATION'] ?? '') !== 'Bearer sohob_testkey_0123456789') {
    http_response_code(401);
    exit('{"error":"unauthorized","message":"bad key"}');
}
if ('/portal/api.php/v1/gateway/config' === $path && 'GET' === $_SERVER['REQUEST_METHOD']) {
    exit(is_file($store) ? (string) file_get_contents($store) : '{"version":0,"login_host":"","hours":8,"sites":[]}');
}
$in = json_decode((string) file_get_contents('php://input'), true);
$typed = (string) ($in['user'] ?? '');
$user = strtolower((string) preg_replace(['/^[^\\\\]+\\\\/', '/@.*$/'], '', $typed));
$code = (string) ($in['code'] ?? '');
$known = ['alice' => ['Finance'], 'bob' => ['IT']];
if ('/portal/api.php/v1/auth/check' === $path && 'POST' === $_SERVER['REQUEST_METHOD']) {
    // the gateway must ask for the code alone (code_only), or users with a PIN prefix are refused
    $result = !isset($known[$user]) ? 'unknown' : ('123456' === $code && true === ($in['code_only'] ?? null) ? 'accepted' : ('999999' === $code ? 'locked' : 'rejected'));
} elseif ('/portal/api.php/v1/auth/login' === $path && 'POST' === $_SERVER['REQUEST_METHOD']) {
    $result = !isset($known[$user]) ? 'unknown' : ('999999' === $code ? 'locked' : ('123456' === $code && 'pw-' . $user === ($in['password'] ?? '') ? 'accepted' : 'rejected'));
} else {
    http_response_code(404);
    exit('{"error":"not_found"}');
}
echo json_encode(['user' => isset($known[$user]) ? $user : $typed, 'result' => $result] + ('accepted' === $result ? ['groups' => $known[$user]] : []));
