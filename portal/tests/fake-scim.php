<?php
/**
 * A tiny SCIM 2.0 service standing in for vCenter in the end-to-end tests:
 *   FAKE_SCIM_STATE=/tmp/scim.json php -S 127.0.0.1:8099 portal/tests/fake-scim.php
 * Base path /usergroup/t/CUSTOMER/scim/v2, Bearer token "scim-test-token-123".
 * Every request is logged in the state file (method, path, authorization header).
 */
declare(strict_types=1);

$file = getenv('FAKE_SCIM_STATE') ?: '/tmp/fake-scim.json';
$state = is_file($file) ? json_decode((string) file_get_contents($file), true) : null;
$state = is_array($state) ? $state : ['Users' => [], 'Groups' => [], 'log' => [], 'next' => 1];
$method = $_SERVER['REQUEST_METHOD'];
$path = (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$auth = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
$body = json_decode((string) file_get_contents('php://input'), true);
$state['log'][] = ['method' => $method, 'path' => $path, 'query' => (string) ($_SERVER['QUERY_STRING'] ?? ''), 'auth' => $auth, 'body' => $body];

$reply = static function (int $status, array $data) use (&$state, $file): never {
    file_put_contents($file, json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    http_response_code($status);
    header('Content-Type: application/scim+json');
    echo json_encode($data, JSON_UNESCAPED_SLASHES);
    exit;
};

if ('Bearer scim-test-token-123' !== $auth) {
    $reply(401, ['detail' => 'bad token', 'status' => '401']);
}
if (1 !== preg_match('#^/usergroup/t/CUSTOMER/scim/v2/(Users|Groups)(?:/([^/]+))?$#', $path, $m)) {
    $reply(404, ['detail' => 'no such path', 'status' => '404']);
}
[$type, $id] = [$m[1], isset($m[2]) ? rawurldecode($m[2]) : null];

if ('GET' === $method && null === $id) {
    parse_str((string) ($_SERVER['QUERY_STRING'] ?? ''), $query);
    $found = [];
    if (1 === preg_match('/^(\w+) eq "((?:[^"\\\\]|\\\\.)*)"$/', (string) ($query['filter'] ?? ''), $f)) {
        $value = stripcslashes($f[2]);
        foreach ($state[$type] as $resource) {
            if (($resource[$f[1]] ?? null) === $value) {
                $found[] = $resource;
            }
        }
    }
    $reply(200, ['schemas' => ['urn:ietf:params:scim:api:messages:2.0:ListResponse'], 'totalResults' => count($found), 'Resources' => $found]);
}
if ('POST' === $method && null === $id && is_array($body)) {
    $key = 'Users' === $type ? 'userName' : 'displayName';
    foreach ($state[$type] as $resource) {
        if (($resource[$key] ?? null) === ($body[$key] ?? null)) {
            $reply(409, ['detail' => 'already exists', 'status' => '409']);
        }
    }
    $new = ['id' => 'scim-' . $state['next']++] + $body;
    $state[$type][$new['id']] = $new;
    $reply(201, $new);
}
if ('PUT' === $method && null !== $id && is_array($body)) {
    if (!isset($state[$type][$id])) {
        $reply(404, ['detail' => 'not found', 'status' => '404']);
    }
    $state[$type][$id] = ['id' => $id] + $body;
    $reply(200, $state[$type][$id]);
}
$reply(400, ['detail' => 'unsupported request', 'status' => '400']);
