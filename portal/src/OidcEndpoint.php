<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * portal/oidc.php/...: the OpenID Connect endpoints applications call themselves (SignInApps).
 *   GET  /.well-known/openid-configuration   discovery
 *   GET  /jwks                                public signing key
 *   POST /token                               one-time ticket + client secret -> ID token, access token
 *   GET|POST /userinfo                        Bearer access token -> claims
 * The path comes from PATH_INFO (/portal/oidc.php/token) or, without it, from ?path=.
 */
final class OidcEndpoint
{
    public static function run(): void
    {
        ob_start(); // engine output never reaches the JSON answer
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        header('Pragma: no-cache');
        header('X-Content-Type-Options: nosniff');
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        Audit::setIp($ip);
        Audit::setActor('sign-in');
        $apps = new SignInApps();
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        $path = '/' . trim((string) ($_SERVER['PATH_INFO'] ?? ($_GET['path'] ?? '')), '/');
        try {
            if (!App::isHttps() && !Config::allowHttp()) {
                self::respond(403, ['error' => 'invalid_request', 'error_description' => 'HTTPS is required.']);
            }
            match (true) {
                '/.well-known/openid-configuration' === $path && 'GET' === $method => self::respond(200, $apps->discovery(), true),
                '/jwks' === $path && 'GET' === $method => self::respond(200, $apps->jwks(), true),
                '/token' === $path && 'POST' === $method => self::token($apps, $ip),
                '/userinfo' === $path && in_array($method, ['GET', 'POST'], true) => self::userinfo($apps),
                default => self::respond(404, ['error' => 'not_found', 'error_description' => "No endpoint $method $path."]),
            };
        } catch (\Throwable $error) {
            error_log('SohobOTP OpenID Connect: ' . $error);
            self::respond(500, ['error' => 'server_error']);
        }
    }

    private static function token(SignInApps $apps, string $ip): never
    {
        $throttle = new Throttle(new JsonStore(Config::ensureDataDir() . '/signin-throttle.json'));
        if ($throttle->isBlocked($ip)) {
            self::respond(429, ['error' => 'invalid_request', 'error_description' => 'Too many failed requests from this address. Try again later.']);
        }
        $form = static fn (string $name): string => is_string($_POST[$name] ?? null) ? mb_substr($_POST[$name], 0, 2000) : '';
        [$clientId, $secret] = ['', ''];
        $auth = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        if (1 === preg_match('/^Basic\s+([A-Za-z0-9+\/=]+)$/i', trim($auth), $m)) {
            $pair = explode(':', (string) base64_decode($m[1], true), 2);
            [$clientId, $secret] = [urldecode($pair[0]), urldecode($pair[1] ?? '')];
        } elseif (isset($_SERVER['PHP_AUTH_USER'])) {
            [$clientId, $secret] = [urldecode((string) $_SERVER['PHP_AUTH_USER']), urldecode((string) ($_SERVER['PHP_AUTH_PW'] ?? ''))];
        } else {
            [$clientId, $secret] = [$form('client_id'), $form('client_secret')];
        }
        $app = '' === $clientId ? null : $apps->byClientId($clientId);
        if (null === $app || !$app['enabled'] || !$apps->secretMatches($app, $secret)) {
            $throttle->fail($ip);
            Audit::default()->record('signin.token', 'failure', '', ['app' => $app['name'] ?? $clientId, 'reason' => 'wrong client id or secret, or application turned off']);
            header('WWW-Authenticate: Basic realm="' . Config::brandName() . '"');
            self::respond(401, ['error' => 'invalid_client']);
        }
        if ('authorization_code' !== $form('grant_type')) {
            self::respond(400, ['error' => 'unsupported_grant_type']);
        }
        $grant = $apps->takeCode($form('code'));
        $problem = match (true) {
            null === $grant => 'unknown, used or expired ticket',
            $grant['client_id'] !== $app['client_id'] => 'ticket of another application',
            $grant['redirect_uri'] !== $form('redirect_uri') => 'redirect_uri differs from the sign-in request',
            '' !== $grant['code_challenge'] && !hash_equals($grant['code_challenge'], SignInApps::b64(hash('sha256', $form('code_verifier'), true))) => 'wrong code_verifier (PKCE)',
            default => null,
        };
        if (null !== $problem) {
            $throttle->fail($ip);
            Audit::default()->record('signin.token', 'failure', $grant['user'] ?? '', ['app' => $app['name'], 'reason' => $problem]);
            self::respond(400, ['error' => 'invalid_grant']);
        }
        $user = (new Users())->get($grant['user']);
        if (null === $user || !$user['enabled']) {
            Audit::default()->record('signin.token', 'denied', $grant['user'], ['app' => $app['name'], 'reason' => 'user disabled or deleted']);
            self::respond(400, ['error' => 'invalid_grant']);
        }
        $access = $apps->issueAccessToken($grant);
        self::respond(200, ['access_token' => $access, 'token_type' => 'Bearer', 'expires_in' => SignInApps::TOKEN_LIFETIME,
            'scope' => $grant['scope'], 'id_token' => $apps->idToken($grant)]);
    }

    private static function userinfo(SignInApps $apps): never
    {
        $auth = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        $token = 1 === preg_match('/^Bearer\s+(\S+)$/i', trim($auth), $m) ? $m[1] : (is_string($_POST['access_token'] ?? null) ? $_POST['access_token'] : '');
        $found = $apps->accessToken($token);
        $user = null === $found ? null : (new Users())->get($found['user']);
        if (null === $found || null === $user || !$user['enabled']) {
            header('WWW-Authenticate: Bearer error="invalid_token"');
            self::respond(401, ['error' => 'invalid_token']);
        }
        self::respond(200, SignInApps::claims($user['user'], explode(' ', $found['scope'])));
    }

    private static function respond(int $status, array $body, bool $public = false): never
    {
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        http_response_code($status);
        if ($public) {
            header('Access-Control-Allow-Origin: *');
        }
        echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        exit;
    }
}
