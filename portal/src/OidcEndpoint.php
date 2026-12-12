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
        $grantType = $form('grant_type');
        $grant = match ($grantType) {
            'authorization_code' => self::codeGrant($apps, $app, $form, $throttle, $ip),
            'refresh_token' => self::refreshGrant($apps, $app, $form, $throttle, $ip),
            'password' => self::passwordGrant($apps, $app, $form, $throttle, $ip),
            default => self::respond(400, ['error' => 'unsupported_grant_type']),
        };
        $user = (new Users())->get($grant['user']);
        if (null === $user || !$user['enabled']) {
            Audit::default()->record('signin.token', 'denied', $grant['user'], ['app' => $app['name'], 'reason' => 'user disabled or deleted']);
            self::respond(400, ['error' => 'invalid_grant']);
        }
        if ('authorization_code' !== $grantType) { // the sign-in page checked this for tickets; check again for the others
            $engine = MultiotpService::get();
            $engine->SetUser($user['user']);
            if (!SignInApps::allows($app, $user['user'], Api::groupsOf($engine))) {
                Audit::default()->record('signin.token', 'denied', $user['user'], ['app' => $app['name'], 'reason' => 'not in the users or groups allowed', 'grant' => $grantType]);
                self::respond(400, ['error' => 'invalid_grant']);
            }
        }
        $access = $apps->issueAccessToken($grant);
        if ('authorization_code' !== $grantType) {
            Audit::default()->record('signin.token', 'success', $user['user'], ['app' => $app['name'], 'grant' => $grantType]);
        }
        self::respond(200, ['access_token' => $access, 'token_type' => 'Bearer', 'expires_in' => SignInApps::TOKEN_LIFETIME,
            'scope' => $grant['scope'], 'id_token' => $apps->idToken($grant), 'refresh_token' => $apps->issueRefreshToken($grant)]);
    }

    private static function codeGrant(SignInApps $apps, array $app, callable $form, Throttle $throttle, string $ip): array
    {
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
        return $grant;
    }

    private static function refreshGrant(SignInApps $apps, array $app, callable $form, Throttle $throttle, string $ip): array
    {
        $grant = $apps->takeRefreshToken($form('refresh_token'));
        if (null === $grant || $grant['client_id'] !== $app['client_id']) {
            $throttle->fail($ip);
            Audit::default()->record('signin.token', 'failure', $grant['user'] ?? '', ['app' => $app['name'], 'reason' => 'unknown, used or expired refresh token', 'grant' => 'refresh_token']);
            self::respond(400, ['error' => 'invalid_grant']);
        }
        return $grant + ['nonce' => ''];
    }

    /**
     * Resource owner password grant, for applications that sign people in with a form of their own
     * (vCenter asks for it): the directory password immediately followed by the 6-digit code.
     */
    private static function passwordGrant(SignInApps $apps, array $app, callable $form, Throttle $throttle, string $ip): array
    {
        if (empty($app['password_grant'])) {
            self::respond(400, ['error' => 'unauthorized_client', 'error_description' => 'The password grant is not turned on for this application.']);
        }
        $typed = trim(mb_substr($form('username'), 0, 128));
        $secret = $form('password');
        $userThrottle = 'user:' . mb_strtolower($typed);
        if ($throttle->isBlocked($userThrottle)) {
            self::respond(400, ['error' => 'invalid_grant', 'error_description' => 'Too many failed sign-ins. Try again later.']);
        }
        $name = Api::resolveUser(new Users(), $typed);
        $result = 'rejected';
        $reason = null === $name ? 'unknown user' : 'no code after the password';
        if (null !== $name && 1 === preg_match('/^(.+)([0-9]{6})$/s', $secret, $parts)) {
            [$result, $reason] = Api::passwordAndCode($name, $parts[1], $parts[2]);
        }
        if ('accepted' !== $result) {
            $throttle->fail($ip);
            $throttle->fail($userThrottle);
            Audit::default()->record('signin.token', 'failure', $name ?? $typed, ['app' => $app['name'], 'grant' => 'password', 'result' => $result, 'reason' => $reason]);
            self::respond(400, ['error' => 'invalid_grant', 'error_description' => 'The user name, password or code is not correct (type the password, then the 6-digit code, with nothing between).']);
        }
        $throttle->clear($userThrottle);
        $scopes = array_values(array_intersect(SignInApps::SCOPES, explode(' ', $form('scope') ?: 'openid profile email groups')));
        try {
            $identity = $apps->identityFor($app, $name);
        } catch (ValidationException $notInDirectory) {
            Audit::default()->record('signin.token', 'denied', $name, ['app' => $app['name'], 'grant' => 'password', 'reason' => 'no directory identity for this application']);
            self::respond(400, ['error' => 'invalid_grant', 'error_description' => $notInDirectory->getMessage()]);
        }
        return ['client_id' => $app['client_id'], 'user' => $name, 'scope' => implode(' ', $scopes ?: ['openid']), 'nonce' => '',
            'auth_time' => time(), 'amr' => ['pwd', 'otp']] + $identity;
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
        self::respond(200, SignInApps::claims($user['user'], explode(' ', $found['scope']), $found['subject'] ?? null, $found['username'] ?? null));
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
