<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * portal/signin.php: the sign-in page applications send their users to (OpenID Connect
 * authorization endpoint, SignInApps). Steps:
 *   1. directory user name and password (or, for a "code only" application, user name and code)
 *   2. the SohobOTP code
 * then back to the application with a one-time ticket. Signed in once, the next application does
 * not ask again (single sign-on cookie) for the hours set on the Sign-in apps page.
 *
 * After a form is sent the page redirects to itself first (GET) and only then to the application:
 * the Content-Security-Policy form-action 'self' would stop a form from redirecting to another site.
 */
final class SignInPage
{
    private const REQUEST_LIFETIME = 900;   // 15 minutes from the application's request to the code
    private const MAX_CODE_TRIES = 5;
    private const BAD_LOGIN = 'The user name or password is not correct.';
    private const BAD_CODE = 'This code is not correct. Type the code your authenticator app shows now.';

    private SignInApps $apps;
    private Throttle $throttle;
    private Audit $audit;
    private View $view;
    private string $ip;
    private bool $https;

    public function __construct()
    {
        $this->apps = new SignInApps();
        $this->throttle = new Throttle(new JsonStore(Config::ensureDataDir() . '/signin-throttle.json'));
        $this->audit = Audit::default();
        $this->view = new View();
        $this->ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        $this->https = App::isHttps();
    }

    public function run(): void
    {
        App::sendSecurityHeaders();
        if (!$this->https && !Config::allowHttp()) {
            http_response_code(403);
            $this->render('error', ['title' => 'HTTPS required', 'message' => 'This page is only available over HTTPS.']);
            return;
        }
        Audit::setIp($this->ip);
        Audit::setActor('sign-in');
        try {
            Session::start($this->https, 'sohobotp_signin', 'Lax', self::REQUEST_LIFETIME, 3600);
            $this->dispatch();
        } catch (\Throwable $error) {
            error_log('SohobOTP sign-in page: ' . $error);
            if (!headers_sent()) {
                http_response_code(500);
            }
            $this->render('error', ['title' => 'Something went wrong', 'message' => 'Please try again later, or ask your IT team.']);
        }
    }

    private function dispatch(): void
    {
        if ('logout' === ($_GET['action'] ?? '')) {
            $this->logout();
            return;
        }
        if ('POST' === ($_SERVER['REQUEST_METHOD'] ?? 'GET')) {
            if (!Csrf::valid($_POST[Csrf::FIELD] ?? null)) {
                http_response_code(400);
                $this->render('error', ['title' => 'Request expired', 'message' => 'The page was out of date. Go back to the application and sign in again.']);
                return;
            }
            match ((string) ($_POST['step'] ?? '')) {
                'password' => $this->password(),
                'code' => $this->code(),
                'codeonly' => $this->codeOnly(),
                default => $this->cancel(),
            };
            return;
        }
        if (isset($_GET['client_id'])) {
            $this->authorize();
            return;
        }
        $this->proceed();
    }

    // ------------------------------------------------------------------
    // The application's request
    // ------------------------------------------------------------------

    private function authorize(): void
    {
        $get = static fn (string $name, int $max = 2000): string => mb_substr(is_string($_GET[$name] ?? null) ? $_GET[$name] : '', 0, $max);
        $app = $this->apps->byClientId($get('client_id', 100));
        $redirect = $get('redirect_uri');
        // never redirect to an address the application did not register: show the error here
        if (null === $app || !$app['enabled']) {
            $this->problem('This application is not set up in ' . Config::brandName() . ', or it is turned off. Ask your IT team.');
            return;
        }
        if (!in_array($redirect, $app['redirect_uris'], true)) {
            $this->audit->record('signin.request', 'denied', '', ['app' => $app['name'], 'reason' => 'return address not registered']);
            $this->problem('The application asked to return to an address that is not registered for it in ' . Config::brandName() . '. Ask your IT team to add it on the Sign-in apps page.');
            return;
        }
        $state = $get('state', 1000);
        $scopes = array_values(array_intersect(SignInApps::SCOPES, explode(' ', $get('scope', 500))));
        $challenge = $get('code_challenge', 128);
        $method = $get('code_challenge_method', 10);
        $prompt = explode(' ', $get('prompt', 100));
        $error = match (true) {
            'code' !== $get('response_type', 50) => ['unsupported_response_type', 'Only response_type=code is supported.'],
            !in_array('openid', $scopes, true) => ['invalid_scope', 'The scope must include openid.'],
            '' !== $challenge && 'S256' !== $method => ['invalid_request', 'Only code_challenge_method=S256 is supported.'],
            '' !== $challenge && 1 !== preg_match('/^[A-Za-z0-9_-]{43,128}$/', $challenge) => ['invalid_request', 'The code_challenge is not valid.'],
            default => null,
        };
        if (null !== $error) {
            $this->toApp($redirect, ['error' => $error[0], 'error_description' => $error[1], 'state' => $state]);
        }
        $_SESSION['oidc'] = [
            'app' => $app['id'], 'client_id' => $app['client_id'], 'redirect_uri' => $redirect, 'state' => $state,
            'nonce' => $get('nonce', 500), 'scope' => implode(' ', $scopes), 'code_challenge' => $challenge,
            'none' => in_array('none', $prompt, true), 'login' => in_array('login', $prompt, true), 'at' => time(),
        ];
        unset($_SESSION['pending']);
        $this->redirectHere();
    }

    /** Decide: back to the application (signed in), or ask for what is still missing. */
    private function proceed(): void
    {
        $req = $_SESSION['oidc'] ?? null;
        if (null === $req || $req['at'] < time() - self::REQUEST_LIFETIME) {
            unset($_SESSION['oidc'], $_SESSION['pending']);
            $this->render('signin', ['title' => 'Sign in', 'step' => 'start']);
            return;
        }
        $app = $this->apps->get($req['app']);
        if (null === $app || !$app['enabled'] || $app['client_id'] !== $req['client_id'] || !in_array($req['redirect_uri'], $app['redirect_uris'], true)) {
            unset($_SESSION['oidc'], $_SESSION['pending']);
            $this->problem('This application is not set up in ' . Config::brandName() . ' any more, or it is turned off.');
            return;
        }
        $signedIn = $req['done'] ?? null; // signed in during this request
        if (null === $signedIn && !$req['login']) {
            $sso = $this->apps->sso($this->ssoCookie());
            if (null !== $sso && (!$app['password'] || in_array('pwd', $sso['amr'], true))) {
                $signedIn = $sso;
            }
        }
        if (null === $signedIn) {
            if ($req['none']) {
                unset($_SESSION['oidc']);
                $this->toApp($req['redirect_uri'], ['error' => 'login_required', 'state' => $req['state']]);
            }
            $pending = $_SESSION['pending'] ?? null;
            if (null !== $pending) {
                $this->render('signin', $this->page($app, 'code', ['username' => $pending['user']]));
                return;
            }
            $this->render('signin', $this->page($app, $app['password'] ? 'password' : 'codeonly'));
            return;
        }
        $this->finish($app, $req, $signedIn);
    }

    private function finish(array $app, array $req, array $signedIn): void
    {
        $user = (new Users())->get($signedIn['user']);
        if (null === $user || !$user['enabled']) {
            $this->apps->endSso($this->ssoCookie());
            unset($_SESSION['oidc'], $_SESSION['pending']);
            $this->audit->record('signin.app', 'denied', $signedIn['user'], ['app' => $app['name'], 'reason' => 'user disabled or deleted']);
            $this->render('signin', $this->page($app, 'denied', ['message' => 'Your account cannot sign in at the moment. Ask your IT team.']));
            return;
        }
        $engine = MultiotpService::get();
        $engine->SetUser($user['user']);
        if (!SignInApps::allows($app, $user['user'], Api::groupsOf($engine))) {
            unset($_SESSION['oidc'], $_SESSION['pending']);
            $this->audit->record('signin.app', 'denied', $user['user'], ['app' => $app['name'], 'reason' => 'not in the users or groups allowed']);
            $this->render('signin', $this->page($app, 'denied', ['message' => 'You are signed in as ' . $user['user'] . ', but this account may not use ' . $app['name'] . '. Ask your IT team if you need it.']));
            return;
        }
        try {
            $identity = $this->apps->identityFor($app, $user['user']);
        } catch (ValidationException $notInDirectory) {
            unset($_SESSION['oidc'], $_SESSION['pending']);
            $this->audit->record('signin.app', 'denied', $user['user'], ['app' => $app['name'], 'reason' => 'no directory identity for this application']);
            $this->render('signin', $this->page($app, 'denied', ['message' => $notInDirectory->getMessage()]));
            return;
        }
        $code = $this->apps->issueCode([
            'client_id' => $app['client_id'], 'redirect_uri' => $req['redirect_uri'], 'user' => $user['user'], 'scope' => $req['scope'],
            'nonce' => $req['nonce'], 'auth_time' => $signedIn['auth_time'], 'amr' => $signedIn['amr'], 'code_challenge' => $req['code_challenge'],
        ] + $identity);
        unset($_SESSION['oidc'], $_SESSION['pending']);
        $this->audit->record('signin.app', 'success', $user['user'], ['app' => $app['name'], 'single_sign_on' => !isset($req['done'])]);
        $this->toApp($req['redirect_uri'], ['code' => $code, 'state' => $req['state'], 'iss' => $this->apps->issuer()]);
    }

    // ------------------------------------------------------------------
    // The forms
    // ------------------------------------------------------------------

    private function password(): void
    {
        [$req, $app] = $this->current();
        $typed = trim(mb_substr((string) ($_POST['username'] ?? ''), 0, 128));
        $password = mb_substr((string) ($_POST['password'] ?? ''), 0, 512);
        if ($this->blocked($typed, $app, 'password')) {
            return;
        }
        $users = new Users();
        $name = Api::resolveUser($users, $typed);
        $ok = false;
        $reason = null === $name ? 'unknown user' : 'wrong directory password';
        if (null !== $name && '' !== $password) {
            $engine = MultiotpService::get();
            $engine->SetUser($name);
            $dn = (string) $engine->GetUserSynchronizedDn();
            if ('' === $dn) {
                $reason = 'not a directory user';
            } else {
                $engine->SetLdapTlsOptions();
                $ok = (bool) $engine->CheckUserLdapPassword($dn, $password);
                if (!$ok && !$engine->IsLdapServerReachable()) {
                    $reason = 'directory server not reachable';
                }
            }
        }
        if (!$ok) {
            $this->failed($typed, $name);
            $this->audit->record('signin.password', 'failure', $name ?? $typed, ['app' => $app['name'], 'reason' => $reason]);
            $this->render('signin', $this->page($app, 'password', ['username' => $typed, 'error' => 'directory server not reachable' === $reason
                ? 'The directory server cannot be reached. Try again in a few minutes.' : self::BAD_LOGIN]), 400);
            return;
        }
        Session::regenerate();
        $_SESSION['pending'] = ['user' => $name, 'amr' => ['pwd'], 'tries' => 0];
        $this->audit->record('signin.password', 'success', $name, ['app' => $app['name']]);
        $this->redirectHere();
    }

    private function code(): void
    {
        [$req, $app] = $this->current();
        $pending = $_SESSION['pending'] ?? null;
        if (null === $pending) {
            $this->redirectHere();
        }
        $this->checkCode($req, $app, $pending['user'], $pending['amr'], (string) ($_POST['code'] ?? ''), 'code');
    }

    private function codeOnly(): void
    {
        [$req, $app] = $this->current();
        if ($app['password']) {
            $this->redirectHere(); // the application asks for the password too
        }
        $typed = trim(mb_substr((string) ($_POST['username'] ?? ''), 0, 128));
        if ($this->blocked($typed, $app, 'codeonly')) {
            return;
        }
        $name = Api::resolveUser(new Users(), $typed);
        if (null === $name) {
            $this->failed($typed, null);
            $this->audit->record('signin.code', 'failure', $typed, ['app' => $app['name'], 'reason' => 'unknown user']);
            $this->render('signin', $this->page($app, 'codeonly', ['username' => $typed, 'error' => 'The user name or code is not correct.']), 400);
            return;
        }
        $this->checkCode($req, $app, $name, [], (string) ($_POST['code'] ?? ''), 'codeonly', $typed);
    }

    private function checkCode(array $req, array $app, string $user, array $amr, string $typedCode, string $step, string $typedUser = ''): void
    {
        $code = (string) preg_replace('/\s+/', '', mb_substr($typedCode, 0, 40));
        $result = 'rejected';
        if ('' !== $code && 1 === preg_match('/^[0-9A-Za-z]{4,20}$/', $code)) {
            $engine = MultiotpService::get();
            $engine->SetUser($user);
            $engine->SetCredentialProviderMode(true); // the code alone, whatever the user's RADIUS login format
            try {
                $result = Api::codeResult((int) $engine->CheckToken($code));
            } finally {
                $engine->SetCredentialProviderMode(false);
            }
        }
        if ('accepted' !== $result) {
            $this->failed($typedUser ?: $user, $user);
            $this->audit->record('signin.code', 'failure', $user, ['app' => $app['name'], 'result' => $result]);
            $message = match ($result) {
                'locked' => 'Too many wrong codes: this account is locked for a while. Try again later or ask your IT team.',
                'disabled' => 'Your account cannot sign in at the moment. Ask your IT team.',
                default => 'codeonly' === $step ? 'The user name or code is not correct.' : self::BAD_CODE,
            };
            if ('code' === $step) {
                $_SESSION['pending']['tries'] = ($_SESSION['pending']['tries'] ?? 0) + 1;
                if ($_SESSION['pending']['tries'] >= self::MAX_CODE_TRIES || 'accepted' !== $result && in_array($result, ['locked', 'disabled'], true)) {
                    unset($_SESSION['pending']);
                    $this->render('signin', $this->page($app, $app['password'] ? 'password' : 'codeonly', ['error' => 'code' === $step && 'rejected' === $result
                        ? 'Too many wrong codes. Sign in again.' : $message]), 400);
                    return;
                }
                $this->render('signin', $this->page($app, 'code', ['username' => $user, 'error' => $message]), 400);
                return;
            }
            $this->render('signin', $this->page($app, $step, ['username' => $typedUser, 'error' => $message]), 400);
            return;
        }
        $amr = [...$amr, 'otp'];
        $this->throttle->clear($this->ip);
        $token = $this->apps->startSso($user, $amr);
        $this->setSsoCookie($token, time() + 3600 * (int) $this->apps->settings()['hours']);
        Session::regenerate();
        $_SESSION['oidc']['done'] = ['user' => $user, 'amr' => $amr, 'auth_time' => time()];
        unset($_SESSION['pending']);
        $this->audit->record('signin.code', 'success', $user, ['app' => $app['name']]);
        $this->redirectHere();
    }

    private function cancel(): void
    {
        $req = $_SESSION['oidc'] ?? null;
        unset($_SESSION['oidc'], $_SESSION['pending']);
        if (null !== $req) {
            $app = $this->apps->get($req['app']);
            if (null !== $app && in_array($req['redirect_uri'], $app['redirect_uris'], true)) {
                $this->toApp($req['redirect_uri'], ['error' => 'access_denied', 'error_description' => 'The user cancelled the sign-in.', 'state' => $req['state']]);
            }
        }
        $this->redirectHere();
    }

    /** @return array{0: array, 1: array} the request and its application (or back to the start) */
    private function current(): array
    {
        $req = $_SESSION['oidc'] ?? null;
        $app = null === $req ? null : $this->apps->get($req['app']);
        if (null === $req || null === $app || !$app['enabled'] || $req['at'] < time() - self::REQUEST_LIFETIME) {
            $this->redirectHere();
        }
        return [$req, $app];
    }

    private function blocked(string $typed, array $app, string $step): bool
    {
        if (!$this->throttle->isBlocked($this->ip) && !$this->throttle->isBlocked('user:' . mb_strtolower($typed))) {
            return false;
        }
        $this->audit->record('signin.' . ('password' === $step ? 'password' : 'code'), 'denied', $typed, ['app' => $app['name'], 'reason' => 'too many failures']);
        $this->render('signin', $this->page($app, $step, ['username' => $typed, 'error' => 'Too many attempts. Wait a few minutes and try again.']), 429);
        return true;
    }

    private function failed(string $typed, ?string $user): void
    {
        $this->throttle->fail($this->ip);
        $this->throttle->fail('user:' . mb_strtolower($user ?? $typed));
    }

    // ------------------------------------------------------------------
    // Sign-out
    // ------------------------------------------------------------------

    private function logout(): void
    {
        $token = $this->ssoCookie();
        $sso = $this->apps->sso($token);
        $this->apps->endSso($token);
        $this->setSsoCookie('', 1);
        unset($_SESSION['oidc'], $_SESSION['pending']);
        Session::regenerate();
        if (null !== $sso) {
            $this->audit->record('signin.logout', 'success', $sso['user']);
        }
        // back to the application only to an address registered for it
        $target = is_string($_GET['post_logout_redirect_uri'] ?? null) ? $_GET['post_logout_redirect_uri'] : '';
        $clientId = is_string($_GET['client_id'] ?? null) ? $_GET['client_id'] : self::audience(is_string($_GET['id_token_hint'] ?? null) ? $_GET['id_token_hint'] : '');
        $app = '' === $clientId ? null : $this->apps->byClientId($clientId);
        if ('' !== $target && null !== $app && in_array($target, [...$app['logout_uris'], ...$app['redirect_uris']], true)) {
            $state = is_string($_GET['state'] ?? null) ? mb_substr($_GET['state'], 0, 1000) : '';
            $this->toApp($target, '' === $state ? [] : ['state' => $state]);
        }
        $this->render('signin', ['title' => 'You are signed out', 'step' => 'signedout']);
    }

    /** The "aud" of an ID token, only to find the application (its addresses are checked after). */
    private static function audience(string $jwt): string
    {
        $parts = explode('.', $jwt);
        $payload = 3 === count($parts) ? json_decode((string) base64_decode(strtr($parts[1], '-_', '+/'), true), true) : null;
        $aud = is_array($payload) ? ($payload['aud'] ?? '') : '';
        return is_string($aud) ? $aud : '';
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private function ssoCookieName(): string
    {
        return $this->https ? '__Host-sohobotp_sso' : 'sohobotp_sso';
    }

    private function ssoCookie(): string
    {
        $value = $_COOKIE[$this->ssoCookieName()] ?? '';
        return is_string($value) ? $value : '';
    }

    private function setSsoCookie(string $value, int $expires): void
    {
        setcookie($this->ssoCookieName(), $value, ['expires' => $expires, 'path' => '/', 'secure' => $this->https, 'httponly' => true, 'samesite' => 'Lax']);
    }

    private function page(array $app, string $step, array $more = []): array
    {
        return $more + ['title' => match ($step) {
            'code' => 'Enter your code',
            'denied' => 'No access',
            default => 'Sign in to ' . $app['name'],
        }, 'step' => $step, 'app' => $app['name'], 'username' => '', 'error' => null];
    }

    private function problem(string $message): void
    {
        http_response_code(400);
        $this->render('signin', ['title' => 'Cannot sign in', 'step' => 'problem', 'message' => $message]);
    }

    private function render(string $template, array $data, int $status = 200): void
    {
        if (200 !== $status) {
            http_response_code($status);
        }
        $this->view->render($template, $data + ['signIn' => true], 'auth');
    }

    /** @param array<string, string> $params */
    private function toApp(string $uri, array $params): never
    {
        $params = array_filter($params, static fn (string $v): bool => '' !== $v);
        header('Location: ' . $uri . ([] === $params ? '' : (str_contains($uri, '?') ? '&' : '?') . http_build_query($params, '', '&', PHP_QUERY_RFC3986)), true, 302);
        exit;
    }

    private function redirectHere(): never
    {
        header('Location: signin.php', true, 303);
        exit;
    }
}
