<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * SohobOTP as a sign-in provider (OpenID Connect) for web applications: Grafana, GitLab,
 * Proxmox, vCenter and any application that supports "OpenID Connect" or "OAuth2 / generic".
 *
 * The application sends the user to portal/signin.php (directory password + SohobOTP code, or
 * the code alone), gets back a one-time ticket ("authorization code") and swaps it at
 * portal/oidc.php/token for a signed ID token (user name, name, email, groups).
 *
 * <data>/sign-in-apps.json: {"settings": {public_url, hours}, "apps": {id: app}}
 *   app: {id, name, client_id, secret_hash, redirect_uris[], logout_uris[], password (bool),
 *         everyone (bool), users[], groups[], enabled, description, created_at, created_by, updated_at,
 *         kind ("generic" or "vcenter"), and for vCenter: domain, scim_url, scim_token (encrypted),
 *         scim_ca (PEM), scim_insecure (bool), password_grant (bool)}
 *
 * vCenter 8.0 U3+ ("PingFederate" provider type in vCenter): the ID token's sub is the user's
 * directory id (AD objectGUID in hex, as PingFederate sends it), the access token is a JWT with
 * userName = UPN, refresh tokens and the password grant (password followed by the code) are
 * offered, and the users and groups are pushed to vCenter over SCIM (ScimPush).
 * <data>/oidc-key.json:    {"kid", "private" (encrypted PEM), "public" (PEM), "created_at"}
 * <data>/oidc-grants.json: {"codes": {sha256: grant}, "tokens": {sha256: token}, "refresh": {sha256: grant},
 *                          "sso": {sha256: session}} (short-lived)
 */
final class SignInApps
{
    public const MAX_APPS = 500;
    public const DEFAULT_SETTINGS = ['public_url' => '', 'hours' => 8];
    public const CODE_LIFETIME = 60;          // the one-time ticket: the application swaps it at once
    public const TOKEN_LIFETIME = 3600;       // access token (userinfo) and ID token
    public const SCOPES = ['openid', 'profile', 'email', 'groups', 'offline_access'];
    public const KINDS = ['generic' => 'OpenID Connect application', 'vcenter' => 'VMware vCenter 8.0 Update 3 or later'];

    private JsonStore $store;
    private JsonStore $grants;
    private JsonStore $keyStore;

    public function __construct(?string $dir = null)
    {
        $dir ??= Config::ensureDataDir();
        $this->store = new JsonStore($dir . '/sign-in-apps.json');
        $this->grants = new JsonStore($dir . '/oidc-grants.json');
        $this->keyStore = new JsonStore($dir . '/oidc-key.json');
    }

    // ------------------------------------------------------------------
    // Settings and addresses
    // ------------------------------------------------------------------

    public function settings(): array
    {
        return array_merge(self::DEFAULT_SETTINGS, $this->store->read()['settings'] ?? []);
    }

    public function saveSettings(array $input): array
    {
        $url = trim((string) ($input['public_url'] ?? ''));
        if ('' !== $url) {
            $url = rtrim($url, '/');
            $parts = parse_url($url);
            if (false === $parts || 'https' !== ($parts['scheme'] ?? '') || '' === ($parts['host'] ?? '')
                || isset($parts['path']) || isset($parts['query']) || isset($parts['fragment']) || isset($parts['user'])) {
                throw new ValidationException('The public address is the portal\'s address as users reach it, with https and no path, for example https://sohobotp.example.com');
            }
        }
        $hours = filter_var($input['hours'] ?? 8, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 24]]);
        if (false === $hours) {
            throw new ValidationException('Stay signed in for 1 to 24 hours.');
        }
        return $this->store->update(static function (array &$data) use ($url, $hours): array {
            $data['settings'] = ['public_url' => $url, 'hours' => $hours];
            return $data['settings'];
        });
    }

    /** https://host (no slash): the setting, or the address this request came to. */
    public function baseUrl(): string
    {
        $url = (string) $this->settings()['public_url'];
        if ('' !== $url) {
            return $url;
        }
        $host = (string) preg_replace('/[^A-Za-z0-9.:\[\]-]/', '', (string) ($_SERVER['HTTP_HOST'] ?? 'localhost'));
        return (App::isHttps() ? 'https://' : 'http://') . $host;
    }

    public function issuer(): string
    {
        return $this->baseUrl() . '/portal/oidc.php';
    }

    public function discovery(): array
    {
        $issuer = $this->issuer();
        $signin = $this->baseUrl() . '/portal/signin.php';
        return [
            'issuer' => $issuer,
            'authorization_endpoint' => $signin,
            'token_endpoint' => $issuer . '/token',
            'userinfo_endpoint' => $issuer . '/userinfo',
            'jwks_uri' => $issuer . '/jwks',
            'end_session_endpoint' => $signin . '?action=logout',
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => ['authorization_code', 'refresh_token', 'password'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'scopes_supported' => self::SCOPES,
            'claims_supported' => ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'amr', 'preferred_username', 'name', 'email', 'groups', 'userName', 'upn'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
            'code_challenge_methods_supported' => ['S256'],
        ];
    }

    // ------------------------------------------------------------------
    // Applications
    // ------------------------------------------------------------------

    /** @return list<array> sorted by name */
    public function all(): array
    {
        $apps = array_values($this->store->read()['apps'] ?? []);
        usort($apps, static fn (array $a, array $b): int => strcasecmp($a['name'], $b['name']));
        return $apps;
    }

    public function get(string $id): ?array
    {
        return $this->store->read()['apps'][$id] ?? null;
    }

    public function byClientId(string $clientId): ?array
    {
        foreach ($this->store->read()['apps'] ?? [] as $app) {
            if (hash_equals($app['client_id'], $clientId)) {
                return $app;
            }
        }
        return null;
    }

    /**
     * Create (id null) or change an application.
     * @return array{app: array, secret: ?string} the client secret only when a new one was made (shown once)
     */
    public function save(?string $id, array $input, string $by): array
    {
        $name = trim(mb_substr((string) ($input['name'] ?? ''), 0, 80));
        if ('' === $name) {
            throw new ValidationException('Give the application a name, for example vCenter or Grafana.');
        }
        $redirects = self::uriList((string) ($input['redirect_uris'] ?? ''), 'return address');
        if ([] === $redirects) {
            throw new ValidationException('Add the application\'s return address (redirect URI): its OpenID Connect settings show it.');
        }
        $logouts = self::uriList((string) ($input['logout_uris'] ?? ''), 'address after sign-out');
        $users = self::names((string) ($input['users'] ?? ''));
        $groups = self::names((string) ($input['groups'] ?? ''));
        $everyone = (bool) ($input['everyone'] ?? false);
        if (!$everyone && [] === $users && [] === $groups) {
            throw new ValidationException('Choose who may sign in: everyone, or some users or groups.');
        }
        $kind = isset(self::KINDS[$input['kind'] ?? '']) ? (string) $input['kind'] : 'generic';
        $fields = [
            'name' => $name, 'redirect_uris' => $redirects, 'logout_uris' => $logouts, 'password' => 'vcenter' === $kind || (bool) ($input['password'] ?? true),
            'everyone' => $everyone, 'users' => $everyone ? [] : $users, 'groups' => $everyone ? [] : $groups,
            'enabled' => (bool) ($input['enabled'] ?? true), 'description' => trim(mb_substr((string) ($input['description'] ?? ''), 0, 500)),
            'kind' => $kind,
        ];
        $newScimToken = null;
        if ('vcenter' === $kind) {
            $domain = strtolower(trim((string) ($input['domain'] ?? '')));
            if (1 !== preg_match('/^(?=.{3,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', $domain)) {
                throw new ValidationException('Enter the domain name exactly as in vCenter\'s identity provider settings (Domain Name), for example corp.example.com.');
            }
            $scimUrl = rtrim(trim((string) ($input['scim_url'] ?? '')), '/');
            if ('' !== $scimUrl) {
                self::uriList($scimUrl, 'SCIM address');
                if (str_contains($scimUrl, '?')) {
                    throw new ValidationException('The SCIM address has no "?" part: https://<vcenter>/usergroup/t/CUSTOMER/scim/v2');
                }
            }
            $token = trim((string) ($input['scim_token'] ?? ''));
            if ('' !== $token && (strlen($token) > 8192 || 1 !== preg_match('/^[\x21-\x7e]+$/', $token))) {
                throw new ValidationException('The SCIM token is the long text vCenter shows after "Generate" (no spaces).');
            }
            $newScimToken = '' === $token ? null : Crypto::encrypt($token);
            $fields += ['domain' => $domain, 'scim_url' => $scimUrl, 'scim_ca' => AgentBundle::validateCa((string) ($input['scim_ca'] ?? '')),
                'scim_insecure' => (bool) ($input['scim_insecure'] ?? false), 'password_grant' => (bool) ($input['password_grant'] ?? true)];
        }
        return $this->store->update(static function (array &$data) use ($id, $fields, $by, $newScimToken): array {
            $data['apps'] ??= [];
            foreach ($data['apps'] as $other) {
                if ($other['id'] !== $id && 0 === strcasecmp($other['name'], $fields['name'])) {
                    throw new ValidationException('Another application is already called ' . $fields['name'] . '.');
                }
            }
            $secret = null;
            if (null === $id) {
                if (count($data['apps']) >= self::MAX_APPS) {
                    throw new ValidationException('At most ' . self::MAX_APPS . ' applications.');
                }
                $id = bin2hex(random_bytes(6));
                $secret = self::newSecret();
                $data['apps'][$id] = ['id' => $id, 'client_id' => 'sohob-' . bin2hex(random_bytes(10)), 'secret_hash' => hash('sha256', $secret),
                    'created_at' => time(), 'created_by' => $by];
            } elseif (!isset($data['apps'][$id])) {
                throw new ValidationException('This application does not exist any more.');
            }
            $data['apps'][$id] = $fields + ['updated_at' => time()] + $data['apps'][$id];
            if (null !== $newScimToken) {
                $data['apps'][$id]['scim_token'] = $newScimToken;
            }
            return ['app' => $data['apps'][$id], 'secret' => $secret];
        });
    }

    /** @return array{app: array, secret: string} */
    public function newClientSecret(string $id): array
    {
        return $this->store->update(static function (array &$data) use ($id): array {
            if (!isset($data['apps'][$id])) {
                throw new ValidationException('This application does not exist any more.');
            }
            $secret = self::newSecret();
            $data['apps'][$id]['secret_hash'] = hash('sha256', $secret);
            $data['apps'][$id]['updated_at'] = time();
            return ['app' => $data['apps'][$id], 'secret' => $secret];
        });
    }

    public function delete(string $id): array
    {
        $app = $this->store->update(static function (array &$data) use ($id): array {
            $app = $data['apps'][$id] ?? throw new ValidationException('This application does not exist any more.');
            unset($data['apps'][$id]);
            return $app;
        });
        $this->grants->update(static function (array &$data) use ($app): void {
            foreach (['codes', 'tokens', 'refresh'] as $kind) { // single sign-on sessions are not per application
                $data[$kind] = array_filter($data[$kind] ?? [], static fn (array $g): bool => $g['client_id'] !== $app['client_id']);
            }
        });
        @unlink(ScimPush::stateFile($app['id']));
        return $app;
    }

    public function secretMatches(array $app, string $secret): bool
    {
        return '' !== $secret && hash_equals($app['secret_hash'], hash('sha256', $secret));
    }

    /** May this user (from Users::get) sign in to this application? */
    public static function allows(array $app, string $user, array $groups): bool
    {
        if ($app['everyone']) {
            return true;
        }
        foreach ($app['users'] as $allowed) {
            if (0 === strcasecmp($allowed, $user)) {
                return true;
            }
        }
        $mine = array_map('mb_strtolower', $groups);
        foreach ($app['groups'] as $group) {
            if (in_array(mb_strtolower($group), $mine, true)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Who the user is for this application: the ID token's sub and the user name it shows.
     * vCenter: the directory's unique id (as pushed over SCIM) and user@domain.
     * @return array{subject: string, username: string}
     */
    public function identityFor(array $app, string $user): array
    {
        if ('vcenter' !== ($app['kind'] ?? 'generic')) {
            return ['subject' => mb_strtolower($user), 'username' => $user];
        }
        $engine = MultiotpService::get();
        $engine->SetUser($user);
        $dn = (string) $engine->GetUserSynchronizedDn();
        $identity = '' === $dn ? null : (new Directory())->identityByDn($dn);
        if (null === $identity || '' === $identity['guid']) {
            throw new ValidationException('Only Active Directory users can sign in to vCenter (' . $user . ' is not in the directory, or the directory did not answer).');
        }
        return ['subject' => $identity['guid'], 'username' => $this->upnFor($app, $identity)];
    }

    /** user@domain as vCenter knows the user: the UPN when it is in the application's domain, else the user name @ domain. */
    public function upnFor(array $app, array $identity): string
    {
        $domain = (string) ($app['domain'] ?? '');
        $upn = mb_strtolower($identity['upn']);
        if ('' !== $upn && ('' === $domain || str_ends_with($upn, '@' . $domain))) {
            return $upn;
        }
        return mb_strtolower($identity['uid']) . ('' !== $domain ? '@' . $domain : '');
    }

    private static function newSecret(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    /** @return list<string> */
    private static function uriList(string $text, string $what): array
    {
        $out = [];
        foreach (preg_split('/[\s,]+/', trim($text)) ?: [] as $uri) {
            if ('' === $uri) {
                continue;
            }
            $parts = parse_url($uri);
            $scheme = strtolower((string) ($parts['scheme'] ?? ''));
            $host = strtolower((string) ($parts['host'] ?? ''));
            $local = in_array($host, ['localhost', '127.0.0.1', '[::1]'], true) || str_ends_with($host, '.localhost');
            if (false === $parts || '' === $host || isset($parts['fragment']) || isset($parts['user'])
                || !('https' === $scheme || ('http' === $scheme && $local)) || strlen($uri) > 500) {
                throw new ValidationException("The $what $uri is not valid: use a full https:// address without #, as the application shows it (http:// only for localhost).");
            }
            $out[] = $uri;
        }
        if (count($out) > 20) {
            throw new ValidationException("At most 20 addresses per list.");
        }
        return array_values(array_unique($out));
    }

    /** @return list<string> */
    private static function names(string $text): array
    {
        $out = [];
        foreach (preg_split('/[,;\n]+/', $text) ?: [] as $name) {
            $name = trim(mb_substr($name, 0, 128));
            if ('' !== $name) {
                $out[mb_strtolower($name)] = $name;
            }
        }
        return array_slice(array_values($out), 0, 2000);
    }

    // ------------------------------------------------------------------
    // One-time tickets (authorization codes) and access tokens
    // ------------------------------------------------------------------

    /**
     * $grant: client_id, redirect_uri, user, scope, nonce, auth_time, amr, code_challenge.
     * @return string the one-time ticket
     */
    public function issueCode(array $grant): string
    {
        $code = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $this->grants->update(static function (array &$data) use ($code, $grant): void {
            self::prune($data);
            $data['codes'][hash('sha256', $code)] = $grant + ['expires_at' => time() + self::CODE_LIFETIME];
        });
        return $code;
    }

    /** The grant for this ticket, removed so it works only once; null when unknown or expired. */
    public function takeCode(string $code): ?array
    {
        if ('' === $code || strlen($code) > 200) {
            return null;
        }
        return $this->grants->update(static function (array &$data) use ($code): ?array {
            $key = hash('sha256', $code);
            $grant = $data['codes'][$key] ?? null;
            unset($data['codes'][$key]);
            self::prune($data);
            return null !== $grant && $grant['expires_at'] >= time() ? $grant : null;
        });
    }

    /** A signed JWT (vCenter reads userName from it); the portal keeps only its hash, for userinfo. */
    public function issueAccessToken(array $grant): string
    {
        $now = time();
        $token = $this->sign(['iss' => $this->issuer(), 'aud' => $grant['client_id'], 'sub' => $grant['subject'] ?? mb_strtolower($grant['user']),
            'client_id' => $grant['client_id'], 'scope' => $grant['scope'], 'userName' => $grant['username'] ?? $grant['user'],
            'iat' => $now, 'exp' => $now + self::TOKEN_LIFETIME, 'jti' => bin2hex(random_bytes(12))]);
        $this->grants->update(static function (array &$data) use ($token, $grant): void {
            self::prune($data);
            $data['tokens'][hash('sha256', $token)] = ['client_id' => $grant['client_id'], 'user' => $grant['user'], 'scope' => $grant['scope'],
                'subject' => $grant['subject'] ?? null, 'username' => $grant['username'] ?? null, 'expires_at' => time() + self::TOKEN_LIFETIME];
        });
        return $token;
    }

    public function accessToken(string $token): ?array
    {
        if ('' === $token || strlen($token) > 8000) {
            return null;
        }
        $found = $this->grants->read()['tokens'][hash('sha256', $token)] ?? null;
        return null !== $found && $found['expires_at'] >= time() ? $found : null;
    }

    /** Lets the application get new tokens until the sign-in session length ends; each one works once. */
    public function issueRefreshToken(array $grant): string
    {
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $keep = array_intersect_key($grant, array_flip(['client_id', 'user', 'scope', 'auth_time', 'amr', 'subject', 'username']));
        $until = (int) ($grant['refresh_until'] ?? time() + 3600 * (int) $this->settings()['hours']);
        $this->grants->update(static function (array &$data) use ($token, $keep, $until): void {
            self::prune($data);
            $data['refresh'][hash('sha256', $token)] = $keep + ['expires_at' => $until];
        });
        return $token;
    }

    public function takeRefreshToken(string $token): ?array
    {
        if ('' === $token || strlen($token) > 200) {
            return null;
        }
        return $this->grants->update(static function (array &$data) use ($token): ?array {
            $key = hash('sha256', $token);
            $grant = $data['refresh'][$key] ?? null;
            unset($data['refresh'][$key]);
            self::prune($data);
            return null !== $grant && $grant['expires_at'] >= time() ? $grant + ['refresh_until' => $grant['expires_at']] : null;
        });
    }

    private static function prune(array &$data): void
    {
        $now = time();
        foreach (['codes', 'tokens', 'refresh', 'sso'] as $kind) {
            $data[$kind] = array_filter($data[$kind] ?? [], static fn (array $g): bool => $g['expires_at'] >= $now);
        }
    }

    // ------------------------------------------------------------------
    // Single sign-on: signed in once, the next application does not ask again
    // ------------------------------------------------------------------

    /** @return string the cookie value */
    public function startSso(string $user, array $amr): string
    {
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $hours = (int) $this->settings()['hours'];
        $this->grants->update(static function (array &$data) use ($token, $user, $amr, $hours): void {
            self::prune($data);
            $data['sso'][hash('sha256', $token)] = ['user' => $user, 'amr' => $amr, 'auth_time' => time(), 'expires_at' => time() + 3600 * $hours];
        });
        return $token;
    }

    public function sso(string $token): ?array
    {
        if ('' === $token || strlen($token) > 200) {
            return null;
        }
        $found = $this->grants->read()['sso'][hash('sha256', $token)] ?? null;
        return null !== $found && $found['expires_at'] >= time() ? $found : null;
    }

    public function endSso(string $token): void
    {
        if ('' !== $token && strlen($token) <= 200) {
            $this->grants->update(static function (array &$data) use ($token): void {
                unset($data['sso'][hash('sha256', $token)]);
            });
        }
    }

    /** Ends every single sign-on of this user (disabled, deleted, or signed out everywhere). */
    public function endSsoOf(string $user): void
    {
        $this->grants->update(static function (array &$data) use ($user): void {
            $data['sso'] = array_filter($data['sso'] ?? [], static fn (array $s): bool => 0 !== strcasecmp($s['user'], $user));
        });
    }

    // ------------------------------------------------------------------
    // ID token (RS256)
    // ------------------------------------------------------------------

    /** Claims about a user for the ID token and userinfo, by scope. */
    public static function claims(string $user, array $scopes, ?string $subject = null, ?string $username = null): array
    {
        $engine = MultiotpService::get();
        $engine->SetUser($user);
        $claims = ['sub' => $subject ?? mb_strtolower($user), 'preferred_username' => $username ?? $user];
        if (null !== $username && $username !== $user) {
            $claims += ['userName' => $username, 'upn' => $username];
        }
        if (in_array('profile', $scopes, true)) {
            $claims['name'] = (string) $engine->GetUserDisplayName() ?: $user;
        }
        if (in_array('email', $scopes, true) && '' !== (string) $engine->GetUserEmail()) {
            $claims['email'] = (string) $engine->GetUserEmail();
        }
        if (in_array('groups', $scopes, true) || in_array('profile', $scopes, true)) {
            $claims['groups'] = Api::groupsOf($engine);
        }
        return $claims;
    }

    public function idToken(array $grant): string
    {
        $now = time();
        $payload = ['iss' => $this->issuer(), 'aud' => $grant['client_id'], 'iat' => $now, 'exp' => $now + self::TOKEN_LIFETIME,
            'auth_time' => $grant['auth_time'], 'amr' => $grant['amr']]
            + ('' !== ($grant['nonce'] ?? '') ? ['nonce' => $grant['nonce']] : [])
            + self::claims($grant['user'], explode(' ', $grant['scope']), $grant['subject'] ?? null, $grant['username'] ?? null);
        return $this->sign($payload);
    }

    public function sign(array $payload): string
    {
        $key = $this->key();
        $segments = [self::b64(json_encode(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $key['kid']], JSON_UNESCAPED_SLASHES)),
            self::b64(json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE))];
        $private = openssl_pkey_get_private(Crypto::decrypt($key['private']));
        if (false === $private || !openssl_sign(implode('.', $segments), $signature, $private, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('The ID token cannot be signed.');
        }
        return implode('.', $segments) . '.' . self::b64($signature);
    }

    /** @return array{keys: list<array>} */
    public function jwks(): array
    {
        $key = $this->key();
        $details = openssl_pkey_get_details(openssl_pkey_get_public($key['public']));
        return ['keys' => [['kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => $key['kid'],
            'n' => self::b64($details['rsa']['n']), 'e' => self::b64($details['rsa']['e'])]]];
    }

    /** The signing key, made on first use (RSA 2048; the private key stored encrypted). */
    private function key(): array
    {
        $key = $this->keyStore->read();
        if (isset($key['kid'])) {
            return $key;
        }
        return $this->keyStore->update(static function (array &$data): array {
            if (!isset($data['kid'])) {
                $pkey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
                if (false === $pkey || !openssl_pkey_export($pkey, $pem)) {
                    throw new \RuntimeException('Cannot create the signing key (OpenSSL).');
                }
                $public = openssl_pkey_get_details($pkey)['key'];
                $data = ['kid' => substr(hash('sha256', $public), 0, 16), 'private' => Crypto::encrypt($pem), 'public' => $public, 'created_at' => time()];
            }
            return $data;
        });
    }

    public static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }
}
