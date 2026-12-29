<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * Set-up of a user's authenticator at a Linux sign-in (SSH, console, sudo), for computer
 * policies with "Let users set up their code at sign-in" (Linux): portal/agent.php?a=enrol.
 *
 * The agent asks only after the account's password was checked, by PAM and again by the agent,
 * and shows the QR code as text. The first code then goes the normal way, over RADIUS to the
 * engine, so the SohobOTP user must exist before it: start() creates it as a set-up "in
 * progress", and settle() (background worker) keeps it once a code was accepted, or deletes it
 * when nobody used it within LIFETIME.
 *
 * Same rule as for local Windows accounts (CpEnrol): only NEW users. The computer vouches for
 * its own accounts, so it must never see or set the code of a SohobOTP user that it did not
 * create here itself, minutes ago.
 *
 * linux-enrol.json: { <user>: {endpoint, seed (encrypted), at} }
 */
final class LinuxEnrol
{
    public const LIFETIME = 1800;
    public const MIN_AGENT = '0.3.6';

    private static function store(): JsonStore
    {
        return new JsonStore(Config::ensureDataDir() . '/linux-enrol.json');
    }

    /** @return array the answer for the agent: {status: scan, sealed, minutes} or {status: not_needed} */
    public static function start(string $endpointId, array $request, string $ip): array
    {
        $endpoints = new Endpoints();
        $endpoint = $endpoints->endpoint($endpointId) ?? throw new AgentError('unknown_endpoint', 401, 'Unknown endpoint.');
        if ('active' !== $endpoint['status'] || 'linux' !== $endpoint['os'] || Endpoints::isLost($endpoint)) {
            throw new AgentError('disabled', 403, 'This endpoint may not set up codes.');
        }
        $user = (string) ($request['user'] ?? '');
        if (null !== Users::validateName($user) || $user !== mb_strtolower($user)) {
            return ['status' => 'not_needed']; // "Ali" and "ali" are two Linux accounts but one SohobOTP user
        }
        $refuse = static function (string $why) use ($endpointId, $user, $ip): array {
            AgentLog::add($endpointId, [AgentLog::line('setup', 'info', "$user: no QR code, $why")], $ip);
            return ['status' => 'not_needed'];
        };
        $group = $endpoints->group((string) $endpoint['group_id']);
        $policy = null === $group ? [] : Endpoints::effectivePolicy($group['policy'])['linux'];
        if (empty($policy['enabled']) || empty($policy['enrol_at_signin'])) {
            return $refuse('the computer policy does not allow set-up at sign-in');
        }
        if (Ha::isSecondary()) {
            return $refuse('this portal is the secondary: users are created on the primary');
        }

        // Under one lock: two sign-ins at the same moment must see the same seed
        $result = self::store()->update(static function (array &$data) use ($endpoint, $user): array {
            $users = new Users();
            $entry = $data[$user] ?? null;
            $account = $users->exists($user) ? $users->get($user) : null;
            if (null !== $account) {
                if (null === $entry || !self::untouched($account, $entry)) {
                    return ['why' => null]; // the usual case: the user has a code
                }
                if ($entry['endpoint'] !== $endpoint['id']) {
                    return ['why' => 'a set-up is in progress on another computer'];
                }
                if ($entry['at'] >= time() - self::LIFETIME) {
                    return ['seed' => (string) hex2bin(Crypto::decrypt($entry['seed'])), 'new' => false];
                }
                $users->delete($user); // expired, the worker did not come round yet: start again
            }
            unset($data[$user]);
            if (!Endpoints::reportsLocalAccount($endpoint, $user)) {
                return ['why' => 'the computer did not report this account yet (it does at every check-in)'];
            }
            if (null !== ($why = self::codeNotCheckedHere($endpoint))) {
                return ['why' => $why];
            }
            $seed = random_bytes(20);
            $users->create(['user' => $user, 'display_name' => $user . ' on ' . (string) ($endpoint['inventory']['hostname'] ?? $endpoint['id']), 'token_serial' => '']);
            try {
                $users->enrollSoftwareToken($user, bin2hex($seed));
                $data[$user] = ['endpoint' => $endpoint['id'], 'seed' => Crypto::encrypt(bin2hex($seed)), 'at' => time()];
            } catch (\Throwable $error) {
                $users->delete($user); // never leave a user nobody has a code for
                throw $error;
            }
            return ['seed' => $seed, 'new' => true];
        });
        if (!isset($result['seed'])) {
            return null === $result['why'] ? ['status' => 'not_needed'] : $refuse($result['why']);
        }
        if ($result['new']) {
            Audit::default()->record('user.create', 'success', $user, ['via' => 'Linux sign-in (set-up started)', 'endpoint' => $endpointId]);
        }
        AgentLog::add($endpointId, [AgentLog::line('setup', 'ok', "$user: QR code shown", false)], $ip);
        $plain = json_encode([
            'user' => $user,
            'secret' => implode(' ', str_split(Totp::base32($result['seed']), 4)),
            'qr' => CpEnrol::matrix(self::uri($user, $result['seed']), 'qr-l'),
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        // sealed for this agent's own key, like the secrets of its configuration
        return ['status' => 'scan', 'sealed' => base64_encode(sodium_crypto_box_seal($plain, $endpoints->boxKey($endpointId)))];
    }

    /** Worker: keep the users whose first code was accepted, delete those nobody finished. */
    public static function settle(?int $now = null): void
    {
        $now ??= time();
        if ([] === self::store()->read()) {
            return;
        }
        MultiotpService::reset(); // logins are written by other processes
        $events = self::store()->update(static function (array &$data) use ($now): array {
            $users = new Users();
            $events = [];
            foreach ($data as $user => $entry) {
                $user = (string) $user;
                $account = $users->exists($user) ? $users->get($user) : null;
                if (null !== $account && null !== $account['last_login']) {
                    unset($data[$user]);
                    if (self::sameSeed($account, $entry)) {
                        $events[] = ['done', $user, $entry['endpoint']];
                    }
                } elseif (null === $account) {
                    unset($data[$user]); // deleted by an administrator
                } elseif ($entry['at'] < $now - self::LIFETIME) {
                    unset($data[$user]);
                    if (self::untouched($account, $entry)) {
                        $users->delete($user);
                        $events[] = ['expired', $user, $entry['endpoint']];
                    }
                }
            }
            return $events;
        });
        $audit = Audit::default();
        foreach ($events as [$what, $user, $endpointId]) {
            if ('done' === $what) {
                (new SelfEnrol())->markDone($user, 'self', 'Linux sign-in');
                (new VipMigration())->set([$user], 'sohobotp', 'self-service', 'authenticator set up at a Linux sign-in');
                $audit->record('user.token_enrolled', 'success', $user, ['type' => 'software TOTP', 'via' => 'Linux sign-in', 'endpoint' => $endpointId]);
                AgentLog::add($endpointId, [AgentLog::line('setup', 'ok', "$user: authenticator set up", false)]);
            } else {
                $audit->record('user.delete', 'success', $user, ['reason' => 'set-up at a Linux sign-in not finished', 'endpoint' => $endpointId]);
                AgentLog::add($endpointId, [AgentLog::line('setup', 'problem', "$user: set-up not finished, user removed (a new sign-in shows a new QR code)", false)]);
            }
        }
    }

    /** Still exactly what start() created: never used, not changed by an administrator or a sync. */
    private static function untouched(array $account, array $entry): bool
    {
        return null === $account['last_login'] && $account['enabled'] && !$account['synchronized']
            && '' === $account['token_serial'] && self::sameSeed($account, $entry);
    }

    /** The user's code is still the one start() showed. */
    private static function sameSeed(array $account, array $entry): bool
    {
        $engine = MultiotpService::get();
        $engine->SetUser($account['user']);
        return hash_equals(strtolower(Crypto::decrypt($entry['seed'])), strtolower((string) $engine->GetUserTokenSeed()));
    }

    /** Why the first code of a new user would not be checked by SohobOTP for this computer (null: it is). */
    private static function codeNotCheckedHere(array $endpoint): ?string
    {
        $radius = new Radius();
        $client = '' !== ($endpoint['radius_client_id'] ?? '') ? $radius->client($endpoint['radius_client_id']) : null;
        if (null === $client) {
            return 'the computer has no RADIUS client yet';
        }
        $name = Radius::shortname($client);
        if ($radius->vipActive() && in_array($name, $radius->forwardingClients(), true)) {
            return 'users not on SohobOTP yet are checked by Symantec VIP on this computer';
        }
        return isset($radius->restrictedClients()[$name])
            ? 'its RADIUS server group allows only some user groups: an administrator adds the user' : null;
    }

    /** Without the default parameters: a smaller QR code, which must fit an 80x24 terminal. */
    private static function uri(string $user, string $seed): string
    {
        $issuer = rawurlencode(Config::brandName());
        return 'otpauth://totp/' . $issuer . ':' . rawurlencode($user) . '?secret=' . Totp::base32($seed) . '&issuer=' . $issuer;
    }
}
