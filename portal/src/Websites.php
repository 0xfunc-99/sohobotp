<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * Websites protected by the SohobOTP login gateway (gateway/README.md).
 *
 * The portal keeps the list; every gateway downloads it with GET /v1/gateway/config (API key
 * permission gateway.read) about once a minute and changes its nginx configuration by itself.
 * A website is reached by its own host name (crm.example.com) on the gateway; the real site
 * stays hidden behind it. With a sign-in address (login.example.com), people sign in once there
 * and every website they may open lets them in without asking again (single sign-on).
 *
 * <data>/websites.json: {"settings": {...}, "sites": {id: site}, "version": n}
 */
final class Websites
{
    public const MAX_SITES = 2000;
    public const DEFAULT_SETTINGS = ['login_host' => '', 'hours' => 8];

    private JsonStore $store;

    public function __construct(?JsonStore $store = null)
    {
        $this->store = $store ?? new JsonStore(Config::dataDir() . '/websites.json');
    }

    public function settings(): array
    {
        return array_merge(self::DEFAULT_SETTINGS, $this->store->read()['settings'] ?? []);
    }

    /** @return list<array> sorted by name */
    public function all(): array
    {
        $sites = array_values($this->store->read()['sites'] ?? []);
        usort($sites, static fn (array $a, array $b): int => strcasecmp($a['name'], $b['name']));
        return $sites;
    }

    public function get(string $id): ?array
    {
        return $this->store->read()['sites'][$id] ?? null;
    }

    public function saveSettings(array $input): array
    {
        $login = self::hostName((string) ($input['login_host'] ?? ''), true);
        $hours = self::hours($input['hours'] ?? 8);
        return $this->store->update(static function (array &$data) use ($login, $hours): array {
            foreach ($data['sites'] ?? [] as $site) {
                if ('' !== $login && $site['host'] === $login) {
                    throw new ValidationException("The sign-in address $login is already the address of the website {$site['name']}.");
                }
            }
            $data['settings'] = ['login_host' => $login, 'hours' => $hours];
            $data['version'] = (int) ($data['version'] ?? 0) + 1;
            return $data['settings'];
        });
    }

    /** Create ($id null) or change a website. @return array the saved website */
    public function save(?string $id, array $input, string $by): array
    {
        $name = trim(mb_substr((string) ($input['name'] ?? ''), 0, 80));
        if ('' === $name) {
            throw new ValidationException('Give the website a name (shown on the sign-in page).');
        }
        $host = self::hostName((string) ($input['host'] ?? ''), false);
        $upstream = self::upstream((string) ($input['upstream'] ?? ''));
        $header = trim((string) ($input['user_header'] ?? ''));
        if ('' !== $header && !preg_match('/^[A-Za-z0-9-]{1,64}$/', $header)) {
            throw new ValidationException('The user header must be a header name such as X-WEBAUTH-USER.');
        }
        $everyone = !empty($input['everyone']);
        $users = self::names((string) ($input['users'] ?? ''), true);
        $groups = self::names((string) ($input['groups'] ?? ''), false);
        if (!$everyone && [] === $users && [] === $groups) {
            throw new ValidationException('Choose who may open the website: everyone, or some users or groups.');
        }
        $site = [
            'name' => $name, 'host' => $host, 'upstream' => $upstream, 'everyone' => $everyone, 'users' => $users, 'groups' => $groups,
            'password' => !empty($input['password']), 'user_header' => $header, 'verify_tls' => !empty($input['verify_tls']),
            'enabled' => !empty($input['enabled']), 'description' => trim(mb_substr((string) ($input['description'] ?? ''), 0, 255)),
        ];
        return $this->store->update(static function (array &$data) use ($id, $site, $by): array {
            $sites = $data['sites'] ?? [];
            if (null !== $id && !isset($sites[$id])) {
                throw new ValidationException('This website does not exist.');
            }
            if (null === $id && count($sites) >= self::MAX_SITES) {
                throw new ValidationException('A portal protects at most ' . self::MAX_SITES . ' websites.');
            }
            if ($site['host'] === ($data['settings']['login_host'] ?? '')) {
                throw new ValidationException("{$site['host']} is the sign-in address; give the website its own address.");
            }
            foreach ($sites as $otherId => $other) {
                if ($otherId !== $id && $other['host'] === $site['host']) {
                    throw new ValidationException("The website {$other['name']} already uses {$site['host']}.");
                }
            }
            $now = time();
            $id ??= bin2hex(random_bytes(6));
            $site = ['id' => $id] + $site + [
                'created_at' => $sites[$id]['created_at'] ?? $now, 'created_by' => $sites[$id]['created_by'] ?? $by,
                'updated_at' => $now, 'updated_by' => $by,
            ];
            $data['sites'][$id] = $site;
            $data['version'] = (int) ($data['version'] ?? 0) + 1;
            return $site;
        });
    }

    public function delete(string $id): array
    {
        return $this->store->update(static function (array &$data) use ($id): array {
            $site = $data['sites'][$id] ?? throw new ValidationException('This website does not exist.');
            unset($data['sites'][$id]);
            $data['version'] = (int) ($data['version'] ?? 0) + 1;
            return $site;
        });
    }

    /** What a gateway downloads (GET /v1/gateway/config): only enabled websites, no administrative fields. */
    public function gatewayConfig(): array
    {
        $data = $this->store->read();
        $settings = array_merge(self::DEFAULT_SETTINGS, $data['settings'] ?? []);
        $sites = [];
        foreach ($data['sites'] ?? [] as $s) {
            if (empty($s['enabled'])) {
                continue;
            }
            $allow = $s['everyone'] ? ['*'] : array_merge($s['users'], array_map(static fn (string $g): string => 'group:' . $g, $s['groups']));
            $sites[] = ['id' => 'w' . $s['id'], 'name' => $s['name'], 'host' => $s['host'], 'upstream' => $s['upstream'], 'allow' => $allow,
                'password' => (bool) $s['password'], 'user_header' => $s['user_header'], 'verify_tls' => (bool) $s['verify_tls'],
                'hours' => (int) $settings['hours']];
        }
        usort($sites, static fn (array $a, array $b): int => strcmp($a['host'], $b['host']));
        return ['version' => (int) ($data['version'] ?? 0), 'login_host' => $settings['login_host'], 'hours' => (int) $settings['hours'], 'sites' => $sites];
    }

    // ------------------------------------------------------------------

    /** A lower-case DNS name such as crm.example.com (no scheme, port or path). */
    public static function hostName(string $raw, bool $optional): string
    {
        $host = rtrim(mb_strtolower(trim($raw)), '.');
        if ('' === $host && $optional) {
            return '';
        }
        if (strlen($host) > 253 || !preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/', $host)) {
            throw new ValidationException('Type an address such as crm.example.com: letters, digits, dashes and dots, no https:// and no path.');
        }
        return $host;
    }

    /** Where the real website is: http(s)://host[:port], no path. */
    public static function upstream(string $raw): string
    {
        $url = rtrim(trim($raw), '/');
        if (!preg_match('#^https?://(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,252}))(:[0-9]{1,5})?$#', $url, $m)
            || (isset($m[3]) && ((int) substr($m[3], 1) < 1 || (int) substr($m[3], 1) > 65535))) {
            throw new ValidationException('The real address must be http://host:port or https://host:port (no path), e.g. http://10.0.0.15:8080.');
        }
        return $url;
    }

    private static function hours(mixed $raw): int
    {
        $hours = trim((string) $raw);
        if (!ctype_digit($hours) || (int) $hours < 1 || (int) $hours > 24) {
            throw new ValidationException('The session length must be 1-24 hours.');
        }
        return (int) $hours;
    }

    /** @return list<string> comma/line separated user or group names */
    private static function names(string $raw, bool $lower): array
    {
        $names = [];
        foreach (preg_split('/[,;\r\n]+/', $raw) ?: [] as $name) {
            $name = trim(mb_substr($name, 0, 128));
            if ('' === $name) {
                continue;
            }
            if (preg_match('/[\x00-\x1f\x7f"<>]/', $name)) {
                throw new ValidationException("\"$name\" is not a valid name.");
            }
            $names[$lower ? mb_strtolower($name) : $name] = true;
        }
        if (count($names) > 500) {
            throw new ValidationException('List at most 500 users and 500 groups; use groups for more people.');
        }
        return array_map('strval', array_keys($names)); // a name such as "1234" is an int key
    }
}
