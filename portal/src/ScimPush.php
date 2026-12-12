<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * Pushes the users and groups a sign-in app allows to the application's SCIM 2.0 service, for
 * applications that keep their own copy of them. vCenter 8.0 U3+ federated with the
 * "PingFederate" provider type needs it: users come only from SCIM, and vCenter matches the
 * ID token's "sub" with the SCIM user's externalId (the directory's objectGUID / entryUUID).
 *
 * State per application in <data>/scim-<app id>.json:
 *   {"users": {guid: {"id": scim id, "payload": last sent user}}, "groups": {guid: {"id", "name"}},
 *    "last": {"at", "ok", "created", "updated", "disabled", "groups", "errors"}}
 * Users that leave the scope are disabled (active false), never deleted: vCenter keeps their
 * permissions and history.
 */
final class ScimPush
{
    public const USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
    public const GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';
    public const MAX_ERRORS = 50;

    /** @var list<string> */
    private array $log = [];

    public function __construct(private readonly array $app, private readonly SignInApps $apps)
    {
    }

    public static function stateFile(string $appId): string
    {
        return Config::ensureDataDir() . '/scim-' . preg_replace('/[^a-f0-9]/', '', $appId) . '.json';
    }

    public static function lastResult(string $appId): ?array
    {
        return (new JsonStore(self::stateFile($appId)))->read()['last'] ?? null;
    }

    /**
     * The identities vCenter must know: allowed SohobOTP users that come from the directory, and
     * the application's groups with those of them who are members.
     * @return array{users: array<string, array>, groups: list<array>, skipped: list<string>, missing_groups: list<string>}
     */
    public function scope(): array
    {
        $users = new Users();
        $engine = MultiotpService::get();
        $local = [];   // lower-case DN => SohobOTP user name, for directory users only
        $skipped = [];
        foreach ($engine->ApiGetUsersArray(['page' => 1, 'itemsPerPage' => 1000000])['users'] ?? [] as $row) {
            $name = (string) $row['user'];
            $engine->SetUser($name);
            $dn = (string) $engine->GetUserSynchronizedDn();
            if ('' === $dn) {
                if ($this->app['everyone'] || in_array(mb_strtolower($name), array_map('mb_strtolower', $this->app['users']), true)) {
                    $skipped[] = $name; // a local SohobOTP user: not in the directory, so vCenter cannot have it
                }
                continue;
            }
            $local[mb_strtolower($dn)] = $name;
        }
        $wanted = [];
        foreach ($local as $dn => $name) {
            if ($this->app['everyone'] || in_array(mb_strtolower($name), array_map('mb_strtolower', $this->app['users']), true)) {
                $wanted[] = $dn;
            }
        }
        $found = (new Directory())->identities($wanted, $this->app['groups']);
        $out = [];
        foreach ($found['users'] as $dn => $identity) {
            if (!isset($local[$dn])) {
                continue; // in an allowed group, but not on SohobOTP (no code): cannot sign in anyway
            }
            if ('' === $identity['guid']) {
                $skipped[] = $local[$dn];
                continue;
            }
            $out[$dn] = $identity + ['user' => $local[$dn], 'userName' => $this->apps->upnFor($this->app, $identity)];
        }
        $groups = [];
        foreach ($found['groups'] as $group) {
            $group['members'] = array_values(array_filter($group['members'], static fn (string $dn): bool => isset($out[$dn])));
            $groups[] = $group;
        }
        return ['users' => $out, 'groups' => $groups, 'skipped' => array_values(array_unique($skipped)), 'missing_groups' => $found['missing_groups']];
    }

    /** @return array{ok: bool, created: int, updated: int, disabled: int, groups: int, errors: list<string>, skipped: list<string>, log: list<string>} */
    public function run(?callable $progress = null): array
    {
        if ('' === trim((string) ($this->app['scim_url'] ?? '')) || '' === (string) ($this->app['scim_token'] ?? '')) {
            throw new ValidationException('Enter vCenter\'s SCIM address and token on the application\'s page first (vCenter shows them after you choose the identity provider).');
        }
        $progress ??= static function (string $message): void {
        };
        $progress('Reading the users and groups in the directory');
        try {
            $scope = $this->scope();
        } catch (\Throwable $failed) {
            // remembered, so the hourly schedule waits an hour instead of retrying at once
            $message = $failed instanceof ValidationException ? $failed->getMessage() : 'The directory could not be read: ' . $failed->getMessage();
            (new JsonStore(self::stateFile($this->app['id'])))->update(static function (array &$data) use ($message): void {
                $data['last'] = ['at' => time(), 'ok' => false, 'created' => 0, 'updated' => 0, 'disabled' => 0, 'groups' => 0, 'errors' => [$message], 'skipped' => []];
            });
            throw new ValidationException($message);
        }
        $this->line(count($scope['users']) . ' user(s) and ' . count($scope['groups']) . ' group(s) to send.');
        foreach ($scope['missing_groups'] as $name) {
            $this->line("Group \"$name\" was not found in the directory.");
        }
        foreach ($scope['skipped'] as $name) {
            $this->line("$name is not a directory user (or has no unique id in the directory): not sent.");
        }
        $store = new JsonStore(self::stateFile($this->app['id']));
        $state = $store->read() + ['users' => [], 'groups' => []];
        $counts = ['created' => 0, 'updated' => 0, 'disabled' => 0, 'groups' => 0];
        $errors = [];
        $ids = []; // lower-case DN => SCIM id, for the group members
        $progress('Sending the users to vCenter');
        foreach ($scope['users'] as $dn => $identity) {
            $payload = $this->userPayload($identity, true);
            try {
                [$id, $created] = $this->upsert('Users', $state['users'][$identity['guid']]['id'] ?? null,
                    'externalId eq "' . $identity['guid'] . '"', $payload);
                $state['users'][$identity['guid']] = ['id' => $id, 'payload' => $payload];
                $ids[$dn] = $id;
                $counts[$created ? 'created' : 'updated']++;
            } catch (ScimError $failed) {
                $errors[] = $identity['userName'] . ': ' . $failed->getMessage();
            }
        }
        $inScope = array_flip(array_column($scope['users'], 'guid'));
        foreach ($state['users'] as $guid => $known) {
            if (isset($inScope[$guid]) || false === ($known['payload']['active'] ?? true)) {
                continue;
            }
            $payload = ['active' => false] + $known['payload'];
            try {
                $this->request('PUT', 'Users/' . rawurlencode($known['id']), $payload);
                $state['users'][$guid]['payload'] = $payload;
                $counts['disabled']++;
                $this->line('Disabled in vCenter (no longer allowed): ' . ($payload['userName'] ?? $guid) . '.');
            } catch (ScimError $failed) {
                $errors[] = ($payload['userName'] ?? $guid) . ': ' . $failed->getMessage();
            }
        }
        $progress('Sending the groups to vCenter');
        foreach ($scope['groups'] as $group) {
            $key = '' !== $group['guid'] ? $group['guid'] : 'name:' . mb_strtolower($group['name']);
            $payload = ['schemas' => [self::GROUP_SCHEMA], 'displayName' => $group['name']]
                + ('' !== $group['guid'] ? ['externalId' => $group['guid']] : [])
                + ['members' => array_values(array_map(static fn (string $dn): array => ['value' => $ids[$dn]], array_filter($group['members'], static fn (string $dn): bool => isset($ids[$dn]))))];
            try {
                [$id] = $this->upsert('Groups', $state['groups'][$key]['id'] ?? null, 'displayName eq "' . self::filterValue($group['name']) . '"', $payload);
                $state['groups'][$key] = ['id' => $id, 'name' => $group['name']];
                $counts['groups']++;
                $this->line('Group ' . $group['name'] . ': ' . count($payload['members']) . ' member(s).');
            } catch (ScimError $failed) {
                $errors[] = 'group ' . $group['name'] . ': ' . $failed->getMessage();
            }
        }
        $result = $counts + ['ok' => [] === $errors, 'errors' => array_slice($errors, 0, self::MAX_ERRORS), 'skipped' => $scope['skipped']];
        $state['last'] = ['at' => time()] + $result;
        $store->update(static function (array &$data) use ($state): void {
            $data = $state;
        });
        foreach ($result['errors'] as $error) {
            $this->line('Error: ' . $error);
        }
        return $result + ['log' => $this->log];
    }

    private function userPayload(array $identity, bool $active): array
    {
        $display = '' !== $identity['display'] ? $identity['display'] : trim($identity['given'] . ' ' . $identity['family']);
        return array_filter([
            'schemas' => [self::USER_SCHEMA],
            'userName' => $identity['userName'],
            'externalId' => $identity['guid'],
            'name' => array_filter(['givenName' => $identity['given'] ?: $identity['uid'], 'familyName' => $identity['family'] ?: $identity['uid']]),
            'displayName' => '' !== $display ? $display : $identity['uid'],
            'emails' => '' !== $identity['mail'] ? [['value' => $identity['mail'], 'type' => 'work', 'primary' => true]] : null,
            'active' => $active && $identity['enabled'],
        ], static fn ($v): bool => null !== $v);
    }

    /**
     * Replace the resource we know, else find it by $filter, else create it.
     * @return array{0: string, 1: bool} SCIM id, created
     */
    private function upsert(string $type, ?string $knownId, string $filter, array $payload): array
    {
        if (null !== $knownId) {
            try {
                $this->request('PUT', $type . '/' . rawurlencode($knownId), $payload);
                return [$knownId, false];
            } catch (ScimError $failed) {
                if (404 !== $failed->status) {
                    throw $failed;
                }
            }
        }
        $found = $this->request('GET', $type . '?filter=' . rawurlencode($filter));
        $existing = (string) ($found['Resources'][0]['id'] ?? '');
        if ('' !== $existing) {
            $this->request('PUT', $type . '/' . rawurlencode($existing), $payload);
            return [$existing, false];
        }
        $made = $this->request('POST', $type, $payload);
        $id = (string) ($made['id'] ?? '');
        if ('' === $id) {
            throw new ScimError(0, 'vCenter accepted the ' . strtolower(rtrim($type, 's')) . ' but returned no id.');
        }
        return [$id, true];
    }

    private function request(string $method, string $path, ?array $body = null): array
    {
        $url = rtrim((string) $this->app['scim_url'], '/') . '/' . $path;
        $ch = curl_init($url);
        $options = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . Crypto::decrypt((string) $this->app['scim_token']),
                'Accept: application/scim+json, application/json', 'Content-Type: application/scim+json'],
        ];
        if (null !== $body) {
            $options[CURLOPT_POSTFIELDS] = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }
        if (!empty($this->app['scim_insecure'])) {
            $options[CURLOPT_SSL_VERIFYPEER] = false;
            $options[CURLOPT_SSL_VERIFYHOST] = 0;
        } elseif ('' !== (string) ($this->app['scim_ca'] ?? '')) {
            $caFile = tempnam(sys_get_temp_dir(), 'scim-ca');
            file_put_contents($caFile, (string) $this->app['scim_ca']);
            $options[CURLOPT_CAINFO] = $caFile;
        }
        curl_setopt_array($ch, $options);
        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $curlError = curl_error($ch);
        curl_close($ch);
        if (isset($caFile)) {
            @unlink($caFile);
        }
        if (false === $raw) {
            throw new ScimError(0, 'cannot reach vCenter (' . $curlError . '). Check the SCIM address' . (str_contains($curlError, 'certificate') || str_contains($curlError, 'SSL')
                ? ' and vCenter\'s certificate (paste its CA, or tick "do not check" for a test)' : '') . '.');
        }
        $json = json_decode((string) $raw, true);
        if ($status < 200 || $status >= 300) {
            $detail = is_array($json) ? (string) ($json['detail'] ?? $json['message'] ?? $json['error'] ?? '') : '';
            throw new ScimError($status, "$method $path: HTTP $status" . ('' !== $detail ? " ($detail)" : '') . match ($status) {
                401, 403 => '. The SCIM token is wrong or expired: generate a new one in vCenter (User Provisioning) and save it here.',
                default => '.',
            });
        }
        return is_array($json) ? $json : [];
    }

    private function line(string $text): void
    {
        $this->log[] = $text;
    }

    private static function filterValue(string $value): string
    {
        return str_replace(['\\', '"'], ['\\\\', '\\"'], $value);
    }
}

