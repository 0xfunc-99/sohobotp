<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * AD/LDAP integration on top of the multiOTP engine.
 *
 * Settings live in the engine configuration (so the CLI, RADIUS and the engine
 * keep working), EXCEPT the service-account password: it is sealed in
 * <data>/directory.json with the portal key and only handed to the engine in
 * memory while a test, preview or sync runs. RADIUS logins never need it
 * (they bind as the user), so it is removed from the engine configuration,
 * where it was only obfuscated.
 */
final class Directory
{
    public const TYPES = [
        1 => 'Active Directory',
        2 => 'Generic LDAP (OpenLDAP, posixAccount users)',
        4 => 'eDirectory',
    ];

    /** Form field => [getter, setter, kind] */
    private const FIELDS = [
        'enabled'               => ['IsLdapActivated', 'SetLdapActivated', 'bool'],
        'domain_controllers'    => ['GetLdapDomainControllers', 'SetLdapDomainControllers', 'text'],
        'port'                  => ['GetLdapPort', 'SetLdapPort', 'text'],
        'ssl'                   => ['IsLdapSsl', 'SetLdapSsl', 'bool'],
        'base_dn'               => ['GetLdapBaseDn', 'SetLdapBaseDn', 'text'],
        'users_dn'              => ['GetLdapUsersDn', 'SetLdapUsersDn', 'text'],
        'bind_dn'               => ['GetLdapBindDn', 'SetLdapBindDn', 'text'],
        'account_suffix'        => ['GetLdapAccountSuffix', 'SetLdapAccountSuffix', 'text'],
        'in_groups'             => ['GetLdapInGroup', 'SetLdapInGroup', 'text'],
        'ldap_filter'           => ['GetLdapFilter', 'SetLdapFilter', 'text'],
        'recursive_groups'      => ['IsLdapRecursiveGroups', 'SetLdapRecursiveGroups', 'bool'],
        'without2fa_groups'     => ['GetLdapWithout2faInGroup', 'SetLdapWithout2faInGroup', 'text'],
        'opt_in_2fa'            => ['GetLdap2faOptIn', 'SetLdap2faOptIn', 'bool'],
        'cn_identifier'         => ['GetLdapCnIdentifier', 'SetLdapCnIdentifier', 'text'],
        'group_attribute'       => ['GetLdapGroupAttribute', 'SetLdapGroupAttribute', 'text'],
        'group_cn_identifier'   => ['GetLdapGroupCnIdentifier', 'SetLdapGroupCnIdentifier', 'text'],
        'synced_user_attribute' => ['GetLdapSyncedUserAttribute', 'SetLdapSyncedUserAttribute', 'text'],
        'language_attribute'    => ['GetLdapLanguageAttribute', 'SetLdapLanguageAttribute', 'text'],
        'default_algorithm'     => ['GetLdapDefaultAlgorithm', 'SetLdapDefaultAlgorithm', 'text'],
        'request_ldap_password' => ['GetDefaultRequestLdapPwd', 'SetDefaultRequestLdapPwd', 'bool'],
        'dont_auto_disable'     => ['GetLdapDontAutoDisable', 'SetLdapDontAutoDisable', 'bool'],
        'dont_auto_enable'      => ['GetLdapDontAutoEnable', 'SetLdapDontAutoEnable', 'bool'],
        'delete_retention_days' => ['GetSyncDeleteRetentionDays', 'SetSyncDeleteRetentionDays', 'int'],
        'network_timeout'       => ['GetLdapNetworkTimeout', 'SetLdapNetworkTimeout', 'int'],
        'tls_reqcert'           => ['GetLdapTlsReqcert', 'SetLdapTlsReqcert', 'text'],
    ];

    private JsonStore $store;

    public function __construct(?JsonStore $store = null)
    {
        $this->store = $store ?? new JsonStore(Config::dataDir() . '/directory.json');
    }

    // ------------------------------------------------------------------
    // Settings
    // ------------------------------------------------------------------

    public function settings(): array
    {
        $engine = MultiotpService::get();
        $engine->ReadConfigData();
        $values = ['server_type' => (int) $engine->GetLdapServerType()];
        foreach (self::FIELDS as $field => [$getter, , $kind]) {
            $value = $engine->$getter();
            $values[$field] = match ($kind) {
                'bool'  => (bool) (int) $value,
                'int'   => (int) $value,
                default => (string) $value,
            };
        }
        $state = $this->state();
        $values['has_password'] = !empty($state['bind_password']) || '' !== (string) $engine->GetLdapServerPassword();
        $values['schedule_enabled'] = (bool) ($state['schedule']['enabled'] ?? false);
        $values['schedule_minutes'] = (int) ($state['schedule']['minutes'] ?? 60);
        return $values;
    }

    /**
     * @param string|null $password new service-account password, null to keep the current one
     * @return array<string, array{from: mixed, to: mixed}> changed fields (password shown as "changed")
     */
    public function save(array $input, ?string $password): array
    {
        $before = $this->settings();
        $type = (int) ($input['server_type'] ?? 1);
        if (!isset(self::TYPES[$type])) {
            throw new ValidationException('Unknown directory type.');
        }
        foreach (['port', 'network_timeout', 'delete_retention_days', 'schedule_minutes'] as $numeric) {
            if (isset($input[$numeric]) && '' !== $input[$numeric] && !ctype_digit((string) $input[$numeric])) {
                throw new ValidationException('Port, timeout, retention and interval must be whole numbers.');
            }
        }
        if (!in_array((string) ($input['tls_reqcert'] ?? 'demand'), ['demand', 'never', 'auto'], true)) {
            throw new ValidationException('Unknown certificate check mode.');
        }
        if (!in_array((string) ($input['default_algorithm'] ?? 'totp'), ['totp', 'hotp', 'without2fa'], true)) {
            throw new ValidationException('Unknown default token type.');
        }
        $minutes = (int) ($input['schedule_minutes'] ?? 60);
        if (!empty($input['schedule_enabled']) && ($minutes < 5 || $minutes > 10080)) {
            throw new ValidationException('The sync interval must be between 5 minutes and 7 days.');
        }
        // The engine's group filtering only works with Active Directory; with generic LDAP
        // or eDirectory it crashes the sync (TypeError in GetLdapUsersInfoArray).
        if (1 !== $type && ('' !== trim((string) ($input['in_groups'] ?? '')) || '' !== trim((string) ($input['without2fa_groups'] ?? '')))) {
            throw new ValidationException('Group lists are only supported for Active Directory. For generic LDAP, limit the users with the LDAP filter, e.g. (&(objectClass=posixAccount)({cn_identifier}={username})(memberOf=cn=MFA,ou=groups,dc=example,dc=org)).');
        }
        if (!empty($input['enabled']) && ('' === trim((string) ($input['domain_controllers'] ?? '')) || '' === trim((string) ($input['base_dn'] ?? '')))) {
            throw new ValidationException('Domain controllers and base DN are required to enable the directory.');
        }

        $engine = MultiotpService::get();
        $engine->ReadConfigData();
        $legacyPassword = (string) $engine->GetLdapServerPassword();
        // The server type resets the attribute mapping, so it goes first
        $engine->SetLdapServerType($type);
        foreach (self::FIELDS as $field => [, $setter, $kind]) {
            $value = $input[$field] ?? null;
            $value = match ($kind) {
                'bool'  => !empty($value) ? 1 : 0,
                'int'   => (int) ($value ?? 0),
                default => trim((string) ($value ?? '')),
            };
            if ('' === $value && in_array($field, ['cn_identifier', 'group_attribute', 'group_cn_identifier'], true)) {
                continue; // keep the default of the directory type
            }
            $engine->$setter($value);
        }
        // Never keep the service password in the engine configuration
        $engine->SetLdapServerPassword('');
        if (!$engine->WriteConfigData()) {
            throw new \RuntimeException('The SohobOTP engine configuration could not be written.');
        }

        $this->store->update(static function (array &$state) use ($password, $legacyPassword, $input, $minutes): void {
            if (null !== $password && '' !== $password) {
                $state['bind_password'] = Crypto::encrypt($password);
            } elseif (empty($state['bind_password']) && '' !== $legacyPassword) {
                // One-time migration of a password stored by the legacy GUI or CLI
                $state['bind_password'] = Crypto::encrypt($legacyPassword);
            }
            $state['schedule'] = ['enabled' => !empty($input['schedule_enabled']), 'minutes' => $minutes];
        });

        $after = $this->settings();
        $changes = [];
        foreach ($after as $field => $value) {
            if ('has_password' !== $field && ($before[$field] ?? null) !== $value) {
                $changes[$field] = ['from' => $before[$field] ?? null, 'to' => $value];
            }
        }
        if (null !== $password && '' !== $password) {
            $changes['bind_password'] = 'changed';
        }
        return $changes;
    }

    public function state(): array
    {
        return $this->store->read();
    }

    public function updateState(callable $mutate): void
    {
        $this->store->update($mutate);
    }

    // ------------------------------------------------------------------
    // Operations (the engine gets the password in memory only)
    // ------------------------------------------------------------------

    /**
     * Bind with the service account. Quick; runs in the web request.
     *
     * Not the engine's CheckLdapAuthentication(): it always appended the account suffix, so
     * "svc@corp.example" with the suffix "@corp.example" became "svc@corp.example@corp.example"
     * and AD answered "wrong password" with the right one. This uses the same bind name as the
     * sync (BindName) and says what AD actually answered.
     */
    public function testConnection(): array
    {
        try {
            [$connection, $settings, $bindName, $server] = $this->bindServiceAccount();
        } catch (ValidationException $failed) {
            return ['ok' => false, 'message' => $failed->getMessage(), 'log' => []];
        }
        // The sign-in alone proves little: a sync also needs the base DN, every Users OU and the
        // LDAP filter to be accepted, or AD refuses the user search.
        $problem = self::searchProblem($connection, $settings);
        ldap_unbind($connection);
        if (null !== $problem) {
            return ['ok' => false, 'message' => "Signed in as $bindName on $server, but $problem", 'log' => []];
        }
        $checked = array_merge(['the base DN'], '' !== trim($settings['users_dn']) ? ['the Users OU'] : [], '' !== trim($settings['ldap_filter']) ? ['the LDAP filter'] : []);
        $last = array_pop($checked);
        $list = [] === $checked ? $last : implode(', ', $checked) . ' and ' . $last;
        return ['ok' => true, 'message' => "Connected and authenticated with the service account ($bindName, on $server). "
            . ucfirst($list) . (str_contains($list, ' and ') ? ' are' : ' is') . ' accepted.', 'log' => []];
    }

    /** Why AD would refuse the sync's user search, or null when the base DN, Users OUs and filter are accepted. */
    private static function searchProblem($connection, array $settings): ?string
    {
        $exists = static fn (string $dn): bool => false !== @ldap_read($connection, $dn, '(objectClass=*)', ['dn']);
        $why = static fn (): string => ldap_errno($connection) . ': ' . ldap_error($connection);
        $base = trim($settings['base_dn']);
        if ('' === $base || !$exists($base)) {
            return "the base DN \"$base\" does not exist in this directory ({$why()}). For the domain corp.example it is DC=corp,DC=example.";
        }
        $scopes = array_values(array_filter(array_map('trim', explode(';', $settings['users_dn'])), 'strlen'));
        foreach ($scopes as $dn) {
            if (!$exists($dn)) {
                return "the Users OU / DN \"$dn\" does not exist ({$why()}). Leave it empty to search the whole base DN.";
            }
        }
        $filter = trim($settings['ldap_filter']);
        if ('' !== $filter) {
            $id = trim($settings['cn_identifier']) ?: (in_array($settings['server_type'], [1, 3], true) ? 'sAMAccountName' : 'uid');
            $filter = str_replace(['{cn_identifier}', '{username}', '{groups_filtering}'], [$id, '*', ''], $filter);
            if (false === @ldap_search($connection, $scopes[0] ?? $base, $filter, ['dn'], 0, 1) && 4 !== ldap_errno($connection)) {
                return "the LDAP filter is refused ({$why()}). Empty the \"LDAP filter (advanced)\" field to use the default.";
            }
        }
        return null;
    }

    /** What a sync would do, without changing anything. Runs in the worker. */
    public function preview(): array
    {
        $engine = $this->engineWithPassword();
        $capture = new EngineLog($engine);
        $remote = $engine->GetLdapUsersInfoArray();
        $error = (bool) $engine->IsLdapError();
        $engine->SetLdapServerPassword('');
        if ($error) {
            return ['ok' => false, 'error' => 'The directory could not be read.', 'log' => $capture->lines()];
        }
        $local = self::snapshot();
        $create = $update = $disable = $reenable = $orphans = [];
        $remoteAccounts = [];
        foreach ($remote as $entry) {
            $account = mb_strtolower((string) ($entry['user'] ?? ''));
            if ('' === $account) {
                continue;
            }
            $remoteAccounts[$account] = true;
            $disabledThere = !empty($entry['accountdisable']);
            $row = ['user' => $account, 'name' => (string) ($entry['displayname'] ?? ''), 'email' => (string) ($entry['mail'] ?? ''), 'groups' => (string) ($entry['groups'] ?? '')];
            if (!isset($local[$account])) {
                $create[] = $row + ['disabled_in_directory' => $disabledThere];
            } elseif ($disabledThere && $local[$account]['enabled'] && !$engine->IsLdapDontAutoDisable()) {
                $disable[] = $row;
            } elseif (!$disabledThere && !$local[$account]['enabled'] && $local[$account]['synchronized'] && !$engine->IsLdapDontAutoEnable()) {
                $reenable[] = $row;
            } else {
                $update[] = $row;
            }
        }
        foreach ($local as $account => $info) {
            if ($info['synchronized'] && !isset($remoteAccounts[$account])) {
                $orphans[] = ['user' => $account, 'name' => $info['name'], 'enabled' => $info['enabled']];
            }
        }
        return [
            'ok'          => true,
            'found'       => count($remoteAccounts),
            'create'      => $create,
            'update'      => $update,
            'disable'     => $disable,
            'reenable'    => $reenable,
            'missing'     => $orphans,
            'retention'   => (int) $engine->GetSyncDeleteRetentionDays(),
            'auto_disable'=> !$engine->IsLdapDontAutoDisable(),
            'log'         => $capture->lines(),
        ];
    }

    /** Run the engine's synchronisation and report what changed. Runs in the worker. */
    public function sync(): array
    {
        $before = self::snapshot();
        $engine = $this->engineWithPassword();
        $capture = new EngineLog($engine);
        // The engine treats a synced user as "no longer in the directory" only when its
        // synchronized_time (whole seconds) is older than this sync's start. A sync started in
        // the same second as the previous one would keep out-of-scope users enabled.
        $marker = Config::dataDir() . '/directory-last-sync';
        $last = is_file($marker) ? (int) @file_get_contents($marker) : 0;
        $until = microtime(true) + 2.0;
        while (time() <= $last && microtime(true) < $until) {
            usleep(100_000);
        }
        // Engine progress is written to its lock file every 2 seconds
        $ok = (bool) $engine->SyncLdapUsers('*', true, false, 2, true);
        @file_put_contents($marker, (string) time(), LOCK_EX);
        $error = (bool) $engine->IsLdapError();
        $engine->SetLdapServerPassword('');
        $log = $capture->lines();
        MultiotpService::reset();
        $after = self::snapshot();

        $created = $disabled = $enabled = $deleted = [];
        foreach ($after as $user => $info) {
            if (!isset($before[$user])) {
                $created[] = $user;
            } elseif ($before[$user]['enabled'] && !$info['enabled']) {
                $disabled[] = $user;
            } elseif (!$before[$user]['enabled'] && $info['enabled']) {
                $enabled[] = $user;
            }
        }
        foreach ($before as $user => $info) {
            if (!isset($after[$user])) {
                $deleted[] = $user;
            }
        }
        $alreadyRunning = (bool) preg_grep('/synchronization in progress/i', $log);
        return [
            'ok'              => $ok && !$error && !$alreadyRunning,
            'already_running' => $alreadyRunning,
            'created'         => $created,
            'disabled'        => $disabled,
            'enabled'         => $enabled,
            'deleted'         => $deleted,
            'local_users'     => count($after),
            'log'             => $log,
        ];
    }

    /**
     * Look up computer accounts in Active Directory (managed endpoints). Read-only, with the
     * service account. Keys are the host names asked for (lower case); null = not found.
     *
     * @param list<string> $hostnames
     * @return array<string, ?array{dn: string, dns_host: string, enabled: bool, groups: list<string>}>
     */
    public function computers(array $hostnames): array
    {
        [$connection, $settings] = $this->adConnection();
        $results = [];
        foreach (array_unique(array_map('strtolower', $hostnames)) as $hostname) {
            // NetBIOS name: first label, at most 15 characters; computer accounts end with "$"
            $netbios = strtoupper(substr(explode('.', $hostname)[0], 0, 15));
            if (!preg_match('/^[A-Z0-9][A-Z0-9-]{0,14}$/', $netbios)) {
                $results[$hostname] = null;
                continue;
            }
            $search = @ldap_search($connection, $settings['base_dn'], '(&(objectCategory=computer)(sAMAccountName=' . ldap_escape($netbios . '$', '', LDAP_ESCAPE_FILTER) . '))', ['distinguishedName', 'dNSHostName', 'userAccountControl'], 0, 2);
            $entries = false === $search ? ['count' => 0] : ldap_get_entries($connection, $search);
            if (1 !== (int) $entries['count']) {
                $results[$hostname] = null;
                continue;
            }
            $dn = (string) $entries[0]['distinguishedname'][0];
            $groups = [];
            // LDAP_MATCHING_RULE_IN_CHAIN: direct and nested group memberships
            $search = @ldap_search($connection, $settings['base_dn'], '(&(objectCategory=group)(member:1.2.840.113556.1.4.1941:=' . ldap_escape($dn, '', LDAP_ESCAPE_FILTER) . '))', ['sAMAccountName'], 0, 500);
            if (false !== $search) {
                $found = ldap_get_entries($connection, $search);
                for ($i = 0; $i < (int) $found['count']; $i++) {
                    $groups[] = (string) $found[$i]['samaccountname'][0];
                }
            }
            sort($groups, SORT_FLAG_CASE | SORT_STRING);
            $results[$hostname] = [
                'dn' => $dn,
                'dns_host' => strtolower((string) ($entries[0]['dnshostname'][0] ?? '')),
                'enabled' => 0 === ((int) ($entries[0]['useraccountcontrol'][0] ?? 0) & 2),
                'groups' => $groups,
            ];
        }
        ldap_unbind($connection);
        return $results;
    }

    /**
     * Every computer account in the base DN (paged, at most $limit), for the endpoint coverage check.
     * @return array{computers: list<array{name: string, dn: string, dns_host: string, os: string, enabled: bool, last_logon: ?int}>, truncated: bool}
     */
    public function computerAccounts(int $limit = 20000): array
    {
        [$connection, $settings] = $this->adConnection();
        $attributes = ['sAMAccountName', 'distinguishedName', 'dNSHostName', 'operatingSystem', 'userAccountControl', 'lastLogonTimestamp'];
        $computers = [];
        $cookie = '';
        $truncated = false;
        do {
            $controls = [['oid' => LDAP_CONTROL_PAGEDRESULTS, 'value' => ['size' => 500, 'cookie' => $cookie]]];
            $search = @ldap_search($connection, $settings['base_dn'], '(objectCategory=computer)', $attributes, 0, 0, 0, LDAP_DEREF_NEVER, $controls);
            if (false === $search) {
                $reason = ldap_error($connection);
                ldap_unbind($connection);
                throw new ValidationException('Active Directory refused the computer search: ' . $reason);
            }
            $responseControls = [];
            ldap_parse_result($connection, $search, $code, $matched, $message, $referrals, $responseControls);
            $entries = ldap_get_entries($connection, $search);
            for ($i = 0; $i < (int) $entries['count']; $i++) {
                if (count($computers) >= $limit) {
                    $truncated = true;
                    break 2;
                }
                $e = $entries[$i];
                $filetime = (int) ($e['lastlogontimestamp'][0] ?? 0);
                $computers[] = [
                    'name'       => strtolower(rtrim((string) ($e['samaccountname'][0] ?? ''), '$')),
                    'dn'         => (string) ($e['distinguishedname'][0] ?? ''),
                    'dns_host'   => strtolower((string) ($e['dnshostname'][0] ?? '')),
                    'os'         => (string) ($e['operatingsystem'][0] ?? ''),
                    'enabled'    => 0 === ((int) ($e['useraccountcontrol'][0] ?? 0) & 2),
                    // Windows FILETIME (100 ns since 1601) to Unix time; replicated within ~14 days
                    'last_logon' => $filetime > 0 ? intdiv($filetime, 10_000_000) - 11_644_473_600 : null,
                ];
            }
            $cookie = (string) ($responseControls[LDAP_CONTROL_PAGEDRESULTS]['value']['cookie'] ?? '');
        } while ('' !== $cookie);
        ldap_unbind($connection);
        usort($computers, static fn (array $a, array $b): int => strcmp($a['name'], $b['name']));
        return ['computers' => $computers, 'truncated' => $truncated];
    }

    /**
     * A bound LDAP connection to Active Directory with the service account.
     * @return array{0: \LDAP\Connection, 1: array}
     */
    // ------------------------------------------------------------------
    // Identities for applications that keep their own copy of the users (vCenter over SCIM):
    // the directory's own unique id (AD objectGUID, LDAP entryUUID), the UPN and the names,
    // read straight from the directory because the engine does not keep them.
    // ------------------------------------------------------------------

    /**
     * One user by DN.
     * @return array{dn: string, uid: string, guid: string, upn: string, given: string, family: string, display: string, mail: string, enabled: bool}|null
     */
    public function identityByDn(string $dn): ?array
    {
        [$connection, $settings] = $this->bindServiceAccount();
        try {
            $entry = self::readIdentity($connection, $settings, $dn);
        } finally {
            @ldap_unbind($connection);
        }
        return $entry;
    }

    /**
     * Users of several DNs and the members of groups (nested groups too, on Active Directory).
     * @param list<string> $dns
     * @param list<string> $groupNames
     * @return array{users: array<string, array>, groups: list<array{name: string, guid: string, dn: string, members: list<string>}>, missing_groups: list<string>}
     *         users by lower-case DN; group members as lower-case DNs
     */
    public function identities(array $dns, array $groupNames): array
    {
        [$connection, $settings] = $this->bindServiceAccount();
        $ad = in_array($settings['server_type'], [1, 3], true);
        $users = [];
        $groups = [];
        $missing = [];
        try {
            foreach ($dns as $dn) {
                $entry = self::readIdentity($connection, $settings, $dn);
                if (null !== $entry) {
                    $users[mb_strtolower($entry['dn'])] = $entry;
                }
            }
            foreach ($groupNames as $name) {
                $filter = '(&(|(objectClass=group)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))(cn='
                    . ldap_escape($name, '', LDAP_ESCAPE_FILTER) . '))';
                $search = @ldap_search($connection, $settings['base_dn'], $filter, ['cn', 'objectGUID', 'entryUUID', 'member', 'uniqueMember', 'memberUid'], 0, 2);
                $found = false === $search ? ['count' => 0] : ldap_get_entries($connection, $search);
                if ((int) $found['count'] < 1) {
                    $missing[] = $name;
                    continue;
                }
                $group = $found[0];
                $groupDn = (string) $group['dn'];
                $members = [];
                if ($ad) {
                    // every user in the group, through nested groups too (LDAP_MATCHING_RULE_IN_CHAIN)
                    $memberFilter = '(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=' . ldap_escape($groupDn, '', LDAP_ESCAPE_FILTER) . '))';
                    foreach (self::pagedSearch($connection, $settings['base_dn'], $memberFilter, self::IDENTITY_ATTRIBUTES) as $entry) {
                        $identity = self::identityFromEntry($entry, $settings);
                        $users[mb_strtolower($identity['dn'])] ??= $identity;
                        $members[] = mb_strtolower($identity['dn']);
                    }
                } else {
                    foreach (['member', 'uniquemember'] as $attribute) {
                        for ($i = 0; $i < (int) ($group[$attribute]['count'] ?? 0); $i++) {
                            $identity = self::readIdentity($connection, $settings, (string) $group[$attribute][$i]);
                            if (null !== $identity) {
                                $users[mb_strtolower($identity['dn'])] ??= $identity;
                                $members[] = mb_strtolower($identity['dn']);
                            }
                        }
                    }
                }
                $groups[] = ['name' => (string) ($group['cn'][0] ?? $name), 'guid' => self::entryGuid($group), 'dn' => $groupDn, 'members' => array_values(array_unique($members))];
            }
        } finally {
            @ldap_unbind($connection);
        }
        return ['users' => $users, 'groups' => $groups, 'missing_groups' => $missing];
    }

    private const IDENTITY_ATTRIBUTES = ['sAMAccountName', 'uid', 'cn', 'objectGUID', 'entryUUID', 'userPrincipalName', 'givenName', 'sn', 'displayName', 'mail', 'userAccountControl'];

    private static function readIdentity($connection, array $settings, string $dn): ?array
    {
        $read = @ldap_read($connection, $dn, '(objectClass=*)', self::IDENTITY_ATTRIBUTES);
        if (false === $read) {
            return null;
        }
        $entries = ldap_get_entries($connection, $read);
        return (int) $entries['count'] > 0 ? self::identityFromEntry($entries[0], $settings) : null;
    }

    private static function identityFromEntry(array $entry, array $settings): array
    {
        $value = static fn (string $name): string => (string) ($entry[strtolower($name)][0] ?? '');
        $idAttribute = '' !== trim($settings['cn_identifier']) ? trim($settings['cn_identifier'])
            : (in_array($settings['server_type'], [1, 3], true) ? 'sAMAccountName' : 'uid');
        $control = (int) $value('userAccountControl');
        return [
            'dn' => (string) $entry['dn'], 'uid' => $value($idAttribute) ?: $value('uid') ?: $value('sAMAccountName') ?: $value('cn'),
            'guid' => self::entryGuid($entry), 'upn' => $value('userPrincipalName'), 'given' => $value('givenName'), 'family' => $value('sn'),
            'display' => $value('displayName') ?: $value('cn'), 'mail' => $value('mail'), 'enabled' => 0 === ($control & 2),
        ];
    }

    /** objectGUID (Active Directory, binary: hex as PingFederate sends it) or entryUUID (OpenLDAP). */
    private static function entryGuid(array $entry): string
    {
        if (isset($entry['objectguid'][0]) && 16 === strlen((string) $entry['objectguid'][0])) {
            return bin2hex((string) $entry['objectguid'][0]);
        }
        return mb_strtolower((string) ($entry['entryuuid'][0] ?? ''));
    }

    /** @return list<array> every entry, 500 per page (AD returns at most 1000 without paging) */
    private static function pagedSearch($connection, string $base, string $filter, array $attributes): array
    {
        $out = [];
        $cookie = '';
        do {
            $controls = [['oid' => LDAP_CONTROL_PAGEDRESULTS, 'value' => ['size' => 500, 'cookie' => $cookie]]];
            $search = @ldap_search($connection, $base, $filter, $attributes, 0, 0, 0, LDAP_DEREF_NEVER, $controls);
            if (false === $search) {
                throw new ValidationException('The directory refused the search for group members: ' . ldap_error($connection));
            }
            $responseControls = [];
            ldap_parse_result($connection, $search, $code, $matched, $message, $referrals, $responseControls);
            $entries = ldap_get_entries($connection, $search);
            for ($i = 0; $i < (int) $entries['count']; $i++) {
                $out[] = $entries[$i];
            }
            $cookie = (string) ($responseControls[LDAP_CONTROL_PAGEDRESULTS]['value']['cookie'] ?? '');
        } while ('' !== $cookie && count($out) < 100000);
        return $out;
    }

    private function adConnection(): array
    {
        $settings = $this->settings();
        if (!$settings['enabled'] || 1 !== $settings['server_type']) {
            throw new ValidationException('Active Directory is not configured (Directory page).');
        }
        [$connection, $settings] = $this->bindServiceAccount();
        return [$connection, $settings];
    }

    /**
     * The service account's bind name, as the sync uses it (contrib/MultiotpAdLdap BindName): a
     * DN (CN=...), a UPN (user@domain) or DOMAIN\user as typed; only a bare name gets the suffix.
     */
    public static function bindName(string $bindDn, string $suffix): string
    {
        $bindDn = trim($bindDn);
        if (str_contains($bindDn, '=') || str_contains($bindDn, '@') || str_contains($bindDn, '\\')) {
            return $bindDn;
        }
        return $bindDn . trim($suffix);
    }

    /**
     * Bind with the service account on the first directory server that accepts it.
     * @return array{0: \LDAP\Connection, 1: array, 2: string, 3: string} connection, settings, bind name, server
     */
    private function bindServiceAccount(): array
    {
        $settings = $this->settings();
        $engine = $this->engineWithPassword(); // also applies the TLS options (LDAPTLS_*)
        $password = (string) $engine->GetLdapServerPassword();
        $engine->SetLdapServerPassword('');
        $bindName = self::bindName($settings['bind_dn'], $settings['account_suffix']);
        if ('' === $bindName) {
            throw new ValidationException('No service account (bind DN or user name) is configured.');
        }
        $port = (int) ($settings['port'] ?: ($settings['ssl'] ? 636 : 389));
        $reasons = [];
        foreach (preg_split('/[\s,;]+/', $settings['domain_controllers'], -1, PREG_SPLIT_NO_EMPTY) as $server) {
            $uri = (str_contains($server, '://') ? $server : ($settings['ssl'] ? 'ldaps://' : 'ldap://') . $server)
                . (preg_match('/:\d+$/', $server) ? '' : ':' . $port);
            $candidate = @ldap_connect($uri);
            if (false === $candidate) {
                $reasons[] = "$server: not a valid server address";
                continue;
            }
            ldap_set_option($candidate, LDAP_OPT_PROTOCOL_VERSION, 3);
            ldap_set_option($candidate, LDAP_OPT_REFERRALS, 0);
            ldap_set_option($candidate, LDAP_OPT_NETWORK_TIMEOUT, max(1, $settings['network_timeout'] ?: 5));
            // the certificate check for this connection (LDAPTLS_REQCERT is read only once per process)
            if (defined('LDAP_OPT_X_TLS_REQUIRE_CERT')) {
                $mode = ['never' => LDAP_OPT_X_TLS_NEVER, 'demand' => LDAP_OPT_X_TLS_DEMAND][$settings['tls_reqcert']] ?? null;
                if (null !== $mode) {
                    @ldap_set_option($candidate, LDAP_OPT_X_TLS_REQUIRE_CERT, $mode);
                    if (defined('LDAP_OPT_X_TLS_NEWCTX')) {
                        @ldap_set_option($candidate, LDAP_OPT_X_TLS_NEWCTX, 0);
                    }
                }
            }
            if (@ldap_bind($candidate, $bindName, $password)) {
                return [$candidate, $settings, $bindName, $server];
            }
            $reasons[] = "$server: " . self::bindFailure($candidate, $settings['ssl']);
            @ldap_unbind($candidate);
        }
        if ([] === $reasons) {
            throw new ValidationException('No directory server is configured.');
        }
        throw new ValidationException("The service-account bind failed as $bindName. " . implode(' ', $reasons));
    }

    /** What the directory answered to a failed bind, in plain words (AD's "data" sub-code included). */
    public static function bindFailure($connection, bool $ssl): string
    {
        $errno = ldap_errno($connection);
        $diagnostic = '';
        if (defined('LDAP_OPT_DIAGNOSTIC_MESSAGE')) {
            @ldap_get_option($connection, LDAP_OPT_DIAGNOSTIC_MESSAGE, $diagnostic);
        }
        return self::explainBindError($errno, ldap_err2str($errno), (string) $diagnostic, $ssl);
    }

    public static function explainBindError(int $errno, string $error, string $diagnostic, bool $ssl): string
    {
        $ad = [
            '525' => 'this user does not exist (check the user name and the domain part).',
            '52e' => 'wrong user name or password. Write the user as user@domain or DOMAIN\\user (or the full DN); a bare name gets the account suffix.',
            '530' => 'this account may not sign in at this time (logon hours).',
            '531' => 'this account may not sign in from this computer (logon workstations).',
            '532' => 'the password has expired: set a new one in AD (and "Password never expires" for a service account).',
            '533' => 'the account is disabled in AD.',
            '701' => 'the account has expired in AD.',
            '773' => 'the password is right, but it must be changed first (AD: "User must change password at next logon"): untick that, or set a new password.',
            '775' => 'the account is locked in AD (too many wrong passwords): unlock it.',
        ];
        if (preg_match('/\bdata ([0-9a-f]{3,4})\b/i', $diagnostic, $m) && isset($ad[strtolower($m[1])])) {
            return $ad[strtolower($m[1])];
        }
        $tls = preg_match('/certificate|ssl|tls/i', $diagnostic) ? ' (' . trim($diagnostic) . ')' : '';
        return match ($errno) {
            -1      => $ssl
                ? "cannot connect with LDAPS$tls: check the server, the port (636), the firewall, and the certificate check (\"never\" for a test)."
                : 'cannot connect: check the server address, the port (389) and the firewall.',
            8, 13   => 'the server requires a signed or encrypted connection: tick LDAPS (port 636).',
            49      => 'wrong user name or password.',
            default => $error . ('' !== trim($diagnostic) ? ' (' . trim($diagnostic) . ')' : '') . '.',
        };
    }

    /** Ask a running engine sync to stop (the engine checks this file in its loop). */
    public function requestStop(): void
    {
        $engine = MultiotpService::get();
        @touch($engine->GetLockFolder() . $engine->GetLdapSyncStopFileName());
    }

    /** The engine's own progress line for a running sync, e.g. "started at 10:02:11, LDAP account #1200 at 10:03:40". */
    public function engineProgress(): string
    {
        $engine = MultiotpService::get();
        $file = $engine->GetLockFolder() . $engine->GetLdapSyncLockFileName();
        return is_file($file) ? trim((string) @file_get_contents($file)) : '';
    }

    public function isScheduleDue(int $now): bool
    {
        $state = $this->state();
        if (empty($state['schedule']['enabled'])) {
            return false;
        }
        $minutes = max(5, (int) ($state['schedule']['minutes'] ?? 60));
        return ($state['last_scheduled_at'] ?? 0) + $minutes * 60 <= $now;
    }

    private function engineWithPassword(): \Multiotp
    {
        MultiotpService::reset();
        $engine = MultiotpService::get();
        $state = $this->state();
        $password = !empty($state['bind_password']) ? Crypto::decrypt($state['bind_password']) : (string) $engine->GetLdapServerPassword();
        if ('' === $password) {
            throw new ValidationException('No service-account password is configured.');
        }
        if ('' === trim((string) $engine->GetLdapDomainControllers())) {
            throw new ValidationException('No directory server is configured.');
        }
        $engine->SetLdapTlsOptions();
        $engine->SetLdapServerPassword($password);
        return $engine;
    }

    /** @return array<string, array{enabled: bool, synchronized: bool, name: string}> */
    public static function snapshot(): array
    {
        $list = MultiotpService::get()->ApiGetUsersArray(['page' => 1, 'itemsPerPage' => 1000000]);
        $users = [];
        foreach ($list['users'] ?? [] as $user) {
            $users[mb_strtolower((string) $user['user'])] = [
                'enabled'      => (bool) $user['enabled'],
                'synchronized' => (bool) (int) $user['synchronized'],
                'name'         => (string) ($user['display_name'] ?: $user['description']),
            ];
        }
        return $users;
    }
}
