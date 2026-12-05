<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/** Users: list, search, create, edit, unlock, enable/disable, delete, token enrolment, resync, recovery codes, bulk actions. */
final class UsersController extends Controller
{
    private const PER_PAGE = 50;
    /** Operations that change or reveal what passes a user's code (or remove the user). */
    private const MFA_LINKED_OPS = ['enable', 'disable', 'delete', 'login-format', 'enroll', 'recovery-codes', 'self-enrol-again', 'resync', 'assign-token', 'remove-token'];

    /**
     * A user linked to an administrator's portal second factor is changed only by a super
     * administrator: otherwise the help desk could print its recovery codes (or enrol a new
     * authenticator) and pass a super administrator's second factor with a stolen password.
     */
    private function guardMfaLinked(string $name): void
    {
        $linked = (new AdminRepository())->linkedToMfaUser($name);
        if (null !== $linked && 'superadmin' !== ($this->admin['role'] ?? '')) {
            throw new ValidationException('This user is the second factor of portal administrator ' . $linked['username'] . ': only a super administrator can change it.');
        }
    }

    private const BULK = ['unlock' => 'users.unlock', 'enable' => 'users.manage', 'disable' => 'users.manage', 'delete' => 'users.manage',
        'to-sohobotp' => 'users.manage', 'to-vip' => 'users.manage'];
    public const BULK_LABELS = ['unlock' => 'Unlock', 'enable' => 'Enable', 'disable' => 'Disable', 'delete' => 'Delete',
        'to-sohobotp' => 'Move to SohobOTP (Symantec VIP migration)', 'to-vip' => 'Send back to Symantec VIP'];

    /** Self-service set-up (enrol.php): open or close it, who has set up a code. */
    public function selfService(): void
    {
        $this->requirePermission('directory.manage');
        $enrol = new SelfEnrol();
        $error = null;
        if ($this->isPost()) {
            try {
                $settings = $enrol->saveSettings([
                    'enabled' => $this->post('enabled', 1), 'days' => $this->post('days', 4), 'networks' => $this->post('networks', 4000),
                ]);
                $this->audit->record('self_enrol.settings', 'success', $settings['enabled'] ? 'open' : 'closed', [
                    'until' => $settings['until'], 'networks' => implode(' ', $settings['networks']),
                ]);
                Session::flash('success', $settings['enabled'] ? 'Self-service set-up is open until ' . format_time($settings['until']) . '.' : 'Self-service set-up is closed.');
                $this->redirect('self-service');
            } catch (ValidationException $invalid) {
                $error = $invalid->getMessage();
            }
        }
        $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
        $host = preg_match('/^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]{1,253})(:\d{1,5})?$/', $host) ? strtolower($host) : 'localhost';
        $this->view->render('self-service', [
            'title' => 'Self-service set-up',
            'settings' => $enrol->settings(),
            'counts' => $enrol->counts(),
            'recent' => $enrol->recent(),
            'link' => 'https://' . $host . '/portal/enrol.php',
            'directoryEnabled' => (bool) ((new Directory())->settings()['enabled'] ?? false),
            'error' => $error,
        ]);
    }

    /** The filter chips on the users page: status => label ("" shows the enabled users). */
    public const CHIPS = ['' => 'All', 'synced' => 'Active Directory', 'local' => 'Computer accounts', 'setup' => 'Needs setup', 'disabled' => 'Disabled'];

    public function index(): void
    {
        $this->requirePermission('users.view');
        $q = $this->query('q', 128);
        $status = $this->query('status', 16);
        if (!isset(Users::STATUSES[$status])) {
            $status = '';
        }
        $page = max(1, (int) ($_GET['page'] ?? 1));
        $users = new Users();
        // "All" leaves the disabled users out: they have their own chip
        $result = $users->search($q, '' === $status ? 'enabled' : $status, $page, self::PER_PAGE);
        $counts = $users->counts($q, array_map(static fn (string $s): string => '' === $s ? 'enabled' : $s, array_keys(self::CHIPS)));
        $chips = [];
        foreach (self::CHIPS as $value => $label) {
            $chips[] = ['status' => $value, 'label' => $label, 'count' => $counts['' === $value ? 'enabled' : $value] ?? 0];
        }
        if (!isset(self::CHIPS[$status])) { // a filter from elsewhere (dashboard: locked, enabled)
            $chips[] = ['status' => $status, 'label' => Users::STATUSES[$status], 'count' => $result['total']];
        }
        $bulk = array_keys(array_filter(self::BULK, fn (string $p): bool => $this->can($p)));
        $this->view->render('users', [
            'title' => 'Users',
            'groups' => $this->groups($result['users']),
            'total' => $result['total'],
            'chips' => $chips,
            'q'     => $q,
            'status'=> $status,
            'page'  => $page,
            'pages' => max(1, (int) ceil($result['total'] / self::PER_PAGE)),
            'bulk'  => $bulk,
            'canCreate' => $this->can('users.manage'),
        ]);
    }

    /**
     * The users of one page, grouped: directory users by domain, local users under each
     * computer that reported the account (endpoint inventory), the rest as local accounts.
     * @return list<array{kind: string, label: string, sub: string, href: ?string, users: list<array>}>
     */
    private function groups(array $users): array
    {
        $computers = [];
        $byAccount = [];
        if ($this->can('endpoints.view')) {
            $endpoints = new Endpoints();
            foreach ($endpoints->endpoints() as $endpoint) {
                $health = $endpoints->health($endpoint);
                $computers[$endpoint['id']] = [
                    'kind' => 'computer',
                    'label' => (string) ($endpoint['inventory']['hostname'] ?? '') ?: $endpoint['id'],
                    'sub' => ucfirst((string) ($endpoint['os'] ?? '')) . ' · ' . match ($health) {
                        'online' => 'agent online', 'offline' => 'agent offline', 'never' => 'agent never checked in', 'pending' => 'waiting for approval', default => 'disabled',
                    },
                    'health' => $health,
                    'href' => route('endpoint', ['id' => $endpoint['id']]),
                    'users' => [],
                ];
                foreach ((array) ($endpoint['inventory']['accounts'] ?? []) as $account) {
                    if ('local' === ($account['kind'] ?? '')) {
                        $byAccount[mb_strtolower((string) ($account['name'] ?? ''), 'UTF-8')][] = $endpoint['id'];
                    }
                }
            }
        }
        $domains = [];
        $other = [];
        foreach ($users as $u) {
            if ((int) $u['synchronized']) {
                preg_match_all('/(?:^|,)\s*DC=([^,]+)/i', (string) ($u['synced_dn'] ?? ''), $m);
                $domain = [] !== $m[1] ? strtolower(implode('.', $m[1])) : ((string) ($u['synced_server'] ?? '') ?: 'Directory');
                $domains[$domain] ??= ['kind' => 'domain', 'label' => $domain, 'sub' => 'Directory · synced users', 'health' => '', 'href' => null, 'users' => []];
                $domains[$domain]['users'][] = $u;
                continue;
            }
            $ids = $byAccount[mb_strtolower($u['user'], 'UTF-8')] ?? [];
            foreach ($ids as $id) {
                $computers[$id]['users'][] = $u;
            }
            if ([] === $ids) {
                $other[] = $u;
            }
        }
        ksort($domains);
        $groups = [...array_values($domains), ...array_values(array_filter($computers, static fn (array $c): bool => [] !== $c['users']))];
        if ([] !== $other) {
            $groups[] = ['kind' => 'local', 'label' => 'Local accounts', 'sub' => 'Created in SohobOTP, not reported by a computer', 'health' => '', 'href' => null, 'users' => $other];
        }
        return $groups;
    }

    public function create(): void
    {
        $this->requirePermission('users.manage');
        $users = new Users();
        $input = ['user' => '', 'display_name' => '', 'email' => '', 'sms' => '', 'description' => '', 'group' => '', 'token_serial' => ''];
        $error = null;
        if ($this->isPost()) {
            foreach (array_keys($input) as $field) {
                $input[$field] = $this->post($field);
            }
            try {
                $created = $users->create($input);
                (new VipMigration())->export(); // user groups for the server group restrictions
                $this->audit->record('user.create', 'success', $created['user'], ['token' => '' === $input['token_serial'] ? 'software' : 'hardware ' . $input['token_serial']]);
                if (null !== $created['otpauth']) {
                    $this->showEnrolment($created['user'], $created['otpauth'], 'User created');
                }
                \Portal\Session::flash('success', 'User created with hardware token ' . $input['token_serial'] . '.');
                $this->redirect('user', ['u' => $created['user']]);
            } catch (ValidationException $invalid) {
                $error = $invalid->getMessage();
            }
        }
        $this->view->render('user-form', ['title' => 'New user', 'input' => $input, 'error' => $error, 'freeTokens' => $users->freeTokens()]);
    }

    public function show(): void
    {
        $this->requirePermission('users.view');
        $users = new Users();
        $user = $users->get($this->query('u', 128)) ?? $this->notFound('This user does not exist.');
        $this->view->render('user', [
            'title'      => $user['user'],
            'user'       => $user,
            'freeTokens' => $this->can('tokens.manage') ? $users->freeTokens() : [],
            'vipRoute'   => (new VipMigration())->stateOf($user['user']),
            'selfEnrol'  => ['record' => ($enrol = new SelfEnrol())->record($user['user']), 'refusal' => $enrol->refusal($user), 'open' => $enrol->settings()['enabled']],
            'vipGroups'  => (new Radius())->forwardingGroups(),
            'perm'       => [
                'manage' => $this->can('users.manage'),
                'unlock' => $this->can('users.unlock'),
                'enroll' => $this->can('tokens.enroll'),
                'resync' => $this->can('tokens.resync'),
                'tokens' => $this->can('tokens.manage'),
            ],
        ]);
    }

    public function action(): void
    {
        if (!$this->isPost()) {
            $this->redirect('users');
        }
        $users = new Users();
        $name = $this->post('u', 128);
        if (!$users->exists($name)) {
            $this->notFound('This user does not exist.');
        }
        $op = $this->post('op', 32);
        $permission = match ($op) {
            'unlock'                        => 'users.unlock',
            'enable', 'disable', 'delete', 'save', 'login-format', 'vip-route' => 'users.manage',
            'enroll', 'recovery-codes', 'self-enrol-again' => 'tokens.enroll',
            'resync'                        => 'tokens.resync',
            'assign-token', 'remove-token'  => 'tokens.manage',
            default                         => $this->notFound('Unknown action.'),
        };
        $this->requirePermission($permission);

        try {
            if (in_array($op, self::MFA_LINKED_OPS, true)) {
                $this->guardMfaLinked($name);
            }
            switch ($op) {
                case 'unlock':
                    $users->unlock($name);
                    $this->done('user.unlock', $name, 'User unlocked.');
                case 'enable':
                case 'disable':
                    $users->setEnabled($name, 'enable' === $op);
                    (new VipMigration())->export();
                    $this->done('user.' . $op, $name, 'enable' === $op ? 'User enabled.' : 'User disabled. RADIUS logins are refused until it is enabled again.');
                case 'delete':
                    $users->delete($name);
                    (new VipMigration())->forget($name);
                    $this->audit->record('user.delete', 'success', $name);
                    Session::flash('success', "User $name deleted.");
                    $this->redirect('users');
                case 'save':
                    $fields = [];
                    foreach (['display_name', 'description', 'email', 'sms', 'group'] as $field) {
                        $fields[$field] = $this->post($field);
                    }
                    $changes = $users->update($name, $fields);
                    if (isset($changes['group'])) {
                        (new VipMigration())->export();
                    }
                    $this->done('user.update', $name, [] === $changes ? 'Nothing changed.' : 'User updated.', ['changes' => $changes]);
                case 'login-format':
                    $format = $this->post('format', 16);
                    $pin = $users->setLoginFormat($name, $format);
                    $this->audit->record('user.login_format', 'success', $name, ['format' => $format]);
                    if (null !== $pin) {
                        $this->view->render('user-pin', ['title' => 'PIN for ' . $name, 'name' => $name, 'pin' => $pin]);
                        exit;
                    }
                    Session::flash('success', 'Login format changed to: ' . Users::LOGIN_FORMATS[$format] . '.');
                    $this->redirect('user', ['u' => $name]);
                case 'vip-route':
                    $route = 'vip' === $this->post('route', 16) ? 'vip' : 'sohobotp';
                    (new VipMigration())->set([$name], $route, $this->admin['username'], 'by an administrator');
                    $this->done('user.vip_route', $name, 'vip' === $route
                        ? 'Sent back to Symantec VIP: on server groups with forwarding on, this user signs in with Symantec again.'
                        : 'Moved to SohobOTP: this user now signs in with SohobOTP everywhere.', ['route' => $route]);
                case 'enroll':
                    $uri = $users->enrollSoftwareToken($name);
                    (new VipMigration())->set([$name], 'sohobotp', $this->admin['username'], 'authenticator enrolled');
                    $this->audit->record('user.token_enrolled', 'success', $name, ['type' => 'software TOTP']);
                    (new SelfEnrol())->markDone($name, 'administrator', $this->admin['username']);
                    $this->showEnrolment($name, $uri, 'New authenticator enrolment');
                case 'self-enrol-again':
                    (new SelfEnrol())->allowAgain($name);
                    $this->audit->record('self_enrol.allow_again', 'success', $name);
                    Session::flash('success', 'This user can set up a new code on the self-service page (while it is open).');
                    $this->redirect('user', ['u' => $name]);
                case 'recovery-codes':
                    $codes = $users->newRecoveryCodes($name);
                    $this->audit->record('user.recovery_codes', 'success', $name, ['count' => count($codes)]);
                    $this->view->render('user-codes', ['title' => 'Recovery codes for ' . $name, 'name' => $name, 'codes' => $codes]);
                    exit;
                case 'resync':
                    $ok = $users->resync($name, $this->post('code1', 32), $this->post('code2', 32));
                    $this->audit->record('user.token_resync', $ok ? 'success' : 'failure', $name);
                    Session::flash($ok ? 'success' : 'error', $ok ? 'Token resynchronised.' : 'Resynchronisation failed. Use two consecutive codes, generated one after the other.');
                    $this->redirect('user', ['u' => $name]);
                case 'assign-token':
                    $serial = $this->post('serial', 128);
                    $users->assignToken($name, $serial);
                    (new VipMigration())->set([$name], 'sohobotp', $this->admin['username'], 'hardware token assigned');
                    $this->done('user.token_assigned', $name, "Hardware token $serial assigned.", ['serial' => $serial]);
                case 'remove-token':
                    $serial = $users->removeToken($name);
                    $this->done('user.token_removed', $name, "Hardware token $serial removed. Enrol a new authenticator for this user.", ['serial' => $serial]);
            }
        } catch (ValidationException $invalid) {
            $this->audit->record('user.' . $op, 'denied', $name, ['reason' => $invalid->getMessage()]);
            Session::flash('error', $invalid->getMessage());
            $this->redirect('user', ['u' => $name]);
        }
    }

    public function bulk(): void
    {
        if (!$this->isPost()) {
            $this->redirect('users');
        }
        $op = $this->post('op', 16);
        if (!isset(self::BULK[$op])) {
            Session::flash('error', 'Choose an action for the selected users.');
            $this->redirect('users');
        }
        $this->requirePermission(self::BULK[$op]);
        $names = array_slice(array_values(array_unique(array_filter(array_map('strval', (array) ($_POST['users'] ?? [])), 'strlen'))), 0, 500);
        if ([] === $names) {
            Session::flash('error', 'No users selected.');
            $this->redirect('users');
        }
        $users = new Users();
        $done = $failed = [];
        if ('to-sohobotp' === $op || 'to-vip' === $op) {
            $route = 'to-vip' === $op ? 'vip' : 'sohobotp';
            $known = array_values(array_filter($names, [$users, 'exists']));
            (new VipMigration())->set($known, $route, $this->admin['username'], 'by an administrator');
            foreach ($known as $name) {
                $this->audit->record('user.vip_route', 'success', $name, ['route' => $route, 'bulk' => true]);
            }
            $missing = array_diff($names, $known);
            Session::flash([] === $missing ? 'success' : 'error', self::BULK_LABELS[$op] . ': ' . count($known) . ' done' . ([] === $missing ? '.' : ', unknown: ' . implode(', ', array_slice($missing, 0, 20)) . '.'));
            $this->redirect('users', array_filter(['q' => $this->post('q', 128), 'status' => $this->post('status', 16)]));
        }
        foreach ($names as $name) {
            try {
                if (!$users->exists($name)) {
                    throw new ValidationException('missing');
                }
                if ('unlock' !== $op) {
                    $this->guardMfaLinked($name);
                }
                match ($op) {
                    'unlock'  => $users->unlock($name),
                    'enable'  => $users->setEnabled($name, true),
                    'disable' => $users->setEnabled($name, false),
                    'delete'  => $users->delete($name),
                };
                if ('delete' === $op) {
                    (new VipMigration())->forget($name);
                }
                $this->audit->record('user.' . $op, 'success', $name, ['bulk' => true]);
                $done[] = $name;
            } catch (\Throwable $error) {
                $this->audit->record('user.' . $op, 'failure', $name, ['bulk' => true]);
                $failed[] = $name;
            }
        }
        Session::flash([] === $failed ? 'success' : 'error', ucfirst($op) . ': ' . count($done) . ' done' . ([] === $failed ? '.' : ', failed for ' . implode(', ', array_slice($failed, 0, 20)) . '.'));
        $this->redirect('users', array_filter(['q' => $this->post('q', 128), 'status' => $this->post('status', 16)]));
    }

    private function done(string $action, string $name, string $message, array $details = []): never
    {
        $this->audit->record($action, 'success', $name, $details);
        Session::flash('success', $message);
        $this->redirect('user', ['u' => $name]);
    }

    /** Shows the provisioning QR code exactly once (it contains the seed). */
    private function showEnrolment(string $name, string $uri, string $title): never
    {
        parse_str((string) parse_url($uri, PHP_URL_QUERY), $query);
        $this->view->render('user-enroll', [
            'title'  => $title,
            'name'   => $name,
            'qr'     => Qr::dataUri($uri),
            'secret' => trim(chunk_split((string) ($query['secret'] ?? ''), 4, ' ')),
        ]);
        exit;
    }
}
