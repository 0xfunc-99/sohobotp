<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/** Websites behind the login gateway: the list, the sign-in address, one website. */
final class WebsitesController extends Controller
{
    public function index(): void
    {
        $this->requirePermission('websites.view');
        $websites = new Websites();
        $error = null;
        $settings = $websites->settings();
        if ($this->isPost()) {
            $this->requirePermission('websites.manage');
            try {
                $saved = $websites->saveSettings(['login_host' => $this->post('login_host', 253), 'hours' => $this->post('hours', 4)]);
                $this->audit->record('website.settings', 'success', '', $saved);
                Session::flash('success', 'Saved. The gateways use it within a minute.');
                $this->redirect('websites');
            } catch (ValidationException $invalid) {
                $error = $invalid->getMessage();
                $settings = ['login_host' => $this->post('login_host', 253), 'hours' => $this->post('hours', 4)];
            }
        }
        $sites = $websites->all();
        $query = mb_strtolower($this->query('q', 128));
        $shown = '' === $query ? $sites : array_values(array_filter($sites, static fn (array $s): bool
            => str_contains(mb_strtolower($s['name'] . ' ' . $s['host'] . ' ' . $s['upstream'] . ' ' . $s['description'] . ' ' . implode(' ', $s['groups'])), $query)));
        $this->view->render('websites', [
            'title'     => 'Websites',
            'sites'     => $sites,
            'shown'     => $shown,
            'query'     => $query,
            'settings'  => $settings,
            'error'     => $error,
            'canManage' => $this->can('websites.manage'),
            'gateways'  => self::gatewayKeys(),
        ]);
    }

    public function site(): void
    {
        $this->requirePermission('websites.manage');
        $websites = new Websites();
        $id = $this->query('id', 32);
        $site = '' === $id ? null : ($websites->get($id) ?? $this->notFound('This website does not exist.'));
        $input = null === $site
            ? ['name' => '', 'host' => '', 'upstream' => '', 'everyone' => false, 'users' => '', 'groups' => '', 'password' => true,
               'user_header' => '', 'verify_tls' => false, 'enabled' => true, 'description' => '']
            : ['users' => implode(', ', $site['users']), 'groups' => implode(', ', $site['groups'])] + $site;
        $error = null;
        if ($this->isPost()) {
            $input = [
                'name' => $this->post('name', 80), 'host' => $this->post('host', 253), 'upstream' => $this->post('upstream', 300),
                'everyone' => '1' === $this->post('everyone', 1), 'users' => $this->post('users', 20000), 'groups' => $this->post('groups', 20000),
                'password' => '1' === $this->post('password', 1), 'user_header' => $this->post('user_header', 64),
                'verify_tls' => '1' === $this->post('verify_tls', 1), 'enabled' => '1' === $this->post('enabled', 1),
                'description' => $this->post('description'),
            ];
            try {
                $saved = $websites->save($site['id'] ?? null, $input, $this->admin['username']);
                $this->audit->record(null === $site ? 'website.create' : 'website.update', 'success', $saved['host'], [
                    'name' => $saved['name'], 'upstream' => $saved['upstream'], 'everyone' => $saved['everyone'],
                    'users' => count($saved['users']), 'groups' => $saved['groups'], 'password' => $saved['password'], 'enabled' => $saved['enabled'],
                ]);
                Session::flash('success', 'Website ' . $saved['name'] . ' saved. The gateways use it within a minute.');
                $this->redirect('websites');
            } catch (ValidationException $invalid) {
                $error = $invalid->getMessage();
            }
        }
        $this->view->render('website', [
            'title'    => null === $site ? 'Add a website' : $site['name'],
            'site'     => $site,
            'input'    => $input,
            'error'    => $error,
            'settings' => $websites->settings(),
        ]);
    }

    public function delete(): void
    {
        $this->requirePermission('websites.manage');
        if (!$this->isPost()) {
            $this->redirect('websites');
        }
        try {
            $site = (new Websites())->delete($this->post('id', 32));
            $this->audit->record('website.delete', 'success', $site['host'], ['name' => $site['name']]);
            Session::flash('success', 'Website ' . $site['name'] . ' removed. The gateways stop serving it within a minute.');
        } catch (ValidationException $invalid) {
            Session::flash('error', $invalid->getMessage());
        }
        $this->redirect('websites');
    }

    /** API keys a gateway can use (both permissions), to tell the administrator whether one exists. */
    private static function gatewayKeys(): array
    {
        $keys = [];
        foreach ((new ApiKeys())->all() as $key) {
            if (in_array('gateway.read', $key['scopes'], true) && in_array('auth.login', $key['scopes'], true)
                && (null === $key['expires_at'] || $key['expires_at'] > time())) {
                $keys[] = $key;
            }
        }
        return $keys;
    }
}
