<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/** Sign-in apps (OpenID Connect): the list and settings, one application, a new client secret. */
final class SignInAppsController extends Controller
{
    public function index(): void
    {
        $this->requirePermission('websites.view');
        $apps = new SignInApps();
        $error = null;
        $settings = $apps->settings();
        if ($this->isPost()) {
            $this->requirePermission('websites.manage');
            $settings = ['public_url' => $this->post('public_url', 300), 'hours' => $this->post('hours', 4)];
            try {
                $saved = $apps->saveSettings($settings);
                $this->audit->record('signin_app.settings', 'success', '', $saved);
                Session::flash('success', 'Saved.');
                $this->redirect('sign-in-apps');
            } catch (ValidationException $invalid) {
                $error = $invalid->getMessage();
            }
        }
        $this->view->render('sign-in-apps', [
            'title'     => 'Sign-in apps',
            'apps'      => $apps->all(),
            'settings'  => $settings,
            'discovery' => $apps->discovery(),
            'error'     => $error,
            'canManage' => $this->can('websites.manage'),
        ]);
    }

    public function app(): void
    {
        $this->requirePermission('websites.manage');
        $apps = new SignInApps();
        $id = $this->query('id', 32);
        $app = '' === $id ? null : ($apps->get($id) ?? $this->notFound('This application does not exist.'));
        $input = null === $app
            ? ['name' => '', 'redirect_uris' => '', 'logout_uris' => '', 'everyone' => false, 'users' => '', 'groups' => '', 'password' => true, 'enabled' => true, 'description' => '']
            : ['redirect_uris' => implode("\n", $app['redirect_uris']), 'logout_uris' => implode("\n", $app['logout_uris']),
               'users' => implode(', ', $app['users']), 'groups' => implode(', ', $app['groups'])] + $app;
        $error = null;
        if ($this->isPost()) {
            $input = [
                'name' => $this->post('name', 80), 'redirect_uris' => $this->post('redirect_uris', 12000), 'logout_uris' => $this->post('logout_uris', 12000),
                'everyone' => '1' === $this->post('everyone', 1), 'users' => $this->post('users', 20000), 'groups' => $this->post('groups', 20000),
                'password' => '1' === $this->post('password', 1), 'enabled' => '1' === $this->post('enabled', 1), 'description' => $this->post('description', 500),
            ];
            try {
                $saved = $apps->save($app['id'] ?? null, $input, $this->admin['username']);
                $this->audit->record(null === $app ? 'signin_app.create' : 'signin_app.update', 'success', $saved['app']['name'], [
                    'client_id' => $saved['app']['client_id'], 'redirect_uris' => $saved['app']['redirect_uris'], 'everyone' => $saved['app']['everyone'],
                    'users' => count($saved['app']['users']), 'groups' => $saved['app']['groups'], 'password' => $saved['app']['password'], 'enabled' => $saved['app']['enabled'],
                ]);
                if (null !== $saved['secret']) {
                    $this->showSecret($saved['app'], $saved['secret'], $apps, true);
                }
                Session::flash('success', 'Application ' . $saved['app']['name'] . ' saved.');
                $this->redirect('sign-in-apps');
            } catch (ValidationException $invalid) {
                $error = $invalid->getMessage();
            }
        }
        $this->view->render('sign-in-app', [
            'title'     => null === $app ? 'Add a sign-in app' : $app['name'],
            'app'       => $app,
            'input'     => $input,
            'error'     => $error,
            'discovery' => $apps->discovery(),
        ]);
    }

    public function secret(): void
    {
        $this->requirePermission('websites.manage');
        if (!$this->isPost()) {
            $this->redirect('sign-in-apps');
        }
        $apps = new SignInApps();
        try {
            $made = $apps->newClientSecret($this->post('id', 32));
            $this->audit->record('signin_app.secret', 'success', $made['app']['name'], ['client_id' => $made['app']['client_id']]);
            $this->showSecret($made['app'], $made['secret'], $apps, false);
        } catch (ValidationException $invalid) {
            Session::flash('error', $invalid->getMessage());
            $this->redirect('sign-in-apps');
        }
    }

    public function delete(): void
    {
        $this->requirePermission('websites.manage');
        if (!$this->isPost()) {
            $this->redirect('sign-in-apps');
        }
        try {
            $app = (new SignInApps())->delete($this->post('id', 32));
            $this->audit->record('signin_app.delete', 'success', $app['name'], ['client_id' => $app['client_id']]);
            Session::flash('success', 'Application ' . $app['name'] . ' removed. It can no longer sign people in with ' . Config::brandName() . '.');
        } catch (ValidationException $invalid) {
            Session::flash('error', $invalid->getMessage());
        }
        $this->redirect('sign-in-apps');
    }

    private function showSecret(array $app, string $secret, SignInApps $apps, bool $new): never
    {
        $this->view->render('sign-in-app-secret', [
            'title' => $app['name'], 'app' => $app, 'secret' => $secret, 'new' => $new, 'discovery' => $apps->discovery(),
        ]);
        exit;
    }
}
