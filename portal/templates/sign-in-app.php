<?php defined('PORTAL_ROOT') || exit; ?>
<p class="back"><a href="<?= e(route('sign-in-apps')) ?>">← Sign-in apps</a></p>
<div class="wide-2">
<form method="post" action="<?= e(route('sign-in-app', null === $app ? [] : ['id' => $app['id']])) ?>" class="form narrow">
  <?= csrf_field() ?>
  <label>Name <input name="name" value="<?= e($input['name']) ?>" maxlength="80" required placeholder="vCenter">
    <small>Shown on the sign-in page.</small></label>
  <label>Return address (redirect URI)
    <textarea name="redirect_uris" rows="3" required placeholder="https://vcenter.example.com/ui/login/oauth2/authcode"><?= e($input['redirect_uris']) ?></textarea>
    <small>Exactly as the application's OpenID Connect settings show it. One per line. https:// (http:// only for localhost).</small></label>
  <label>Address after sign-out (optional)
    <textarea name="logout_uris" rows="2" placeholder="https://grafana.example.com/login"><?= e($input['logout_uris']) ?></textarea>
    <small>Where the application may send people back after signing out of <?= e(Portal\Config::brandName()) ?>.</small></label>

  <fieldset>
    <legend>Who may sign in</legend>
    <label class="choice"><input type="checkbox" name="everyone" value="1"<?= $input['everyone'] ? ' checked' : '' ?>>
      <span>Every SohobOTP user</span></label>
    <label>Or these groups (from Active Directory; comma separated)
      <input name="groups" value="<?= e($input['groups']) ?>" placeholder="vCenter admins, IT"></label>
    <label>And these users (comma separated)
      <textarea name="users" rows="2" placeholder="alice, bob"><?= e($input['users']) ?></textarea></label>
  </fieldset>

  <fieldset>
    <legend>Sign-in</legend>
    <label class="choice"><input type="checkbox" name="password" value="1"<?= $input['password'] ? ' checked' : '' ?>>
      <span>Ask for the directory (AD) password as well as the code. Recommended. Off: user name and code only.</span></label>
  </fieldset>

  <label>Description <input name="description" value="<?= e($input['description']) ?>" maxlength="255"></label>
  <label class="choice"><input type="checkbox" name="enabled" value="1"<?= $input['enabled'] ? ' checked' : '' ?>>
    <span>On (off: the application cannot sign anyone in)</span></label>
  <div class="actions">
    <button type="submit" class="button-primary"><?= null === $app ? 'Add application' : 'Save' ?></button>
    <a class="button-link" href="<?= e(route('sign-in-apps')) ?>">Cancel</a>
  </div>
</form>

<section class="panel">
  <h2>In the application</h2>
  <?php if (null === $app): ?>
    <p>After you add it, you get a <strong>client ID</strong> and a <strong>client secret</strong> to paste into the application's OpenID Connect settings, with:</p>
  <?php else: ?>
    <dl class="details">
      <dt>Client ID</dt><dd><code><?= e($app['client_id']) ?></code></dd>
      <dt>Client secret</dt><dd><span class="muted">Shown once when made.</span>
        <form method="post" action="<?= e(route('sign-in-app-secret')) ?>" class="inline" data-confirm="Make a new client secret for <?= e($app['name']) ?>? The old one stops working at once: paste the new one into the application.">
          <?= csrf_field() ?><input type="hidden" name="id" value="<?= e($app['id']) ?>">
          <button type="submit" class="button-small">New secret</button>
        </form></dd>
    </dl>
  <?php endif; ?>
  <dl class="details">
    <dt>Issuer / discovery</dt><dd><code><?= e($discovery['issuer']) ?></code></dd>
    <dt>Scopes</dt><dd><code>openid profile email groups</code></dd>
    <dt>User name claim</dt><dd><code>preferred_username</code></dd>
    <dt>Groups claim</dt><dd><code>groups</code></dd>
  </dl>
</section>
</div>
