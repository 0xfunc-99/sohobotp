<?php defined('PORTAL_ROOT') || exit; ?>
<p class="back"><a href="<?= e(route('sign-in-apps')) ?>">← Sign-in apps</a></p>
<div class="wide-2">
<form method="post" action="<?= e(route('sign-in-app', null === $app ? [] : ['id' => $app['id']])) ?>" class="form narrow">
  <?= csrf_field() ?>
  <label>Name <input name="name" value="<?= e($input['name']) ?>" maxlength="80" required placeholder="vCenter">
    <small>Shown on the sign-in page.</small></label>
  <label>Type
    <select name="kind">
      <?php foreach (Portal\SignInApps::KINDS as $kind => $label): ?>
        <option value="<?= e($kind) ?>"<?= $kind === $input['kind'] ? ' selected' : '' ?>><?= e($label) ?></option>
      <?php endforeach; ?>
    </select>
    <small>vCenter: in vCenter choose the <strong>PingFederate</strong> identity provider; <?= e(Portal\Config::brandName()) ?> also sends it the users and groups (SCIM). Fill in the vCenter part below.</small></label>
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

  <fieldset>
    <legend>vCenter only</legend>
    <label>Domain name <input name="domain" value="<?= e($input['domain']) ?>" maxlength="253" placeholder="corp.example.com">
      <small>The same as <strong>Domain Name</strong> in vCenter's identity provider settings. People appear in vCenter as user@this-domain.</small></label>
    <label>SCIM address (from vCenter) <input name="scim_url" value="<?= e($input['scim_url']) ?>" maxlength="500" placeholder="https://vcenter.example.com/usergroup/t/CUSTOMER/scim/v2">
      <small>vCenter → Administration → Single Sign On → Configuration → Identity Provider → User Provisioning.</small></label>
    <label>SCIM token (from vCenter) <input type="password" name="scim_token" autocomplete="new-password" placeholder="<?= !empty($app['scim_token']) ? 'Stored encrypted — leave empty to keep' : 'Paste the token vCenter generates' ?>">
      <small>vCenter's <strong>Generate</strong> button under User Provisioning. Never shown again.</small></label>
    <label>vCenter's CA certificate (optional, PEM)
      <textarea name="scim_ca" rows="3" placeholder="-----BEGIN CERTIFICATE-----"><?= e($input['scim_ca']) ?></textarea>
      <small>vCenter's own CA: <code>https://&lt;vcenter&gt;/certs/download.zip</code> (the .crt in it). Empty: publicly trusted certificates only.</small></label>
    <label class="choice"><input type="checkbox" name="scim_insecure" value="1"<?= $input['scim_insecure'] ? ' checked' : '' ?>>
      <span>Do not check vCenter's certificate (a test only)</span></label>
    <label class="choice"><input type="checkbox" name="password_grant" value="1"<?= $input['password_grant'] ? ' checked' : '' ?>>
      <span>Allow sign-in by API with the password followed by the code (vCenter asks for this "password grant")</span></label>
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
  <?php if ('vcenter' === ($app['kind'] ?? $input['kind'])): ?>
    <h3>In vCenter (identity provider: PingFederate)</h3>
    <dl class="details">
      <dt>Client identifier</dt><dd><?= null === $app ? '<span class="muted">after you add it</span>' : '<code>' . e($app['client_id']) . '</code>' ?></dd>
      <dt>Shared secret</dt><dd>the client secret</dd>
      <dt>OpenID address</dt><dd><code><?= e($discovery['issuer']) ?>/.well-known/openid-configuration</code></dd>
      <dt>SSL certificate</dt><dd><?php if ($hasCertificate): ?><a href="<?= e(route('sign-in-certificate')) ?>">Download the portal's certificate</a> and upload it in vCenter's wizard<?php else: ?>the CA of the portal's HTTPS certificate<?php endif; ?></dd>
      <dt>Redirect UI</dt><dd>vCenter shows it (…/federation/t/CUSTOMER/auth/response/oauth2): paste it into <em>Return address</em> here</dd>
    </dl>
    <?php if (null !== $app): ?>
      <h3>Users and groups in vCenter</h3>
      <?php if (null === $lastPush): ?>
        <p class="muted">Not sent yet. They are sent every hour and after each directory sync, once the SCIM address and token are saved.</p>
      <?php else: ?>
        <p>Last sent <?= e(format_time($lastPush['at'])) ?>:
          <span class="status status-<?= $lastPush['ok'] ? 'success' : 'failure' ?>"><?= $lastPush['ok'] ? 'ok' : count($lastPush['errors']) . ' error(s)' ?></span>
          <?= (int) $lastPush['created'] ?> created, <?= (int) $lastPush['updated'] ?> updated, <?= (int) $lastPush['disabled'] ?> disabled, <?= (int) $lastPush['groups'] ?> group(s).</p>
      <?php endif; ?>
      <form method="post" action="<?= e(route('sign-in-app-push')) ?>" class="inline">
        <?= csrf_field() ?><input type="hidden" name="id" value="<?= e($app['id']) ?>">
        <button type="submit" class="button"<?= empty($app['scim_url']) || empty($app['scim_token']) ? ' disabled' : '' ?>>Send users to vCenter now</button>
      </form>
    <?php endif; ?>
  <?php else: ?>
  <dl class="details">
    <dt>Issuer / discovery</dt><dd><code><?= e($discovery['issuer']) ?></code></dd>
    <dt>Scopes</dt><dd><code>openid profile email groups</code></dd>
    <dt>User name claim</dt><dd><code>preferred_username</code></dd>
    <dt>Groups claim</dt><dd><code>groups</code></dd>
  </dl>
  <?php endif; ?>
</section>
</div>
