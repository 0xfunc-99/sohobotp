<?php defined('PORTAL_ROOT') || exit; ?>
<p class="back"><a href="<?= e(route('websites')) ?>">← Websites</a></p>
<?php if (null !== $error): ?><div class="alert alert-error" role="alert"><?= e($error) ?></div><?php endif; ?>
<form method="post" action="<?= e(route('website', null === $site ? [] : ['id' => $site['id']])) ?>" class="form narrow">
  <?= csrf_field() ?>
  <label>Name <input name="name" value="<?= e($input['name']) ?>" maxlength="80" required placeholder="CRM">
    <small>Shown on the sign-in page.</small></label>
  <label>Address people open <input name="host" value="<?= e($input['host']) ?>" maxlength="253" required placeholder="crm.example.com">
    <small>A name in DNS that points to the login gateway (no https://). It must not be the real website's own name.</small></label>
  <label>Real address of the website <input name="upstream" value="<?= e($input['upstream']) ?>" maxlength="300" required placeholder="http://10.0.0.15:8080">
    <small>Where the gateway finds the website: http:// or https://, a name or IP address and a port, no path. Block every other way to reach it.</small></label>
  <label class="choice"><input type="checkbox" name="verify_tls" value="1"<?= $input['verify_tls'] ? ' checked' : '' ?>>
    <span>The real address is https:// with a certificate the gateway trusts (otherwise the gateway does not check it)</span></label>

  <fieldset>
    <legend>Who may open it</legend>
    <label class="choice"><input type="checkbox" name="everyone" value="1"<?= $input['everyone'] ? ' checked' : '' ?>>
      <span>Every SohobOTP user</span></label>
    <label>Or these groups (from Active Directory; comma separated)
      <input name="groups" value="<?= e($input['groups']) ?>" placeholder="Finance, IT admins"></label>
    <label>And these users (comma separated)
      <textarea name="users" rows="2" placeholder="alice, bob"><?= e($input['users']) ?></textarea></label>
  </fieldset>

  <fieldset>
    <legend>Sign-in</legend>
    <label class="choice"><input type="checkbox" name="password" value="1"<?= $input['password'] ? ' checked' : '' ?>>
      <span>Ask for the directory (AD) password as well as the code. Recommended. Off: the code alone, for websites that ask for a password themselves.</span></label>
    <label>Send the user name to the website in this header (optional) <input name="user_header" value="<?= e($input['user_header']) ?>" maxlength="64" placeholder="X-WEBAUTH-USER">
      <small>For websites that trust a header to sign people in (Grafana: X-WEBAUTH-USER). Every request also carries X-SohobOTP-User.</small></label>
  </fieldset>

  <label>Description <input name="description" value="<?= e($input['description']) ?>" maxlength="255"></label>
  <label class="choice"><input type="checkbox" name="enabled" value="1"<?= $input['enabled'] ? ' checked' : '' ?>>
    <span>On (off: the gateways stop serving this website)</span></label>
  <div class="actions">
    <button type="submit" class="button-primary"><?= null === $site ? 'Add website' : 'Save' ?></button>
    <a class="button-link" href="<?= e(route('websites')) ?>">Cancel</a>
  </div>
</form>
