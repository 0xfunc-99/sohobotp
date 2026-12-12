<?php defined('PORTAL_ROOT') || exit; ?>
<div class="alert alert-info" role="status">
  <?= $new ? 'Application added. ' : '' ?>The client secret is shown <strong>only once</strong>. Paste it into <?= e($app['name']) ?> now; if it is lost, make a new one.
</div>
<dl class="details">
  <dt>Client ID</dt><dd><code><?= e($app['client_id']) ?></code></dd>
  <dt>Client secret</dt><dd><p class="secret"><code><?= e($secret) ?></code></p></dd>
  <dt>Issuer / discovery</dt><dd><code><?= e($discovery['issuer']) ?></code></dd>
  <dt>Scopes</dt><dd><code>openid profile email groups</code></dd>
</dl>
<div class="actions"><a class="button-primary" href="<?= e(route('sign-in-apps')) ?>">Done</a></div>
