<?php defined('PORTAL_ROOT') || exit; ?>
<div class="alert alert-info" role="status">
  <?= $new ? 'Application added. ' : '' ?>The client secret is shown <strong>only once</strong>. Paste it into <?= e($app['name']) ?> now; if it is lost, make a new one.
</div>
<?php if ('vcenter' === ($app['kind'] ?? 'generic')): ?>
<p>In vCenter's identity provider wizard (provider type <strong>PingFederate</strong>):</p>
<dl class="details">
  <dt>Client identifier</dt><dd><code><?= e($app['client_id']) ?></code></dd>
  <dt>Shared secret</dt><dd><p class="secret"><code><?= e($secret) ?></code></p></dd>
  <dt>OpenID address</dt><dd><code><?= e($discovery['issuer']) ?>/.well-known/openid-configuration</code></dd>
  <dt>Domain name</dt><dd><code><?= e((string) ($app['domain'] ?? '')) ?></code></dd>
</dl>
<p>Then, in vCenter, under User Provisioning, press <strong>Generate</strong> and paste the SCIM address and token into this application's page.</p>
<div class="actions"><a class="button-primary" href="<?= e(route('sign-in-app', ['id' => $app['id']])) ?>">Continue to the application</a></div>
<?php else: ?>
<dl class="details">
  <dt>Client ID</dt><dd><code><?= e($app['client_id']) ?></code></dd>
  <dt>Client secret</dt><dd><p class="secret"><code><?= e($secret) ?></code></p></dd>
  <dt>Issuer / discovery</dt><dd><code><?= e($discovery['issuer']) ?></code></dd>
  <dt>Scopes</dt><dd><code>openid profile email groups</code></dd>
</dl>
<div class="actions"><a class="button-primary" href="<?= e(route('sign-in-apps')) ?>">Done</a></div>
<?php endif; ?>
