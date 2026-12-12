<?php defined('PORTAL_ROOT') || exit; ?>
<section class="panel">
  <div class="toolbar">
    <h2>Applications (<?= count($apps) ?>)</h2>
    <?php if ($canManage): ?><a class="button-primary toolbar-end" href="<?= e(route('sign-in-app')) ?>">+ Add an application</a><?php endif; ?>
  </div>
  <div class="table-wrap">
    <table class="table">
      <thead><tr><th>Application</th><th>Client ID</th><th>Who may sign in</th><th>Sign-in</th><?php if ($canManage): ?><th></th><?php endif; ?></tr></thead>
      <tbody>
        <?php foreach ($apps as $a): ?>
          <tr>
            <td><strong><?= e($a['name']) ?></strong><?= $a['enabled'] ? '' : ' <span class="status status-failure">off</span>' ?>
              <?php if ('' !== $a['description']): ?><br><span class="muted"><?= e($a['description']) ?></span><?php endif; ?></td>
            <td><code><?= e($a['client_id']) ?></code></td>
            <td><?php if ($a['everyone']): ?>Every SohobOTP user<?php else: ?>
              <?= [] !== $a['groups'] ? 'Groups: ' . e(implode(', ', $a['groups'])) : '' ?>
              <?= [] !== $a['groups'] && [] !== $a['users'] ? '<br>' : '' ?>
              <?= [] !== $a['users'] ? e(count($a['users']) . ' user' . (1 === count($a['users']) ? '' : 's')) . ' by name' : '' ?>
            <?php endif; ?></td>
            <td><?= $a['password'] ? 'Password + code' : 'Code only' ?></td>
            <?php if ($canManage): ?>
              <td class="row-actions">
                <a class="button-small" href="<?= e(route('sign-in-app', ['id' => $a['id']])) ?>">Edit</a>
                <form method="post" action="<?= e(route('sign-in-app-delete')) ?>" class="inline" data-confirm="Remove <?= e($a['name']) ?>? People can no longer sign in to it with SohobOTP.">
                  <?= csrf_field() ?><input type="hidden" name="id" value="<?= e($a['id']) ?>">
                  <button type="submit" class="button-small button-danger">Remove</button>
                </form>
              </td>
            <?php endif; ?>
          </tr>
        <?php endforeach; ?>
        <?php if ([] === $apps): ?><tr><td colspan="5" class="empty">No applications yet. Add the first one: its name and the return address its OpenID Connect settings show.</td></tr><?php endif; ?>
      </tbody>
    </table>
  </div>
</section>

<div class="wide-2">
  <section class="panel">
    <h2>Addresses for the applications</h2>
    <p class="hint">Most applications only need the first one (the issuer, or "discovery URL"): they read the others from it.</p>
    <dl class="details">
      <dt>Issuer</dt><dd><code><?= e($discovery['issuer']) ?></code></dd>
      <dt>Discovery URL</dt><dd><code><?= e($discovery['issuer']) ?>/.well-known/openid-configuration</code></dd>
      <dt>Authorization</dt><dd><code><?= e($discovery['authorization_endpoint']) ?></code></dd>
      <dt>Token</dt><dd><code><?= e($discovery['token_endpoint']) ?></code></dd>
      <dt>User info</dt><dd><code><?= e($discovery['userinfo_endpoint']) ?></code></dd>
      <dt>Keys (JWKS)</dt><dd><code><?= e($discovery['jwks_uri']) ?></code></dd>
      <dt>Sign-out</dt><dd><code><?= e($discovery['end_session_endpoint']) ?></code></dd>
      <dt>Scopes</dt><dd><code>openid profile email groups</code></dd>
    </dl>
  </section>

  <section class="panel">
    <h2>Settings</h2>
    <form method="post" action="<?= e(route('sign-in-apps')) ?>" class="form narrow">
      <?= csrf_field() ?>
      <label>Public address of this portal <input name="public_url" value="<?= e($settings['public_url']) ?>" maxlength="300" placeholder="https://sohobotp.example.com"<?= $canManage ? '' : ' disabled' ?>>
        <small>The address users and applications reach it at. Empty: the address this page was opened with. Set it before connecting applications: changing it later breaks them.</small></label>
      <label>Stay signed in (hours) <input name="hours" value="<?= e((string) $settings['hours']) ?>" inputmode="numeric" maxlength="2" required<?= $canManage ? '' : ' disabled' ?>>
        <small>1-24. Signed in once, the next application lets people in without asking again for this long.</small></label>
      <?php if ($canManage): ?><div class="actions"><button type="submit" class="button-primary">Save</button></div><?php endif; ?>
    </form>
  </section>
</div>

<section class="panel">
  <h2>How it works</h2>
  <ol>
    <li>Someone opens the application (vCenter, Grafana…). It sends them to the <strong><?= e(Portal\Config::brandName()) ?> sign-in page</strong>.</li>
    <li>They type their directory (AD) user name and password, then the code from their authenticator app.</li>
    <li><?= e(Portal\Config::brandName()) ?> sends them back with a one-time ticket. The application swaps it, with its client secret, for their user name, name, email and groups.</li>
  </ol>
  <p>The password and code are only ever typed on the <?= e(Portal\Config::brandName()) ?> page: the application never sees them. Every sign-in is in the audit trail.</p>
</section>
