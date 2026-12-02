<?php defined('PORTAL_ROOT') || exit; ?>
<?php if ([] === $gateways): ?>
  <div class="alert alert-info" role="status">
    No login gateway can use this list yet. Create an API key with the permissions <code>auth.login</code> and <code>gateway.read</code>
    (<a href="<?= e(route('api-keys')) ?>">API keys</a>), then start the gateway with it (see “How it works” below).
  </div>
<?php endif; ?>

<section class="panel">
  <div class="toolbar">
    <h2>Websites (<?= count($sites) ?>)</h2>
    <form method="get" action="index.php" class="inline" role="search">
      <input type="hidden" name="r" value="websites">
      <input type="search" name="q" value="<?= e($query) ?>" class="search" placeholder="Search name or address" aria-label="Search websites">
    </form>
    <?php if ($canManage): ?><a class="button-primary" href="<?= e(route('website')) ?>">+ Add a website</a><?php endif; ?>
  </div>
  <div class="table-wrap">
    <table class="table">
      <thead><tr><th>Website</th><th>Address on the gateway</th><th>Real address</th><th>Who may open it</th><th>Sign-in</th><?php if ($canManage): ?><th></th><?php endif; ?></tr></thead>
      <tbody>
        <?php foreach ($shown as $s): ?>
          <tr>
            <td><strong><?= e($s['name']) ?></strong><?= $s['enabled'] ? '' : ' <span class="status status-failure">off</span>' ?>
              <?php if ('' !== $s['description']): ?><br><span class="muted"><?= e($s['description']) ?></span><?php endif; ?></td>
            <td><code>https://<?= e($s['host']) ?></code></td>
            <td><code><?= e($s['upstream']) ?></code></td>
            <td><?php if ($s['everyone']): ?>Every SohobOTP user<?php else: ?>
              <?= [] !== $s['groups'] ? 'Groups: ' . e(implode(', ', $s['groups'])) : '' ?>
              <?= [] !== $s['groups'] && [] !== $s['users'] ? '<br>' : '' ?>
              <?= [] !== $s['users'] ? e(count($s['users']) . ' user' . (1 === count($s['users']) ? '' : 's')) . ' by name' : '' ?>
            <?php endif; ?></td>
            <td><?= $s['password'] ? 'Password + code' : 'Code only' ?></td>
            <?php if ($canManage): ?>
              <td class="row-actions">
                <a class="button-small" href="<?= e(route('website', ['id' => $s['id']])) ?>">Edit</a>
                <form method="post" action="<?= e(route('website-delete')) ?>" class="inline" data-confirm="Remove the website <?= e($s['name']) ?> from the gateways? People can no longer open it through the gateway.">
                  <?= csrf_field() ?><input type="hidden" name="id" value="<?= e($s['id']) ?>">
                  <button type="submit" class="button-small button-danger">Remove</button>
                </form>
              </td>
            <?php endif; ?>
          </tr>
        <?php endforeach; ?>
        <?php if ([] === $shown): ?><tr><td colspan="6" class="empty"><?= [] === $sites ? 'No websites yet. Add the first one: its name, the address people will open, and where the real website is.' : 'No website matches the search.' ?></td></tr><?php endif; ?>
      </tbody>
    </table>
  </div>
</section>

<div class="wide-2">
  <section class="panel">
    <h2>One sign-in for all websites</h2>
    <?php if (null !== $error): ?><div class="alert alert-error" role="alert"><?= e($error) ?></div><?php endif; ?>
    <p class="hint">With a sign-in address, people type their password and code once on it, and then open every website they are allowed on
      without signing in again until the session ends. Without one, each website asks by itself.</p>
    <form method="post" action="<?= e(route('websites')) ?>" class="form narrow">
      <?= csrf_field() ?>
      <label>Sign-in address <input name="login_host" value="<?= e($settings['login_host']) ?>" maxlength="253" placeholder="login.example.com"<?= $canManage ? '' : ' disabled' ?>>
        <small>A name in DNS that points to the gateway, like the websites. Empty: no single sign-on.</small></label>
      <label>Session length (hours) <input name="hours" value="<?= e((string) $settings['hours']) ?>" inputmode="numeric" maxlength="2" required<?= $canManage ? '' : ' disabled' ?>>
        <small>1-24. After it, people sign in again.</small></label>
      <?php if ($canManage): ?><div class="actions"><button type="submit" class="button-primary">Save</button></div><?php endif; ?>
    </form>
  </section>

  <section class="panel">
    <h2>How it works</h2>
    <ol>
      <li>Each website gets an address that points to the <strong>login gateway</strong> in DNS (for example a wildcard <code>*.apps.example.com</code>).
        The real website must be reachable only from the gateway (firewall).</li>
      <li>Someone opens the address. The gateway asks for their <strong>user name, directory password and SohobOTP code</strong> — the same code as at the
        Windows sign-in — and checks them with this portal.</li>
      <li>With a right password and code, and a user allowed on the website, the request goes through to the real website.</li>
    </ol>
    <p>Start the gateway with an API key that has <code>auth.login</code> and <code>gateway.read</code>; it downloads this list every minute:</p>
    <pre><code>docker run -d --name sohobotp-gateway -p 443:443 -p 80:80 \
  -e SOHOBOTP_PORTAL=https://<?= e((string) ($_SERVER['HTTP_HOST'] ?? 'portal')) ?> -e SOHOBOTP_GATEWAY_SOURCE=portal \
  -e SOHOBOTP_API_KEY_FILE=/run/secrets/key -v /path/to/key:/run/secrets/key:ro \
  -e SOHOBOTP_TLS_CERT=/certs/wildcard.pem -e SOHOBOTP_TLS_KEY=/certs/wildcard.key -v /path/to/certs:/certs:ro \
  -v sohobotp-gateway-data:/data sohobotp-gateway</code></pre>
  </section>
</div>
