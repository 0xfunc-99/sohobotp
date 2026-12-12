<?php defined('PORTAL_ROOT') || exit; ?>
<?php
  $icon = require PORTAL_ROOT . '/templates/partials/icons.php';
  $asset = static fn (string $file): string => 'assets/' . $file . '?v=' . (int) @filemtime(PORTAL_ROOT . '/assets/' . $file);
  $credit = '© ' . e(Portal\Config::companyName());
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title><?= e($title ?? 'Sign in') ?> · <?= e(Portal\Config::brandName()) ?></title>
  <link rel="icon" type="image/png" href="assets/brand-icon.png">
  <link rel="stylesheet" href="<?= e($asset('portal.css')) ?>">
  <script src="<?= e($asset('portal.js')) ?>"></script>
</head>
<body class="auth">
  <aside class="auth-aside">
    <p class="auth-brand">
      <img src="assets/brand-icon.png" alt="" width="48" height="48">
      <span><span class="auth-brand-name"><?= e(Portal\Config::brandName()) ?></span><span class="auth-brand-by">by <?= e(Portal\Config::companyName()) ?></span></span>
    </p>
    <?php if (!empty($signIn)): ?>
    <div class="auth-pitch">
      <p class="auth-headline">One sign-in for your work applications</p>
      <p>Your work password and a 6-digit code from your phone. Signed in once, the next application lets you straight in.</p>
    </div>
    <?php elseif (!empty($selfService)): ?>
    <div class="auth-pitch">
      <p class="auth-headline">Your sign-in code, in three steps</p>
      <p>From now on, signing in at work asks for your password and a 6-digit code from your phone.</p>
      <ol class="auth-points auth-steps">
        <li><span>Sign in with your usual work user name and password.</span></li>
        <li><span>Scan the QR code with Google Authenticator or Microsoft Authenticator.</span></li>
        <li><span>Type the 6-digit code the app shows. Done.</span></li>
      </ol>
    </div>
    <?php else: ?>
    <div class="auth-pitch">
      <p class="auth-headline">Secure sign-in, managed in one place</p>
      <p>Two-factor authentication for VPNs, Wi-Fi, servers and Windows sign-in.</p>
      <ul class="auth-points">
        <li><?= $icon('users') ?><span>Users and authenticators, synchronised from Active Directory or LDAP</span></li>
        <li><?= $icon('radius') ?><span>RADIUS for VPNs, firewalls and network devices</span></li>
        <li><?= $icon('endpoints') ?><span>Agents for Windows and Linux machines</span></li>
        <li><?= $icon('audit') ?><span>Every change recorded in a tamper-evident audit trail</span></li>
      </ul>
    </div>
    <?php endif; ?>
    <p class="powered"><?= $credit ?></p>
  </aside>
  <main class="auth-main">
    <div class="auth-card">
      <p class="card-brand"><img src="assets/brand-icon.png" alt="" width="36" height="36"><span><?= e(Portal\Config::brandName()) ?></span></p>
      <h1><?= e($title ?? '') ?></h1>
      <p class="auth-product"><?= e(Portal\Config::brandName()) ?> <?= !empty($signIn) ? 'sign-in' : (empty($selfService) ? 'management portal' : 'sign-in code set-up') ?></p>
      <?php require PORTAL_ROOT . '/templates/partials/flashes.php'; ?>
      <?= $content ?>
    </div>
    <p class="powered"><?= $credit ?></p>
  </main>
</body>
</html>
