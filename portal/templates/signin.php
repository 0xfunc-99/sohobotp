<?php defined('PORTAL_ROOT') || exit; ?>
<?php if ('password' === $step): ?>
  <p>Use your usual <strong>work</strong> user name and password. Next you type the code from your authenticator app.</p>
  <form method="post" action="signin.php" class="form">
    <?= csrf_field() ?><input type="hidden" name="step" value="password">
    <label>User name
      <input name="username" value="<?= e($username) ?>" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
    </label>
    <label>Password
      <input type="password" name="password" autocomplete="current-password" required>
    </label>
    <button type="submit" class="button-primary">Continue</button>
  </form>

<?php elseif ('code' === $step): ?>
  <p>Signed in as <strong><?= e($username) ?></strong>. Type the 6-digit code your authenticator app shows for <?= e(Portal\Config::brandName()) ?>, or one of your recovery codes.</p>
  <form method="post" action="signin.php" class="form">
    <?= csrf_field() ?><input type="hidden" name="step" value="code">
    <label>Code
      <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required autofocus>
    </label>
    <button type="submit" class="button-primary">Sign in</button>
  </form>

<?php elseif ('codeonly' === $step): ?>
  <p>Type your work user name and the 6-digit code your authenticator app shows for <?= e(Portal\Config::brandName()) ?>.</p>
  <form method="post" action="signin.php" class="form">
    <?= csrf_field() ?><input type="hidden" name="step" value="codeonly">
    <label>User name
      <input name="username" value="<?= e($username) ?>" autocomplete="username" autocapitalize="none" spellcheck="false" required<?= '' === $username ? ' autofocus' : '' ?>>
    </label>
    <label>Code
      <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required<?= '' !== $username ? ' autofocus' : '' ?>>
    </label>
    <button type="submit" class="button-primary">Sign in</button>
  </form>

<?php elseif ('denied' === $step || 'problem' === $step): ?>
  <div class="alert alert-info" role="status"><?= e($message) ?></div>

<?php elseif ('signedout' === $step): ?>
  <div class="alert alert-success" role="status">You are signed out of <?= e(Portal\Config::brandName()) ?>. The next application you open asks you to sign in again.</div>

<?php else: /* start: opened directly */ ?>
  <p>This page opens when an application asks you to sign in with <?= e(Portal\Config::brandName()) ?>. Open the application you want to use and choose to sign in there.</p>
<?php endif; ?>
<?php if (in_array($step, ['password', 'code', 'codeonly'], true)): ?>
  <form method="post" action="signin.php" class="inline">
    <?= csrf_field() ?><input type="hidden" name="step" value="cancel">
    <button type="submit" class="button-link">Cancel</button>
  </form>
  <p class="muted">Your password and code are only checked by <?= e(Portal\Config::brandName()) ?>: <?= e($app) ?> never sees them.</p>
<?php endif; ?>
