<?php defined('PORTAL_ROOT') || exit; ?>
<?php $on = static fn (string $k): string => !empty($input[$k]) ? ' checked' : ''; ?>
<?php $modes = static function (string $name) use ($input): string {
    $value = (string) $input[$name];
    $html = '<select name="' . e($name) . '">';
    foreach (Portal\Endpoints::CP_MODES as $digit => $label) {
        foreach (['e' => 'SohobOTP only', 'd' => 'other sign-in options too'] as $letter => $suffix) {
            $code = $digit . $letter;
            if ('3' === (string) $digit && 'd' === $letter) {
                continue;
            }
            $html .= '<option value="' . e($code) . '"' . ($value === $code ? ' selected' : '') . '>' . e('3' === (string) $digit ? $label : "$label, $suffix") . '</option>';
        }
    }
    return $html . '</select>';
}; ?>
<p class="back"><a href="<?= e(route('endpoint-groups')) ?>">← Endpoint groups</a></p>
<?php if (null === $group): ?>
  <section class="panel">
    <h2>Start from a template</h2>
    <p class="hint">Fills in the settings below; you can still change any of them before saving.</p>
    <div class="tiles template-picker">
      <?php foreach (Portal\Endpoints::TEMPLATES as $key => $t): ?>
        <a class="tile" href="<?= e(route('endpoint-group', ['template' => $key])) ?>"<?= $template === $key ? ' aria-current="true"' : '' ?>>
          <span><strong><?= e($t['label']) ?></strong><span><?= e($t['description']) ?></span></span>
        </a>
      <?php endforeach; ?>
    </div>
  </section>
<?php endif; ?>
<form method="post" action="<?= e(route('endpoint-group', null === $group ? [] : ['id' => $group['id']])) ?>" class="form narrow">
  <?= csrf_field() ?>
  <label>Name <input name="name" value="<?= e($input['name']) ?>" required maxlength="64" placeholder="Office laptops"></label>
  <label>Description <input name="description" value="<?= e($input['description']) ?>" maxlength="255"></label>
  <label>Check-in interval (seconds) <input name="checkin_interval" value="<?= (int) $input['checkin_interval'] ?>" inputmode="numeric">
    <small>How often agents ask for changes. An endpoint is shown offline after three missed check-ins.</small></label>
  <label>Agent version
    <select name="agent_version">
      <option value="">No automatic update</option>
      <?php foreach (Portal\AgentReleases::versions() as $version): ?><option value="<?= e($version) ?>"<?= $input['agent_version'] === $version ? ' selected' : '' ?>><?= e($version) ?></option><?php endforeach; ?>
    </select>
    <small>Machines with an older agent update themselves to this signed release (never downgraded). Releases are signed offline with your release key and added with <code>portal-admin.php agent-release-add</code>.
      <?php $rk = Portal\AgentReleases::fingerprint(); ?><?= '' !== $rk ? 'This portal only accepts releases signed with release key <code>' . e($rk) . '</code>.' : '<strong>No release key set on this portal</strong> (<code>portal-admin.php release-key-set</code>): uploads are not checked here, agents still check them.' ?>
      An agent built without a release key (0.2.0 and older downloads) cannot update itself: each computer's page says so.</small></label>
  <label class="choice"><input type="checkbox" name="tamper_protection" value="1"<?= $on('tamper_protection') ?>>
    <span><strong>Tamper protection</strong>: users who are administrators of their own computer cannot switch the two-factor sign-in off.
      The agent is only uninstalled with the computer's <strong>uninstall code</strong> (each computer has its own; you see it on the computer's page);
      on Windows its service cannot be stopped, disabled or deleted by an administrator and the Uninstall buttons of the agent and of SohobOTP Sign-in are hidden;
      SohobOTP Sign-in removed by hand, or settings changed by hand, are put back within a minute or two; and every attempt is reported on the computer's page and in the audit trail.
      Needs agent <?= e(Portal\Endpoints::TAMPER_MIN_AGENT) ?> or later; with <strong>Install and update SohobOTP Sign-in automatically</strong> below, a removed Sign-in is installed again.
      Turning this off (or moving the computer to a policy without it) lifts the protection at the computer's next check-in.</span></label>

  <fieldset>
    <legend>Linux (PAM → RADIUS)</legend>
    <label class="choice"><input type="checkbox" name="linux_enabled" value="1"<?= $on('linux_enabled') ?>><span><strong>Require a code on Linux machines</strong>. Turning it off removes the agent's PAM changes at the next check-in.</span></label>
    <label>RADIUS server group
      <select name="linux_radius_group_id">
        <option value="">—</option>
        <?php foreach ($radiusGroups as $rg): ?><option value="<?= e($rg['id']) ?>"<?= $input['linux_radius_group_id'] === $rg['id'] ? ' selected' : '' ?>><?= e($rg['name']) ?></option><?php endforeach; ?>
      </select>
      <small>Each Linux endpoint becomes a RADIUS client (its own address and secret) in this group, which sets the login policy.</small></label>
    <label>RADIUS servers <input name="linux_radius_servers" value="<?= e($input['linux_radius_servers']) ?>" placeholder="radius1.example.com, 10.0.0.6:1812">
      <small>In failover order. Empty: this portal's host name.</small></label>
    <label>Timeout per server (seconds) <input name="linux_timeout" value="<?= (int) $input['linux_timeout'] ?>" inputmode="numeric"></label>
    <div class="choices"><span>Protect</span>
      <?php foreach (Portal\Endpoints::LINUX_SERVICES as $value => $label): ?>
        <label class="choice"><input type="checkbox" name="linux_services[]" value="<?= e($value) ?>"<?= in_array($value, (array) $input['linux_services'], true) ? ' checked' : '' ?>><span><?= e($label) ?></span></label>
      <?php endforeach; ?>
    </div>
    <label>Users never asked for a code <input name="linux_excluded_users" value="<?= e($input['linux_excluded_users']) ?>" placeholder="backup, deploy">
      <small><code>root</code> is always excluded. Excluded users still need their normal password.</small></label>
    <label>Groups never asked for a code <input name="linux_excluded_groups" value="<?= e($input['linux_excluded_groups']) ?>">
      <small>Keep a local break-glass group so a RADIUS outage cannot lock everyone out.</small></label>
    <label class="choice"><input type="checkbox" name="linux_ssh_keys_need_code" value="1"<?= $on('linux_ssh_keys_need_code') ?>><span>SSH key logins also need the code</span></label>
    <label class="choice"><input type="checkbox" name="linux_require_message_authenticator" value="1"<?= $on('linux_require_message_authenticator') ?>><span>Require Message-Authenticator from these machines (only if all have pam_radius 2.0.1 or later)</span></label>
    <label class="choice"><input type="checkbox" name="linux_enrol_at_signin" value="1"<?= $on('linux_enrol_at_signin') ?>>
      <span><strong>Let users set up their code at sign-in</strong>: a local account of the computer without a SohobOTP user sees a QR code in its terminal (for example PuTTY) after typing the right password, scans it and types the first code. Its SohobOTP user is created then, and removed again if no right code is typed within <?= intdiv(Portal\LinuxEnrol::LIFETIME, 60) ?> minutes. Never for a name that already has a SohobOTP user. Until a user has done this, their password alone is enough to set up the code: turn it off once everyone has a code. Needs agent <?= e(Portal\LinuxEnrol::MIN_AGENT) ?> or later.</span></label>
  </fieldset>

  <fieldset>
    <legend>Windows (SohobOTP Sign-in)</legend>
    <label>Sign-in (console and Remote Desktop into this machine) <?= $modes('win_cpus_logon') ?>
      <small>Protects the machine itself: anyone signing in here, at the keyboard or by Remote Desktop, needs a code. Choose “SohobOTP only” on servers: with “other sign-in options too” the normal Windows password tile stays available and skips the code.</small></label>
    <label>Unlock <?= $modes('win_cpus_unlock') ?></label>
    <label>Credential prompts on this machine (UAC, Remote Desktop app, Run as) <?= $modes('win_cpus_credui') ?>
      <small>The “Enter your credentials” windows shown on this machine. When on, every Remote Desktop connection started here asks for a code, even to servers that ask for their own. Usually Off: protect each server with its own sign-in instead.</small></label>
    <label>Account never asked for a code <input name="win_excluded_account" value="<?= e($input['win_excluded_account']) ?>" placeholder="COMPUTER\breakglass">
      <small>One local break-glass account, DOMAIN\user or COMPUTER\user.</small></label>
    <label class="choice"><input type="checkbox" name="win_cache_enabled" value="1"<?= $on('win_cache_enabled') ?>>
      <span><strong>Offline cache</strong>: users who signed in on the machine can still sign in with a code when it is off the network. The machine then keeps a copy of their token secret: a stolen laptop carries it.</span></label>
    <label>Offline cache lifetime (days) <input name="win_cache_days" value="<?= (int) $input['win_cache_days'] ?>" inputmode="numeric"></label>
    <label>Unlock grace period (minutes) <input name="win_timeout_unlock" value="<?= (int) $input['win_timeout_unlock'] ?>" inputmode="numeric"><small>0: always ask on unlock.</small></label>
    <label>Remote Desktop reconnect grace period (minutes) <input name="win_timeout_reconnect" value="<?= (int) $input['win_timeout_reconnect'] ?>" inputmode="numeric">
      <small>After a sign-in with a code, the same user can reconnect to their own Remote Desktop session on this machine without a new code, from the same client address, for this many minutes (for example after a dropped connection). A new session or another computer always asks. 0: always ask. Up to 480. Needs SohobOTP Sign-in from this release.</small></label>
    <label class="choice"><input type="checkbox" name="win_signin_auto" value="1"<?= $on('win_signin_auto') ?>>
      <span><strong>Install and update SohobOTP Sign-in automatically</strong>: the agent installs SohobOTP Sign-in for the machine's processor (and the Visual C++ runtime it needs) right after it enrols, so a double-click on the downloaded agent sets up everything. When a newer Sign-in is added to the portal, these computers update at their next check-in.
        <?php if ([] === array_filter(array_keys($signinPackages), static fn (string $k): bool => str_starts_with($k, 'signin/'))): ?><br><strong>No installer on this portal yet:</strong> add them on <a href="<?= e(route('signin-packages')) ?>">Windows sign-in installers</a> first.
        <?php else: ?><br>On this portal: <?= e(implode(', ', array_map(static fn (string $k, array $p): string => Portal\SigninPackages::KINDS[$k]['label'] . ' ' . $p['version'], array_keys($signinPackages), $signinPackages))) ?> (<a href="<?= e(route('signin-packages')) ?>">Windows sign-in installers</a>).<?php endif; ?></span></label>
    <label class="choice"><input type="checkbox" name="win_enrol_at_signin" value="1"<?= $on('win_enrol_at_signin') ?>>
      <span><strong>Let users set up their code at sign-in</strong>: a user from Active Directory who has no authenticator yet sees a QR code on the Windows sign-in screen after typing the right password, scans it and types the first code. Only once per user (like the self-service page); an administrator can allow it again. Needs SohobOTP Sign-in from this release.</span></label>
    <label class="choice"><input type="checkbox" name="win_enrol_local" value="1"<?= $on('win_enrol_local') ?>>
      <span><strong>Also local Windows accounts</strong> (needs the box above): a local account of the computer (not Active Directory) without a code gets the QR code at sign-in too. The computer checks the Windows password itself; its SohobOTP user is created after the first right code. Only accounts the computer reported (Computers → the computer → Users on this computer), and never for a name that is a directory user. Needs SohobOTP Sign-in 1.0.3 or later.</span></label>
    <label>Server timeout (seconds) <input name="win_server_timeout" value="<?= (int) $input['win_server_timeout'] ?>" inputmode="numeric"></label>
    <label class="choice"><input type="checkbox" name="win_upn_format" value="1"<?= $on('win_upn_format') ?>><span>Send user names as user@domain (UPN)</span></label>
    <label>Default domain prefix <input name="win_default_prefix" value="<?= e($input['win_default_prefix']) ?>" maxlength="64"></label>
    <label class="choice"><input type="checkbox" name="win_without2fa" value="1"<?= $on('win_without2fa') ?>><span>Users without a token sign in without a code (migration only)</span></label>
    <label class="choice"><input type="checkbox" name="win_two_step_hide_otp" value="1"<?= $on('win_two_step_hide_otp') ?>><span>Ask for the code in a second step</span></label>
    <label class="choice"><input type="checkbox" name="win_two_step_send_password" value="1"<?= $on('win_two_step_send_password') ?>><span>Send the Windows password to the server (for "directory password + code")</span></label>
    <label>Text under the logo <input name="win_login_text" value="<?= e($input['win_login_text']) ?>" maxlength="100"></label>
    <label>Code field label <input name="win_otp_text" value="<?= e($input['win_otp_text']) ?>" maxlength="100"></label>
  </fieldset>
  <div class="actions">
    <button type="submit" class="button-primary">Save group</button>
    <a class="button-link" href="<?= e(route('endpoint-groups')) ?>">Cancel</a>
  </div>
</form>
