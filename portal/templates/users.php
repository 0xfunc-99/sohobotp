<?php defined('PORTAL_ROOT') || exit; ?>
<?php
$ago = static function (?int $at): string {
    if (null === $at) {
        return 'Never';
    }
    $s = max(0, time() - $at);
    return match (true) {
        $s < 60 => 'Just now',
        $s < 3600 => intdiv($s, 60) . ' min ago',
        $s < 86400 => intdiv($s, 3600) . ' h ago',
        $s < 2 * 86400 => 'Yesterday',
        $s < 30 * 86400 => intdiv($s, 86400) . ' days ago',
        default => gmdate('Y-m-d', $at),
    };
};
$icons = ['domain' => 'M3 21h18M5 21V7l7-4 7 4v14M9 9h1M9 13h1M9 17h1M14 9h1M14 13h1M14 17h1', 'computer' => 'M4 5h16v11H4zM9 20h6M12 16v4', 'local' => 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM5 21a7 7 0 0 1 14 0'];
$seen = [];
?>
<form method="get" action="index.php" class="toolbar" role="search">
  <input type="hidden" name="r" value="users">
  <?php if ('' !== $status): ?><input type="hidden" name="status" value="<?= e($status) ?>"><?php endif; ?>
  <input type="search" name="q" value="<?= e($q) ?>" class="search" placeholder="Search name, login or email" aria-label="Search users">
  <button type="submit" class="button">Search</button>
  <?php if ('' !== $q || '' !== $status): ?><a class="button-link" href="<?= e(route('users')) ?>">Clear</a><?php endif; ?>
  <?php if (Portal\Roles::can($me['role'], 'directory.manage')): ?><a class="button toolbar-end" href="<?= e(route('self-service')) ?>">Self-service set-up</a><?php endif; ?>
  <?php if ($canCreate): ?><a class="button-primary" href="<?= e(route('user-new')) ?>">+ New user</a><?php endif; ?>
</form>

<nav class="chips" aria-label="Show users">
  <?php foreach ($chips as $chip): ?>
    <a class="chip<?= $chip['status'] === $status ? ' chip-on' : '' ?>" href="<?= e(route('users', array_filter(['q' => $q, 'status' => $chip['status']]))) ?>"<?= $chip['status'] === $status ? ' aria-current="true"' : '' ?>><?= e($chip['label']) ?> <span class="chip-count"><?= (int) $chip['count'] ?></span></a>
  <?php endforeach; ?>
</nav>

<form method="post" action="<?= e(route('user-bulk')) ?>" data-confirm="Apply this action to the selected users?">
  <?= csrf_field() ?>
  <input type="hidden" name="q" value="<?= e($q) ?>">
  <input type="hidden" name="status" value="<?= e($status) ?>">
  <?php if ([] !== $bulk && [] !== $groups): ?>
    <div class="toolbar bulk-bar">
      <select name="op" aria-label="Action for selected users">
        <option value="">With selected…</option>
        <?php foreach ($bulk as $op): ?><option value="<?= e($op) ?>"><?= e(Portal\UsersController::BULK_LABELS[$op] ?? ucfirst($op)) ?></option><?php endforeach; ?>
      </select>
      <button type="submit" class="button">Apply</button>
    </div>
  <?php endif; ?>

  <?php if ([] === $groups): ?>
    <div class="table-wrap"><table class="table"><tbody><tr><td class="empty"><?= '' !== $q || '' !== $status ? 'No user matches this filter.' : 'No users yet. Create one, or connect a directory to sync them.' ?></td></tr></tbody></table></div>
  <?php endif; ?>

  <?php foreach ($groups as $i => $g): ?>
    <details class="user-group" open>
      <summary>
        <svg class="user-group-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="<?= e($icons[$g['kind']]) ?>"/></svg>
        <span class="user-group-name">
          <strong><?= e($g['label']) ?></strong>
          <span class="muted"><?= e($g['sub']) ?></span>
        </span>
        <?php if (null !== $g['href']): ?><a class="user-group-link" href="<?= e($g['href']) ?>">Computer details</a><?php endif; ?>
        <span class="user-group-count"><?= count($g['users']) ?> user<?= 1 === count($g['users']) ? '' : 's' ?></span>
      </summary>
      <div class="table-wrap">
        <table class="table users-table" id="users-group-<?= (int) $i ?>">
          <thead>
            <tr>
              <?php if ([] !== $bulk): ?><th class="col-check"><input type="checkbox" data-check-all="users-group-<?= (int) $i ?>" aria-label="Select all in <?= e($g['label']) ?>"></th><?php endif; ?>
              <th>Person</th><th class="col-groups">Groups</th><th class="col-signin">Sign-in</th><th class="col-last">Last sign-in</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($g['users'] as $u): ?>
              <?php
                $name = trim((string) ($u['display_name'] ?: $u['description']));
                if (0 === strcasecmp($name, $u['user']) || preg_match('/^' . preg_quote($u['user'], '/') . ' on /i', $name)) {
                    $name = '';
                }
                $sub = implode(' · ', array_filter([$name, (string) $u['email']], 'strlen'));
                $tags = array_filter(array_map('trim', preg_split('/[,;]/', (string) $u['group'])), 'strlen');
                [$state, $class] = match (true) {
                    !$u['enabled'] => ['Disabled', ''],
                    (bool) $u['locked'] => ['Locked', 'status-denied'],
                    (bool) $u['ready'] => ['Ready', 'status-success'],
                    default => ['Not set up yet', 'status-failure'],
                };
                $first = !isset($seen[$u['user']]);
                $seen[$u['user']] = true;
              ?>
              <tr>
                <?php if ([] !== $bulk): ?><td><?php if ($first): ?><input type="checkbox" name="users[]" value="<?= e($u['user']) ?>" aria-label="Select <?= e($u['user']) ?>"><?php endif; ?></td><?php endif; ?>
                <td class="person">
                  <a href="<?= e(route('user', ['u' => $u['user']])) ?>"><?= e($u['user']) ?></a>
                  <?php if ('' !== $sub): ?><span class="muted"><?= e($sub) ?></span><?php endif; ?>
                </td>
                <td><?php foreach ($tags as $tag): ?><span class="badge"><?= e($tag) ?></span> <?php endforeach; ?><?php if ([] === $tags): ?><span class="muted">—</span><?php endif; ?></td>
                <td><span class="status <?= e($class) ?>"><?= e($state) ?></span><?php if ('' !== $u['token']): ?> <span class="muted">key fob <?= e($u['token']) ?></span><?php endif; ?></td>
                <td class="muted" title="<?= e(format_time($u['last_login'])) ?>"><?= e($ago($u['last_login'])) ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </details>
  <?php endforeach; ?>
</form>

<?php if ($pages > 1): ?>
  <nav class="pager" aria-label="Pages">
    <?php $query = array_filter(['q' => $q, 'status' => $status]); ?>
    <?php if ($page > 1): ?><a href="<?= e(route('users', $query + ['page' => $page - 1])) ?>">← Previous</a><?php endif; ?>
    <span>Page <?= (int) $page ?> of <?= (int) $pages ?></span>
    <?php if ($page < $pages): ?><a href="<?= e(route('users', $query + ['page' => $page + 1])) ?>">Next →</a><?php endif; ?>
  </nav>
<?php endif; ?>
