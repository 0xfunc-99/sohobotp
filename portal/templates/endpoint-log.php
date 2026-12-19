<?php defined('PORTAL_ROOT') || exit; ?>
<p class="back"><a href="<?= e(route('endpoints')) ?>">← Computers</a></p>
<section class="panel">
  <div class="toolbar">
    <h2>Activity log</h2>
    <input type="search" class="search" placeholder="Search this list" data-filter-table="activity-table" aria-label="Search this list">
    <a class="button" href="<?= e(route('endpoint-log', array_filter($filters))) ?>">Refresh</a>
  </div>
  <p class="hint">What the agents, SohobOTP Sign-in and this portal said to each other. If a computer is missing here, its requests do not reach the portal: check its network, firewall and the portal address.</p>
  <form method="get" action="index.php" class="filters" data-auto-submit>
    <input type="hidden" name="r" value="endpoint-log">
    <label>Computer
      <select name="id">
        <option value="">All</option>
        <?php foreach ($names as $id => $computer): ?><option value="<?= e((string) $id) ?>"<?= $filters['id'] === (string) $id ? ' selected' : '' ?>><?= e($computer['name'] . ' (' . (Portal\Endpoints::OS[$computer['os']] ?? $computer['os']) . ')') ?></option><?php endforeach; ?>
        <option value="<?= e(Portal\AgentLog::UNKNOWN) ?>"<?= Portal\AgentLog::UNKNOWN === $filters['id'] ? ' selected' : '' ?>>Unknown computers</option>
      </select>
    </label>
    <label>What
      <select name="kind">
        <option value="">All</option>
        <?php foreach (Portal\AgentLog::KINDS as $value => $label): ?><option value="<?= e($value) ?>"<?= $filters['kind'] === $value ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
      </select>
    </label>
    <label>Result
      <select name="result">
        <option value="">All</option>
        <?php foreach (Portal\AgentLog::RESULTS as $value => $label): ?><option value="<?= e($value) ?>"<?= $filters['result'] === $value ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
      </select>
    </label>
    <noscript><button type="submit" class="button-small">Filter</button></noscript>
    <?php if ([] !== array_filter($filters)): ?><a href="<?= e(route('endpoint-log')) ?>" class="button-link">Clear</a><?php endif; ?>
  </form>
  <?php $activity = $lines; $computers = $names; require PORTAL_ROOT . '/templates/partials/activity-table.php'; ?>
  <p class="hint"><?= $total > count($lines) ? 'The newest ' . count($lines) . ' of ' . (int) $total . ' entries. ' : '' ?>The portal keeps the last <?= Portal\AgentLog::KEEP ?> entries of each computer. Changes made by administrators are in the audit trail.</p>
</section>
