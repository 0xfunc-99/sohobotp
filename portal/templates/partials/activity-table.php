<?php defined('PORTAL_ROOT') || exit; ?>
<?php /* $activity: lines from AgentLog; $computers: id => {name, os} to show the computer column, or null */ ?>
<?php $resultClass = ['ok' => 'success', 'info' => 'info', 'problem' => 'failure']; ?>
<div class="table-wrap">
  <table class="table activity-table" id="activity-table">
    <thead><tr><th>Time (UTC)</th><?php if (null !== $computers): ?><th>Computer</th><?php endif; ?><th>What</th><th>Result</th><th>Details</th><th>From</th></tr></thead>
    <tbody>
      <?php foreach ($activity as $line): ?>
        <tr>
          <td class="nowrap"><?= e(gmdate('Y-m-d H:i:s', $line['at'])) ?></td>
          <?php if (null !== $computers): $computer = $computers[$line['endpoint']] ?? null; ?>
            <td><?php if (null === $computer): ?><span class="muted">Unknown computer</span><?php else: ?><a href="<?= e(route('endpoint', ['id' => $line['endpoint']])) ?>"><?= e($computer['name']) ?></a><br><span class="muted"><?= e(Portal\Endpoints::OS[$computer['os']] ?? $computer['os']) ?></span><?php endif; ?></td>
          <?php endif; ?>
          <td><?= e(Portal\AgentLog::KINDS[$line['kind']] ?? $line['kind']) ?></td>
          <td><span class="status status-<?= e($resultClass[$line['result']] ?? 'info') ?>"><?= e(Portal\AgentLog::RESULTS[$line['result']] ?? $line['result']) ?></span></td>
          <td class="activity-text"><?= e($line['text']) ?><?php if ($line['count'] > 1): ?><br><span class="muted"><?= (int) $line['count'] ?> times since <?= e(gmdate('Y-m-d H:i', $line['first'])) ?></span><?php endif; ?></td>
          <td class="nowrap"><?= e($line['ip']) ?></td>
        </tr>
      <?php endforeach; ?>
      <?php if ([] === $activity): ?><tr><td colspan="<?= null !== $computers ? 6 : 5 ?>" class="empty">Nothing recorded yet.</td></tr><?php endif; ?>
    </tbody>
  </table>
</div>
