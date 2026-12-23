<?php
// NexusKing/server/security.php
// Dedicated Account Security & Audit History page

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_auth();

$payload_count = (int)$pdo->query('SELECT COUNT(*) FROM payloads')->fetchColumn();
$astmt = $pdo->prepare('SELECT action, detail, ip, created_at FROM audit_logs WHERE username = ? ORDER BY id DESC LIMIT 25');
$astmt->execute([$current_user['username']]);
$user_audits = $astmt->fetchAll();

nk_render_head('Security & Audit — NexusKing');
nk_render_app_shell_start('security', 'Security & Audit Telemetry', $payload_count);
?>
<div class="card">
  <h3>Account Security &amp; Audit History</h3>
  <div class="table-wrap" style="margin-top:14px;">
    <table>
      <thead><tr><th>Timestamp (UTC)</th><th>Action</th><th>Detail</th><th>Source IP</th></tr></thead>
      <tbody>
        <?php if (empty($user_audits)): ?>
          <tr><td colspan="4" style="color:var(--muted);">No security events recorded yet.</td></tr>
        <?php else: foreach ($user_audits as $a): ?>
          <tr>
            <td class="mono"><?= gmdate('Y-m-d H:i:s', (int)$a['created_at']) ?></td>
            <td><span class="pill" style="padding:2px 8px;font-size:11px;"><?= htmlspecialchars($a['action']) ?></span></td>
            <td class="mono"><?= htmlspecialchars((string)$a['detail']) ?></td>
            <td class="mono"><?= htmlspecialchars((string)$a['ip']) ?></td>
          </tr>
        <?php endforeach; endif; ?>
      </tbody>
    </table>
  </div>
</div>
<?php
nk_render_app_shell_end();
