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
    <table id="nkSecTbl">
      <thead><tr><th>Timestamp (UTC)</th><th>Action</th><th>Detail</th><th>Source IP</th></tr></thead>
      <tbody>
        <?php if (empty($user_audits)): ?>
          <tr><td colspan="4" style="color:var(--muted);">No security events recorded yet.</td></tr>
        <?php else: foreach ($user_audits as $a): ?>
          <tr class="nk-sec-row">
            <td class="mono"><?= gmdate('Y-m-d H:i:s', (int)$a['created_at']) ?></td>
            <td><span class="pill" style="padding:2px 8px;font-size:11px;"><?= htmlspecialchars($a['action']) ?></span></td>
            <td class="mono"><?= htmlspecialchars((string)$a['detail']) ?></td>
            <td class="mono"><?= htmlspecialchars((string)$a['ip']) ?></td>
          </tr>
        <?php endforeach; endif; ?>
      </tbody>
    </table>
  </div>
  <div id="nkSecPag"></div>
</div>
<script>
(function(){
  function init(){
    var tbl=document.getElementById('nkSecTbl');
    if(!tbl||!window.nkCreatePaginator)return;
    var rows=[].slice.call(tbl.querySelectorAll('tbody tr.nk-sec-row'));
    if(!rows.length)return;
    window.nkCreatePaginator({
      mount:'nkSecPag',
      pageSize:10,
      getItems:function(){ return rows; },
      onPage:function(items, start, end){
        items.forEach(function(r, idx){ r.style.display=(idx>=start&&idx<end)?'':'none'; });
      }
    });
  }
  if(document.readyState==='loading'){ document.addEventListener('DOMContentLoaded', init); } else { init(); }
})();
</script>
<?php
nk_render_app_shell_end();
