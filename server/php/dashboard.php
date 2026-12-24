<?php
// NexusKing/server/dashboard.php
// Dedicated Authenticated User Dashboard

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_auth();

$msg = '';
$err = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token.';
    } elseif (($_GET['act'] ?? $_POST['form_action'] ?? '') === 'reset_hwid') {
        $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        $pdo->prepare('UPDATE users SET hwid = NULL WHERE id = ?')->execute([(int)$current_user['id']]);
        $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
            ->execute([$current_user['username'], $ip, 'hwid_reset', 'self_service', time()]);
        $current_user['hwid'] = null;
        $msg = 'HWID binding cleared. Your next desktop client login will bind to the new machine.';
    }
}

$payload_count = (int)$pdo->query('SELECT COUNT(*) FROM payloads')->fetchColumn();
$astmt = $pdo->prepare('SELECT COUNT(*) FROM audit_logs WHERE username = ?');
$astmt->execute([$current_user['username']]);
$event_count = (int)$astmt->fetchColumn();

$udays = [];
for ($i = 6; $i >= 0; $i--) {
    $dk = gmdate('Y-m-d', strtotime("-{$i} days"));
    $udays[$dk] = ['label' => gmdate('M j', strtotime("-{$i} days")), 'count' => 0];
}
$usince = strtotime('-6 days midnight UTC');
$udstmt = $pdo->prepare('SELECT created_at FROM audit_logs WHERE username = ? AND created_at >= ?');
$udstmt->execute([$current_user['username'], $usince]);
foreach ($udstmt->fetchAll() as $row) {
    $dk = gmdate('Y-m-d', (int)$row['created_at']);
    if (isset($udays[$dk])) {
        $udays[$dk]['count']++;
    }
}
$uday_list = array_values($udays);
$umax_day  = max(1, ...array_map(static fn($d) => $d['count'], $uday_list));

nk_render_head('Dashboard — NexusKing');
nk_render_app_shell_start('dashboard', 'Dashboard Overview', $payload_count);
?>
<?php if ($err): ?><div class="alert alert-err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
<?php if ($msg): ?><div class="alert alert-ok"><?= htmlspecialchars($msg) ?></div><?php endif; ?>

<div class="kpi-grid">
  <div class="kpi">
    <div class="kpi-lbl">Subscription Tier</div>
    <div class="kpi-val" style="color:var(--gold);"><?= htmlspecialchars($current_user['tier']) ?></div>
  </div>
  <div class="kpi">
    <div class="kpi-lbl">HWID Lock Status</div>
    <div class="kpi-val" style="color:<?= $current_user['hwid'] ? 'var(--ok)' : 'var(--muted)' ?>;">
      <?= $current_user['hwid'] ? 'Bound' : 'Unbound' ?>
    </div>
  </div>
  <div class="kpi">
    <div class="kpi-lbl">Available Payloads</div>
    <div class="kpi-val"><?= $payload_count ?></div>
  </div>
  <div class="kpi">
    <div class="kpi-lbl">Audit Events</div>
    <div class="kpi-val"><?= $event_count ?></div>
  </div>
</div>

<div class="grid-2" style="margin-bottom:22px;">
  <div class="card">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;">
      <div>
        <div class="card-tag">Telemetry</div>
        <h3 style="margin-bottom:0;">Your 7-Day Activity</h3>
      </div>
      <span class="mono" style="font-size:11.5px;color:var(--muted);">UTC</span>
    </div>
    <?php
      $svgW = 440; $svgH = 152; $padL = 28; $padR = 12; $padT = 18; $padB = 24;
      $plotW = $svgW - $padL - $padR; $plotH = $svgH - $padT - $padB;
      $barSlot = $plotW / 7; $barW = min(28, $barSlot * 0.56);
      $upts = [];
    ?>
    <svg viewBox="0 0 <?= $svgW ?> <?= $svgH ?>" style="width:100%;height:auto;display:block;" role="img" aria-label="User 7-Day Activity Chart">
      <defs>
        <linearGradient id="nkUserBar" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#DFBE7B"/>
          <stop offset="100%" stop-color="rgba(200,164,93,0.16)"/>
        </linearGradient>
      </defs>
      <?php for ($g = 0; $g <= 2; $g++):
        $gy = $padT + ($plotH * $g / 2);
        $gval = (int)round($umax_day * (1 - $g / 2));
      ?>
        <line x1="<?= $padL ?>" y1="<?= $gy ?>" x2="<?= $svgW - $padR ?>" y2="<?= $gy ?>" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>
        <text x="<?= $padL - 6 ?>" y="<?= $gy + 3 ?>" text-anchor="end" fill="#5B6375" font-size="9" font-family="JetBrains Mono, monospace"><?= $gval ?></text>
      <?php endfor; ?>
      <?php foreach ($uday_list as $idx => $d):
        $bh = $d['count'] > 0 ? max(4, ($d['count'] / $umax_day) * $plotH) : 2;
        $bx = $padL + $idx * $barSlot + ($barSlot - $barW) / 2;
        $by = $padT + $plotH - $bh;
        $cx = $bx + $barW / 2;
        $upts[] = ['x' => round($cx, 1), 'y' => round($by, 1), 'c' => $d['count']];
      ?>
        <rect class="nk-bar" style="animation-delay:<?= round($idx * 0.06, 2) ?>s;" x="<?= round($bx, 1) ?>" y="<?= round($by, 1) ?>" width="<?= round($barW, 1) ?>" height="<?= round($bh, 1) ?>" rx="4" fill="<?= $d['count'] > 0 ? 'url(#nkUserBar)' : 'rgba(255,255,255,0.06)' ?>">
          <title><?= htmlspecialchars($d['label']) ?>: <?= $d['count'] ?> events</title>
        </rect>
        <?php if ($d['count'] > 0): ?>
          <text x="<?= round($cx, 1) ?>" y="<?= round($by - 6, 1) ?>" text-anchor="middle" fill="#EEF1F7" font-size="10" font-family="JetBrains Mono, monospace"><?= $d['count'] ?></text>
        <?php endif; ?>
        <text x="<?= round($cx, 1) ?>" y="<?= $svgH - 6 ?>" text-anchor="middle" fill="#8F98AA" font-size="10" font-family="Inter, sans-serif"><?= htmlspecialchars($d['label']) ?></text>
      <?php endforeach; ?>
      <polyline class="nk-line-draw" fill="none" stroke="rgba(108,154,232,0.85)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="<?= implode(' ', array_map(static fn($p) => $p['x'] . ',' . $p['y'], $upts)) ?>"/>
      <?php foreach ($upts as $p): ?>
        <circle cx="<?= $p['x'] ?>" cy="<?= $p['y'] ?>" r="<?= $p['c'] > 0 ? '3.5' : '2.2' ?>" fill="<?= $p['c'] > 0 ? '#6C9AE8' : '#3B465C' ?>" stroke="#0D1017" stroke-width="1.5"/>
      <?php endforeach; ?>
    </svg>
  </div>

  <div class="card">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px;">
      <div>
        <div class="card-tag">Pipeline</div>
        <h3 style="margin-bottom:0;">Client Sync Flow</h3>
      </div>
      <a href="/client/user/plans" class="btn btn-outline btn-sm">Upgrade Plan</a>
    </div>
    <svg viewBox="0 0 440 135" style="width:100%;height:auto;display:block;" role="img" aria-label="Client Sync Flow Diagram">
      <defs>
        <marker id="nkArr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#C8A45D"/>
        </marker>
      </defs>
      <!-- Node 1: Account -->
      <rect x="6" y="34" width="90" height="58" rx="8" fill="#0D1017" stroke="#252A36"/>
      <text x="51" y="57" text-anchor="middle" fill="#C8A45D" font-size="10" font-weight="700" font-family="JetBrains Mono, monospace">ACCOUNT</text>
      <text x="51" y="74" text-anchor="middle" fill="#EEF1F7" font-size="11" font-weight="600" font-family="Inter, sans-serif"><?= htmlspecialchars($current_user['tier']) ?></text>
      <line class="nk-flow-line" x1="96" y1="63" x2="116" y2="63" stroke="#C8A45D" stroke-width="1.6" marker-end="url(#nkArr)"/>
      <!-- Node 2: TLS Auth -->
      <rect x="118" y="34" width="90" height="58" rx="8" fill="#0D1017" stroke="#4F9D69"/>
      <text x="163" y="57" text-anchor="middle" fill="#4F9D69" font-size="10" font-weight="700" font-family="JetBrains Mono, monospace">TLS 1.3</text>
      <text x="163" y="74" text-anchor="middle" fill="#EEF1F7" font-size="11" font-weight="600" font-family="Inter, sans-serif">Verified</text>
      <line class="nk-flow-line" x1="208" y1="63" x2="228" y2="63" stroke="#C8A45D" stroke-width="1.6" marker-end="url(#nkArr)"/>
      <!-- Node 3: HWID -->
      <rect x="230" y="34" width="90" height="58" rx="8" fill="#0D1017" stroke="<?= $current_user['hwid'] ? '#4F9D69' : '#252A36' ?>"/>
      <text x="275" y="57" text-anchor="middle" fill="<?= $current_user['hwid'] ? '#4F9D69' : '#8F98AA' ?>" font-size="10" font-weight="700" font-family="JetBrains Mono, monospace">HWID</text>
      <text x="275" y="74" text-anchor="middle" fill="#EEF1F7" font-size="11" font-weight="600" font-family="Inter, sans-serif"><?= $current_user['hwid'] ? 'Bound' : 'Unbound' ?></text>
      <line class="nk-flow-line" x1="320" y1="63" x2="340" y2="63" stroke="#C8A45D" stroke-width="1.6" marker-end="url(#nkArr)"/>
      <!-- Node 4: Payloads -->
      <rect x="342" y="34" width="92" height="58" rx="8" fill="#0D1017" stroke="#C8A45D"/>
      <text x="388" y="57" text-anchor="middle" fill="#C8A45D" font-size="10" font-weight="700" font-family="JetBrains Mono, monospace">PAYLOADS</text>
      <text x="388" y="74" text-anchor="middle" fill="#EEF1F7" font-size="11" font-weight="600" font-family="Inter, sans-serif"><?= $payload_count ?> Ready</text>
    </svg>
  </div>
</div>

<div class="grid-2">
  <div class="card">
    <h3>License &amp; Client Binding</h3>
    <div class="kv"><span class="k">Username</span><span class="v"><?= htmlspecialchars($current_user['username']) ?></span></div>
    <div class="kv"><span class="k">License Key</span><span class="v" style="color:var(--gold);"><?= htmlspecialchars($current_user['license_key']) ?></span></div>
    <div class="kv"><span class="k">Bound HWID</span><span class="v"><?= $current_user['hwid'] ? htmlspecialchars(substr($current_user['hwid'], 0, 24) . '...') : 'Unbound (locks on first client login)' ?></span></div>
    <div class="kv"><span class="k">Last Client Hash</span><span class="v"><?= $current_user['client_hash'] ? htmlspecialchars(substr($current_user['client_hash'], 0, 24) . '...') : 'No client sync yet' ?></span></div>
    <div class="kv"><span class="k">Last Client Login</span><span class="v"><?= $current_user['last_login'] ? gmdate('Y-m-d H:i:s \U\T\C', (int)$current_user['last_login']) : 'Never' ?></span></div>
    <form method="post" action="/client/user/dashboard/hwid-reset" style="margin-top:16px;">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="reset_hwid">
      <button type="submit" class="btn btn-outline btn-sm">Reset HWID Binding</button>
    </form>
  </div>

  <div class="card" style="display:flex;flex-direction:column;justify-content:space-between;gap:16px;">
    <div>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:6px;">
        <h3 style="margin:0;">Desktop Client Quick Sync</h3>
        <span class="pill pill-ok" style="font-size:11px;padding:3px 9px;"><span class="dot"></span><span>TLS 1.3</span></span>
      </div>
      <p style="margin-bottom:14px;">Launch <span class="mono">NexusKing.exe</span> and authenticate using your License Key:</p>

      <div style="background:var(--editor);border:1px solid var(--border);border-radius:10px;padding:4px 14px;">
        <div class="kv" style="padding:9px 0;">
          <span class="k">Portal Host</span>
          <span class="v mono" style="font-size:12.5px;">https://client.mmovn.space</span>
        </div>
        <div class="kv" style="padding:9px 0;align-items:center;">
          <span class="k">License Key</span>
          <span style="display:inline-flex;align-items:center;gap:8px;min-width:0;">
            <span id="nkSyncKey" class="v mono" style="font-size:12.5px;color:var(--gold);overflow:hidden;text-overflow:ellipsis;"><?= htmlspecialchars($current_user['license_key']) ?></span>
            <button type="button" id="nkCopySyncKey" class="icon-btn" style="padding:3px 8px;font-size:11px;" title="Copy License Key">Copy</button>
          </span>
        </div>
        <div class="kv" style="padding:9px 0;">
          <span class="k">Auth Mode</span>
          <span class="v" style="font-size:12.5px;">License Key Only</span>
        </div>
      </div>
    </div>

    <div style="display:grid;gap:10px;">
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;">
        <a href="/client/download/latest" class="btn btn-sm" style="width:100%;padding:10px 14px;">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
          <span>Download NexusKing.exe</span>
        </a>
        <a href="/client/user/payloads" class="btn btn-outline btn-sm" style="width:100%;padding:10px 14px;">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
          <span>Browse Payloads</span>
        </a>
      </div>

      <div style="display:grid;grid-template-columns:repeat(<?= $is_admin ? 4 : 3 ?>,minmax(0,1fr));gap:8px;">
        <a href="/client/user/plans" class="icon-btn" style="justify-content:center;padding:8px 6px;border-radius:8px;background:rgba(255,255,255,0.025);border-color:var(--border-soft);text-align:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">Plans &amp; Billing</a>
        <a href="/client/user/security" class="icon-btn" style="justify-content:center;padding:8px 6px;border-radius:8px;background:rgba(255,255,255,0.025);border-color:var(--border-soft);text-align:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">Security Logs</a>
        <a href="/client/user/settings" class="icon-btn" style="justify-content:center;padding:8px 6px;border-radius:8px;background:rgba(255,255,255,0.025);border-color:var(--border-soft);text-align:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">Settings</a>
        <?php if ($is_admin): ?><a href="/client/admin/overview" class="icon-btn" style="justify-content:center;padding:8px 6px;border-radius:8px;background:rgba(200,164,93,0.08);border-color:rgba(200,164,93,0.3);color:var(--gold);text-align:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">Admin</a><?php endif; ?>
      </div>
    </div>
  </div>
</div>
<script>
(function(){
  var btn=document.getElementById('nkCopySyncKey'), key=document.getElementById('nkSyncKey');
  if(!btn||!key)return;
  btn.addEventListener('click',function(){
    var txt=key.textContent.trim();
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(txt).then(function(){
        var old=btn.textContent;
        btn.textContent='Copied';
        btn.style.color='var(--ok)';
        setTimeout(function(){btn.textContent=old;btn.style.color='';},1600);
      });
    }
  });
})();
</script>
<?php
nk_render_app_shell_end();
