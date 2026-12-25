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
        $res = nk_try_reset_hwid($pdo, $current_user, nk_client_ip_web(), 'dashboard');
        if ($res['ok']) {
            $msg = $res['msg'];
        } else {
            $err = $res['msg'];
        }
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

<?php
$hwid_val = (string)($current_user['hwid'] ?? '');
$hwid_short = $hwid_val !== '' ? (strlen($hwid_val) > 18 ? substr($hwid_val, 0, 10) . '…' . substr($hwid_val, -6) : $hwid_val) : '';
$hash_val = (string)($current_user['client_hash'] ?? '');
$hash_short = $hash_val !== '' ? (strlen($hash_val) > 18 ? substr($hash_val, 0, 10) . '…' . substr($hash_val, -6) : $hash_val) : '';
$last_login_str = !empty($current_user['last_login']) ? gmdate('Y-m-d H:i:s \U\T\C', (int)$current_user['last_login']) : 'Never';
$reset_label = nk_hwid_reset_status($current_user)['label'];
?>
<style>
  .nk-kpi-card { position: relative; overflow: hidden; display: flex; flex-direction: column; justify-content: space-between; gap: 10px; }
  .nk-kpi-card::before { content: ""; position: absolute; inset: 0 0 auto 0; height: 2px; background: linear-gradient(90deg, rgba(200,164,93,0.55), rgba(200,164,93,0.05)); opacity: 0.65; }
  .nk-kpi-card.is-ok::before { background: linear-gradient(90deg, rgba(79,157,105,0.7), rgba(79,157,105,0.05)); }
  .nk-kpi-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .nk-kpi-ico { width: 28px; height: 28px; border-radius: 8px; display: inline-flex; align-items: center; justify-content: center; background: rgba(255,255,255,0.04); border: 1px solid var(--border-soft); color: var(--muted); flex-shrink: 0; }
  .nk-kpi-card .kpi-val { margin-top: 0; line-height: 1.15; }

  .nk-pipe-grid { position: relative; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-top: 6px; }
  .nk-pipe-grid::before { content: ""; position: absolute; left: 10%; right: 10%; top: 50%; height: 2px; background: linear-gradient(90deg, rgba(200,164,93,0.35), rgba(79,157,105,0.6), rgba(200,164,93,0.45)); transform: translateY(-50%); z-index: 0; pointer-events: none; }
  @media (max-width: 560px) {
    .nk-pipe-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .nk-pipe-grid::before { display: none; }
  }
  .nk-pipe-node { position: relative; z-index: 1; background: rgba(11,14,22,0.88); border: 1px solid var(--border); border-radius: 11px; padding: 12px 10px; display: flex; flex-direction: column; align-items: center; text-align: center; gap: 6px; backdrop-filter: blur(10px); transition: transform 0.16s ease, border-color 0.16s ease, box-shadow 0.16s ease; }
  .nk-pipe-node:hover { transform: translateY(-2px); border-color: rgba(200,164,93,0.45); }
  .nk-pipe-node.is-ok { border-color: rgba(79,157,105,0.45); box-shadow: 0 0 18px rgba(79,157,105,0.08); }
  .nk-pipe-node.is-gold { border-color: rgba(200,164,93,0.45); box-shadow: 0 0 18px rgba(200,164,93,0.08); }
  .nk-pipe-ico { width: 30px; height: 30px; border-radius: 9px; display: inline-flex; align-items: center; justify-content: center; background: rgba(255,255,255,0.04); border: 1px solid var(--border-soft); color: var(--muted); }
  .nk-pipe-node.is-ok .nk-pipe-ico { background: rgba(79,157,105,0.12); border-color: rgba(79,157,105,0.35); color: var(--ok); }
  .nk-pipe-node.is-gold .nk-pipe-ico { background: rgba(200,164,93,0.12); border-color: rgba(200,164,93,0.35); color: var(--gold); }
  .nk-pipe-tag { font-family: "JetBrains Mono", Consolas, monospace; font-size: 9.5px; font-weight: 700; letter-spacing: 0.7px; text-transform: uppercase; color: var(--muted); }
  .nk-pipe-node.is-ok .nk-pipe-tag { color: var(--ok); }
  .nk-pipe-node.is-gold .nk-pipe-tag { color: var(--gold); }
  .nk-pipe-val { font-size: 12px; font-weight: 600; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 100%; }
  .nk-pipe-foot { margin-top: 14px; padding: 10px 12px; border-radius: 9px; background: rgba(255,255,255,0.02); border: 1px solid var(--border-soft); display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; font-size: 11.5px; color: var(--muted); }

  .nk-kv-clean .kv { align-items: center; }
  .nk-kv-clean .kv .v { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; word-break: normal; max-width: 62%; }
  .nk-quick-links { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
  @media (max-width: 380px) { .nk-quick-links { grid-template-columns: 1fr; } }
  .nk-qlink { display: inline-flex; align-items: center; justify-content: center; gap: 7px; padding: 9px 10px; border-radius: 9px; background: rgba(255,255,255,0.028); border: 1px solid var(--border-soft); color: var(--text); font-size: 12.5px; font-weight: 500; text-decoration: none; white-space: nowrap; transition: border-color 0.15s ease, background-color 0.15s ease, transform 0.15s ease; }
  .nk-qlink:hover { border-color: rgba(200,164,93,0.4); background: rgba(255,255,255,0.05); transform: translateY(-1px); }
  .nk-qlink.is-admin { background: rgba(200,164,93,0.08); border-color: rgba(200,164,93,0.32); color: var(--gold); }
</style>

<div class="kpi-grid">
  <div class="kpi nk-kpi-card">
    <div class="nk-kpi-head">
      <div class="kpi-lbl">Subscription Tier</div>
      <span class="nk-kpi-ico" style="color:var(--gold);border-color:rgba(200,164,93,0.3);background:rgba(200,164,93,0.1);">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
      </span>
    </div>
    <div class="kpi-val" style="color:var(--gold);"><?= htmlspecialchars($current_user['tier']) ?></div>
  </div>

  <div class="kpi nk-kpi-card <?= $hwid_val !== '' ? 'is-ok' : '' ?>">
    <div class="nk-kpi-head">
      <div class="kpi-lbl">HWID Lock Status</div>
      <span class="nk-kpi-ico" style="color:<?= $hwid_val !== '' ? 'var(--ok)' : 'var(--muted)' ?>;<?= $hwid_val !== '' ? 'border-color:rgba(79,157,105,0.35);background:rgba(79,157,105,0.1);' : '' ?>">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      </span>
    </div>
    <div class="kpi-val" style="color:<?= $hwid_val !== '' ? 'var(--ok)' : 'var(--muted)' ?>;">
      <?= $hwid_val !== '' ? 'Bound' : 'Unbound' ?>
    </div>
  </div>

  <div class="kpi nk-kpi-card">
    <div class="nk-kpi-head">
      <div class="kpi-lbl">Available Payloads</div>
      <span class="nk-kpi-ico">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
      </span>
    </div>
    <div class="kpi-val"><?= $payload_count ?></div>
  </div>

  <div class="kpi nk-kpi-card">
    <div class="nk-kpi-head">
      <div class="kpi-lbl">Audit Events</div>
      <span class="nk-kpi-ico">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
      </span>
    </div>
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
    <?= nk_render_activity_chart_svg($uday_list, $umax_day, 'nkUsrChart', 440, 164) ?>
  </div>

  <div class="card" style="display:flex;flex-direction:column;justify-content:space-between;">
    <div>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:16px;">
        <div>
          <div class="card-tag">Pipeline</div>
          <h3 style="margin-bottom:0;">Client Sync Flow</h3>
        </div>
        <a href="/client/user/plans" class="btn btn-outline btn-sm">Upgrade Plan</a>
      </div>

      <div class="nk-pipe-grid" role="list" aria-label="Client Sync Flow">
        <div class="nk-pipe-node is-gold" role="listitem">
          <span class="nk-pipe-ico">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
          </span>
          <span class="nk-pipe-tag">Account</span>
          <span class="nk-pipe-val"><?= htmlspecialchars($current_user['tier']) ?></span>
        </div>

        <div class="nk-pipe-node is-ok" role="listitem">
          <span class="nk-pipe-ico">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          </span>
          <span class="nk-pipe-tag">TLS 1.3</span>
          <span class="nk-pipe-val">Verified</span>
        </div>

        <div class="nk-pipe-node <?= $hwid_val !== '' ? 'is-ok' : '' ?>" role="listitem">
          <span class="nk-pipe-ico">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>
          </span>
          <span class="nk-pipe-tag">HWID</span>
          <span class="nk-pipe-val"><?= $hwid_val !== '' ? 'Bound' : 'Unbound' ?></span>
        </div>

        <div class="nk-pipe-node is-gold" role="listitem">
          <span class="nk-pipe-ico">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
          </span>
          <span class="nk-pipe-tag">Payloads</span>
          <span class="nk-pipe-val"><?= $payload_count ?> Ready</span>
        </div>
      </div>
    </div>

    <div class="nk-pipe-foot">
      <span style="display:inline-flex;align-items:center;gap:6px;">
        <span style="width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok);"></span>
        <span>Encrypted sync channel active</span>
      </span>
      <span class="mono" style="font-size:11px;">Last sync: <?= htmlspecialchars($last_login_str) ?></span>
    </div>
  </div>
</div>

<div class="grid-2">
  <div class="card nk-kv-clean" style="display:flex;flex-direction:column;justify-content:space-between;">
    <div>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;">
        <h3 style="margin:0;">License &amp; Client Binding</h3>
        <span class="pill <?= $hwid_val !== '' ? 'pill-ok' : '' ?>" style="font-size:11px;padding:3px 9px;"><span class="dot"></span><span><?= $hwid_val !== '' ? 'Locked' : 'Ready' ?></span></span>
      </div>
      <div class="kv"><span class="k">Username</span><span class="v"><?= htmlspecialchars($current_user['username']) ?></span></div>
      <div class="kv"><span class="k">License Key</span><span class="v" style="color:var(--gold);" title="<?= htmlspecialchars($current_user['license_key']) ?>"><?= htmlspecialchars($current_user['license_key']) ?></span></div>
      <div class="kv"><span class="k">Bound HWID</span><span class="v" title="<?= htmlspecialchars($hwid_val !== '' ? $hwid_val : 'Unbound') ?>"><?= $hwid_short !== '' ? htmlspecialchars($hwid_short) : 'Unbound (locks on login)' ?></span></div>
      <div class="kv"><span class="k">Last Client Hash</span><span class="v" title="<?= htmlspecialchars($hash_val !== '' ? $hash_val : 'No client sync yet') ?>"><?= $hash_short !== '' ? htmlspecialchars($hash_short) : 'No client sync yet' ?></span></div>
      <div class="kv"><span class="k">Last Client Login</span><span class="v"><?= htmlspecialchars($last_login_str) ?></span></div>
      <div class="kv"><span class="k">Daily HWID Resets</span><span class="v" style="color:var(--gold);"><?= htmlspecialchars($reset_label) ?></span></div>
    </div>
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
        <div class="kv" style="padding:9px 0;align-items:center;">
          <span class="k">Portal Host</span>
          <span class="v mono" style="font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;word-break:normal;">https://client.mmovn.space</span>
        </div>
        <div class="kv" style="padding:9px 0;align-items:center;">
          <span class="k">License Key</span>
          <span style="display:inline-flex;align-items:center;gap:8px;min-width:0;max-width:72%;justify-content:flex-end;">
            <span id="nkSyncKey" class="v mono" style="font-size:12px;color:var(--gold);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;word-break:normal;" title="<?= htmlspecialchars($current_user['license_key']) ?>"><?= htmlspecialchars($current_user['license_key']) ?></span>
            <button type="button" id="nkCopySyncKey" class="icon-btn" style="padding:3px 8px;font-size:11px;flex-shrink:0;" title="Copy License Key">Copy</button>
          </span>
        </div>
        <div class="kv" style="padding:9px 0;align-items:center;">
          <span class="k">Auth Mode</span>
          <span class="v" style="font-size:12.5px;white-space:nowrap;word-break:normal;">License Key Only</span>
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

      <div class="nk-quick-links">
        <a href="/client/user/plans" class="nk-qlink">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="1" y="4" width="22" height="16" rx="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg>
          <span>Plans &amp; Billing</span>
        </a>
        <a href="/client/user/security" class="nk-qlink">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          <span>Security Logs</span>
        </a>
        <a href="/client/user/settings" class="nk-qlink">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
          <span>Settings</span>
        </a>
        <?php if ($is_admin): ?>
        <a href="/client/admin/overview" class="nk-qlink is-admin">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l3 7h7l-5.5 4.2 2.1 6.8L12 16l-6.6 4 2.1-6.8L2 9h7z"/></svg>
          <span>Admin</span>
        </a>
        <?php endif; ?>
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
