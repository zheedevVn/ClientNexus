<?php
// NexusKing/server/admin.php
// Dedicated Enterprise Admin Console (User Provisioning, Keys, Payloads, Audit Stream)

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_admin();

$tab = (string)($_GET['tab'] ?? $_POST['return_tab'] ?? 'overview');
if (!in_array($tab, ['overview', 'users', 'payloads', 'audit'], true)) {
    $tab = 'overview';
}

$err = '';
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token.';
    } else {
        $act = (string)($_GET['act'] ?? $_POST['form_action'] ?? '');
        if ($act === 'create_user' || $act === 'admin_create_user') {
            $tab = 'users';
            $au = trim((string)($_POST['a_username'] ?? ''));
            $ap = (string)($_POST['a_password'] ?? '');
            $at = in_array($_POST['a_tier'] ?? '', ['Standard', 'Pro', 'Ultimate', 'Enterprise'], true) ? $_POST['a_tier'] : 'Standard';
            if (!preg_match('/^[a-zA-Z0-9_]{3,24}$/', $au) || strlen($ap) < 6) {
                $err = 'Invalid username or password (min 6 chars).';
            } else {
                try {
                    $key = 'NK-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                    $pdo->prepare('INSERT INTO users (username, password_hash, license_key, tier, status, created_at) VALUES (?, ?, ?, ?, ?, ?)')
                        ->execute([$au, password_hash($ap, PASSWORD_BCRYPT, ['cost' => 11]), $key, $at, 'active', time()]);
                    $msg = "Created user {$au} ({$at}) — Key: {$key}";
                } catch (Throwable $e) {
                    $err = 'Username already exists.';
                }
            }
        } elseif ($act === 'user_action' || $act === 'admin_user_action') {
            $tab = 'users';
            $target_id = (int)($_POST['target_uid'] ?? 0);
            $op = (string)($_POST['op'] ?? '');
            if ($target_id > 0) {
                if ($op === 'toggle_status') {
                    $pdo->prepare("UPDATE users SET status = CASE WHEN status='active' THEN 'suspended' ELSE 'active' END WHERE id = ? AND id != ?")
                        ->execute([$target_id, (int)$current_user['id']]);
                    $msg = 'Account status updated.';
                } elseif ($op === 'reset_hwid') {
                    $pdo->prepare('UPDATE users SET hwid = NULL WHERE id = ?')->execute([$target_id]);
                    $msg = 'Target user HWID cleared.';
                } elseif ($op === 'regen_key') {
                    $key = 'NK-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                    $pdo->prepare('UPDATE users SET license_key = ? WHERE id = ?')->execute([$key, $target_id]);
                    $msg = 'Generated new license key: ' . $key;
                } elseif ($op === 'set_tier') {
                    $nt = in_array($_POST['new_tier'] ?? '', ['Standard', 'Pro', 'Ultimate', 'Enterprise'], true) ? $_POST['new_tier'] : 'Standard';
                    $pdo->prepare('UPDATE users SET tier = ? WHERE id = ?')->execute([$nt, $target_id]);
                    $msg = "Updated tier to {$nt}.";
                }
            }
        } elseif ($act === 'save_payload' || $act === 'admin_save_payload') {
            $tab = 'payloads';
            $pid   = preg_replace('/[^a-zA-Z0-9_\-]/', '', trim((string)($_POST['p_id'] ?? '')));
            $title = trim((string)($_POST['p_title'] ?? ''));
            $ver   = trim((string)($_POST['p_version'] ?? '1.0.0'));
            $tier  = in_array($_POST['p_tier'] ?? '', ['Standard', 'Pro', 'Ultimate', 'Enterprise'], true) ? $_POST['p_tier'] : 'Standard';
            $cont  = (string)($_POST['p_content'] ?? '');
            if ($pid === '' || $title === '' || $cont === '') {
                $err = 'Payload ID, title, and content are required.';
            } else {
                $pdo->prepare('INSERT OR REPLACE INTO payloads (id, title, version, min_tier, content, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
                    ->execute([$pid, $title, $ver, $tier, $cont, time()]);
                $msg = "Payload '{$pid}' saved and synced to server API.";
            }
        } elseif ($act === 'delete_payload' || $act === 'admin_delete_payload') {
            $tab = 'payloads';
            $pid = trim((string)($_POST['p_id'] ?? ''));
            if ($pid !== '') {
                $pdo->prepare('DELETE FROM payloads WHERE id = ?')->execute([$pid]);
                $msg = "Payload '{$pid}' removed.";
            }
        } elseif ($act === 'admin_order_action') {
            $tab = 'users';
            $oid = (int)($_POST['order_id'] ?? 0);
            $op  = (string)($_POST['op'] ?? '');
            if ($oid > 0) {
                $ost = $pdo->prepare('SELECT * FROM plan_orders WHERE id = ? LIMIT 1');
                $ost->execute([$oid]);
                $ord = $ost->fetch();
                if ($ord && $ord['status'] === 'pending') {
                    if ($op === 'approve') {
                        $pdo->prepare('UPDATE users SET tier = ? WHERE id = ?')->execute([$ord['requested_tier'], (int)$ord['user_id']]);
                        $pdo->prepare('UPDATE plan_orders SET status = ? WHERE id = ?')->execute(['approved', $oid]);
                        $msg = "Approved order #ORD-{$oid}: {$ord['username']} upgraded to {$ord['requested_tier']}.";
                    } elseif ($op === 'reject') {
                        $pdo->prepare('UPDATE plan_orders SET status = ? WHERE id = ?')->execute(['rejected', $oid]);
                        $msg = "Rejected order #ORD-{$oid}.";
                    }
                }
            }
        }
    }
}

$all_users    = $pdo->query('SELECT id, username, license_key, tier, hwid, status, client_hash, last_login, created_at FROM users ORDER BY id DESC')->fetchAll();
$all_orders   = $pdo->query('SELECT id, user_id, username, requested_tier, payment_method, note, status, created_at FROM plan_orders ORDER BY id DESC LIMIT 40')->fetchAll();
$all_payloads = $pdo->query('SELECT id, title, version, min_tier, updated_at FROM payloads ORDER BY updated_at DESC')->fetchAll();
$all_audits   = $pdo->query('SELECT username, action, detail, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT 80')->fetchAll();
$active_users  = count(array_filter($all_users, static fn($u) => ($u['status'] ?? '') === 'active'));
$bound_users   = count(array_filter($all_users, static fn($u) => !empty($u['hwid'])));
$total_users   = count($all_users);
$payload_count = count($all_payloads);
$pending_orders = count(array_filter($all_orders, static fn($o) => ($o['status'] ?? '') === 'pending'));

$tier_counts = ['Standard' => 0, 'Pro' => 0, 'Enterprise' => 0];
foreach ($all_users as $u) {
    $t = (string)($u['tier'] ?? 'Standard');
    $tier_counts[$t] = ($tier_counts[$t] ?? 0) + 1;
}

// 7-day audit event counts (UTC)
$days = [];
for ($i = 6; $i >= 0; $i--) {
    $dkey = gmdate('Y-m-d', strtotime("-{$i} days"));
    $days[$dkey] = ['label' => gmdate('M j', strtotime("-{$i} days")), 'count' => 0];
}
$since = strtotime('-6 days midnight UTC');
$dstmt = $pdo->prepare('SELECT created_at FROM audit_logs WHERE created_at >= ?');
$dstmt->execute([$since]);
foreach ($dstmt->fetchAll() as $row) {
    $dk = gmdate('Y-m-d', (int)$row['created_at']);
    if (isset($days[$dk])) {
        $days[$dk]['count']++;
    }
}
$day_list = array_values($days);
$max_day  = max(1, ...array_map(static fn($d) => $d['count'], $day_list));

$headings = [
    'overview' => 'Enterprise Admin Overview',
    'users'    => 'Users & License Keys',
    'payloads' => 'Server Payloads',
    'audit'    => 'Global Audit Stream',
];

nk_render_head($headings[$tab] . ' — NexusKing');
nk_render_admin_shell_start($headings[$tab], $total_users, $payload_count, $tab);
?>
<?php if ($err): ?><div class="alert alert-err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
<?php if ($msg): ?><div class="alert alert-ok"><?= htmlspecialchars($msg) ?></div><?php endif; ?>

<style>
  .admin-panel { display: none; }
  .admin-panel.active { display: block; animation: nkFadeIn 0.16s ease-out; }
  .prog-track { height: 7px; border-radius: 999px; background: var(--editor); border: 1px solid var(--border-soft); overflow: hidden; margin-top: 6px; }
  .prog-fill { height: 100%; border-radius: 999px; transition: width 0.4s ease; }
</style>

<section id="tab-overview" class="admin-panel <?= $tab === 'overview' ? 'active' : '' ?>">
  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-lbl">Total Users</div>
      <div class="kpi-val"><?= $total_users ?></div>
    </div>
    <div class="kpi">
      <div class="kpi-lbl">Active Accounts</div>
      <div class="kpi-val" style="color:var(--ok);"><?= $active_users ?></div>
    </div>
    <div class="kpi">
      <div class="kpi-lbl">Server Payloads</div>
      <div class="kpi-val" style="color:var(--gold);"><?= $payload_count ?></div>
    </div>
    <div class="kpi">
      <div class="kpi-lbl">Pending Orders</div>
      <div class="kpi-val" style="color:<?= $pending_orders > 0 ? 'var(--gold)' : 'var(--text)' ?>;"><?= $pending_orders ?></div>
    </div>
  </div>

  <div class="grid-2" style="margin-bottom:22px;">
    <div class="card">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px;">
        <div>
          <div class="card-tag">Telemetry</div>
          <h3 style="margin-bottom:0;">7-Day Audit &amp; Auth Activity</h3>
        </div>
        <span class="mono" style="font-size:11.5px;color:var(--muted);">UTC Daily</span>
      </div>
      <?php
        $svgW = 460; $svgH = 175; $padL = 28; $padR = 12; $padT = 20; $padB = 26;
        $plotW = $svgW - $padL - $padR;
        $plotH = $svgH - $padT - $padB;
        $barSlot = $plotW / 7;
        $barW = min(30, $barSlot * 0.56);
        $pts = [];
      ?>
      <svg viewBox="0 0 <?= $svgW ?> <?= $svgH ?>" style="width:100%;height:auto;display:block;" role="img" aria-label="7-Day Audit Activity Chart">
        <defs>
          <linearGradient id="nkBarGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#DFBE7B"/>
            <stop offset="100%" stop-color="rgba(200,164,93,0.18)"/>
          </linearGradient>
        </defs>
        <?php for ($g = 0; $g <= 3; $g++):
          $gy = $padT + ($plotH * $g / 3);
          $gval = (int)round($max_day * (1 - $g / 3));
        ?>
          <line x1="<?= $padL ?>" y1="<?= $gy ?>" x2="<?= $svgW - $padR ?>" y2="<?= $gy ?>" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>
          <text x="<?= $padL - 6 ?>" y="<?= $gy + 3 ?>" text-anchor="end" fill="#5B6375" font-size="9" font-family="JetBrains Mono, monospace"><?= $gval ?></text>
        <?php endfor; ?>
        <?php $ptCoords = []; foreach ($day_list as $idx => $d):
          $bh = $d['count'] > 0 ? max(4, ($d['count'] / $max_day) * $plotH) : 2;
          $bx = $padL + $idx * $barSlot + ($barSlot - $barW) / 2;
          $by = $padT + $plotH - $bh;
          $cx = $bx + $barW / 2;
          $pts[] = round($cx, 1) . ',' . round($by, 1);
          $ptCoords[] = ['x' => round($cx, 1), 'y' => round($by, 1), 'c' => $d['count']];
        ?>
          <rect class="nk-bar" style="animation-delay:<?= round($idx * 0.06, 2) ?>s;" x="<?= round($bx, 1) ?>" y="<?= round($by, 1) ?>" width="<?= round($barW, 1) ?>" height="<?= round($bh, 1) ?>" rx="4" fill="<?= $d['count'] > 0 ? 'url(#nkBarGrad)' : 'rgba(255,255,255,0.06)' ?>">
            <title><?= htmlspecialchars($d['label']) ?>: <?= $d['count'] ?> events</title>
          </rect>
          <?php if ($d['count'] > 0): ?>
            <text x="<?= round($cx, 1) ?>" y="<?= round($by - 6, 1) ?>" text-anchor="middle" fill="#EEF1F7" font-size="10" font-family="JetBrains Mono, monospace"><?= $d['count'] ?></text>
          <?php endif; ?>
          <text x="<?= round($cx, 1) ?>" y="<?= $svgH - 6 ?>" text-anchor="middle" fill="#8F98AA" font-size="10" font-family="Inter, sans-serif"><?= htmlspecialchars($d['label']) ?></text>
        <?php endforeach; ?>
        <polyline class="nk-line-draw" fill="none" stroke="rgba(108,154,232,0.85)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="<?= implode(' ', $pts) ?>"/>
        <?php foreach ($ptCoords as $p): ?>
          <circle cx="<?= $p['x'] ?>" cy="<?= $p['y'] ?>" r="<?= $p['c'] > 0 ? '3.5' : '2.2' ?>" fill="<?= $p['c'] > 0 ? '#6C9AE8' : '#3B465C' ?>" stroke="#0D1017" stroke-width="1.5"/>
        <?php endforeach; ?>
      </svg>
    </div>

    <div class="card">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px;">
        <div>
          <div class="card-tag">Distribution</div>
          <h3 style="margin-bottom:0;">Tiers &amp; Device Health</h3>
        </div>
        <span class="mono" style="font-size:11.5px;color:var(--muted);"><?= $total_users ?> Users</span>
      </div>
      <?php
        $den = max(1, $total_users);
        $r = 42; $circ = 2 * M_PI * $r;
        $entLen = ($tier_counts['Enterprise'] / $den) * $circ;
        $proLen = ($tier_counts['Pro'] / $den) * $circ;
        $stdLen = ($tier_counts['Standard'] / $den) * $circ;
        $activePct = round(($active_users / $den) * 100);
        $boundPct  = round(($bound_users / $den) * 100);
      ?>
      <div style="display:flex;align-items:center;gap:22px;flex-wrap:wrap;">
        <svg width="112" height="112" viewBox="0 0 112 112" style="flex-shrink:0;" role="img" aria-label="License Tier Donut Chart">
          <circle cx="56" cy="56" r="<?= $r ?>" fill="none" stroke="rgba(255,255,255,0.06)" stroke-width="12"/>
          <circle class="nk-arc" cx="56" cy="56" r="<?= $r ?>" fill="none" stroke="#C8A45D" stroke-width="12" stroke-dasharray="<?= round($entLen, 2) ?> <?= round($circ, 2) ?>" transform="rotate(-90 56 56)"/>
          <circle class="nk-arc" style="animation-delay:0.12s;" cx="56" cy="56" r="<?= $r ?>" fill="none" stroke="#6C9AE8" stroke-width="12" stroke-dasharray="<?= round($proLen, 2) ?> <?= round($circ, 2) ?>" stroke-dashoffset="-<?= round($entLen, 2) ?>" transform="rotate(-90 56 56)"/>
          <circle class="nk-arc" style="animation-delay:0.24s;" cx="56" cy="56" r="<?= $r ?>" fill="none" stroke="#5B6375" stroke-width="12" stroke-dasharray="<?= round($stdLen, 2) ?> <?= round($circ, 2) ?>" stroke-dashoffset="-<?= round($entLen + $proLen, 2) ?>" transform="rotate(-90 56 56)"/>
          <text x="56" y="53" text-anchor="middle" fill="#EEF1F7" font-size="18" font-weight="700" font-family="Space Grotesk, sans-serif"><?= $total_users ?></text>
          <text x="56" y="68" text-anchor="middle" fill="#8F98AA" font-size="9.5" font-family="Inter, sans-serif">TOTAL</text>
        </svg>
        <div style="flex:1;min-width:160px;display:grid;gap:8px;font-size:12.5px;">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <span style="display:inline-flex;align-items:center;gap:7px;"><span class="dot" style="color:#C8A45D;"></span>Enterprise</span>
            <strong class="mono"><?= $tier_counts['Enterprise'] ?></strong>
          </div>
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <span style="display:inline-flex;align-items:center;gap:7px;"><span class="dot" style="color:#6C9AE8;"></span>Pro</span>
            <strong class="mono"><?= $tier_counts['Pro'] ?></strong>
          </div>
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <span style="display:inline-flex;align-items:center;gap:7px;"><span class="dot" style="color:#5B6375;"></span>Standard</span>
            <strong class="mono"><?= $tier_counts['Standard'] ?></strong>
          </div>
        </div>
      </div>
      <div style="margin-top:16px;display:grid;gap:10px;">
        <div>
          <div style="display:flex;justify-content:space-between;font-size:12px;color:var(--muted);">
            <span>Active Accounts</span><span class="mono" style="color:var(--ok);"><?= $activePct ?>%</span>
          </div>
          <div class="prog-track"><div class="prog-fill nk-prog" style="width:<?= $activePct ?>%;background:var(--ok);"></div></div>
        </div>
        <div>
          <div style="display:flex;justify-content:space-between;font-size:12px;color:var(--muted);">
            <span>HWID Bound Devices</span><span class="mono" style="color:var(--gold);"><?= $boundPct ?>%</span>
          </div>
          <div class="prog-track"><div class="prog-fill nk-prog" style="width:<?= $boundPct ?>%;background:var(--gold);animation-delay:0.15s;"></div></div>
        </div>
      </div>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;">
        <h3 style="margin-bottom:0;">Recent Users</h3>
        <a href="/client/admin/users" data-admin-tab="users" class="btn btn-outline btn-sm">Manage All &rarr;</a>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>User</th><th>Tier</th><th>Status</th></tr></thead>
          <tbody>
            <?php foreach (array_slice($all_users, 0, 5) as $u): ?>
            <tr>
              <td><strong><?= htmlspecialchars($u['username']) ?></strong></td>
              <td class="mono"><?= htmlspecialchars($u['tier']) ?></td>
              <td><span class="pill <?= $u['status'] === 'active' ? 'pill-ok' : 'pill-warn' ?>" style="padding:2px 8px;font-size:11px;"><?= htmlspecialchars($u['status']) ?></span></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;">
        <h3 style="margin-bottom:0;">Latest Audit Activity</h3>
        <a href="/client/admin/audit" data-admin-tab="audit" class="btn btn-outline btn-sm">Full Stream &rarr;</a>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>User</th><th>Action</th><th>Time (UTC)</th></tr></thead>
          <tbody>
            <?php foreach (array_slice($all_audits, 0, 5) as $a): ?>
            <tr>
              <td><?= htmlspecialchars((string)($a['username'] ?? '-')) ?></td>
              <td><span class="pill" style="padding:2px 8px;font-size:11px;"><?= htmlspecialchars($a['action']) ?></span></td>
              <td class="mono"><?= gmdate('m-d H:i', (int)$a['created_at']) ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</section>

<section id="tab-users" class="admin-panel <?= $tab === 'users' ? 'active' : '' ?>">
  <div class="card" style="margin-bottom:22px;">
    <h3>Provision User / License Key</h3>
    <form method="post" action="/client/admin/users/create" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="admin_create_user">
      <input type="hidden" name="return_tab" value="users">
      <div class="grid-3" style="gap:14px;">
        <div>
          <label>Username</label>
          <input type="text" name="a_username" placeholder="e.g. client_01" autocomplete="off" required>
        </div>
        <div>
          <label>Password</label>
          <input type="password" name="a_password" placeholder="min 6 chars" autocomplete="new-password" required>
        </div>
        <div>
          <label>Tier</label>
          <select name="a_tier">
            <option value="Standard">Standard</option>
            <option value="Pro">Pro</option>
            <option value="Ultimate">Ultimate</option>
            <option value="Enterprise">Enterprise</option>
          </select>
        </div>
      </div>
      <button type="submit" class="btn" style="margin-top:16px;">Create Account &amp; Key</button>
    </form>
  </div>

  <div class="card">
    <h3>User &amp; License Directory (<?= count($all_users) ?>)</h3>
    <div class="table-wrap" style="margin-top:12px;">
      <table>
        <thead>
          <tr><th>User</th><th>License Key</th><th>Tier</th><th>HWID</th><th>Status</th><th>Controls</th></tr>
        </thead>
        <tbody>
          <?php foreach ($all_users as $u): ?>
          <tr>
            <td><strong><?= htmlspecialchars($u['username']) ?></strong></td>
            <td class="mono"><?= htmlspecialchars($u['license_key']) ?></td>
            <td>
              <form method="post" action="/client/admin/users/update" style="display:inline-flex;gap:4px;">
                <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                <input type="hidden" name="form_action" value="admin_user_action">
                <input type="hidden" name="return_tab" value="users">
                <input type="hidden" name="target_uid" value="<?= (int)$u['id'] ?>">
                <input type="hidden" name="op" value="set_tier">
                <select name="new_tier" onchange="this.form.submit()" style="padding:4px 6px;font-size:11.5px;width:auto;">
                  <?php foreach (['Standard','Pro','Ultimate','Enterprise'] as $tr): ?>
                    <option value="<?= $tr ?>" <?= $u['tier'] === $tr ? 'selected' : '' ?>><?= $tr ?></option>
                  <?php endforeach; ?>
                </select>
              </form>
            </td>
            <td class="mono"><?= $u['hwid'] ? htmlspecialchars(substr($u['hwid'], 0, 10)) . '...' : '<span style="color:var(--muted)">Unbound</span>' ?></td>
            <td>
              <span class="pill <?= $u['status'] === 'active' ? 'pill-ok' : 'pill-warn' ?>" style="padding:2px 8px;font-size:11px;">
                <?= htmlspecialchars($u['status']) ?>
              </span>
            </td>
            <td>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <form method="post" action="/client/admin/users/update" style="display:inline;">
                  <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                  <input type="hidden" name="form_action" value="admin_user_action">
                  <input type="hidden" name="return_tab" value="users">
                  <input type="hidden" name="target_uid" value="<?= (int)$u['id'] ?>">
                  <input type="hidden" name="op" value="reset_hwid">
                  <button type="submit" class="btn btn-outline btn-sm">Reset HWID</button>
                </form>
                <form method="post" action="/client/admin/users/update" style="display:inline;">
                  <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                  <input type="hidden" name="form_action" value="admin_user_action">
                  <input type="hidden" name="return_tab" value="users">
                  <input type="hidden" name="target_uid" value="<?= (int)$u['id'] ?>">
                  <input type="hidden" name="op" value="regen_key">
                  <button type="submit" class="btn btn-outline btn-sm">New Key</button>
                </form>
                <?php if ((int)$u['id'] !== (int)$current_user['id']): ?>
                <form method="post" action="/client/admin/users/update" style="display:inline;">
                  <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                  <input type="hidden" name="form_action" value="admin_user_action">
                  <input type="hidden" name="return_tab" value="users">
                  <input type="hidden" name="target_uid" value="<?= (int)$u['id'] ?>">
                  <input type="hidden" name="op" value="toggle_status">
                  <button type="submit" class="btn btn-danger btn-sm"><?= $u['status'] === 'active' ? 'Suspend' : 'Activate' ?></button>
                </form>
                <?php endif; ?>
              </div>
            </td>
          </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </div>

  <div class="card" style="margin-top:22px;">
    <h3>Plan Upgrade Orders (<?= count($all_orders) ?>)</h3>
    <?php if (empty($all_orders)): ?>
      <p style="margin-top:10px;">No upgrade orders submitted yet.</p>
    <?php else: ?>
      <div class="table-wrap" style="margin-top:12px;">
        <table>
          <thead><tr><th>Order</th><th>User</th><th>Requested</th><th>Method</th><th>Note</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            <?php foreach ($all_orders as $o): ?>
            <tr>
              <td class="mono">#ORD-<?= (int)$o['id'] ?></td>
              <td><strong><?= htmlspecialchars($o['username']) ?></strong></td>
              <td class="mono" style="color:var(--gold);"><?= htmlspecialchars($o['requested_tier']) ?></td>
              <td><?= htmlspecialchars($o['payment_method']) ?></td>
              <td class="mono"><?= htmlspecialchars((string)($o['note'] ?? '-')) ?></td>
              <td>
                <?php $cls = $o['status'] === 'approved' ? 'pill-ok' : ($o['status'] === 'rejected' ? 'pill-warn' : 'pill-gold'); ?>
                <span class="pill <?= $cls ?>" style="padding:2px 8px;font-size:11px;"><?= htmlspecialchars($o['status']) ?></span>
              </td>
              <td>
                <?php if ($o['status'] === 'pending'): ?>
                <div style="display:flex;gap:6px;">
                  <form method="post" action="/client/admin/orders/update" style="display:inline;">
                    <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                    <input type="hidden" name="form_action" value="admin_order_action">
                    <input type="hidden" name="return_tab" value="users">
                    <input type="hidden" name="order_id" value="<?= (int)$o['id'] ?>">
                    <input type="hidden" name="op" value="approve">
                    <button type="submit" class="btn btn-sm">Approve</button>
                  </form>
                  <form method="post" action="/client/admin/orders/update" style="display:inline;">
                    <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                    <input type="hidden" name="form_action" value="admin_order_action">
                    <input type="hidden" name="return_tab" value="users">
                    <input type="hidden" name="order_id" value="<?= (int)$o['id'] ?>">
                    <input type="hidden" name="op" value="reject">
                    <button type="submit" class="btn btn-danger btn-sm">Reject</button>
                  </form>
                </div>
                <?php else: ?>
                  <span style="color:var(--dim);font-size:12px;">Processed</span>
                <?php endif; ?>
              </td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php endif; ?>
  </div>
</section>

<section id="tab-payloads" class="admin-panel <?= $tab === 'payloads' ? 'active' : '' ?>">
  <div class="grid-2">
    <div class="card">
      <h3>Publish / Update Server Payload</h3>
      <form method="post" action="/client/admin/payloads/save">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="admin_save_payload">
        <input type="hidden" name="return_tab" value="payloads">
        <label>Payload ID (slug)</label>
        <input type="text" name="p_id" placeholder="core_runtime" required>
        <label>Display Title</label>
        <input type="text" name="p_title" placeholder="NexusKing Core Runtime" required>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
          <div>
            <label>Version</label>
            <input type="text" name="p_version" value="1.0.0" required>
          </div>
          <div>
            <label>Minimum Tier</label>
            <select name="p_tier">
              <option value="Standard">Standard</option>
              <option value="Pro">Pro</option>
              <option value="Ultimate">Ultimate</option>
            <option value="Enterprise">Enterprise</option>
            </select>
          </div>
        </div>
        <label>Lua Source Content</label>
        <textarea name="p_content" placeholder="-- Server-delivered Lua script..." required></textarea>
        <button type="submit" class="btn" style="margin-top:14px;">Save &amp; Sync Payload</button>
      </form>
    </div>

    <div class="card">
      <h3>Active Server Payloads (<?= $payload_count ?>)</h3>
      <div class="table-wrap" style="margin-top:12px;">
        <table>
          <thead><tr><th>ID</th><th>Title</th><th>Ver</th><th>Tier</th><th>Action</th></tr></thead>
          <tbody>
            <?php foreach ($all_payloads as $pl): ?>
            <tr>
              <td class="mono"><?= htmlspecialchars($pl['id']) ?></td>
              <td><?= htmlspecialchars($pl['title']) ?></td>
              <td class="mono"><?= htmlspecialchars($pl['version']) ?></td>
              <td><span class="pill pill-gold" style="padding:2px 8px;font-size:11px;"><?= htmlspecialchars($pl['min_tier']) ?></span></td>
              <td>
                <form method="post" action="/client/admin/payloads/delete" style="display:inline;">
                  <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                  <input type="hidden" name="form_action" value="admin_delete_payload">
                  <input type="hidden" name="return_tab" value="payloads">
                  <input type="hidden" name="p_id" value="<?= htmlspecialchars($pl['id']) ?>">
                  <button type="submit" class="btn btn-danger btn-sm">Delete</button>
                </form>
              </td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</section>

<section id="tab-audit" class="admin-panel <?= $tab === 'audit' ? 'active' : '' ?>">
  <div class="card">
    <h3>Global Security &amp; Sync Stream</h3>
    <div class="table-wrap" style="margin-top:12px;">
      <table>
        <thead><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Detail</th><th>IP</th></tr></thead>
        <tbody>
          <?php foreach ($all_audits as $a): ?>
          <tr>
            <td class="mono"><?= gmdate('Y-m-d H:i:s', (int)$a['created_at']) ?></td>
            <td><?= htmlspecialchars((string)($a['username'] ?? '-')) ?></td>
            <td><span class="pill" style="padding:2px 8px;font-size:11px;"><?= htmlspecialchars($a['action']) ?></span></td>
            <td class="mono"><?= htmlspecialchars((string)$a['detail']) ?></td>
            <td class="mono"><?= htmlspecialchars((string)$a['ip']) ?></td>
          </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </div>
</section>

<script>
(function(){
  var titles=<?= json_encode($headings) ?>;
  var headEl=document.getElementById('nkAdminHeading');
  function switchTab(name,push){
    if(!titles[name])name='overview';
    document.querySelectorAll('.admin-panel').forEach(function(p){
      p.classList.toggle('active',p.id==='tab-'+name);
    });
    document.querySelectorAll('.side-link[data-admin-tab]').forEach(function(a){
      a.classList.toggle('active',a.getAttribute('data-admin-tab')===name);
    });
    if(headEl)headEl.textContent=titles[name];
    document.title=titles[name]+' \u2014 NexusKing';
    if(push&&window.history&&history.pushState){
      history.pushState({tab:name},'','/client/admin/'+name);
    }
    var sb=document.querySelector('.sidebar.open');
    if(sb){
      sb.classList.remove('open');
      var t=sb.querySelector('.side-toggle');
      if(t)t.setAttribute('aria-expanded','false');
    }
  }
  document.addEventListener('click',function(e){
    var a=e.target.closest('a[data-admin-tab]');
    if(!a||e.metaKey||e.ctrlKey||e.shiftKey)return;
    e.preventDefault();
    switchTab(a.getAttribute('data-admin-tab'),true);
  });
  window.addEventListener('popstate',function(e){
    var p=new URLSearchParams(window.location.search);
    var m=window.location.pathname.match(/\/client\/admin\/(overview|users|payloads|audit)/);
    switchTab((e.state&&e.state.tab)||(m&&m[1])||p.get('tab')||'overview',false);
  });
})();
</script>

<?php
nk_render_app_shell_end();
