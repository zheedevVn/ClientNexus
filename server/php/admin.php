<?php
// NexusKing/server/admin.php
// Dedicated Enterprise Admin Console (User Provisioning, Keys, Payloads, Audit Stream)

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_admin();

$valid_tabs = ['overview', 'users', 'payloads', 'files', 'site', 'contact', 'api', 'bot', 'cron', 'audit'];
$tab = (string)($_GET['tab'] ?? $_POST['return_tab'] ?? 'overview');
if (!in_array($tab, $valid_tabs, true)) {
    $tab = 'overview';
}

$fm_root = realpath(__DIR__) ?: __DIR__;
$fm_protected = ['config.php', 'secrets.php', '.htaccess', 'bootstrap.php', 'nk_vault.sqlite'];
$fm_dir_rel = trim(str_replace('\\', '/', (string)($_GET['dir'] ?? $_POST['fm_dir'] ?? '')), '/');
$fm_dir_rel = preg_replace('/\.\.+/', '', $fm_dir_rel);
$fm_cur_dir = realpath($fm_root . ($fm_dir_rel !== '' ? '/' . $fm_dir_rel : ''));
if (!$fm_cur_dir || strpos($fm_cur_dir, $fm_root) !== 0 || !is_dir($fm_cur_dir)) {
    $fm_cur_dir = $fm_root;
    $fm_dir_rel = '';
}
$fm_edit_rel = trim(str_replace('\\', '/', (string)($_GET['edit'] ?? '')), '/');
$fm_edit_rel = preg_replace('/\.\.+/', '', $fm_edit_rel);
$fm_edit_abs = $fm_edit_rel !== '' ? realpath($fm_root . '/' . $fm_edit_rel) : false;
if (!$fm_edit_abs || strpos($fm_edit_abs, $fm_root) !== 0 || !is_file($fm_edit_abs) || in_array(basename($fm_edit_abs), $fm_protected, true)) {
    $fm_edit_abs = false;
    $fm_edit_rel = '';
}

$err = '';
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token.';
    } else {
        $act = (string)($_POST['form_action'] ?? $_GET['act'] ?? '');
        $ip  = nk_client_ip_web();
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
                } elseif ($op === 'reset_2fa') {
                    $pdo->prepare('UPDATE users SET totp_enabled = 0, totp_secret = NULL, recovery_codes = NULL WHERE id = ?')->execute([$target_id]);
                    $msg = 'Target user 2FA cleared.';
                } elseif ($op === 'regen_key') {
                    $key = 'NK-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                    $pdo->prepare('UPDATE users SET license_key = ? WHERE id = ?')->execute([$key, $target_id]);
                    $msg = 'Generated new license key: ' . $key;
                } elseif ($op === 'set_tier') {
                    $nt = in_array($_POST['new_tier'] ?? '', ['Standard', 'Pro', 'Ultimate', 'Enterprise'], true) ? $_POST['new_tier'] : 'Standard';
                    $pdo->prepare('UPDATE users SET tier = ? WHERE id = ?')->execute([$nt, $target_id]);
                    $msg = "Updated tier to {$nt}.";
                } elseif ($op === 'delete_user' && $target_id !== (int)$current_user['id']) {
                    $pdo->prepare('DELETE FROM users WHERE id = ? AND id != ?')->execute([$target_id, (int)$current_user['id']]);
                    $msg = 'User account deleted.';
                }
            }
        } elseif ($act === 'admin_bulk_user_action') {
            $tab = 'users';
            $uids = array_values(array_unique(array_filter(array_map('intval', (array)($_POST['bulk_uids'] ?? [])), static fn($id) => $id > 0)));
            $op = (string)($_POST['bulk_op'] ?? '');
            if (empty($uids)) {
                $err = 'Please select at least one user.';
            } else {
                $self_id = (int)$current_user['id'];
                $ph = implode(',', array_fill(0, count($uids), '?'));
                if ($op === 'reset_hwid') {
                    $pdo->prepare("UPDATE users SET hwid = NULL WHERE id IN ($ph)")->execute($uids);
                    $msg = 'Cleared HWID for ' . count($uids) . ' user(s).';
                } elseif ($op === 'regen_key') {
                    $upd = $pdo->prepare('UPDATE users SET license_key = ? WHERE id = ?');
                    foreach ($uids as $uid) {
                        $key = 'NK-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                        $upd->execute([$key, $uid]);
                    }
                    $msg = 'Generated new license keys for ' . count($uids) . ' user(s).';
                } elseif ($op === 'suspend') {
                    $safe = array_values(array_filter($uids, static fn($id) => $id !== $self_id));
                    if (!empty($safe)) {
                        $ph2 = implode(',', array_fill(0, count($safe), '?'));
                        $pdo->prepare("UPDATE users SET status = 'suspended' WHERE id IN ($ph2)")->execute($safe);
                    }
                    $msg = 'Suspended selected user(s).';
                } elseif ($op === 'activate') {
                    $pdo->prepare("UPDATE users SET status = 'active' WHERE id IN ($ph)")->execute($uids);
                    $msg = 'Activated ' . count($uids) . ' user(s).';
                } elseif ($op === 'delete_user') {
                    $safe = array_values(array_filter($uids, static fn($id) => $id !== $self_id));
                    if (!empty($safe)) {
                        $ph2 = implode(',', array_fill(0, count($safe), '?'));
                        $pdo->prepare("DELETE FROM users WHERE id IN ($ph2)")->execute($safe);
                    }
                    $msg = 'Deleted selected user(s).';
                } elseif ($op === 'set_tier') {
                    $nt = in_array($_POST['bulk_tier'] ?? '', ['Standard', 'Pro', 'Ultimate', 'Enterprise'], true) ? $_POST['bulk_tier'] : 'Standard';
                    $pdo->prepare("UPDATE users SET tier = ? WHERE id IN ($ph)")->execute(array_merge([$nt], $uids));
                    $msg = "Updated tier to {$nt} for " . count($uids) . ' user(s).';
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
        } elseif ($act === 'save_site_settings') {
            $tab = (string)($_POST['return_tab'] ?? 'site');
            if (!in_array($tab, $valid_tabs, true)) $tab = 'site';
            $allowed_map = [
                'site'    => ['site_name', 'site_tagline', 'announcement_text', 'maintenance_mode', 'maintenance_message', 'allow_register'],
                'contact' => ['contact_email', 'contact_discord', 'contact_telegram', 'bank_name', 'bank_code', 'bank_account_no', 'bank_account_name'],
                'api'     => ['client_version', 'mail_api_key', 'turnstile_site_key', 'turnstile_secret_key'],
                'bot'     => ['tg_bot_token', 'tg_chat_id', 'tg_notify_register', 'tg_notify_order', 'tg_notify_login'],
                'cron'    => ['cron_audit_days'],
            ];
            $keys = $allowed_map[$tab] ?? [];
            foreach ($keys as $k) {
                if (in_array($k, ['maintenance_mode', 'allow_register', 'tg_notify_register', 'tg_notify_order', 'tg_notify_login'], true)) {
                    nk_set_setting($k, !empty($_POST[$k]) ? '1' : '0');
                } else {
                    nk_set_setting($k, trim((string)($_POST[$k] ?? '')));
                }
            }
            $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                ->execute([$current_user['username'], $ip, 'admin_settings_save', $tab, time()]);
            $msg = 'Settings saved and applied.';
        } elseif ($act === 'test_bot') {
            $tab = 'bot';
            if (isset($_POST['tg_bot_token'])) nk_set_setting('tg_bot_token', trim((string)$_POST['tg_bot_token']));
            if (isset($_POST['tg_chat_id'])) nk_set_setting('tg_chat_id', trim((string)$_POST['tg_chat_id']));
            $ok = nk_send_telegram("<b>[NexusKing Bot Test]</b>\nAdmin: <code>" . htmlspecialchars($current_user['username']) . "</code>\nTime: " . gmdate('Y-m-d H:i:s') . " UTC");
            if ($ok) {
                $msg = 'Test message sent to Telegram successfully.';
            } else {
                $err = 'Failed to send Telegram message. Check Bot Token and Chat ID.';
            }
        } elseif ($act === 'run_cron') {
            $tab = 'cron';
            $task = (string)($_POST['cron_task'] ?? 'all');
            $days_keep = max(1, min(365, (int)nk_get_setting('cron_audit_days', '30')));
            $now = time();
            $summary = [];
            if ($task === 'all' || $task === 'purge_expired') {
                $c1 = $pdo->prepare('DELETE FROM nonces WHERE expires_at < ?'); $c1->execute([$now]);
                $c2 = $pdo->prepare('DELETE FROM password_resets WHERE expires_at < ?'); $c2->execute([$now - 3600]);
                $c3 = $pdo->prepare('DELETE FROM rate_limits WHERE window_start < ?'); $c3->execute([$now - 3600]);
                $summary[] = 'Expired nonces/resets/rate-limits purged (' . ($c1->rowCount() + $c2->rowCount() + $c3->rowCount()) . ')';
            }
            if ($task === 'all' || $task === 'prune_audit') {
                $ca = $pdo->prepare('DELETE FROM audit_logs WHERE created_at < ?');
                $ca->execute([$now - ($days_keep * 86400)]);
                $summary[] = 'Old audit logs pruned (' . $ca->rowCount() . ')';
            }
            if ($task === 'all' || $task === 'vacuum_db') {
                $pdo->exec('PRAGMA optimize;');
                $pdo->exec('VACUUM;');
                $summary[] = 'SQLite vault optimized';
            }
            nk_set_setting('cron_last_run', (string)$now);
            $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                ->execute([$current_user['username'], $ip, 'cron_run', $task, $now]);
            $msg = 'Cron completed: ' . implode(' · ', $summary);
        } elseif ($act === 'file_action') {
            $tab = 'files';
            $fop = (string)($_POST['fop'] ?? '');
            if ($fop === 'save_file') {
                $frel = trim(str_replace('\\', '/', (string)($_POST['file_path'] ?? '')), '/');
                $frel = preg_replace('/\.\.+/', '', $frel);
                $fabs = realpath($fm_root . '/' . $frel);
                if (!$fabs || strpos($fabs, $fm_root) !== 0 || !is_file($fabs) || in_array(basename($fabs), $fm_protected, true)) {
                    $err = 'Cannot edit protected or invalid file.';
                } else {
                    file_put_contents($fabs, (string)($_POST['file_content'] ?? ''));
                    $fm_edit_abs = $fabs;
                    $fm_edit_rel = $frel;
                    $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                        ->execute([$current_user['username'], $ip, 'file_edit', $frel, time()]);
                    $msg = "Saved {$frel}.";
                }
            } elseif ($fop === 'create_dir') {
                $dname = preg_replace('/[^a-zA-Z0-9_\-]/', '', trim((string)($_POST['dir_name'] ?? '')));
                if ($dname === '') {
                    $err = 'Invalid folder name.';
                } else {
                    @mkdir($fm_cur_dir . '/' . $dname, 0755);
                    $msg = "Created folder '{$dname}'.";
                }
            } elseif ($fop === 'upload_file' && !empty($_FILES['up_file']['tmp_name'])) {
                $uname = preg_replace('/[^a-zA-Z0-9._\-]/', '_', basename((string)$_FILES['up_file']['name']));
                if (in_array($uname, $fm_protected, true) || preg_match('/\.(php|phtml|phar|sh)$/i', $uname)) {
                    $err = 'Uploading executable/protected script files is blocked.';
                } elseif (move_uploaded_file($_FILES['up_file']['tmp_name'], $fm_cur_dir . '/' . $uname)) {
                    $msg = "Uploaded '{$uname}'.";
                } else {
                    $err = 'Upload failed.';
                }
            } elseif ($fop === 'delete_file') {
                $frel = trim(str_replace('\\', '/', (string)($_POST['file_path'] ?? '')), '/');
                $frel = preg_replace('/\.\.+/', '', $frel);
                $fabs = realpath($fm_root . '/' . $frel);
                if (!$fabs || strpos($fabs, $fm_root) !== 0 || in_array(basename($fabs), $fm_protected, true) || preg_match('/\.php$/i', basename($fabs))) {
                    $err = 'Cannot delete protected or core PHP file.';
                } elseif (is_file($fabs) && @unlink($fabs)) {
                    $msg = "Deleted {$frel}.";
                } else {
                    $err = 'Delete failed.';
                }
            }
        }
    }
}

$all_users    = $pdo->query('SELECT id, username, license_key, tier, hwid, status, client_hash, last_login, created_at, totp_enabled FROM users ORDER BY id DESC')->fetchAll();
$all_orders   = $pdo->query('SELECT id, user_id, username, requested_tier, payment_method, note, status, created_at FROM plan_orders ORDER BY id DESC LIMIT 40')->fetchAll();
$all_payloads = $pdo->query('SELECT id, title, version, min_tier, updated_at FROM payloads ORDER BY updated_at DESC')->fetchAll();
$login_actions = ['web_login', 'web_login_2fa', 'web_login_passkey', 'login_ok', 'login_fail'];
$edit_actions  = ['profile_update', 'password_change', 'hwid_reset', '2fa_enabled', '2fa_disabled', 'passkey_added', 'passkey_removed', 'sessions_revoked', 'api_token_rotated', 'password_reset'];
$audit_actions = array_merge($login_actions, $edit_actions);
$in_sql = implode(',', array_fill(0, count($audit_actions), '?'));
$ast_f = $pdo->prepare("SELECT username, action, detail, ip, created_at FROM audit_logs WHERE action IN ({$in_sql}) ORDER BY id DESC LIMIT 80");
$ast_f->execute($audit_actions);
$all_audits = $ast_f->fetchAll();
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
    'files'    => 'File Manager',
    'site'     => 'Site & Maintenance',
    'contact'  => 'Contact & Payment',
    'api'      => 'API & Security',
    'bot'      => 'Telegram Bot',
    'cron'     => 'Cron & Tasks',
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
      <?= nk_render_activity_chart_svg($day_list, $max_day, 'nkAdmChart', 460, 182) ?>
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
  <?php
  $cnt_all = count($all_users);
  $cnt_act = 0; $cnt_ent = 0; $cnt_std = 0;
  foreach ($all_users as $uu) {
      if (($uu['status'] ?? '') === 'active') $cnt_act++;
      if (($uu['tier'] ?? '') === 'Enterprise') $cnt_ent++;
      if (($uu['tier'] ?? '') === 'Standard') $cnt_std++;
  }
  ?>
  <style>
    .nk-wp-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
    .nk-wp-title-row { display: flex; align-items: center; gap: 12px; }
    .nk-wp-title-row h3 { margin: 0; font-size: 18px; }
    .nk-wp-add-panel { display: none; padding: 16px; margin-bottom: 16px; border-radius: 10px; background: rgba(255,255,255,0.02); border: 1px solid var(--border); }
    .nk-wp-add-panel.open { display: block; }
    .nk-wp-subbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; font-size: 12.5px; }
    .nk-wp-views { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; color: var(--dim); }
    .nk-wp-view { background: none; border: none; padding: 0; color: var(--muted); font-size: 12.5px; cursor: pointer; font-weight: 500; }
    .nk-wp-view:hover, .nk-wp-view.active { color: var(--gold); font-weight: 600; }
    .nk-wp-view span { color: var(--dim); font-weight: 400; }
    .nk-wp-search { display: flex; align-items: center; gap: 6px; }
    .nk-wp-search input { width: 185px; padding: 6px 10px; font-size: 12.5px; }
    .nk-wp-bulkbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
    .nk-wp-bulk-l { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .nk-wp-bulk-l select { width: auto; padding: 6px 10px; font-size: 12.5px; }
    .nk-wp-count { font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }
    .nk-wp-tbl { width: 100%; border-collapse: collapse; font-size: 13px; }
    .nk-wp-tbl thead th { padding: 10px 10px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); white-space: nowrap; text-align: left; }
    .nk-wp-tbl tbody td { padding: 10px 10px; border-bottom: 1px solid var(--border-soft); vertical-align: middle; white-space: nowrap; }
    .nk-wp-tbl tbody tr:last-child td { border-bottom: none; }
    .nk-wp-tbl tbody tr:hover { background: rgba(255,255,255,0.02); }
    .nk-wp-cb { width: 15px; height: 15px; accent-color: var(--gold); cursor: pointer; margin: 0; }
    .nk-wp-user-cell { display: flex; align-items: flex-start; gap: 10px; }
    .nk-wp-av { width: 30px; height: 30px; border-radius: 7px; background: rgba(255,255,255,0.05); border: 1px solid var(--border-soft); color: var(--gold); font-size: 12px; font-weight: 700; display: grid; place-items: center; flex-shrink: 0; text-transform: uppercase; }
    .nk-wp-uname { font-weight: 600; color: var(--text); line-height: 1.25; }
    .nk-wp-acts { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; margin-top: 3px; font-size: 11.5px; color: var(--dim); opacity: 0.78; transition: opacity 0.14s ease; }
    .nk-wp-tbl tbody tr:hover .nk-wp-acts { opacity: 1; }
    .nk-wp-act { background: none; border: none; padding: 0; font-size: 11.5px; font-weight: 500; color: var(--gold); cursor: pointer; }
    .nk-wp-act:hover { text-decoration: underline; }
    .nk-wp-act.danger { color: #f87171; }
    .nk-wp-st { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; text-transform: capitalize; }
    .nk-wp-st-dot { width: 6px; height: 6px; border-radius: 50%; }
  </style>

  <div class="card">
    <div class="nk-wp-head">
      <div class="nk-wp-title-row">
        <h3>Users</h3>
        <button type="button" id="nkToggleAddUser" class="btn btn-outline btn-sm">Add New</button>
      </div>
    </div>

    <div id="nkAddUserBox" class="nk-wp-add-panel">
      <form method="post" action="/client/admin/users/create" autocomplete="off">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="admin_create_user">
        <input type="hidden" name="return_tab" value="users">
        <div class="grid-3" style="gap:12px;">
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
        <div style="display:flex;gap:8px;margin-top:14px;">
          <button type="submit" class="btn btn-sm">Create Account &amp; Key</button>
          <button type="button" id="nkCancelAddUser" class="btn btn-outline btn-sm">Cancel</button>
        </div>
      </form>
    </div>

    <div class="nk-wp-subbar">
      <div class="nk-wp-views" id="nkUserViews">
        <button type="button" class="nk-wp-view active" data-uf="all">All <span>(<?= $cnt_all ?>)</span></button>
        <span>|</span>
        <button type="button" class="nk-wp-view" data-uf="active">Active <span>(<?= $cnt_act ?>)</span></button>
        <span>|</span>
        <button type="button" class="nk-wp-view" data-uf="Enterprise">Enterprise <span>(<?= $cnt_ent ?>)</span></button>
        <span>|</span>
        <button type="button" class="nk-wp-view" data-uf="Standard">Standard <span>(<?= $cnt_std ?>)</span></button>
      </div>
      <div class="nk-wp-search">
        <input type="search" id="nkUserSearch" placeholder="Search users or key..." autocomplete="off">
      </div>
    </div>

    <form id="nkBulkUserForm" method="post" action="/client/admin/users/update">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="admin_bulk_user_action">
      <input type="hidden" name="return_tab" value="users">
      <input type="hidden" name="bulk_op" id="nkBulkOpVal" value="">
      <input type="hidden" name="bulk_tier" id="nkBulkTierVal" value="">

      <div class="nk-wp-bulkbar">
        <div class="nk-wp-bulk-l">
          <select id="nkBulkActionSel" aria-label="Bulk actions">
            <option value="">Bulk actions</option>
            <option value="reset_hwid">Reset HWID</option>
            <option value="regen_key">New License Key</option>
            <option value="suspend">Suspend</option>
            <option value="activate">Activate</option>
            <option value="delete_user">Delete</option>
          </select>
          <button type="button" id="nkBulkApplyBtn" class="btn btn-outline btn-sm">Apply</button>

          <select id="nkBulkTierSel" aria-label="Change tier to">
            <option value="">Change tier to…</option>
            <option value="Standard">Standard</option>
            <option value="Pro">Pro</option>
            <option value="Ultimate">Ultimate</option>
            <option value="Enterprise">Enterprise</option>
          </select>
          <button type="button" id="nkBulkTierBtn" class="btn btn-outline btn-sm">Change</button>
        </div>
        <span class="nk-wp-count" id="nkUserCount"><?= $cnt_all ?> item<?= $cnt_all === 1 ? '' : 's' ?></span>
      </div>

      <div class="table-wrap">
        <table class="nk-wp-tbl" id="nkUserTbl">
          <thead>
            <tr>
              <th style="width:28px;"><input type="checkbox" id="nkUserSelectAll" class="nk-wp-cb" aria-label="Select all users"></th>
              <th>Username</th>
              <th>License Key</th>
              <th>Tier</th>
              <th>HWID</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($all_users as $u):
              $uid = (int)$u['id'];
              $uname = (string)$u['username'];
              $is_self = ($uid === (int)$current_user['id']);
              $is_active = ($u['status'] === 'active');
              $initial = $uname !== '' ? strtoupper(substr($uname, 0, 1)) : '?';
            ?>
            <tr class="nk-wp-row"
                data-status="<?= htmlspecialchars((string)$u['status']) ?>"
                data-tier="<?= htmlspecialchars((string)$u['tier']) ?>"
                data-q="<?= htmlspecialchars(strtolower($uname . ' ' . $u['license_key'] . ' ' . $u['tier'])) ?>">
              <td><input type="checkbox" name="bulk_uids[]" value="<?= $uid ?>" class="nk-wp-cb nk-user-cb"></td>
              <td>
                <div class="nk-wp-user-cell">
                  <span class="nk-wp-av"><?= htmlspecialchars($initial) ?></span>
                  <div>
                    <div class="nk-wp-uname"><?= htmlspecialchars($uname) ?></div>
                    <div class="nk-wp-acts">
                      <button type="button" class="nk-wp-act" data-uid="<?= $uid ?>" data-op="reset_hwid">Reset HWID</button>
                      <span>|</span>
                      <button type="button" class="nk-wp-act" data-uid="<?= $uid ?>" data-op="regen_key">New Key</button>
                      <?php if (!empty($u['totp_enabled'])): ?>
                        <span>|</span>
                        <button type="button" class="nk-wp-act" data-uid="<?= $uid ?>" data-op="reset_2fa">Reset 2FA</button>
                      <?php endif; ?>
                      <?php if (!$is_self): ?>
                        <span>|</span>
                        <button type="button" class="nk-wp-act danger" data-uid="<?= $uid ?>" data-op="toggle_status"><?= $is_active ? 'Suspend' : 'Activate' ?></button>
                        <span>|</span>
                        <button type="button" class="nk-wp-act danger" data-uid="<?= $uid ?>" data-op="delete_user">Delete</button>
                      <?php endif; ?>
                    </div>
                  </div>
                </div>
              </td>
              <td style="font-size:12.5px;color:var(--muted);font-variant-numeric:tabular-nums;"><?= htmlspecialchars($u['license_key']) ?></td>
              <td style="font-weight:500;color:<?= $u['tier'] === 'Enterprise' ? 'var(--gold)' : 'var(--text)' ?>;"><?= htmlspecialchars($u['tier']) ?></td>
              <td style="font-size:12.5px;color:var(--muted);font-variant-numeric:tabular-nums;" title="<?= htmlspecialchars((string)($u['hwid'] ?? '')) ?>"><?= $u['hwid'] ? htmlspecialchars(substr($u['hwid'], 0, 10)) . '…' : '<span style="color:var(--dim)">Unbound</span>' ?></td>
              <td>
                <span class="nk-wp-st" style="color:<?= $is_active ? 'var(--ok)' : 'var(--warn)' ?>;">
                  <span class="nk-wp-st-dot" style="background:<?= $is_active ? 'var(--ok)' : 'var(--warn)' ?>;"></span>
                  <span><?= htmlspecialchars($u['status']) ?></span>
                </span>
              </td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </form>

    <form id="nkSingleUserActForm" method="post" action="/client/admin/users/update" style="display:none;">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="admin_user_action">
      <input type="hidden" name="return_tab" value="users">
      <input type="hidden" name="target_uid" id="nkSingleUid" value="">
      <input type="hidden" name="op" id="nkSingleOp" value="">
    </form>

    <script>
    (function(){
      var addBtn=document.getElementById('nkToggleAddUser'), cancelBtn=document.getElementById('nkCancelAddUser'), addBox=document.getElementById('nkAddUserBox');
      if(addBtn&&addBox){
        addBtn.addEventListener('click',function(){ addBox.classList.toggle('open'); });
      }
      if(cancelBtn&&addBox){
        cancelBtn.addEventListener('click',function(){ addBox.classList.remove('open'); });
      }

      var selAll=document.getElementById('nkUserSelectAll');
      var tbl=document.getElementById('nkUserTbl');
      if(selAll&&tbl){
        selAll.addEventListener('change',function(){
          tbl.querySelectorAll('.nk-wp-row').forEach(function(r){
            if(r.style.display!=='none'){
              var cb=r.querySelector('.nk-user-cb');
              if(cb) cb.checked=selAll.checked;
            }
          });
        });
      }

      var curView='all';
      var searchEl=document.getElementById('nkUserSearch');
      var viewsBar=document.getElementById('nkUserViews');
      var countEl=document.getElementById('nkUserCount');
      function applyUserFilter(){
        if(!tbl)return;
        var q=(searchEl?searchEl.value:'').trim().toLowerCase();
        var vis=0;
        tbl.querySelectorAll('.nk-wp-row').forEach(function(r){
          var st=r.getAttribute('data-status')||'';
          var tr=r.getAttribute('data-tier')||'';
          var dq=r.getAttribute('data-q')||'';
          var okView=(curView==='all'||(curView==='active'&&st==='active')||tr===curView);
          var okQ=(!q||dq.indexOf(q)!==-1);
          var show=(okView&&okQ);
          r.style.display=show?'':'none';
          if(show) vis++;
        });
        if(countEl) countEl.textContent=vis+(vis===1?' item':' items');
      }
      if(viewsBar){
        viewsBar.addEventListener('click',function(e){
          var b=e.target.closest('.nk-wp-view');
          if(!b)return;
          curView=b.getAttribute('data-uf')||'all';
          viewsBar.querySelectorAll('.nk-wp-view').forEach(function(x){ x.classList.toggle('active', x===b); });
          applyUserFilter();
        });
      }
      if(searchEl) searchEl.addEventListener('input', applyUserFilter);

      var singleForm=document.getElementById('nkSingleUserActForm'), sUid=document.getElementById('nkSingleUid'), sOp=document.getElementById('nkSingleOp');
      if(tbl&&singleForm){
        tbl.addEventListener('click',function(e){
          var b=e.target.closest('.nk-wp-act');
          if(!b)return;
          sUid.value=b.getAttribute('data-uid')||'';
          sOp.value=b.getAttribute('data-op')||'';
          singleForm.submit();
        });
      }

      var bulkForm=document.getElementById('nkBulkUserForm'), bOp=document.getElementById('nkBulkOpVal'), bTier=document.getElementById('nkBulkTierVal');
      var actSel=document.getElementById('nkBulkActionSel'), applyBtn=document.getElementById('nkBulkApplyBtn');
      var tierSel=document.getElementById('nkBulkTierSel'), tierBtn=document.getElementById('nkBulkTierBtn');
      if(applyBtn&&bulkForm&&actSel){
        applyBtn.addEventListener('click',function(){
          if(!actSel.value)return;
          bOp.value=actSel.value;
          bTier.value='';
          bulkForm.submit();
        });
      }
      if(tierBtn&&bulkForm&&tierSel){
        tierBtn.addEventListener('click',function(){
          if(!tierSel.value)return;
          bOp.value='set_tier';
          bTier.value=tierSel.value;
          bulkForm.submit();
        });
      }
    })();
    </script>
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
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px;">
      <div>
        <h3 style="margin:0;">Login &amp; Account Activity</h3>
        <p style="font-size:12.5px;margin-top:3px;">User sign-ins, 2FA/Passkey events, and profile/security updates.</p>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;" id="nkAuditFilter">
        <button type="button" class="btn btn-sm" data-af="all">All (<?= count($all_audits) ?>)</button>
        <button type="button" class="btn btn-outline btn-sm" data-af="login">Logins</button>
        <button type="button" class="btn btn-outline btn-sm" data-af="edit">Account Edits</button>
      </div>
    </div>

    <?php if (empty($all_audits)): ?>
      <p style="color:var(--muted);font-size:13px;">No login or account edit events recorded yet.</p>
    <?php else: ?>
      <style>
        .nk-audit-tbl { width: 100%; border-collapse: collapse; font-size: 13px; }
        .nk-audit-tbl thead th { padding: 10px 12px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.65px; color: var(--muted); border-bottom: 1px solid var(--border); white-space: nowrap; }
        .nk-audit-tbl tbody td { padding: 12px 12px; border-bottom: 1px solid var(--border-soft); vertical-align: middle; white-space: nowrap; }
        .nk-audit-tbl tbody tr:last-child td { border-bottom: none; }
        .nk-audit-tbl tbody tr { transition: background-color 0.14s ease; }
        .nk-audit-tbl tbody tr:hover { background: rgba(255,255,255,0.025); }
        .nk-audit-u { display: inline-flex; align-items: center; gap: 8px; font-weight: 600; color: var(--text); }
        .nk-audit-dot { width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0; }
        .nk-audit-detail { font-size: 12.5px; color: var(--muted); }
        .nk-audit-ip { font-size: 12.5px; color: var(--muted); font-variant-numeric: tabular-nums; }
        .nk-audit-tm { font-size: 12px; color: var(--dim); font-variant-numeric: tabular-nums; text-align: right; }
      </style>
      <div class="table-wrap">
        <table class="nk-audit-tbl" id="nkAuditList">
          <thead>
            <tr>
              <th>User</th>
              <th>Event</th>
              <th>Detail</th>
              <th>IP Address</th>
              <th style="text-align:right;">Time (UTC)</th>
            </tr>
          </thead>
          <tbody>
            <?php
            $action_labels = [
                'web_login'         => ['Portal Login', 'login', 'ok'],
                'web_login_2fa'     => ['2FA Login', 'login', 'ok'],
                'web_login_passkey' => ['Passkey Login', 'login', 'ok'],
                'login_ok'          => ['Client Login', 'login', 'ok'],
                'login_fail'        => ['Failed Login', 'login', 'warn'],
                'profile_update'    => ['Profile Updated', 'edit', 'gold'],
                'password_change'   => ['Password Changed', 'edit', 'gold'],
                'password_reset'    => ['Password Reset', 'edit', 'gold'],
                'hwid_reset'        => ['HWID Reset', 'edit', 'gold'],
                '2fa_enabled'       => ['2FA Enabled', 'edit', 'ok'],
                '2fa_disabled'      => ['2FA Disabled', 'edit', 'warn'],
                'passkey_added'     => ['Passkey Added', 'edit', 'ok'],
                'passkey_removed'   => ['Passkey Removed', 'edit', 'warn'],
                'sessions_revoked'  => ['Sessions Revoked', 'edit', 'warn'],
                'api_token_rotated' => ['API Token Rotated', 'edit', 'gold'],
            ];
            $detail_labels = [
                'portal_auth' => 'Web Portal',
                'client_auth' => 'Desktop Client',
            ];
            foreach ($all_audits as $a):
                $act_key = (string)$a['action'];
                $meta = $action_labels[$act_key] ?? [ucwords(str_replace('_', ' ', $act_key)), in_array($act_key, $login_actions, true) ? 'login' : 'edit', 'gold'];
                [$label, $cat, $tone] = $meta;
                $tone_col = $tone === 'ok' ? 'var(--ok)' : ($tone === 'warn' ? 'var(--warn)' : 'var(--gold)');
                $pill_cls = $tone === 'ok' ? 'pill-ok' : ($tone === 'warn' ? 'pill-warn' : 'pill-gold');
                $raw_ip = (string)($a['ip'] ?? '');
                $disp_ip = strlen($raw_ip) > 22 ? (substr($raw_ip, 0, 9) . '…' . substr($raw_ip, -8)) : $raw_ip;
                $raw_detail = trim((string)($a['detail'] ?? ''));
                $disp_detail = $detail_labels[$raw_detail] ?? str_replace(['=', '_'], [': ', ' '], $raw_detail);
            ?>
            <tr class="nk-audit-row" data-cat="<?= $cat ?>">
              <td>
                <span class="nk-audit-u">
                  <span class="nk-audit-dot" style="background:<?= $tone_col ?>;"></span>
                  <span><?= htmlspecialchars((string)($a['username'] ?? '-')) ?></span>
                </span>
              </td>
              <td><span class="pill <?= $pill_cls ?>" style="padding:2px 9px;font-size:11px;font-weight:600;"><?= htmlspecialchars($label) ?></span></td>
              <td class="nk-audit-detail"><?= $disp_detail !== '' ? htmlspecialchars($disp_detail) : '<span style="color:var(--dim);">—</span>' ?></td>
              <td class="nk-audit-ip" title="<?= htmlspecialchars($raw_ip) ?>"><?= $raw_ip !== '' ? htmlspecialchars($disp_ip) : '—' ?></td>
              <td class="nk-audit-tm"><?= gmdate('M j, H:i', (int)$a['created_at']) ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
      <script>
      (function(){
        var bar=document.getElementById('nkAuditFilter'), list=document.getElementById('nkAuditList');
        if(!bar||!list)return;
        bar.addEventListener('click',function(e){
          var b=e.target.closest('button[data-af]');
          if(!b)return;
          var f=b.getAttribute('data-af');
          bar.querySelectorAll('button[data-af]').forEach(function(btn){
            btn.className='btn btn-sm'+(btn===b?'':' btn-outline');
          });
          list.querySelectorAll('tbody tr.nk-audit-row').forEach(function(row){
            row.style.display=(f==='all'||row.getAttribute('data-cat')===f)?'':'none';
          });
        });
      })();
      </script>
    <?php endif; ?>
  </div>
</section>

<section id="tab-files" class="admin-panel <?= $tab === 'files' ? 'active' : '' ?>">
  <div class="grid-2" style="margin-bottom:22px;">
    <div class="card">
      <h3>File Manager</h3>
      <p style="margin-bottom:12px;">Current path: <span class="mono" style="color:var(--gold);">/<?= htmlspecialchars($fm_dir_rel) ?></span></p>
      <?php if ($fm_dir_rel !== ''):
        $parent_rel = dirname($fm_dir_rel);
        $parent_rel = ($parent_rel === '.' || $parent_rel === '/') ? '' : $parent_rel;
      ?>
        <a href="/client/admin/files?dir=<?= urlencode($parent_rel) ?>" class="btn btn-outline btn-sm" style="margin-bottom:12px;">&larr; Up One Level</a>
      <?php endif; ?>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Name</th><th>Size</th><th>Action</th></tr></thead>
          <tbody>
            <?php
            $entries = @scandir($fm_cur_dir) ?: [];
            foreach ($entries as $ent):
              if ($ent === '.' || $ent === '..' || $ent[0] === '.') continue;
              $full = $fm_cur_dir . '/' . $ent;
              $rel  = ltrim(($fm_dir_rel !== '' ? $fm_dir_rel . '/' : '') . $ent, '/');
              $is_d = is_dir($full);
              $is_prot = in_array($ent, $fm_protected, true);
            ?>
            <tr>
              <td class="mono">
                <?php if ($is_d): ?>
                  <a href="/client/admin/files?dir=<?= urlencode($rel) ?>" style="color:var(--gold);">[DIR] <?= htmlspecialchars($ent) ?></a>
                <?php else: ?>
                  <?= htmlspecialchars($ent) ?>
                <?php endif; ?>
              </td>
              <td class="mono"><?= $is_d ? '-' : number_format((int)@filesize($full)) . ' B' ?></td>
              <td>
                <?php if (!$is_d && !$is_prot): ?>
                  <div style="display:flex;gap:6px;flex-wrap:wrap;">
                    <?php if (preg_match('/\.(php|css|js|txt|svg|json|html|md)$/i', $ent)): ?>
                      <a href="/client/admin/files?dir=<?= urlencode($fm_dir_rel) ?>&edit=<?= urlencode($rel) ?>" class="btn btn-outline btn-sm">Edit</a>
                    <?php endif; ?>
                    <?php if (!preg_match('/\.php$/i', $ent)): ?>
                    <form method="post" action="/client/admin/files/action" style="display:inline;">
                      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                      <input type="hidden" name="form_action" value="file_action">
                      <input type="hidden" name="fop" value="delete_file">
                      <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fm_dir_rel) ?>">
                      <input type="hidden" name="file_path" value="<?= htmlspecialchars($rel) ?>">
                      <button type="submit" class="btn btn-danger btn-sm">Delete</button>
                    </form>
                    <?php endif; ?>
                  </div>
                <?php elseif ($is_prot): ?>
                  <span style="font-size:11px;color:var(--dim);">Protected</span>
                <?php endif; ?>
              </td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <?php if ($fm_edit_abs): ?>
        <h3>Editing: <span class="mono" style="color:var(--gold);"><?= htmlspecialchars($fm_edit_rel) ?></span></h3>
        <form method="post" action="/client/admin/files/action" style="margin-top:12px;">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="file_action">
          <input type="hidden" name="fop" value="save_file">
          <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fm_dir_rel) ?>">
          <input type="hidden" name="file_path" value="<?= htmlspecialchars($fm_edit_rel) ?>">
          <textarea name="file_content" style="min-height:280px;font-size:12.5px;"><?= htmlspecialchars((string)@file_get_contents($fm_edit_abs)) ?></textarea>
          <div style="display:flex;gap:10px;margin-top:12px;">
            <button type="submit" class="btn">Save File</button>
            <a href="/client/admin/files?dir=<?= urlencode($fm_dir_rel) ?>" class="btn btn-outline">Close</a>
          </div>
        </form>
      <?php else: ?>
        <h3>Upload &amp; Folder Tools</h3>
        <p style="margin-bottom:14px;">Upload static assets (images, archives, JSON) or create folders inside <span class="mono">/<?= htmlspecialchars($fm_dir_rel) ?></span>.</p>
        <form method="post" action="/client/admin/files/action" enctype="multipart/form-data">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="file_action">
          <input type="hidden" name="fop" value="upload_file">
          <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fm_dir_rel) ?>">
          <label style="margin-top:0;">Upload File</label>
          <input type="file" name="up_file" required>
          <button type="submit" class="btn btn-sm" style="margin-top:12px;">Upload to Current Folder</button>
        </form>
        <form method="post" action="/client/admin/files/action" style="margin-top:18px;padding-top:16px;border-top:1px solid var(--border-soft);">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="file_action">
          <input type="hidden" name="fop" value="create_dir">
          <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fm_dir_rel) ?>">
          <label style="margin-top:0;">New Folder Name</label>
          <div style="display:flex;gap:8px;">
            <input type="text" name="dir_name" maxlength="32" placeholder="e.g. releases" required>
            <button type="submit" class="btn btn-outline btn-sm">Create</button>
          </div>
        </form>
      <?php endif; ?>
    </div>
  </div>
</section>

<section id="tab-site" class="admin-panel <?= $tab === 'site' ? 'active' : '' ?>">
  <div class="card" style="max-width:760px;">
    <h3>Site Identity &amp; Maintenance Mode</h3>
    <p style="margin-bottom:14px;">Control global branding, announcements, registration access, and scheduled maintenance mode.</p>
    <form method="post" action="/client/admin/settings/save">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="save_site_settings">
      <input type="hidden" name="return_tab" value="site">
      <div class="grid-2" style="gap:12px;">
        <div>
          <label>Site Name</label>
          <input type="text" name="site_name" value="<?= htmlspecialchars(nk_get_setting('site_name', 'NexusKing')) ?>">
        </div>
        <div>
          <label>Site Tagline</label>
          <input type="text" name="site_tagline" value="<?= htmlspecialchars(nk_get_setting('site_tagline')) ?>">
        </div>
      </div>
      <label>Global Announcement Banner (leave empty to hide)</label>
      <input type="text" name="announcement_text" placeholder="e.g. v1.0.1 is now live with improved multi-tab stability!" value="<?= htmlspecialchars(nk_get_setting('announcement_text')) ?>">
      <label style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;background:var(--editor);border:1px solid var(--border);border-radius:10px;cursor:pointer;margin-top:16px;">
        <div>
          <div style="font-size:13.5px;color:var(--text);font-weight:600;">Allow New Account Registration</div>
          <div style="font-size:12px;color:var(--muted);font-weight:400;">Disable to pause new public signups while keeping existing users active.</div>
        </div>
        <input type="checkbox" name="allow_register" value="1" <?= nk_get_setting('allow_register', '1') === '1' ? 'checked' : '' ?> style="width:18px;height:18px;">
      </label>
      <label style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;background:var(--editor);border:1px solid rgba(196,91,91,0.4);border-radius:10px;cursor:pointer;margin-top:12px;">
        <div>
          <div style="font-size:13.5px;color:#F1A6A6;font-weight:600;">Maintenance Mode (503 Lock)</div>
          <div style="font-size:12px;color:var(--muted);font-weight:400;">Shows maintenance screen to all non-admin visitors. Admins can still access everything.</div>
        </div>
        <input type="checkbox" name="maintenance_mode" value="1" <?= nk_get_setting('maintenance_mode', '0') === '1' ? 'checked' : '' ?> style="width:18px;height:18px;">
      </label>
      <label>Maintenance Message</label>
      <textarea name="maintenance_message" style="min-height:80px;"><?= htmlspecialchars(nk_get_setting('maintenance_message')) ?></textarea>
      <button type="submit" class="btn" style="margin-top:16px;">Save Site Settings</button>
    </form>
  </div>
</section>

<section id="tab-contact" class="admin-panel <?= $tab === 'contact' ? 'active' : '' ?>">
  <div class="card" style="max-width:760px;">
    <h3>Contact Channels &amp; Payment Info</h3>
    <p style="margin-bottom:14px;">Update support links and bank transfer details used on Plans &amp; Billing.</p>
    <form method="post" action="/client/admin/settings/save">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="save_site_settings">
      <input type="hidden" name="return_tab" value="contact">
      <div class="grid-3" style="gap:12px;">
        <div>
          <label>Support Email</label>
          <input type="email" name="contact_email" value="<?= htmlspecialchars(nk_get_setting('contact_email')) ?>">
        </div>
        <div>
          <label>Telegram Support</label>
          <input type="text" name="contact_telegram" value="<?= htmlspecialchars(nk_get_setting('contact_telegram')) ?>">
        </div>
        <div>
          <label>Discord Invite / Handle</label>
          <input type="text" name="contact_discord" value="<?= htmlspecialchars(nk_get_setting('contact_discord')) ?>">
        </div>
      </div>
      <div class="grid-2" style="gap:12px;margin-top:8px;">
        <div>
          <label>Bank Name</label>
          <input type="text" name="bank_name" value="<?= htmlspecialchars(nk_get_setting('bank_name', 'MB Bank')) ?>">
        </div>
        <div>
          <label>VietQR Bank Code</label>
          <input type="text" name="bank_code" value="<?= htmlspecialchars(nk_get_setting('bank_code', 'MB')) ?>">
        </div>
        <div>
          <label>Account Number</label>
          <input type="text" name="bank_account_no" value="<?= htmlspecialchars(nk_get_setting('bank_account_no', '0899256226')) ?>">
        </div>
        <div>
          <label>Account Holder Name</label>
          <input type="text" name="bank_account_name" value="<?= htmlspecialchars(nk_get_setting('bank_account_name', 'HO DUC MINH')) ?>">
        </div>
      </div>
      <button type="submit" class="btn" style="margin-top:16px;">Save Contact &amp; Payment</button>
    </form>
  </div>
</section>

<section id="tab-api" class="admin-panel <?= $tab === 'api' ? 'active' : '' ?>">
  <div class="card" style="max-width:760px;">
    <h3>API, Client Version &amp; Anti-DDoS Keys</h3>
    <p style="margin-bottom:14px;">Manage desktop client version tag, Mail OTP API key, and Cloudflare Turnstile keys.</p>
    <form method="post" action="/client/admin/settings/save">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="save_site_settings">
      <input type="hidden" name="return_tab" value="api">
      <label>Desktop Client Version Label</label>
      <input type="text" name="client_version" value="<?= htmlspecialchars(nk_get_setting('client_version', NK_CLIENT_VERSION)) ?>">
      <label>Mail OTP API Key (optional override)</label>
      <input type="text" name="mail_api_key" placeholder="Uses config.php secret if blank" value="<?= htmlspecialchars(nk_get_setting('mail_api_key')) ?>">
      <div class="grid-2" style="gap:12px;">
        <div>
          <label>Cloudflare Turnstile Site Key</label>
          <input type="text" name="turnstile_site_key" placeholder="Leave blank for SVG Captcha" value="<?= htmlspecialchars(nk_get_setting('turnstile_site_key')) ?>">
        </div>
        <div>
          <label>Cloudflare Turnstile Secret Key</label>
          <input type="text" name="turnstile_secret_key" placeholder="Leave blank for SVG Captcha" value="<?= htmlspecialchars(nk_get_setting('turnstile_secret_key')) ?>">
        </div>
      </div>
      <button type="submit" class="btn" style="margin-top:16px;">Save API Settings</button>
    </form>
  </div>
</section>

<section id="tab-bot" class="admin-panel <?= $tab === 'bot' ? 'active' : '' ?>">
  <div class="grid-2">
    <div class="card">
      <h3>Telegram Admin Bot</h3>
      <p style="margin-bottom:14px;">Receive instant Telegram alerts for signups, upgrade orders, and logins.</p>
      <form method="post" action="/client/admin/settings/save">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="save_site_settings">
        <input type="hidden" name="return_tab" value="bot">
        <label>Bot Token</label>
        <input type="text" name="tg_bot_token" placeholder="123456:ABC-DEF..." value="<?= htmlspecialchars(nk_get_setting('tg_bot_token')) ?>">
        <label>Admin Chat ID</label>
        <input type="text" name="tg_chat_id" placeholder="e.g. 7055636268" value="<?= htmlspecialchars(nk_get_setting('tg_chat_id')) ?>">
        <label style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;background:var(--editor);border:1px solid var(--border);border-radius:8px;margin-top:14px;">
          <span style="font-size:13px;color:var(--text);">Notify on New Registration</span>
          <input type="checkbox" name="tg_notify_register" value="1" <?= nk_get_setting('tg_notify_register', '1') === '1' ? 'checked' : '' ?> style="width:18px;height:18px;">
        </label>
        <label style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;background:var(--editor);border:1px solid var(--border);border-radius:8px;margin-top:10px;">
          <span style="font-size:13px;color:var(--text);">Notify on Upgrade Orders</span>
          <input type="checkbox" name="tg_notify_order" value="1" <?= nk_get_setting('tg_notify_order', '1') === '1' ? 'checked' : '' ?> style="width:18px;height:18px;">
        </label>
        <label style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;background:var(--editor);border:1px solid var(--border);border-radius:8px;margin-top:10px;">
          <span style="font-size:13px;color:var(--text);">Notify on Admin / Portal Logins</span>
          <input type="checkbox" name="tg_notify_login" value="1" <?= nk_get_setting('tg_notify_login', '0') === '1' ? 'checked' : '' ?> style="width:18px;height:18px;">
        </label>
        <button type="submit" class="btn" style="margin-top:16px;width:100%;">Save Bot Configuration</button>
      </form>
    </div>

    <div class="card">
      <h3>Test Bot Connection</h3>
      <p style="margin-bottom:14px;">Send a live test message using the saved Bot Token &amp; Chat ID to verify delivery.</p>
      <div class="kv"><span class="k">Bot Status</span><span class="v"><?= nk_get_setting('tg_bot_token') !== '' ? 'Configured' : 'Not Configured' ?></span></div>
      <div class="kv"><span class="k">Target Chat</span><span class="v"><?= nk_get_setting('tg_chat_id') !== '' ? htmlspecialchars(nk_get_setting('tg_chat_id')) : '-' ?></span></div>
      <form method="post" action="/client/admin/bot/test" style="margin-top:16px;">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="test_bot">
        <button type="submit" class="btn btn-outline" style="width:100%;">Send Test Telegram Message</button>
      </form>
    </div>
  </div>
</section>

<section id="tab-cron" class="admin-panel <?= $tab === 'cron' ? 'active' : '' ?>">
  <div class="grid-2">
    <div class="card">
      <h3>Automated Maintenance &amp; Cron</h3>
      <p style="margin-bottom:14px;">Configure log retention and trigger database cleanup tasks on demand.</p>
      <?php $last_cron = (int)nk_get_setting('cron_last_run', '0'); ?>
      <div class="kv"><span class="k">Last Run (UTC)</span><span class="v"><?= $last_cron > 0 ? gmdate('Y-m-d H:i:s', $last_cron) : 'Never' ?></span></div>
      <div class="kv"><span class="k">SQLite Vault Size</span><span class="v"><?= number_format((int)@filesize(NK_DB_PATH)) ?> bytes</span></div>
      <form method="post" action="/client/admin/settings/save" style="margin-top:14px;">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="save_site_settings">
        <input type="hidden" name="return_tab" value="cron">
        <label style="margin-top:0;">Audit Log Retention (Days)</label>
        <input type="text" name="cron_audit_days" value="<?= htmlspecialchars(nk_get_setting('cron_audit_days', '30')) ?>">
        <button type="submit" class="btn btn-outline btn-sm" style="margin-top:12px;">Save Retention Policy</button>
      </form>
    </div>

    <div class="card">
      <h3>Run Tasks Now</h3>
      <p style="margin-bottom:14px;">Execute maintenance routines immediately without waiting for server cron.</p>
      <div style="display:grid;gap:10px;">
        <form method="post" action="/client/admin/cron/run">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="run_cron">
          <input type="hidden" name="cron_task" value="all">
          <button type="submit" class="btn" style="width:100%;">Run All Maintenance Tasks</button>
        </form>
        <form method="post" action="/client/admin/cron/run">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="run_cron">
          <input type="hidden" name="cron_task" value="purge_expired">
          <button type="submit" class="btn btn-outline btn-sm" style="width:100%;">Purge Expired Nonces, OTPs &amp; Rate Limits</button>
        </form>
        <form method="post" action="/client/admin/cron/run">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="run_cron">
          <input type="hidden" name="cron_task" value="prune_audit">
          <button type="submit" class="btn btn-outline btn-sm" style="width:100%;">Prune Old Audit Logs</button>
        </form>
        <form method="post" action="/client/admin/cron/run">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="run_cron">
          <input type="hidden" name="cron_task" value="vacuum_db">
          <button type="submit" class="btn btn-outline btn-sm" style="width:100%;">Optimize &amp; Vacuum SQLite Vault</button>
        </form>
      </div>
    </div>
  </div>
</section>

<script>
(function(){
  var titles=<?= json_encode($headings) ?>;
  var headEl=document.getElementById('nkAdminHeading');
  var shell=document.querySelector('.app-shell');
  function switchTab(name,push){
    if(!titles[name])name='overview';
    document.querySelectorAll('.admin-panel').forEach(function(p){
      p.classList.toggle('active',p.id==='tab-'+name);
    });
    document.querySelectorAll('.side-link[data-admin-tab]').forEach(function(a){
      a.classList.toggle('active',a.getAttribute('data-admin-tab')===name);
    });
    document.querySelectorAll('.mob-tab[data-admin-tab]').forEach(function(a){
      if(a.getAttribute('data-admin-tab')===name)a.setAttribute('aria-current','page');
      else a.removeAttribute('aria-current');
    });
    if(headEl)headEl.textContent=titles[name];
    document.title=titles[name]+' \u2014 NexusKing';
    if(push&&window.history&&history.pushState){
      history.pushState({tab:name},'','/client/admin/'+name);
    }
    if(shell)shell.classList.remove('mob-open');
  }
  document.addEventListener('click',function(e){
    var a=e.target.closest('a[data-admin-tab]');
    if(!a||e.metaKey||e.ctrlKey||e.shiftKey)return;
    e.preventDefault();
    switchTab(a.getAttribute('data-admin-tab'),true);
  });
  window.addEventListener('popstate',function(e){
    var p=new URLSearchParams(window.location.search);
    var m=window.location.pathname.match(/\/client\/admin\/(overview|users|payloads|files|site|contact|api|bot|cron|audit)/);
    switchTab((e.state&&e.state.tab)||(m&&m[1])||p.get('tab')||'overview',false);
  });
})();
</script>

<?php
nk_render_app_shell_end();
