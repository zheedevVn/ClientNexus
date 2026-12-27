<?php
// NexusKing/server/admin.php
// Dedicated Enterprise Admin Console (User Provisioning, Keys, Payloads, Audit Stream)

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_admin();

$allowed_tabs     = nk_allowed_admin_tabs($current_user);
$actor_role       = nk_user_role($current_user);
$assignable_roles = nk_assignable_roles($current_user);
$valid_tabs       = $allowed_tabs;
$tab = (string)($_GET['tab'] ?? $_POST['return_tab'] ?? 'overview');
if (!in_array($tab, $valid_tabs, true)) {
    $tab = 'overview';
}

$err = (string)($_SESSION['nk_flash_err'] ?? '');
$msg = (string)($_SESSION['nk_flash_msg'] ?? '');
unset($_SESSION['nk_flash_err'], $_SESSION['nk_flash_msg']);
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token.';
    } else {
        $act = (string)($_POST['form_action'] ?? $_GET['act'] ?? '');
        $ip  = nk_client_ip_web();
        if ($act === 'create_user' || $act === 'admin_create_user') {
            $tab = 'users';
            if (!in_array('users', $allowed_tabs, true)) {
                $err = 'Permission denied.';
            } else {
                $au = trim((string)($_POST['a_username'] ?? ''));
                $ap = (string)($_POST['a_password'] ?? '');
                $at = in_array($_POST['a_tier'] ?? '', ['Standard', 'Pro', 'Ultimate', 'Enterprise'], true) ? $_POST['a_tier'] : 'Standard';
                $ar = strtolower(trim((string)($_POST['a_role'] ?? 'user')));
                if (!in_array($ar, $assignable_roles, true)) {
                    $ar = 'user';
                }
                if (!preg_match('/^[a-zA-Z0-9_]{3,24}$/', $au) || strlen($ap) < 6) {
                    $err = 'Invalid username or password (min 6 chars).';
                } else {
                    try {
                        $key = 'NK-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                        $pdo->prepare('INSERT INTO users (username, password_hash, license_key, tier, role, created_by, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
                            ->execute([$au, password_hash($ap, PASSWORD_BCRYPT, ['cost' => 11]), $key, $at, $ar, (int)$current_user['id'], 'active', time()]);
                        $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                            ->execute([$current_user['username'], $ip, 'admin_create_user', "{$au} ({$ar}/{$at})", time()]);
                        $msg = "Created {$ar} {$au} ({$at}) — Key: {$key}";
                    } catch (Throwable $e) {
                        $err = 'Username already exists.';
                    }
                }
            }
        } elseif ($act === 'user_action' || $act === 'admin_user_action') {
            $tab = 'users';
            $target_id = (int)($_POST['target_uid'] ?? 0);
            $op = (string)($_POST['op'] ?? '');
            if (!in_array('users', $allowed_tabs, true)) {
                $err = 'Permission denied.';
            } elseif ($target_id > 0) {
                $tst = $pdo->prepare('SELECT id, username, role, created_by FROM users WHERE id = ? LIMIT 1');
                $tst->execute([$target_id]);
                $target_u = $tst->fetch();
                if (!$target_u || !nk_can_manage_target($current_user, $target_u)) {
                    $err = 'Permission denied: cannot modify this account.';
                } elseif ($op === 'toggle_status') {
                    $pdo->prepare("UPDATE users SET status = CASE WHEN status='active' THEN 'suspended' ELSE 'active' END WHERE id = ?")
                        ->execute([$target_id]);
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
                    $ed_raw = trim((string)($_POST['expire_days'] ?? ''));
                    if ($ed_raw !== '' && is_numeric($ed_raw)) {
                        $ed = (int)$ed_raw;
                        $exp_ts = $ed > 0 ? (time() + ($ed * 86400)) : null;
                        $pdo->prepare('UPDATE users SET tier = ?, tier_expires_at = ? WHERE id = ?')->execute([$nt, $exp_ts, $target_id]);
                        $msg = "Updated tier to {$nt}" . ($ed > 0 ? " ({$ed} days)." : ' (unlimited).');
                    } else {
                        $pdo->prepare('UPDATE users SET tier = ? WHERE id = ?')->execute([$nt, $target_id]);
                        $msg = "Updated tier to {$nt}.";
                    }
                } elseif ($op === 'set_role') {
                    $nr = strtolower(trim((string)($_POST['new_role'] ?? '')));
                    if (!in_array($nr, $assignable_roles, true)) {
                        $err = 'Permission denied: cannot assign this role.';
                    } else {
                        $pdo->prepare('UPDATE users SET role = ? WHERE id = ?')->execute([$nr, $target_id]);
                        $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                            ->execute([$current_user['username'], $ip, 'admin_set_role', "{$target_u['username']} -> {$nr}", time()]);
                        $msg = "Updated role of {$target_u['username']} to " . nk_role_label($nr) . '.';
                    }
                } elseif ($op === 'delete_user') {
                    if ($actor_role === 'reseller') {
                        $err = 'Permission denied: resellers cannot delete accounts.';
                    } else {
                        $pdo->prepare('DELETE FROM users WHERE id = ?')->execute([$target_id]);
                        $msg = 'User account deleted.';
                    }
                }
            }
            if (!empty($_POST['ajax'])) {
                $new_st = '';
                if ($target_id > 0 && $op !== 'delete_user') {
                    $nst = $pdo->prepare('SELECT status FROM users WHERE id = ? LIMIT 1');
                    $nst->execute([$target_id]);
                    $new_st = (string)($nst->fetchColumn() ?: '');
                }
                header('Content-Type: application/json; charset=utf-8');
                echo json_encode(['ok' => $err === '', 'msg' => $err !== '' ? $err : $msg, 'status' => $new_st]);
                exit;
            }
        } elseif ($act === 'admin_bulk_user_action') {
            $tab = 'users';
            $uids = array_values(array_unique(array_filter(array_map('intval', (array)($_POST['bulk_uids'] ?? [])), static fn($id) => $id > 0)));
            $op = (string)($_POST['bulk_op'] ?? '');
            if (!in_array('users', $allowed_tabs, true)) {
                $err = 'Permission denied.';
            } elseif (empty($uids)) {
                $err = 'Please select at least one user.';
            } else {
                $ph_all = implode(',', array_fill(0, count($uids), '?'));
                $tst = $pdo->prepare("SELECT id, username, role, created_by FROM users WHERE id IN ($ph_all)");
                $tst->execute($uids);
                $safe = [];
                foreach ($tst->fetchAll() as $tu) {
                    if (nk_can_manage_target($current_user, $tu)) {
                        $safe[] = (int)$tu['id'];
                    }
                }
                if (empty($safe)) {
                    $err = 'Permission denied for selected accounts.';
                } else {
                    $ph = implode(',', array_fill(0, count($safe), '?'));
                    if ($op === 'reset_hwid') {
                        $pdo->prepare("UPDATE users SET hwid = NULL WHERE id IN ($ph)")->execute($safe);
                        $msg = 'Cleared HWID for ' . count($safe) . ' user(s).';
                    } elseif ($op === 'regen_key') {
                        $upd = $pdo->prepare('UPDATE users SET license_key = ? WHERE id = ?');
                        foreach ($safe as $uid) {
                            $key = 'NK-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                            $upd->execute([$key, $uid]);
                        }
                        $msg = 'Generated new license keys for ' . count($safe) . ' user(s).';
                    } elseif ($op === 'suspend') {
                        $pdo->prepare("UPDATE users SET status = 'suspended' WHERE id IN ($ph)")->execute($safe);
                        $msg = 'Suspended ' . count($safe) . ' user(s).';
                    } elseif ($op === 'activate') {
                        $pdo->prepare("UPDATE users SET status = 'active' WHERE id IN ($ph)")->execute($safe);
                        $msg = 'Activated ' . count($safe) . ' user(s).';
                    } elseif ($op === 'delete_user') {
                        if ($actor_role === 'reseller') {
                            $err = 'Permission denied: resellers cannot delete accounts.';
                        } else {
                            $pdo->prepare("DELETE FROM users WHERE id IN ($ph)")->execute($safe);
                            $msg = 'Deleted ' . count($safe) . ' user(s).';
                        }
                    } elseif ($op === 'set_tier') {
                        $nt = in_array($_POST['bulk_tier'] ?? '', ['Standard', 'Pro', 'Ultimate', 'Enterprise'], true) ? $_POST['bulk_tier'] : 'Standard';
                        $pdo->prepare("UPDATE users SET tier = ? WHERE id IN ($ph)")->execute(array_merge([$nt], $safe));
                        $msg = "Updated tier to {$nt} for " . count($safe) . ' user(s).';
                    }
                }
            }
        } elseif ($act === 'save_payload' || $act === 'admin_save_payload') {
            $tab = 'payloads';
            if (!in_array('payloads', $allowed_tabs, true)) {
                $tab = 'overview';
                $err = 'Permission denied.';
            } else {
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
            }
        } elseif ($act === 'delete_payload' || $act === 'admin_delete_payload') {
            $tab = 'payloads';
            if (!in_array('payloads', $allowed_tabs, true)) {
                $tab = 'overview';
                $err = 'Permission denied.';
            } else {
                $pid = trim((string)($_POST['p_id'] ?? ''));
                if ($pid !== '') {
                    $pdo->prepare('DELETE FROM payloads WHERE id = ?')->execute([$pid]);
                    $msg = "Payload '{$pid}' removed.";
                }
            }
        } elseif ($act === 'admin_order_action') {
            $tab = 'users';
            if (nk_role_rank($actor_role) < 3) {
                $err = 'Permission denied: only Admin or Super Admin can process orders.';
            } else {
                $oid = (int)($_POST['order_id'] ?? 0);
                $op  = (string)($_POST['op'] ?? '');
                if ($oid > 0) {
                    $ost = $pdo->prepare('SELECT * FROM plan_orders WHERE id = ? LIMIT 1');
                    $ost->execute([$oid]);
                    $ord = $ost->fetch();
                    if ($ord && $ord['status'] === 'pending') {
                        if ($op === 'approve') {
                            $pdo->prepare('UPDATE users SET tier = ?, tier_expires_at = ? WHERE id = ?')->execute([$ord['requested_tier'], time() + (30 * 86400), (int)$ord['user_id']]);
                            $pdo->prepare('UPDATE plan_orders SET status = ? WHERE id = ?')->execute(['approved', $oid]);
                            $msg = "Approved order #ORD-{$oid}: {$ord['username']} upgraded to {$ord['requested_tier']}.";
                        } elseif ($op === 'reject') {
                            $pdo->prepare('UPDATE plan_orders SET status = ? WHERE id = ?')->execute(['rejected', $oid]);
                            $msg = "Rejected order #ORD-{$oid}.";
                        }
                    }
                }
            }
        } elseif ($act === 'save_site_settings') {
            $tab = (string)($_POST['return_tab'] ?? 'site');
            if (!in_array($tab, ['site', 'contact', 'api', 'bot', 'cron'], true) || !in_array($tab, $allowed_tabs, true)) {
                $tab = 'overview';
                $err = 'Permission denied: Super Admin required.';
            } else {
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
            }
        } elseif ($act === 'test_bot') {
            $tab = 'bot';
            if (!in_array('bot', $allowed_tabs, true)) {
                $tab = 'overview';
                $err = 'Permission denied: Super Admin required.';
            } else {
                if (isset($_POST['tg_bot_token'])) nk_set_setting('tg_bot_token', trim((string)$_POST['tg_bot_token']));
                if (isset($_POST['tg_chat_id'])) nk_set_setting('tg_chat_id', trim((string)$_POST['tg_chat_id']));
                $ok = nk_send_telegram("<b>[NexusKing Bot Test]</b>\nAdmin: <code>" . htmlspecialchars($current_user['username']) . "</code>\nTime: " . gmdate('Y-m-d H:i:s') . " UTC");
                if ($ok) {
                    $msg = 'Test message sent to Telegram successfully.';
                } else {
                    $err = 'Failed to send Telegram message. Check Bot Token and Chat ID.';
                }
            }
        } elseif ($act === 'run_cron') {
            $tab = 'cron';
            if (!in_array('cron', $allowed_tabs, true)) {
                $tab = 'overview';
                $err = 'Permission denied: Super Admin required.';
            } else {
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
            }
        }
    }
    if ($err !== '') $_SESSION['nk_flash_err'] = $err;
    if ($msg !== '') $_SESSION['nk_flash_msg'] = $msg;
    $redir_tab = in_array($tab, $valid_tabs, true) ? $tab : 'overview';
    header('Location: /client/admin/' . rawurlencode($redir_tab), true, 303);
    exit;
}

if ($actor_role === 'reseller') {
    $ust = $pdo->prepare("SELECT id, username, license_key, tier, role, created_by, hwid, status, client_hash, last_login, created_at, totp_enabled FROM users WHERE created_by = ? AND role = 'user' ORDER BY id DESC");
    $ust->execute([(int)$current_user['id']]);
    $all_users = $ust->fetchAll();
} else {
    $all_users = $pdo->query('SELECT id, username, license_key, tier, role, created_by, hwid, status, client_hash, last_login, created_at, totp_enabled FROM users ORDER BY id DESC')->fetchAll();
}
$all_orders   = nk_role_rank($actor_role) >= 3 ? $pdo->query('SELECT id, user_id, username, requested_tier, payment_method, note, status, created_at FROM plan_orders ORDER BY id DESC LIMIT 40')->fetchAll() : [];
$all_payloads = in_array('payloads', $allowed_tabs, true) ? $pdo->query('SELECT id, title, version, min_tier, updated_at FROM payloads ORDER BY updated_at DESC')->fetchAll() : [];
$all_audits = [];
if (in_array('audit', $allowed_tabs, true)) {
    $login_actions = ['web_login', 'web_login_2fa', 'web_login_passkey', 'login_ok', 'login_fail'];
    $edit_actions  = ['profile_update', 'password_change', 'hwid_reset', '2fa_enabled', '2fa_disabled', 'passkey_added', 'passkey_removed', 'sessions_revoked', 'api_token_rotated', 'password_reset'];
    $audit_actions = array_merge($login_actions, $edit_actions);
    $in_sql = implode(',', array_fill(0, count($audit_actions), '?'));
    $ast_f = $pdo->prepare("SELECT username, action, detail, ip, created_at FROM audit_logs WHERE action IN ({$in_sql}) ORDER BY id DESC LIMIT 80");
    $ast_f->execute($audit_actions);
    $all_audits = $ast_f->fetchAll();
}
$active_users  = count(array_filter($all_users, static fn($u) => ($u['status'] ?? '') === 'active'));
$bound_users   = count(array_filter($all_users, static fn($u) => !empty($u['hwid'])));
$total_users   = count($all_users);
$payload_count = count($all_payloads);
$pending_orders = count(array_filter($all_orders, static fn($o) => ($o['status'] ?? '') === 'pending'));

$rev_stats = [
    '1H'  => ['usd' => 0, 'orders' => 0],
    '1D'  => ['usd' => 0, 'orders' => 0],
    '1W'  => ['usd' => 0, 'orders' => 0],
    '1M'  => ['usd' => 0, 'orders' => 0],
    'ALL' => ['usd' => 0, 'orders' => 0],
];
if (nk_role_rank($actor_role) >= 3) {
    $now_ts = time();
    $rstmt = $pdo->query("SELECT requested_tier, created_at FROM plan_orders WHERE status = 'approved'");
    foreach ($rstmt->fetchAll() as $ro) {
        $tier_l = strtolower((string)($ro['requested_tier'] ?? ''));
        $amt = ($tier_l === 'pro') ? 9 : (($tier_l === 'ultimate' || $tier_l === 'enterprise') ? 20 : 0);
        $ts  = (int)($ro['created_at'] ?? 0);
        $rev_stats['ALL']['usd'] += $amt;
        $rev_stats['ALL']['orders']++;
        if ($ts >= $now_ts - 3600) { $rev_stats['1H']['usd'] += $amt; $rev_stats['1H']['orders']++; }
        if ($ts >= $now_ts - 86400) { $rev_stats['1D']['usd'] += $amt; $rev_stats['1D']['orders']++; }
        if ($ts >= $now_ts - 7 * 86400) { $rev_stats['1W']['usd'] += $amt; $rev_stats['1W']['orders']++; }
        if ($ts >= $now_ts - 30 * 86400) { $rev_stats['1M']['usd'] += $amt; $rev_stats['1M']['orders']++; }
    }
}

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

  <?php if (nk_role_rank($actor_role) >= 3): ?>
  <!-- From Uiverse.io by Cobp - https://uiverse.io/Cobp/selfish-hound-50
       MIT License, Copyright (c) Cobp (Fabio Cobb) -->
  <style>
    .nk-rev-section { margin-bottom: 22px; }
    .nk-rev-wrap {
      position: relative;
      width: 100%;
      height: 310px;
      background: linear-gradient(to top, rgba(255, 255, 255, 0.55), rgba(255, 255, 255, 0.08));
      border-radius: 32px;
      padding: 1.6px;
      box-shadow: 0 0 80px -10px rgba(255, 255, 255, 0.14);
    }
    .nk-rev-wrap::before {
      position: absolute;
      content: "";
      bottom: -36px;
      left: 50%;
      transform: translateX(-50%);
      width: 120px;
      height: 72px;
      background-color: #777777;
      z-index: -1;
      filter: blur(70px);
      pointer-events: none;
    }
    .nk-rev-card {
      width: 100%;
      height: 100%;
      background: radial-gradient(ellipse at center, #1b1b1b, #000000);
      border-radius: 32px;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      position: relative;
    }
    .nk-rev-tags {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 18px 22px 10px;
      max-width: 340px;
      position: relative;
      z-index: 2;
    }
    .nk-rev-radio {
      position: relative;
      display: flex;
      align-items: center;
      justify-content: center;
      width: 44px;
      border-radius: 12px;
      color: #a7a7a7;
      font-family: "Segoe UI", Tahoma, Geneva, Verdana, sans-serif;
      font-size: 10px;
      font-weight: 600;
      cursor: pointer;
    }
    .nk-rev-radio:hover { color: #ffffff; }
    .nk-rev-radio input { display: none; }
    .nk-rev-radio .nk-rev-name {
      width: 100%;
      padding: 6px;
      display: flex;
      align-items: center;
      justify-content: center;
      border-radius: 12px;
      z-index: 1;
      transition: transform 0.2s ease, color 0.2s ease;
    }
    .nk-rev-radio input:checked + .nk-rev-name {
      color: #ffffff;
      background: linear-gradient(15deg, #898989, #181818, #000000);
      transform: scale(1.1);
    }
    .nk-rev-radio input:checked + .nk-rev-name::before {
      position: absolute;
      background-color: #212121;
      content: "";
      inset: 1px;
      z-index: -1;
      border-radius: 12px;
    }
    .nk-rev-texts {
      display: flex;
      flex-direction: column;
      padding: 0 24px;
      font-weight: 600;
      position: relative;
      z-index: 2;
    }
    .nk-rev-title {
      margin: 0;
      font-size: 26px;
      line-height: 1.2;
      background-image: linear-gradient(to top left, #92400e, #f9d86d, #a6a6a6);
      background-clip: text;
      -webkit-background-clip: text;
      color: transparent;
    }
    .nk-rev-change {
      margin: 4px 0 0;
      font-size: 13px;
      background-image: linear-gradient(to right, #89fb73, #ffffff, #ffffff);
      background-clip: text;
      -webkit-background-clip: text;
      color: transparent;
    }
    .nk-rev-charts {
      position: relative;
      width: 100%;
      flex: 1;
      min-height: 150px;
    }
    .nk-rev-charts i {
      position: absolute;
      inset: 0;
      display: flex;
      width: 100%;
      height: 100%;
    }
    .nk-rev-charts svg {
      width: 100%;
      height: 100%;
      transition: transform 0.5s ease;
    }
    .nk-rev-card:hover .nk-rev-charts svg { transform: scale(1.15); }
    .nk-rev-lines {
      position: absolute;
      inset: 0;
      display: flex;
      justify-content: space-between;
      pointer-events: none;
    }
    .nk-rev-lines span {
      width: 1.5px;
      height: 100%;
      margin: 0 18px;
      background: linear-gradient(
        to top,
        rgba(255, 255, 255, 0) 0%,
        rgba(255, 255, 255, 0.03) 50%,
        rgba(255, 255, 255, 0) 100%
      );
    }
    .nk-rev-charts path { opacity: 0; }
    .nk-rev-week path { animation: nkRevDraw 8s ease infinite; }
    .nk-rev-month path { animation: nkRevDraw 8s 3s ease infinite; }
    @keyframes nkRevDraw {
      0% { stroke-dashoffset: 1500; opacity: 0.8; }
      50% { stroke-dashoffset: 0; opacity: 1; }
      100% { stroke-dashoffset: -1500; opacity: 0.8; }
    }
  </style>
  <div class="nk-rev-section">
    <div class="nk-rev-wrap">
      <div class="nk-rev-card">
        <div class="nk-rev-tags" id="nkRevRangeTags">
          <label class="nk-rev-radio"><input type="radio" name="nk_rev_range" value="1H" /><span class="nk-rev-name">1H</span></label>
          <label class="nk-rev-radio"><input type="radio" name="nk_rev_range" value="1D" /><span class="nk-rev-name">1D</span></label>
          <label class="nk-rev-radio"><input type="radio" name="nk_rev_range" value="1W" checked /><span class="nk-rev-name">1W</span></label>
          <label class="nk-rev-radio"><input type="radio" name="nk_rev_range" value="1M" /><span class="nk-rev-name">1M</span></label>
          <label class="nk-rev-radio"><input type="radio" name="nk_rev_range" value="ALL" /><span class="nk-rev-name">ALL</span></label>
        </div>
        <div class="nk-rev-texts">
          <p class="nk-rev-title" id="nkRevTitle">$<?= number_format($rev_stats['1W']['usd'], 2) ?></p>
          <p class="nk-rev-change" id="nkRevChange">+<?= $rev_stats['1W']['orders'] ?> approved orders · 1W</p>
        </div>
        <div class="nk-rev-charts">
          <i class="nk-rev-week">
            <svg viewBox="0 0 469 262" preserveAspectRatio="none" fill="none">
              <path
                d="M2.5 261L6.42112 216.887C6.4726 216.308 6.69121 215.757 7.05039 215.3L11.359 209.816C11.7743 209.287 12 208.635 12 207.962V202.987C12 202.346 12.2055 201.722 12.5863 201.206L27.2479 181.342C27.4151 181.115 27.5496 180.866 27.6474 180.602L31.7748 169.458C32.2107 168.281 33.333 167.5 34.588 167.5H35.5756C37.8226 167.5 39.292 169.89 38.4086 171.956C36.1137 177.322 34.0615 183.976 36.5 185.5C39.338 187.274 43.1722 202.55 45.2823 212.494C45.6701 214.321 47.5992 215.378 49.3403 214.701L53.6761 213.015C54.5141 212.689 55.1618 212.004 55.4407 211.15L78.3519 140.954C78.45 140.653 78.5 140.339 78.5 140.023V114.385C78.5 114.129 78.5327 113.875 78.5974 113.627L95.9026 47.3728C95.9673 47.1253 96 46.8705 96 46.6147V27L102.483 117.259C102.494 117.42 102.519 117.578 102.555 117.735L108.878 144.485C108.959 144.826 109.098 145.15 109.291 145.442L117.591 158.073C118.871 160.022 121.788 159.829 122.8 157.729L131.594 139.49C132.629 137.343 135.632 137.202 136.864 139.241L147.401 156.681C148.059 157.771 149.334 158.326 150.581 158.067L170.757 153.863C171.832 153.639 172.942 154.02 173.654 154.856L187.803 171.481C189.536 173.517 192.865 172.441 193.078 169.776L199.81 85.6203C200.037 82.7832 203.718 81.8273 205.297 84.1955L227.5 117.5L230.279 122.299C231.461 124.342 234.43 124.282 235.53 122.194L237.842 117.801C237.947 117.601 238.074 117.414 238.222 117.242L261.286 90.4123C262.029 89.5473 263.199 89.1789 264.304 89.4616L280.695 93.6546C282.448 94.1029 284.196 92.9099 284.416 91.1144L294.882 6.02633C295.16 3.76377 297.761 2.62601 299.611 3.95714L322.945 20.7414C323.618 21.2254 324.061 21.9662 324.168 22.7881L335.097 106.419C335.317 108.103 336.89 109.268 338.565 108.989L365.007 104.582C366.835 104.277 368.5 105.688 368.5 107.541V116.792C368.5 117.258 368.608 117.717 368.817 118.133L385.671 151.842C386.179 152.858 387.218 153.5 388.354 153.5H393.231C393.736 153.5 394.232 153.373 394.674 153.13L406.191 146.814C407.884 145.886 409.999 146.775 410.522 148.633L418.132 175.692C418.366 176.523 418.23 177.415 417.76 178.139L412.903 185.611C412.341 186.476 412.262 187.568 412.694 188.504L426.196 217.757C426.686 218.82 427.749 219.5 428.919 219.5H439.146C440.282 219.5 441.321 220.142 441.829 221.158L454.169 245.839C454.387 246.273 454.706 246.648 455.1 246.932L467 255.5"
                stroke="url(#nkRevGrad1)"
                stroke-width="4"
                stroke-dasharray="1500"
              ></path>
              <defs>
                <linearGradient id="nkRevGrad1" x1="3" y1="176" x2="463" y2="189" gradientUnits="userSpaceOnUse">
                  <stop stop-color="#89FB73" stop-opacity="0.12"></stop>
                  <stop offset="0.5" stop-color="white"></stop>
                  <stop offset="1" stop-color="#f9d86d" stop-opacity="0.2"></stop>
                </linearGradient>
              </defs>
            </svg>
          </i>
          <i class="nk-rev-month">
            <svg fill="none" preserveAspectRatio="none" viewBox="0 0 472 170">
              <path
                d="M2.5 167L7.87783 124.955C7.95728 124.334 8.22911 123.753 8.65521 123.294L12.5765 119.071C13.6568 117.908 15.4565 117.788 16.682 118.797L23 124L28.9022 129.246C30.4289 130.603 32.8358 130.071 33.648 128.197L37.7169 118.807C38.1923 117.71 39.2738 117 40.4696 117H47.9618C49.192 117 50.2976 116.249 50.7508 115.105L60.1181 91.4638C60.3655 90.8394 60.8153 90.316 61.3955 89.9776L72.0575 83.7581C72.3504 83.5873 72.6122 83.368 72.8317 83.1097L77.1069 78.0801C78.7093 76.195 81.7764 76.9507 82.3195 79.3645L85.1283 91.848C85.359 92.8733 86.1094 93.7031 87.1064 94.0355L93.877 96.2923C95.1364 96.7121 96.522 96.2542 97.2833 95.1666L116.458 67.7747C116.811 67.2705 117 66.6698 117 66.0543V52C117 50.3431 118.343 49 120 49H137.857C138.88 49 139.834 49.5221 140.385 50.3848L150.824 66.7248C150.941 66.9077 151.077 67.0774 151.231 67.2309L155.012 71.0123C156.318 72.3175 158.481 72.1456 159.563 70.6505L165.937 61.8495C167.019 60.3544 169.182 60.1824 170.488 61.4877L179.121 70.1213C179.684 70.6839 180.447 71 181.243 71H200.338C200.774 71 201.205 71.0952 201.601 71.279L213.688 76.891C214.517 77.2758 215.476 77.2619 216.293 76.8533L221.342 74.3292C222.358 73.821 223 72.7822 223 71.6459V37.4669C223 36.2725 223.704 35.1822 224.827 34.7763C228.907 33.3021 234.813 32.0629 235.5 35.5C236.221 39.1067 245.127 48.1338 250.781 53.4172C251.786 54.3559 253.302 54.4654 254.446 53.7028L261.5 49L279.106 36.4903C279.97 35.8764 281.094 35.7639 282.062 36.1944L292.391 40.7847C293.384 41.2263 294.539 41.0957 295.409 40.4433L301.025 36.2309C301.65 35.7622 302.068 35.0683 302.189 34.2966L306.775 5.11153C307.114 2.95384 309.572 1.87012 311.394 3.07489L337.527 20.3567C338.153 20.7705 338.601 21.4037 338.783 22.1314L344.852 46.4092C345.222 47.8862 346.639 48.8524 348.148 48.6567L370.337 45.7804C371.627 45.6132 372.877 46.296 373.434 47.4713L376.858 54.6994C376.952 54.8992 377.069 55.0879 377.205 55.2621L388.12 69.2333C388.938 70.281 390.349 70.665 391.585 70.1768L405.789 64.5701C407.299 63.9741 409.009 64.687 409.648 66.1788L414.257 76.934C414.417 77.3074 414.5 77.7095 414.5 78.1158V84.3944C414.5 85.3975 415.001 86.3342 415.836 86.8906L437 101L456.676 112.518C457.212 112.832 457.638 113.304 457.894 113.869L469.5 139.5"
                stroke="url(#nkRevGrad2)"
                stroke-width="4"
                stroke-dasharray="1500"
              ></path>
              <defs>
                <linearGradient id="nkRevGrad2" gradientUnits="userSpaceOnUse" y2="84" x2="465.5" y1="84" x1="14">
                  <stop stop-opacity="0.1" stop-color="white"></stop>
                  <stop stop-color="white" offset="0.5"></stop>
                  <stop stop-opacity="0.1" stop-color="white" offset="1"></stop>
                </linearGradient>
              </defs>
            </svg>
          </i>
          <div class="nk-rev-lines"><span></span><span></span><span></span><span></span><span></span><span></span></div>
        </div>
      </div>
    </div>
  </div>
  <script>
  (function(){
    var stats = <?= json_encode($rev_stats) ?>;
    var wrap = document.getElementById('nkRevRangeTags');
    var titleEl = document.getElementById('nkRevTitle');
    var chgEl = document.getElementById('nkRevChange');
    if (!wrap || !titleEl || !chgEl) return;
    wrap.addEventListener('change', function(e){
      var inp = e.target;
      if (!inp || inp.name !== 'nk_rev_range') return;
      var k = inp.value;
      var st = stats[k] || {usd: 0, orders: 0};
      var isVi = (document.documentElement.lang === 'vi');
      titleEl.textContent = '$' + Number(st.usd).toFixed(2);
      chgEl.textContent = '+' + st.orders + (isVi ? ' đơn đã duyệt · ' : ' approved orders · ') + k;
    });
  })();
  </script>
  <?php endif; ?>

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
              <td><span class="nk-u-st" style="font-weight:600;color:<?= $u['status'] === 'active' ? 'var(--ok)' : 'var(--warn)' ?>;"><?= htmlspecialchars($u['status']) ?></span></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>

    <?php if (in_array('audit', $allowed_tabs, true)): ?>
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
              <td class="mono" style="font-size:12px;color:var(--text);font-weight:500;"><?= htmlspecialchars($a['action']) ?></td>
              <td class="mono"><?= gmdate('m-d H:i', (int)$a['created_at']) ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>
    <?php endif; ?>
  </div>

  <div class="card" style="margin-top:22px;">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px;">
      <div>
        <div class="card-tag">Access Control</div>
        <h3 style="margin-bottom:0;">Phân cấp &amp; Đặc quyền hệ thống (4 Cấp)</h3>
      </div>
      <span style="font-size:12.5px;font-weight:600;color:var(--gold);">Vai trò của bạn: <?= htmlspecialchars(nk_role_label($actor_role)) ?></span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Cấp bậc</th>
            <th>Phạm vi quản lý</th>
            <th>Đặc quyền chính</th>
          </tr>
        </thead>
        <tbody>
          <tr style="<?= $actor_role === 'super_admin' ? 'background:rgba(200,164,93,0.08);' : '' ?>">
            <td><span style="font-size:12.5px;font-weight:600;color:var(--gold);">Super Admin</span></td>
            <td>Toàn hệ thống (<code>hoducminh</code>)</td>
            <td style="font-size:12.5px;color:var(--muted);">Toàn quyền tuyệt đối: Tạo/quản lý Admin con, Đại lý, User; Site, Thanh toán, API, Bot, Cron, Audit. Không thể bị hạ quyền hay xóa.</td>
          </tr>
          <tr style="<?= $actor_role === 'admin' ? 'background:rgba(108,154,232,0.08);' : '' ?>">
            <td><span style="font-size:12.5px;font-weight:600;color:#6C9AE8;">Admin</span></td>
            <td>Đại lý, Thành viên, Orders, Payloads</td>
            <td style="font-size:12.5px;color:var(--muted);">Tạo/sửa Đại lý &amp; User, duyệt đơn nâng cấp, quản lý Server Payloads &amp; xem Global Audit. Không can thiệp Super Admin, Admin khác hoặc cấu hình hệ thống.</td>
          </tr>
          <tr style="<?= $actor_role === 'reseller' ? 'background:rgba(61,213,152,0.08);' : '' ?>">
            <td><span style="font-size:12.5px;font-weight:600;color:var(--ok);">Đại lý</span></td>
            <td>Khách hàng do mình tạo</td>
            <td style="font-size:12.5px;color:var(--muted);">Tạo tài khoản User, cấp/đổi License Key, Reset HWID, đổi Tier, tạm khóa/mở khóa khách của mình. Không xóa user, không duyệt đơn, không vào hệ thống.</td>
          </tr>
          <tr>
            <td><span style="font-size:12.5px;font-weight:500;color:var(--muted);">Thành viên</span></td>
            <td>Tài khoản cá nhân</td>
            <td style="font-size:12.5px;color:var(--muted);">Sử dụng Client Portal (Dashboard, Payloads, Downloads, Plans, Security, Settings). Bị chặn hoàn toàn khỏi khu vực Admin.</td>
          </tr>
        </tbody>
      </table>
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
    .nk-u-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
    .nk-u-title { display: flex; align-items: center; gap: 10px; }
    .nk-u-title h3 { margin: 0; font-size: 18px; }
    .nk-u-tools { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .nk-u-search { width: 190px; padding: 7px 11px; font-size: 12.5px; }
    @media (max-width: 520px) { .nk-u-search { width: 100%; } .nk-u-tools { width: 100%; justify-content: space-between; } }
    .nk-u-views { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .nk-u-view { background: transparent; border: 1px solid transparent; border-radius: 7px; padding: 5px 10px; color: var(--muted); font-size: 12px; cursor: pointer; font-weight: 500; transition: all 0.16s ease; }
    .nk-u-view:hover { color: var(--text); background: rgba(255,255,255,0.04); }
    .nk-u-view.active { color: var(--gold); background: rgba(200,164,93,0.1); border-color: rgba(200,164,93,0.28); font-weight: 600; }
    .nk-ra-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding: 12px 16px; margin-bottom: 14px; border-radius: 12px; background: rgba(255,255,255,0.025); border: 1px solid var(--border-soft); }
    .nk-ra-title { display: flex; align-items: center; gap: 10px; font-size: 13px; letter-spacing: 0.4px; }
    .nk-ra-brand { font-weight: 700; color: var(--text); }
    .nk-ra-sep { color: var(--border); }
    .nk-ra-sub { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); }
    .nk-ra-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
    .nk-ra-search-wrap { position: relative; flex: 1; min-width: 220px; max-width: 360px; }
    .nk-ra-search-wrap svg { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); width: 15px; height: 15px; color: var(--muted); pointer-events: none; }
    .nk-ra-search { width: 100%; padding: 8px 12px 8px 36px; font-size: 12.5px; border-radius: 8px; background: rgba(255,255,255,0.03); border: 1px solid var(--border-soft); color: var(--text); transition: border-color 0.16s ease, background 0.16s ease; }
    .nk-ra-search:focus { outline: none; border-color: rgba(200,164,93,0.5); background: rgba(255,255,255,0.045); }
    .nk-u-bulk { display: none; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 9px 12px; margin-bottom: 12px; border-radius: 9px; background: rgba(200,164,93,0.08); border: 1px solid rgba(200,164,93,0.28); }
    .nk-u-bulk.show { display: flex; }
    .nk-u-bulk-l { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .nk-u-bulk-l select { width: auto; padding: 5px 9px; font-size: 12px; }
    .nk-u-tbl { width: 100%; border-collapse: collapse; font-size: 13px; }
    .nk-u-tbl thead tr { background: rgba(255,255,255,0.03); }
    .nk-u-tbl thead th { padding: 10px 12px; font-size: 11.5px; font-weight: 600; color: var(--muted); border-bottom: 1px solid var(--border-soft); white-space: nowrap; text-align: left; }
    .nk-u-tbl thead th:first-child { border-radius: 8px 0 0 8px; }
    .nk-u-tbl thead th:last-child { border-radius: 0 8px 8px 0; }
    .nk-u-tbl tbody td { padding: 12px 12px; border-bottom: 1px solid var(--border-soft); vertical-align: middle; white-space: nowrap; transition: background-color 0.16s ease; }
    .nk-u-tbl tbody tr:last-child td { border-bottom: none; }
    .nk-u-tbl tbody tr.nk-wp-row { transition: background-color 0.16s ease; }
    .nk-u-tbl tbody tr.nk-wp-row:hover { background: rgba(255,255,255,0.03); }
    /* From Uiverse.io by Shammy2002 - https://uiverse.io/Shammy2002/evil-shrimp-6
       MIT License, Copyright (c) Shammy2002 (TOHIRZODA SH) */
    .nk-glass-cb { display: inline-flex; align-items: center; justify-content: center; position: relative; cursor: pointer; font-size: 11px; user-select: none; -webkit-tap-highlight-color: transparent; vertical-align: middle; margin: 0; }
    .nk-glass-cb input { position: absolute; opacity: 0; cursor: pointer; height: 0; width: 0; margin: 0; }
    .nk-glass-box {
      position: relative; top: 0; left: 0; height: 1.6em; width: 1.6em; border-radius: 38%;
      background: rgba(255, 255, 255, 0.12);
      backdrop-filter: blur(16px) saturate(180%); -webkit-backdrop-filter: blur(16px) saturate(180%);
      border: 1px solid rgba(255, 255, 255, 0.25);
      box-shadow: 0 8px 20px rgba(0, 0, 0, 0.12), 0 2px 6px rgba(0, 0, 0, 0.08), inset 0 1px 2px rgba(255, 255, 255, 0.5), inset 0 -1px 2px rgba(0, 0, 0, 0.1);
      transition: all 0.4s cubic-bezier(0.16, 1, 0.3, 1);
    }
    .nk-glass-cb:hover input:not(:checked):not(:disabled) ~ .nk-glass-box {
      background: rgba(255, 255, 255, 0.2); border-color: rgba(255, 255, 255, 0.4); transform: translateY(-1px);
      box-shadow: 0 12px 24px rgba(0, 0, 0, 0.15), 0 4px 8px rgba(0, 0, 0, 0.08), inset 0 1.5px 3px rgba(255, 255, 255, 0.7);
    }
    .nk-glass-cb input:checked ~ .nk-glass-box {
      transform: scale(1.22);
      background: linear-gradient(145deg, #004cff 0%, #0e34b3 50%, hsl(217, 100%, 25%) 100%);
      border-color: rgba(255, 255, 255, 0.45);
      box-shadow: 0 12px 28px rgba(0, 81, 255, 0.45), 0 4px 10px rgba(0, 76, 255, 0), inset 0 2px 4px rgba(255, 255, 255, 0.6), inset 0 -2px 6px rgba(255, 255, 255, 0.35);
    }
    .nk-glass-box:after {
      content: ""; position: absolute; left: 0.53em; top: 0.3em; width: 0.32em; height: 0.64em;
      border: solid #ffffff; border-width: 0 0.16em 0.16em 0; border-radius: 2px;
      transform: rotate(45deg) scale(0.3); opacity: 0;
      filter: drop-shadow(0 1px 2px rgba(0, 0, 0, 0.3));
      transition: all 0.35s cubic-bezier(0.34, 1.56, 0.64, 1);
    }
    .nk-glass-cb input:checked ~ .nk-glass-box:after { opacity: 1; transform: rotate(45deg) scale(1); }
    .nk-glass-cb:active input:not(:disabled) ~ .nk-glass-box { transform: scale(0.92); transition: transform 0.15s ease-out; }
    .nk-glass-cb input:disabled ~ .nk-glass-box { opacity: 0.3; cursor: not-allowed; }
    .nk-u-cell { display: flex; align-items: center; gap: 10px; min-width: 0; }
    .nk-u-av { width: 30px; height: 30px; border-radius: 8px; background: rgba(255,255,255,0.05); border: 1px solid var(--border-soft); color: var(--nk-accent, var(--gold)); font-size: 12px; font-weight: 700; display: grid; place-items: center; flex-shrink: 0; text-transform: uppercase; transition: border-color 0.16s ease; }
    .nk-u-tbl tbody tr.nk-wp-row:hover .nk-u-av { border-color: rgba(255,255,255,0.2); }
    .nk-u-name { font-weight: 600; color: var(--text); line-height: 1.25; }
    .nk-u-sub { font-size: 11.5px; color: var(--muted); margin-top: 1px; display: none; }
    .nk-ra-role { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; font-weight: 600; }
    .nk-ra-role svg { width: 13px; height: 13px; flex-shrink: 0; }
    .nk-u-st { display: inline-block; font-size: 12.5px; font-weight: 600; text-transform: capitalize; }
    .nk-key-copy { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: var(--muted); font-variant-numeric: tabular-nums; background: none; border: none; padding: 2px 0; cursor: pointer; font-family: inherit; transition: color 0.16s ease; }
    .nk-key-copy:hover { color: var(--gold); }
    .nk-key-copy svg { width: 13px; height: 13px; opacity: 0.45; transition: opacity 0.16s ease; }
    .nk-key-copy:hover svg { opacity: 1; }
    .nk-edit-user-btn { border-radius: 7px; transition: border-color 0.16s ease, background 0.16s ease; }
    .nk-edit-user-btn:hover { border-color: var(--gold); background: rgba(200,164,93,0.08); }
    @media (max-width: 720px) {
      .nk-col-hide-sm { display: none; }
      .nk-u-sub { display: block; }
    }
    .nk-modal-bg { position: fixed; inset: 0; z-index: 9998; background: rgba(4,7,14,0.68); backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px); display: none; align-items: center; justify-content: center; padding: 16px; }
    .nk-modal-bg.open { display: flex; }
    .nk-modal { width: 100%; max-width: 440px; background: rgba(15,21,37,0.94); backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px); border: 1px solid rgba(255,255,255,0.1); border-radius: 18px; padding: 20px; box-shadow: 0 28px 70px rgba(0,0,0,0.65); animation: nkFadeIn 0.16s ease-out; }
    .nk-modal-h { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
    .nk-modal-h h4 { margin: 0; font-size: 16px; }
    .nk-modal-x { width: 32px; height: 32px; border-radius: 10px; border: 1px solid rgba(255,255,255,0.08); background: rgba(255,255,255,0.03); color: var(--muted); cursor: pointer; display: grid; place-items: center; font-size: 18px; line-height: 1; transition: all 0.16s ease; }
    .nk-modal-x:hover { color: var(--text); border-color: rgba(255,255,255,0.2); background: rgba(255,255,255,0.06); }
    .nk-ed-hero { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .nk-ed-av { width: 40px; height: 40px; border-radius: 12px; background: rgba(200,164,93,0.12); border: 1px solid rgba(200,164,93,0.3); color: var(--gold); font-size: 15px; font-weight: 700; display: grid; place-items: center; flex-shrink: 0; text-transform: uppercase; }
    .nk-ed-sub { font-size: 12px; color: var(--muted); margin-top: 2px; display: flex; align-items: center; gap: 6px; }
    .nk-ed-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin-bottom: 16px; }
    .nk-ed-tile { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06); border-radius: 11px; padding: 9px 12px; min-width: 0; }
    .nk-ed-tile.full { grid-column: 1 / -1; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .nk-ed-lbl { font-size: 10.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); margin-bottom: 3px; }
    .nk-ed-val { font-size: 12.5px; font-weight: 600; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-variant-numeric: tabular-nums; }
    .nk-ed-form { display: grid; grid-template-columns: 1fr auto; gap: 8px; align-items: end; margin-bottom: 10px; }
    .nk-ed-form label { font-size: 11.5px; color: var(--muted); margin-bottom: 5px; display: block; }
    .nk-ed-form select { height: 38px; border-radius: 10px; background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.09); font-size: 13px; padding: 0 12px; }
    .nk-ed-save { height: 38px; min-width: 86px; border-radius: 10px; font-size: 12.5px; font-weight: 600; }
    .nk-modal-acts { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin-top: 14px; padding-top: 14px; border-top: 1px solid rgba(255,255,255,0.07); }
    .nk-ed-act { display: inline-flex; align-items: center; justify-content: center; gap: 6px; height: 36px; border-radius: 6px; font-size: 12.5px; font-weight: 600; cursor: pointer; border: 1px solid transparent; background: rgba(255,255,255,0.068); color: rgba(255,255,255,0.85); text-shadow: 0 0 18px rgba(255,255,255,0.32); transition: 0.2s cubic-bezier(0.22, 1, 0.36, 1); }
    .nk-ed-act:hover { color: #fff; border-color: rgba(255,255,255,0.623); background: linear-gradient(to bottom, rgba(255,255,255,0.144), rgba(255,255,255,0.247), rgba(255,255,255,0.39)); box-shadow: 0 4px rgba(255,255,255,0.58); transform: translateY(-4px); }
    .nk-ed-act:active { transform: translateY(2px); box-shadow: none; }
    .nk-ed-act svg { width: 14px; height: 14px; opacity: 0.9; flex-shrink: 0; }
    .nk-ed-act.danger { border-color: transparent; background: rgba(196,91,91,0.16); color: #f87171; text-shadow: 0 0 16px rgba(248,113,113,0.28); }
    .nk-ed-act.danger:hover { color: #fff; border-color: rgba(248,113,113,0.75); background: linear-gradient(to bottom, rgba(239,68,68,0.18), rgba(239,68,68,0.32), rgba(239,68,68,0.45)); box-shadow: 0 4px rgba(248,113,113,0.65); transform: translateY(-4px); }
    .nk-ed-act.danger:active { transform: translateY(2px); box-shadow: none; }
  </style>

  <div class="nk-ra-head">
    <div class="nk-ra-title">
      <span class="nk-ra-brand">NEXUS<span style="color:var(--gold);">ADMIN</span></span>
      <span class="nk-ra-sep">|</span>
      <span class="nk-ra-sub">Users &amp; License Keys (<?= $cnt_all ?>)</span>
    </div>
    <div style="display:flex;align-items:center;gap:8px;">
      <button type="button" id="nkOpenAddModal" class="btn btn-sm" style="border-radius:8px;">+ Add User</button>
    </div>
  </div>

  <div class="card">
    <div class="nk-ra-toolbar">
      <div class="nk-ra-search-wrap">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        <input type="search" id="nkUserSearch" class="nk-ra-search" placeholder="Tìm kiếm tài khoản hoặc key..." autocomplete="off">
      </div>
      <div class="nk-u-views" id="nkUserViews">
        <button type="button" class="nk-u-view active" data-uf="all">All (<?= $cnt_all ?>)</button>
        <button type="button" class="nk-u-view" data-uf="active">Active (<?= $cnt_act ?>)</button>
        <button type="button" class="nk-u-view" data-uf="Enterprise">Enterprise (<?= $cnt_ent ?>)</button>
        <button type="button" class="nk-u-view" data-uf="Standard">Standard (<?= $cnt_std ?>)</button>
      </div>
    </div>

    <form id="nkBulkUserForm" method="post" action="/client/admin/users/update">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="admin_bulk_user_action">
      <input type="hidden" name="return_tab" value="users">
      <input type="hidden" name="bulk_op" id="nkBulkOpVal" value="">
      <input type="hidden" name="bulk_tier" id="nkBulkTierVal" value="">

      <div class="table-wrap">
        <table class="nk-u-tbl" id="nkUserTbl">
          <thead>
            <tr>
              <th style="width:28px;">
                <label class="nk-glass-cb" aria-label="Select all users">
                  <input type="checkbox" id="nkUserSelectAll">
                  <div class="nk-glass-box"></div>
                </label>
              </th>
              <th>User</th>
              <th class="nk-col-hide-sm">Role</th>
              <th class="nk-col-hide-sm">License Key</th>
              <th class="nk-col-hide-sm">Tier</th>
              <th class="nk-col-hide-sm">HWID</th>
              <th>Status</th>
              <th style="text-align:right;">Action</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($all_users as $u_idx => $u):
              $uid = (int)$u['id'];
              $uname = (string)$u['username'];
              $urole = nk_user_role($u);
              $urole_lbl = nk_role_label($urole);
              $can_manage = nk_can_manage_target($current_user, $u);
              $is_self = ($uid === (int)$current_user['id']);
              $is_active = ($u['status'] === 'active');
              $initial = $uname !== '' ? strtoupper(substr($uname, 0, 1)) : '?';
              $hwid_str = (string)($u['hwid'] ?? '');
              $hwid_disp = $hwid_str !== '' ? substr($hwid_str, 0, 10) . '…' : 'Unbound';
              $role_col = $urole === 'super_admin' ? 'var(--gold)' : ($urole === 'admin' ? '#6C9AE8' : ($urole === 'reseller' ? 'var(--ok)' : 'var(--muted)'));
              $role_ico = $urole === 'super_admin'
                ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 17l2-10 5 4 3-7 3 7 5-4 2 10H2z"/><path d="M4 21h16"/></svg>'
                : ($urole === 'admin'
                  ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>'
                  : ($urole === 'reseller'
                    ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="7" width="20" height="14" rx="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/></svg>'
                    : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>'));
            ?>
            <tr class="nk-wp-row"
                data-status="<?= htmlspecialchars((string)$u['status']) ?>"
                data-tier="<?= htmlspecialchars((string)$u['tier']) ?>"
                data-role="<?= htmlspecialchars($urole) ?>"
                data-q="<?= htmlspecialchars(strtolower($uname . ' ' . $u['license_key'] . ' ' . $u['tier'] . ' ' . $urole . ' ' . $urole_lbl)) ?>">
              <td>
                <label class="nk-glass-cb">
                  <input type="checkbox" name="bulk_uids[]" value="<?= $uid ?>" class="nk-user-cb" <?= $can_manage ? '' : 'disabled' ?>>
                  <div class="nk-glass-box"></div>
                </label>
              </td>
              <td>
                <div class="nk-u-cell">
                  <span class="nk-u-av" style="--nk-accent:<?= $role_col ?>;"><?= htmlspecialchars($initial) ?></span>
                  <div>
                    <div class="nk-u-name"><?= htmlspecialchars($uname) ?></div>
                    <div class="nk-u-sub"><?= htmlspecialchars($urole_lbl . ' · ' . $u['tier']) ?></div>
                  </div>
                </div>
              </td>
              <td class="nk-col-hide-sm">
                <span class="nk-ra-role" style="color:<?= $role_col ?>;">
                  <?= $role_ico ?>
                  <span><?= htmlspecialchars($urole_lbl) ?></span>
                </span>
              </td>
              <td class="nk-col-hide-sm">
                <button type="button" class="nk-key-copy" data-copy-key="<?= htmlspecialchars((string)$u['license_key'], ENT_QUOTES, 'UTF-8') ?>" title="Copy License Key">
                  <span class="mono"><?= htmlspecialchars($u['license_key']) ?></span>
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </td>
              <td class="nk-col-hide-sm" style="font-weight:500;color:<?= $u['tier'] === 'Enterprise' ? 'var(--gold)' : 'var(--text)' ?>;"><?= htmlspecialchars($u['tier']) ?></td>
              <td class="nk-col-hide-sm" style="font-size:12.5px;color:var(--muted);font-variant-numeric:tabular-nums;" title="<?= htmlspecialchars($hwid_str) ?>"><?= htmlspecialchars($hwid_disp) ?></td>
              <td>
                <span class="nk-u-st" style="color:<?= $is_active ? 'var(--ok)' : 'var(--warn)' ?>;">
                  <?= htmlspecialchars($u['status']) ?>
                </span>
              </td>
              <td style="text-align:right;">
                <?php if ($can_manage): ?>
                <button type="button" class="btn btn-outline btn-sm nk-edit-user-btn"
                  data-uid="<?= $uid ?>"
                  data-username="<?= htmlspecialchars($uname, ENT_QUOTES, 'UTF-8') ?>"
                  data-role="<?= htmlspecialchars($urole, ENT_QUOTES, 'UTF-8') ?>"
                  data-role-label="<?= htmlspecialchars($urole_lbl, ENT_QUOTES, 'UTF-8') ?>"
                  data-key="<?= htmlspecialchars((string)$u['license_key'], ENT_QUOTES, 'UTF-8') ?>"
                  data-tier="<?= htmlspecialchars((string)$u['tier'], ENT_QUOTES, 'UTF-8') ?>"
                  data-hwid="<?= htmlspecialchars($hwid_str !== '' ? $hwid_str : 'Unbound', ENT_QUOTES, 'UTF-8') ?>"
                  data-status="<?= htmlspecialchars((string)$u['status'], ENT_QUOTES, 'UTF-8') ?>"
                  data-totp="<?= !empty($u['totp_enabled']) ? '1' : '0' ?>"
                  data-self="<?= $is_self ? '1' : '0' ?>">Edit</button>
                <?php else: ?>
                <span style="font-size:12px;color:var(--muted);font-weight:500;"><?= $is_self ? 'You' : 'Protected' ?></span>
                <?php endif; ?>
              </td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
      <div id="nkUserPag"></div>
    </form>
  </div>

  <!-- Add User Modal -->
  <div id="nkAddUserModal" class="nk-modal-bg" role="dialog" aria-modal="true" aria-labelledby="nkAddModalTitle">
    <div class="nk-modal">
      <div class="nk-modal-h">
        <h4 id="nkAddModalTitle">Add New User</h4>
        <button type="button" class="nk-modal-x" data-close-modal="nkAddUserModal" aria-label="Close">&times;</button>
      </div>
      <form method="post" action="/client/admin/users/create" autocomplete="off">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="admin_create_user">
        <input type="hidden" name="return_tab" value="users">
        <div style="display:grid;gap:12px;">
          <div>
            <label>Username</label>
            <input type="text" name="a_username" placeholder="e.g. client_01" autocomplete="off" required>
          </div>
          <div>
            <label>Password</label>
            <input type="password" name="a_password" placeholder="min 6 chars" autocomplete="new-password" required>
          </div>
          <div style="display:grid;grid-template-columns:<?= count($assignable_roles) > 1 ? '1fr 1fr' : '1fr' ?>;gap:10px;">
            <div>
              <label>Tier</label>
              <select name="a_tier" class="nk-select-dd">
                <option value="Standard">Standard</option>
                <option value="Pro">Pro</option>
                <option value="Ultimate">Ultimate</option>
                <option value="Enterprise">Enterprise</option>
              </select>
            </div>
            <?php if (count($assignable_roles) > 1): ?>
            <div>
              <label>Role</label>
              <select name="a_role" class="nk-select-dd">
                <?php foreach (array_reverse($assignable_roles) as $r_opt): ?>
                <option value="<?= htmlspecialchars($r_opt) ?>"><?= htmlspecialchars(nk_role_label($r_opt)) ?></option>
                <?php endforeach; ?>
              </select>
            </div>
            <?php else: ?>
            <input type="hidden" name="a_role" value="user">
            <?php endif; ?>
          </div>
        </div>
        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:16px;">
          <button type="button" class="btn btn-outline btn-sm" data-close-modal="nkAddUserModal">Cancel</button>
          <button type="submit" class="btn btn-sm">Create Account &amp; Key</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Edit User Modal -->
  <div id="nkEditUserModal" class="nk-modal-bg" role="dialog" aria-modal="true" aria-labelledby="nkEditModalTitle">
    <div class="nk-modal">
      <div class="nk-modal-h">
        <div class="nk-ed-hero">
          <div class="nk-ed-av" id="nkEdAv">U</div>
          <div style="min-width:0;">
            <h4 id="nkEditModalTitle" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;"><span id="nkEdName"></span></h4>
            <div class="nk-ed-sub">
              <span id="nkEdRole" style="color:var(--gold);font-weight:600;"></span>
              <span>&middot;</span>
              <span id="nkEdStatus" style="text-transform:capitalize;font-weight:600;"></span>
            </div>
          </div>
        </div>
        <button type="button" class="nk-modal-x" data-close-modal="nkEditUserModal" aria-label="Close">&times;</button>
      </div>

      <div class="nk-ed-grid">
        <div class="nk-ed-tile full">
          <div style="min-width:0;">
            <div class="nk-ed-lbl">License Key</div>
            <div class="nk-ed-val mono" id="nkEdKey" style="color:var(--gold);"></div>
          </div>
          <button type="button" id="nkEdCopyKeyBtn" class="btn btn-outline btn-sm" style="height:28px;padding:0 10px;border-radius:8px;font-size:11.5px;flex-shrink:0;">Copy</button>
        </div>
        <div class="nk-ed-tile">
          <div class="nk-ed-lbl">Bound HWID</div>
          <div class="nk-ed-val mono" id="nkEdHwid"></div>
        </div>
        <div class="nk-ed-tile">
          <div class="nk-ed-lbl">Current Tier</div>
          <div class="nk-ed-val" id="nkEdTierBadge"></div>
        </div>
      </div>

      <form method="post" action="/client/admin/users/update" class="nk-ed-form">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="admin_user_action">
        <input type="hidden" name="return_tab" value="users">
        <input type="hidden" name="target_uid" id="nkEdTierUid" value="">
        <input type="hidden" name="op" value="set_tier">
        <div>
          <label>Subscription Tier &amp; Days (opt)</label>
          <div style="display:grid;grid-template-columns:1fr 82px;gap:8px;">
            <select name="new_tier" id="nkEdTierSel" class="nk-select-dd">
              <option value="Standard">Standard</option>
              <option value="Pro">Pro</option>
              <option value="Ultimate">Ultimate</option>
              <option value="Enterprise">Enterprise</option>
            </select>
            <input type="number" name="expire_days" min="0" max="3650" placeholder="Days" title="Leave empty to keep, 0 = unlimited, or enter days (e.g. 5)" style="height:38px;border-radius:10px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.1);padding:0 10px;font-size:12.5px;">
          </div>
        </div>
        <button type="submit" class="btn btn-sm nk-ed-save">Save Tier</button>
      </form>

      <?php if (count($assignable_roles) > 1): ?>
      <form method="post" action="/client/admin/users/update" class="nk-ed-form">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="admin_user_action">
        <input type="hidden" name="return_tab" value="users">
        <input type="hidden" name="target_uid" id="nkEdRoleUid" value="">
        <input type="hidden" name="op" value="set_role">
        <div>
          <label>Account Role</label>
          <select name="new_role" id="nkEdRoleSel" class="nk-select-dd">
            <?php foreach (array_reverse($assignable_roles) as $r_opt): ?>
            <option value="<?= htmlspecialchars($r_opt) ?>"><?= htmlspecialchars(nk_role_label($r_opt)) ?></option>
            <?php endforeach; ?>
          </select>
        </div>
        <button type="submit" class="btn btn-outline btn-sm nk-ed-save">Save Role</button>
      </form>
      <?php endif; ?>

      <div id="nkEdStatusRow" style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 12px;margin-top:12px;border-radius:11px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.07);">
        <div>
          <div style="font-size:12.5px;font-weight:600;color:var(--text);">Account Status</div>
          <div id="nkEdStatusHint" style="font-size:11.5px;color:var(--muted);">Active accounts can sign in &amp; sync.</div>
        </div>
        <!-- From Uiverse.io by Javierrocadev - https://uiverse.io/Javierrocadev/bright-catfish-97
             MIT License, Copyright (c) Javierrocadev (Javier Roca) -->
        <label class="nk-lock-sw" title="Lock / Unlock Account">
          <input type="checkbox" id="nkEdStatusTgl" value="1">
          <div class="nk-lock-track">
            <svg class="nk-lock-ico is-unlock" viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg">
              <path d="M50,18A19.9,19.9,0,0,0,30,38v8a8,8,0,0,0-8,8V74a8,8,0,0,0,8,8H70a8,8,0,0,0,8-8V54a8,8,0,0,0-8-8H38V38a12,12,0,0,1,23.6-3,4,4,0,1,0,7.8-2A20.1,20.1,0,0,0,50,18Z"></path>
            </svg>
            <svg class="nk-lock-ico is-lock" viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg">
              <path d="M30,46V38a20,20,0,0,1,40,0v8a8,8,0,0,1,8,8V74a8,8,0,0,1-8,8H30a8,8,0,0,1-8-8V54A8,8,0,0,1,30,46Zm32-8v8H38V38a12,12,0,0,1,24,0Z" fill-rule="evenodd"></path>
            </svg>
          </div>
        </label>
      </div>

      <form id="nkEdActForm" method="post" action="/client/admin/users/update">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="admin_user_action">
        <input type="hidden" name="return_tab" value="users">
        <input type="hidden" name="target_uid" id="nkEdActUid" value="">
        <input type="hidden" name="op" id="nkEdActOp" value="">
        <div class="nk-modal-acts" id="nkEdActBtns"></div>
      </form>
    </div>
  </div>

  <script>
  (function(){
    var nkCanDelete = <?= $actor_role !== 'reseller' ? 'true' : 'false' ?>;
    function openModal(id){ var m=document.getElementById(id); if(m) m.classList.add('open'); }
    function closeModal(id){ var m=document.getElementById(id); if(m) m.classList.remove('open'); }

    var addBtn=document.getElementById('nkOpenAddModal');
    if(addBtn) addBtn.addEventListener('click',function(){ openModal('nkAddUserModal'); });

    var edCopyBtn=document.getElementById('nkEdCopyKeyBtn');
    if(edCopyBtn){
      edCopyBtn.addEventListener('click',function(){
        var k=document.getElementById('nkEdKey').textContent||'';
        if(k&&navigator.clipboard){
          navigator.clipboard.writeText(k).then(function(){
            edCopyBtn.textContent='Copied!';
            edCopyBtn.style.color='var(--ok)';
            setTimeout(function(){ edCopyBtn.textContent='Copy'; edCopyBtn.style.color=''; }, 1200);
          });
        }
      });
    }

    document.addEventListener('click',function(e){
      var cm=e.target.closest('[data-close-modal]');
      if(cm){ closeModal(cm.getAttribute('data-close-modal')); return; }
      if(e.target.classList && e.target.classList.contains('nk-modal-bg')){ e.target.classList.remove('open'); }
    });
    document.addEventListener('keydown',function(e){
      if(e.key==='Escape'){ document.querySelectorAll('.nk-modal-bg.open').forEach(function(m){ m.classList.remove('open'); }); }
    });

    var tbl=document.getElementById('nkUserTbl');
    var edActForm=document.getElementById('nkEdActForm'), edActOp=document.getElementById('nkEdActOp'), edActBtns=document.getElementById('nkEdActBtns');
    var edStatusRow=document.getElementById('nkEdStatusRow'), edStatusTgl=document.getElementById('nkEdStatusTgl');
    if(edStatusTgl&&edActForm){
      edStatusTgl.addEventListener('change',function(){
        var targetUid=document.getElementById('nkEdActUid').value||'';
        if(!targetUid)return;
        edStatusTgl.disabled=true;
        var fd=new FormData(edActForm);
        fd.set('op','toggle_status');
        fd.set('ajax','1');
        fetch('/client/admin/users/update',{method:'POST',body:fd,credentials:'same-origin'})
          .then(function(r){ return r.json(); })
          .then(function(res){
            edStatusTgl.disabled=false;
            if(res&&res.ok){
              var st=res.status||(edStatusTgl.checked?'active':'suspended');
              edStatusTgl.checked=(st==='active');
              var stEl=document.getElementById('nkEdStatus');
              if(stEl){ stEl.textContent=st; stEl.style.color=(st==='active'?'var(--ok)':'var(--warn)'); }
              if(tbl){
                var rowBtn=tbl.querySelector('.nk-edit-user-btn[data-uid="'+targetUid+'"]');
                if(rowBtn){
                  rowBtn.setAttribute('data-status', st);
                  var row=rowBtn.closest('tr');
                  if(row){
                    row.setAttribute('data-status', st);
                    var cellSt=row.querySelector('.nk-u-st');
                    if(cellSt){ cellSt.textContent=st; cellSt.style.color=(st==='active'?'var(--ok)':'var(--warn)'); }
                  }
                }
              }
              if(window.nkToast) window.nkToast(res.msg||'Account status updated.', true);
            } else {
              edStatusTgl.checked=!edStatusTgl.checked;
              if(window.nkToast) window.nkToast((res&&res.msg)||'Failed to update status.', false);
            }
          })
          .catch(function(){
            edStatusTgl.disabled=false;
            edStatusTgl.checked=!edStatusTgl.checked;
            if(window.nkToast) window.nkToast('Network error while updating status.', false);
          });
      });
    }
    if(tbl){
      tbl.addEventListener('click',function(e){
        var copyBtn=e.target.closest('.nk-key-copy');
        if(copyBtn){
          var k=copyBtn.getAttribute('data-copy-key')||'';
          if(k&&navigator.clipboard){
            navigator.clipboard.writeText(k).then(function(){
              var sp=copyBtn.querySelector('span');
              if(sp){ var orig=sp.textContent; sp.textContent='Copied!'; copyBtn.style.color='var(--ok)'; setTimeout(function(){ sp.textContent=orig; copyBtn.style.color=''; }, 1200); }
            });
          }
          return;
        }
        var btn=e.target.closest('.nk-edit-user-btn');
        if(!btn)return;
        var uid=btn.getAttribute('data-uid');
        var uname=btn.getAttribute('data-username');
        var urole=btn.getAttribute('data-role')||'user';
        var uroleLbl=btn.getAttribute('data-role-label')||'Member';
        var key=btn.getAttribute('data-key');
        var tier=btn.getAttribute('data-tier');
        var hwid=btn.getAttribute('data-hwid');
        var st=btn.getAttribute('data-status');
        var totp=btn.getAttribute('data-totp')==='1';
        var isSelf=btn.getAttribute('data-self')==='1';

        document.getElementById('nkEdAv').textContent=uname?uname.charAt(0).toUpperCase():'?';
        document.getElementById('nkEdName').textContent=uname;
        document.getElementById('nkEdRole').textContent=uroleLbl;
        document.getElementById('nkEdKey').textContent=key;
        document.getElementById('nkEdHwid').textContent=hwid;
        document.getElementById('nkEdTierBadge').textContent=tier;
        var stEl=document.getElementById('nkEdStatus');
        stEl.textContent=st;
        stEl.style.color=st==='active'?'var(--ok)':'var(--warn)';
        document.getElementById('nkEdTierUid').value=uid;
        var tierSelEl=document.getElementById('nkEdTierSel');
        tierSelEl.value=tier;
        if(window.nkSyncDropdown) window.nkSyncDropdown(tierSelEl);
        var roleUidEl=document.getElementById('nkEdRoleUid'), roleSelEl=document.getElementById('nkEdRoleSel');
        if(roleUidEl) roleUidEl.value=uid;
        if(roleSelEl){ roleSelEl.value=urole; if(window.nkSyncDropdown) window.nkSyncDropdown(roleSelEl); }
        document.getElementById('nkEdActUid').value=uid;
        if(edStatusRow&&edStatusTgl){
          edStatusRow.style.display=isSelf?'none':'flex';
          edStatusTgl.checked=(st==='active');
        }

        var icoHwid='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>';
        var icoKey='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>';
        var ico2fa='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>';
        var icoDel='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>';

        var html='<button type="button" class="nk-ed-act" data-edop="reset_hwid">'+icoHwid+'<span>Reset HWID</span></button>'
                +'<button type="button" class="nk-ed-act" data-edop="regen_key">'+icoKey+'<span>New Key</span></button>';
        if(totp) html+='<button type="button" class="nk-ed-act" data-edop="reset_2fa">'+ico2fa+'<span>Reset 2FA</span></button>';
        if(!isSelf&&nkCanDelete){
          html+='<button type="button" class="nk-ed-act danger" style="'+(totp?'':'grid-column:1/-1;')+'" data-edop="delete_user">'+icoDel+'<span>Delete User</span></button>';
        }
        edActBtns.innerHTML=html;
        openModal('nkEditUserModal');
      });
    }
    if(edActBtns&&edActForm){
      edActBtns.addEventListener('click',function(e){
        var b=e.target.closest('button[data-edop]');
        if(!b)return;
        edActOp.value=b.getAttribute('data-edop');
        edActForm.submit();
      });
    }

    var selAll=document.getElementById('nkUserSelectAll');
    if(selAll&&tbl){
      selAll.addEventListener('change',function(){
        tbl.querySelectorAll('.nk-wp-row').forEach(function(r){
          if(r.style.display!=='none'){ var cb=r.querySelector('.nk-user-cb'); if(cb&&!cb.disabled) cb.checked=selAll.checked; }
        });
      });
    }

    var curView='all', searchEl=document.getElementById('nkUserSearch'), viewsBar=document.getElementById('nkUserViews'), userPag=null;
    function getMatchedUserRows(){
      if(!tbl)return [];
      var q=(searchEl?searchEl.value:'').trim().toLowerCase(), out=[];
      tbl.querySelectorAll('.nk-wp-row').forEach(function(r){
        var st=r.getAttribute('data-status')||'', tr=r.getAttribute('data-tier')||'', dq=r.getAttribute('data-q')||'';
        var okView=(curView==='all'||(curView==='active'&&st==='active')||tr===curView);
        var okQ=(!q||dq.indexOf(q)!==-1);
        if(okView&&okQ){ r.setAttribute('data-match','1'); out.push(r); }
        else { r.setAttribute('data-match','0'); r.style.display='none'; }
      });
      return out;
    }
    function initUserPag(){
      if(!tbl||!window.nkCreatePaginator)return;
      userPag=window.nkCreatePaginator({
        mount:'nkUserPag',
        pageSize:10,
        getItems:getMatchedUserRows,
        onPage:function(items, start, end){
          items.forEach(function(r, idx){
            r.style.display=(idx>=start&&idx<end)?'':'none';
          });
        }
      });
    }
    if(document.readyState==='loading'){ document.addEventListener('DOMContentLoaded', initUserPag); } else { initUserPag(); }
    function applyUserFilter(){
      if(userPag){ userPag.refresh(); } else { getMatchedUserRows().forEach(function(r){ r.style.display=''; }); }
    }
    if(viewsBar){
      viewsBar.addEventListener('click',function(e){
        var b=e.target.closest('.nk-u-view'); if(!b)return;
        curView=b.getAttribute('data-uf')||'all';
        viewsBar.querySelectorAll('.nk-u-view').forEach(function(x){ x.classList.toggle('active', x===b); });
        applyUserFilter();
      });
    }
    if(searchEl) searchEl.addEventListener('input', applyUserFilter);

    var bulkForm=document.getElementById('nkBulkUserForm'), bOp=document.getElementById('nkBulkOpVal'), bTier=document.getElementById('nkBulkTierVal');
    var actSel=document.getElementById('nkBulkActionSel'), applyBtn=document.getElementById('nkBulkApplyBtn');
    var tierSel=document.getElementById('nkBulkTierSel'), tierBtn=document.getElementById('nkBulkTierBtn');
    if(applyBtn&&bulkForm&&actSel){
      applyBtn.addEventListener('click',function(){ if(!actSel.value)return; bOp.value=actSel.value; bTier.value=''; bulkForm.submit(); });
    }
    if(tierBtn&&bulkForm&&tierSel){
      tierBtn.addEventListener('click',function(){ if(!tierSel.value)return; bOp.value='set_tier'; bTier.value=tierSel.value; bulkForm.submit(); });
    }
  })();
  </script>

  <?php if (nk_role_rank($actor_role) >= 3): ?>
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
                <?php $st_col = $o['status'] === 'approved' ? 'var(--ok)' : ($o['status'] === 'rejected' ? 'var(--warn)' : 'var(--gold)'); ?>
                <span class="nk-u-st" style="font-weight:600;color:<?= $st_col ?>;"><?= htmlspecialchars($o['status']) ?></span>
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
  <?php endif; ?>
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
              <td style="font-size:12.5px;font-weight:600;color:var(--gold);"><?= htmlspecialchars($pl['min_tier']) ?></td>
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
              <td style="font-size:12.5px;font-weight:600;color:<?= $tone_col ?>;"><?= htmlspecialchars($label) ?></td>
              <td class="nk-audit-detail"><?= $disp_detail !== '' ? htmlspecialchars($disp_detail) : '<span style="color:var(--dim);">—</span>' ?></td>
              <td class="nk-audit-ip" title="<?= htmlspecialchars($raw_ip) ?>"><?= $raw_ip !== '' ? htmlspecialchars($disp_ip) : '—' ?></td>
              <td class="nk-audit-tm"><?= gmdate('M j, H:i', (int)$a['created_at']) ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
      <div id="nkAuditPag"></div>
      <script>
      (function(){
        var bar=document.getElementById('nkAuditFilter'), list=document.getElementById('nkAuditList');
        if(!bar||!list)return;
        var curCat='all', auditPag=null;
        function getMatchedAuditRows(){
          var out=[];
          list.querySelectorAll('tbody tr.nk-audit-row').forEach(function(row){
            if(curCat==='all'||row.getAttribute('data-cat')===curCat){ out.push(row); }
            else { row.style.display='none'; }
          });
          return out;
        }
        function initAuditPag(){
          if(!window.nkCreatePaginator)return;
          auditPag=window.nkCreatePaginator({
            mount:'nkAuditPag',
            pageSize:10,
            getItems:getMatchedAuditRows,
            onPage:function(items, start, end){
              items.forEach(function(row, idx){
                row.style.display=(idx>=start&&idx<end)?'':'none';
              });
            }
          });
        }
        if(document.readyState==='loading'){ document.addEventListener('DOMContentLoaded', initAuditPag); } else { initAuditPag(); }
        bar.addEventListener('click',function(e){
          var b=e.target.closest('button[data-af]');
          if(!b)return;
          curCat=b.getAttribute('data-af')||'all';
          bar.querySelectorAll('button[data-af]').forEach(function(btn){
            btn.className='btn btn-sm'+(btn===b?'':' btn-outline');
          });
          if(auditPag){ auditPag.refresh(); }
          else { getMatchedAuditRows().forEach(function(r){ r.style.display=''; }); }
        });
      })();
      </script>
    <?php endif; ?>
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
      <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;background:var(--editor);border:1px solid var(--border);border-radius:10px;margin-top:16px;">
        <div>
          <div style="font-size:13.5px;color:var(--text);font-weight:600;">Allow New Account Registration</div>
          <div style="font-size:12px;color:var(--muted);font-weight:400;">Disable to pause new public signups while keeping existing users active.</div>
        </div>
        <div class="nk-tgl-wrap">
          <input type="checkbox" id="nkAdmAllowReg" name="allow_register" value="1" class="nk-tgl nk-tgl-skewed" <?= nk_get_setting('allow_register', '1') === '1' ? 'checked' : '' ?>>
          <label for="nkAdmAllowReg" data-tg-on="ON" data-tg-off="OFF" class="nk-tgl-btn"></label>
        </div>
      </div>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;background:var(--editor);border:1px solid rgba(196,91,91,0.4);border-radius:10px;margin-top:12px;">
        <div>
          <div style="font-size:13.5px;color:#F1A6A6;font-weight:600;">Maintenance Mode (503 Lock)</div>
          <div style="font-size:12px;color:var(--muted);font-weight:400;">Shows maintenance screen to all non-admin visitors. Admins can still access everything.</div>
        </div>
        <div class="nk-tgl-wrap">
          <input type="checkbox" id="nkAdmMaintMode" name="maintenance_mode" value="1" class="nk-tgl nk-tgl-skewed" <?= nk_get_setting('maintenance_mode', '0') === '1' ? 'checked' : '' ?>>
          <label for="nkAdmMaintMode" data-tg-on="ON" data-tg-off="OFF" class="nk-tgl-btn"></label>
        </div>
      </div>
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
        <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;background:var(--editor);border:1px solid var(--border);border-radius:8px;margin-top:14px;">
          <span style="font-size:13px;color:var(--text);">Notify on New Registration</span>
          <div class="nk-tgl-wrap">
            <input type="checkbox" id="nkBotReg" name="tg_notify_register" value="1" class="nk-tgl nk-tgl-skewed" <?= nk_get_setting('tg_notify_register', '1') === '1' ? 'checked' : '' ?>>
            <label for="nkBotReg" data-tg-on="ON" data-tg-off="OFF" class="nk-tgl-btn"></label>
          </div>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;background:var(--editor);border:1px solid var(--border);border-radius:8px;margin-top:10px;">
          <span style="font-size:13px;color:var(--text);">Notify on Upgrade Orders</span>
          <div class="nk-tgl-wrap">
            <input type="checkbox" id="nkBotOrd" name="tg_notify_order" value="1" class="nk-tgl nk-tgl-skewed" <?= nk_get_setting('tg_notify_order', '1') === '1' ? 'checked' : '' ?>>
            <label for="nkBotOrd" data-tg-on="ON" data-tg-off="OFF" class="nk-tgl-btn"></label>
          </div>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;background:var(--editor);border:1px solid var(--border);border-radius:8px;margin-top:10px;">
          <span style="font-size:13px;color:var(--text);">Notify on Admin / Portal Logins</span>
          <div class="nk-tgl-wrap">
            <input type="checkbox" id="nkBotLogin" name="tg_notify_login" value="1" class="nk-tgl nk-tgl-skewed" <?= nk_get_setting('tg_notify_login', '0') === '1' ? 'checked' : '' ?>>
            <label for="nkBotLogin" data-tg-on="ON" data-tg-off="OFF" class="nk-tgl-btn"></label>
          </div>
        </div>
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
