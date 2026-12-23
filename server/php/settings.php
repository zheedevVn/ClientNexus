<?php
// NexusKing/server/settings.php
// Dedicated Account Settings (Password Change & HWID Reset)

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_auth();

$err = '';
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token.';
    } else {
        $act = (string)($_GET['act'] ?? $_POST['form_action'] ?? '');
        $ip  = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        if ($act === 'update_profile') {
            $dname   = trim((string)($_POST['display_name'] ?? ''));
            $email   = trim((string)($_POST['email'] ?? ''));
            $discord = trim((string)($_POST['discord'] ?? ''));
            if (strlen($dname) > 40) {
                $err = 'Display name must be 40 characters or fewer.';
            } elseif ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $err = 'Please enter a valid email address.';
            } elseif (strlen($discord) > 48) {
                $err = 'Discord / Telegram handle must be 48 characters or fewer.';
            } else {
                $pdo->prepare('UPDATE users SET display_name = ?, email = ?, discord = ? WHERE id = ?')
                    ->execute([$dname !== '' ? $dname : null, $email !== '' ? $email : null, $discord !== '' ? $discord : null, (int)$current_user['id']]);
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$current_user['username'], $ip, 'profile_update', 'settings_portal', time()]);
                $current_user['display_name'] = $dname !== '' ? $dname : null;
                $current_user['email']        = $email !== '' ? $email : null;
                $current_user['discord']      = $discord !== '' ? $discord : null;
                $msg = 'Profile information updated successfully.';
            }
        } elseif ($act === 'reset_hwid') {
            $pdo->prepare('UPDATE users SET hwid = NULL WHERE id = ?')->execute([(int)$current_user['id']]);
            $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                ->execute([$current_user['username'], $ip, 'hwid_reset', 'self_service', time()]);
            $current_user['hwid'] = null;
            $msg = 'HWID binding cleared.';
        } elseif ($act === 'change_password') {
            $cur_p = (string)($_POST['cur_password'] ?? '');
            $new_p = (string)($_POST['new_password'] ?? '');
            $row = $pdo->prepare('SELECT password_hash FROM users WHERE id = ?');
            $row->execute([(int)$current_user['id']]);
            $ph = $row->fetchColumn();
            if (!password_verify($cur_p, (string)$ph)) {
                $err = 'Current password is incorrect.';
            } elseif (strlen($new_p) < 8) {
                $err = 'New password must be at least 8 characters.';
            } else {
                $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?')
                    ->execute([password_hash($new_p, PASSWORD_BCRYPT, ['cost' => 11]), (int)$current_user['id']]);
                $msg = 'Password updated successfully.';
            }
        }
    }
}

$payload_count = (int)$pdo->query('SELECT COUNT(*) FROM payloads')->fetchColumn();
nk_render_head('Settings — NexusKing');
nk_render_app_shell_start('settings', 'Account Settings', $payload_count);
?>
<?php if ($err): ?><div class="alert alert-err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
<?php if ($msg): ?><div class="alert alert-ok"><?= htmlspecialchars($msg) ?></div><?php endif; ?>

<div class="card" style="margin-bottom:22px;">
  <h3>Profile &amp; Contact Information</h3>
  <p style="margin-bottom:14px;">Keep your display name and contact handles updated for license support and billing notifications.</p>
  <form method="post" action="/client/user/settings/profile">
    <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
    <input type="hidden" name="form_action" value="update_profile">
    <div class="grid-3" style="gap:14px;">
      <div>
        <label>Display Name</label>
        <input type="text" name="display_name" maxlength="40" placeholder="e.g. Alex Carter" value="<?= htmlspecialchars((string)($current_user['display_name'] ?? '')) ?>">
      </div>
      <div>
        <label>Email Address</label>
        <input type="text" name="email" maxlength="100" placeholder="you@example.com" value="<?= htmlspecialchars((string)($current_user['email'] ?? '')) ?>">
      </div>
      <div>
        <label>Discord / Telegram</label>
        <input type="text" name="discord" maxlength="48" placeholder="@username or handle" value="<?= htmlspecialchars((string)($current_user['discord'] ?? '')) ?>">
      </div>
    </div>
    <div style="margin-top:16px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
      <span class="mono" style="font-size:12px;color:var(--muted);">Account: <?= htmlspecialchars($current_user['username']) ?> &middot; Tier: <?= htmlspecialchars($current_user['tier']) ?></span>
      <button type="submit" class="btn">Save Profile</button>
    </div>
  </form>
</div>

<div class="grid-2">
  <div class="card">
    <h3>Change Account Password</h3>
    <form method="post" action="/client/user/settings/password">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="change_password">
      <label>Current Password</label>
      <input type="password" name="cur_password" required>
      <label>New Password (min 8 chars)</label>
      <input type="password" name="new_password" required>
      <button type="submit" class="btn" style="margin-top:16px;">Update Password</button>
    </form>
  </div>
  <div class="card">
    <h3>Hardware Binding</h3>
    <p>If you upgrade hardware or move to a new Windows workstation, clear your HWID lock here before signing in on the desktop client.</p>
    <div class="kv" style="margin-top:12px;"><span class="k">Current HWID</span><span class="v"><?= $current_user['hwid'] ? htmlspecialchars($current_user['hwid']) : 'Unbound' ?></span></div>
    <form method="post" action="/client/user/settings/hwid-reset" style="margin-top:16px;">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="reset_hwid">
      <button type="submit" class="btn btn-outline">Clear HWID Lock</button>
    </form>
  </div>
</div>
<?php
nk_render_app_shell_end();
