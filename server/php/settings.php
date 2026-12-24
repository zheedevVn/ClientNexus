<?php
// NexusKing/server/settings.php
// Split Account & Security Settings (Profile, Password & 2FA, Devices & Sessions, Notifications, Personal API)

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_auth();

$sec = (string)($_GET['sec'] ?? $_POST['sec'] ?? 'profile');
if (!in_array($sec, ['profile', 'security', 'devices', 'notifications', 'api'], true)) {
    $sec = 'profile';
}

$err = '';
$msg = '';
$new_recovery_codes = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token.';
    } else {
        $act = (string)($_POST['form_action'] ?? $_GET['act'] ?? '');
        $ip  = nk_client_ip_web();

        if ($act === 'update_profile') {
            $sec     = 'profile';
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
        } elseif ($act === 'change_password') {
            $sec   = 'security';
            $cur_p = (string)($_POST['cur_password'] ?? '');
            $new_p = (string)($_POST['new_password'] ?? '');
            $cnf_p = (string)($_POST['confirm_password'] ?? '');
            $row = $pdo->prepare('SELECT password_hash FROM users WHERE id = ?');
            $row->execute([(int)$current_user['id']]);
            $ph = $row->fetchColumn();
            if (!password_verify($cur_p, (string)$ph)) {
                $err = 'Current password is incorrect.';
            } elseif (strlen($new_p) < 8) {
                $err = 'New password must be at least 8 characters.';
            } elseif ($cnf_p !== '' && $new_p !== $cnf_p) {
                $err = 'Password confirmation does not match.';
            } else {
                $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?')
                    ->execute([password_hash($new_p, PASSWORD_BCRYPT, ['cost' => 11]), (int)$current_user['id']]);
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$current_user['username'], $ip, 'password_change', 'self_service', time()]);
                $msg = 'Password updated successfully.';
            }
        } elseif ($act === '2fa_start') {
            $sec = 'security';
            $secret = nk_totp_generate_secret(16);
            $_SESSION['nk_pending_2fa_secret'] = $secret;
            $msg = 'Generated new 2FA setup key. Add it to your authenticator app and enter the 6-digit code below to activate.';
        } elseif ($act === '2fa_enable') {
            $sec = 'security';
            $secret = (string)($_SESSION['nk_pending_2fa_secret'] ?? '');
            $code   = trim((string)($_POST['totp_code'] ?? ''));
            if ($secret === '') {
                $err = '2FA setup session expired. Click Setup 2FA again.';
            } elseif (!nk_totp_verify($secret, $code, 1)) {
                $err = 'Invalid 6-digit authenticator code. Please check your device time and try again.';
            } else {
                $plain_codes = [];
                $hashed_codes = [];
                for ($i = 0; $i < 8; $i++) {
                    $c = strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                    $plain_codes[] = $c;
                    $hashed_codes[] = password_hash($c, PASSWORD_BCRYPT, ['cost' => 10]);
                }
                $pdo->prepare('UPDATE users SET totp_secret = ?, totp_enabled = 1, recovery_codes = ? WHERE id = ?')
                    ->execute([$secret, json_encode($hashed_codes), (int)$current_user['id']]);
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$current_user['username'], $ip, '2fa_enabled', 'totp_activated', time()]);
                unset($_SESSION['nk_pending_2fa_secret']);
                $current_user['totp_enabled'] = 1;
                $current_user['totp_secret']  = $secret;
                $current_user['recovery_codes'] = json_encode($hashed_codes);
                $new_recovery_codes = $plain_codes;
                $msg = 'Two-Factor Authentication (2FA) is now active. Save your backup recovery codes below!';
            }
        } elseif ($act === '2fa_regen_codes') {
            $sec = 'security';
            if (empty($current_user['totp_enabled'])) {
                $err = 'Enable 2FA first.';
            } else {
                $plain_codes = [];
                $hashed_codes = [];
                for ($i = 0; $i < 8; $i++) {
                    $c = strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                    $plain_codes[] = $c;
                    $hashed_codes[] = password_hash($c, PASSWORD_BCRYPT, ['cost' => 10]);
                }
                $pdo->prepare('UPDATE users SET recovery_codes = ? WHERE id = ?')
                    ->execute([json_encode($hashed_codes), (int)$current_user['id']]);
                $current_user['recovery_codes'] = json_encode($hashed_codes);
                $new_recovery_codes = $plain_codes;
                $msg = 'Generated 8 new backup recovery codes (previous codes invalidated).';
            }
        } elseif ($act === '2fa_disable') {
            $sec = 'security';
            $cur_p = (string)($_POST['cur_password_2fa'] ?? '');
            $row = $pdo->prepare('SELECT password_hash FROM users WHERE id = ?');
            $row->execute([(int)$current_user['id']]);
            $ph = $row->fetchColumn();
            if (!password_verify($cur_p, (string)$ph)) {
                $err = 'Current password is required to disable 2FA.';
            } else {
                $pdo->prepare('UPDATE users SET totp_enabled = 0, totp_secret = NULL, recovery_codes = NULL WHERE id = ?')
                    ->execute([(int)$current_user['id']]);
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$current_user['username'], $ip, '2fa_disabled', 'self_service', time()]);
                $current_user['totp_enabled'] = 0;
                $current_user['totp_secret']  = null;
                $current_user['recovery_codes'] = null;
                $msg = 'Two-Factor Authentication disabled.';
            }
        } elseif ($act === 'reset_hwid') {
            $sec = 'devices';
            $pdo->prepare('UPDATE users SET hwid = NULL WHERE id = ?')->execute([(int)$current_user['id']]);
            $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                ->execute([$current_user['username'], $ip, 'hwid_reset', 'self_service', time()]);
            $current_user['hwid'] = null;
            $msg = 'HWID binding cleared.';
        } elseif ($act === 'logout_all') {
            $sec = 'devices';
            $new_sv = (int)($current_user['session_version'] ?? 1) + 1;
            $pdo->prepare('UPDATE users SET session_version = ? WHERE id = ?')->execute([$new_sv, (int)$current_user['id']]);
            $_SESSION['nk_sv'] = $new_sv;
            $current_user['session_version'] = $new_sv;
            $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                ->execute([$current_user['username'], $ip, 'sessions_revoked', 'logout_other_devices', time()]);
            $msg = 'All other active browser sessions have been signed out.';
        } elseif ($act === 'update_notifications') {
            $sec = 'notifications';
            $ne = !empty($_POST['notify_email_login']) ? 1 : 0;
            $nt = !empty($_POST['notify_telegram']) ? 1 : 0;
            $pdo->prepare('UPDATE users SET notify_email_login = ?, notify_telegram = ? WHERE id = ?')
                ->execute([$ne, $nt, (int)$current_user['id']]);
            $current_user['notify_email_login'] = $ne;
            $current_user['notify_telegram']    = $nt;
            $msg = 'Notification preferences saved.';
        } elseif ($act === 'gen_api_token') {
            $sec = 'api';
            $tok = 'nk_api_' . bin2hex(random_bytes(20));
            $pdo->prepare('UPDATE users SET api_token = ? WHERE id = ?')->execute([$tok, (int)$current_user['id']]);
            $current_user['api_token'] = $tok;
            $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                ->execute([$current_user['username'], $ip, 'api_token_rotated', 'personal_api', time()]);
            $msg = 'Generated new personal API token.';
        } elseif ($act === 'revoke_api_token') {
            $sec = 'api';
            $pdo->prepare('UPDATE users SET api_token = NULL WHERE id = ?')->execute([(int)$current_user['id']]);
            $current_user['api_token'] = null;
            $msg = 'Personal API token revoked.';
        }
    }
}

$headings = [
    'profile'       => 'Profile & Contact',
    'security'      => 'Password & 2FA',
    'devices'       => 'Devices & Sessions',
    'notifications' => 'Notifications',
    'api'           => 'Personal API & Key',
];

$payload_count = (int)$pdo->query('SELECT COUNT(*) FROM payloads')->fetchColumn();
nk_render_head($headings[$sec] . ' — NexusKing');
nk_render_app_shell_start('settings:' . $sec, $headings[$sec], $payload_count);
?>
<?php if ($err): ?><div class="alert alert-err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
<?php if ($msg): ?><div class="alert alert-ok"><?= htmlspecialchars($msg) ?></div><?php endif; ?>

<?php if ($sec === 'profile'): ?>
<div class="grid-2">
  <div class="card">
    <h3>Profile &amp; Contact Information</h3>
    <p style="margin-bottom:14px;">Keep your display name and contact handles updated for license support and billing notifications.</p>
    <form method="post" action="/client/user/settings/profile">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="update_profile">
      <label>Display Name</label>
      <input type="text" name="display_name" maxlength="40" placeholder="e.g. Alex Carter" value="<?= htmlspecialchars((string)($current_user['display_name'] ?? '')) ?>">
      <label>Email Address</label>
      <input type="email" name="email" maxlength="100" placeholder="you@example.com" value="<?= htmlspecialchars((string)($current_user['email'] ?? '')) ?>">
      <label>Discord / Telegram</label>
      <input type="text" name="discord" maxlength="48" placeholder="@username or handle" value="<?= htmlspecialchars((string)($current_user['discord'] ?? '')) ?>">
      <button type="submit" class="btn" style="margin-top:18px;width:100%;">Save Profile</button>
    </form>
  </div>
  <div class="card">
    <h3>Account Summary</h3>
    <p style="margin-bottom:14px;">Overview of your portal identity and active protection level.</p>
    <div class="kv"><span class="k">Username</span><span class="v"><?= htmlspecialchars($current_user['username']) ?></span></div>
    <div class="kv"><span class="k">Active Tier</span><span class="v" style="color:var(--gold);"><?= htmlspecialchars($current_user['tier']) ?></span></div>
    <div class="kv"><span class="k">Two-Factor (2FA)</span><span class="v" style="color:<?= !empty($current_user['totp_enabled']) ? 'var(--ok)' : 'var(--muted)' ?>;"><?= !empty($current_user['totp_enabled']) ? 'Enabled' : 'Disabled' ?></span></div>
    <div class="kv"><span class="k">Member Since</span><span class="v"><?= date('Y-m-d', (int)$current_user['created_at']) ?></span></div>
    <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;">
      <a href="/client/user/settings/security" class="btn btn-outline btn-sm">Manage Password &amp; 2FA</a>
      <a href="/client/user/settings/devices" class="btn btn-outline btn-sm">Devices &amp; HWID</a>
    </div>
  </div>
</div>

<?php elseif ($sec === 'security'): ?>
<div class="grid-2">
  <div class="card">
    <h3>Change Account Password</h3>
    <p style="margin-bottom:10px;">Use a strong unique password with at least 8 characters.</p>
    <form method="post" action="/client/user/settings/password">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="change_password">
      <label>Current Password</label>
      <input type="password" name="cur_password" required>
      <label>New Password (min 8 chars)</label>
      <input type="password" name="new_password" required>
      <label>Confirm New Password</label>
      <input type="password" name="confirm_password" required>
      <button type="submit" class="btn" style="margin-top:18px;width:100%;">Update Password</button>
    </form>
  </div>

  <div class="card">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px;">
      <h3 style="margin:0;">Two-Factor Authentication (2FA)</h3>
      <?php if (!empty($current_user['totp_enabled'])): ?>
        <span class="pill pill-ok"><span class="dot"></span><span>Active</span></span>
      <?php else: ?>
        <span class="pill pill-warn"><span class="dot"></span><span>Off</span></span>
      <?php endif; ?>
    </div>
    <p style="margin-bottom:14px;">Protect your portal login with a 6-digit TOTP authenticator app (Google Authenticator, Authy, 1Password).</p>

    <?php if ($new_recovery_codes !== null): ?>
      <div style="background:var(--editor);border:1px solid rgba(200,164,93,0.4);border-radius:10px;padding:14px;margin-bottom:14px;">
        <div style="font-size:12px;font-weight:700;color:var(--gold);margin-bottom:8px;">Save Your 8 Backup Recovery Codes</div>
        <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;" class="mono">
          <?php foreach ($new_recovery_codes as $rc): ?>
            <div style="font-size:12px;padding:4px 8px;background:rgba(255,255,255,0.03);border-radius:5px;text-align:center;"><?= htmlspecialchars($rc) ?></div>
          <?php endforeach; ?>
        </div>
      </div>
    <?php endif; ?>

    <?php if (!empty($current_user['totp_enabled'])): ?>
      <?php $rem_codes = is_array(json_decode((string)$current_user['recovery_codes'], true)) ? count(json_decode((string)$current_user['recovery_codes'], true)) : 0; ?>
      <div class="kv"><span class="k">Method</span><span class="v">TOTP Authenticator (SHA-1)</span></div>
      <div class="kv"><span class="k">Backup Codes Left</span><span class="v"><?= $rem_codes ?> / 8</span></div>
      <form method="post" action="/client/user/settings/2fa" style="margin-top:14px;">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="2fa_regen_codes">
        <button type="submit" class="btn btn-outline btn-sm" style="width:100%;">Regenerate Backup Codes</button>
      </form>
      <form method="post" action="/client/user/settings/2fa" style="margin-top:14px;padding-top:14px;border-top:1px solid var(--border-soft);">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="2fa_disable">
        <label style="margin-top:0;">Enter Current Password to Disable 2FA</label>
        <input type="password" name="cur_password_2fa" required>
        <button type="submit" class="btn btn-danger btn-sm" style="margin-top:12px;width:100%;">Disable 2FA</button>
      </form>
    <?php elseif (!empty($_SESSION['nk_pending_2fa_secret'])): ?>
      <?php
        $sec_b32 = (string)$_SESSION['nk_pending_2fa_secret'];
        $otp_uri = 'otpauth://totp/NexusKing:' . rawurlencode($current_user['username']) . '?secret=' . $sec_b32 . '&issuer=NexusKing';
      ?>
      <div style="background:var(--editor);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:14px;">
        <div style="font-size:11.5px;color:var(--muted);margin-bottom:6px;">Manual Setup Key (Base32):</div>
        <div class="mono" style="font-size:14px;font-weight:700;color:var(--gold);letter-spacing:1.5px;word-break:break-all;"><?= htmlspecialchars($sec_b32) ?></div>
        <div style="font-size:11px;color:var(--dim);margin-top:6px;word-break:break-all;">URI: <span class="mono"><?= htmlspecialchars($otp_uri) ?></span></div>
      </div>
      <form method="post" action="/client/user/settings/2fa">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="2fa_enable">
        <label style="margin-top:0;">Enter 6-Digit Code from App</label>
        <input type="text" name="totp_code" maxlength="6" placeholder="000000" autocomplete="one-time-code" style="letter-spacing:2px;font-family:JetBrains Mono,monospace;" required>
        <button type="submit" class="btn" style="margin-top:14px;width:100%;">Verify &amp; Activate 2FA</button>
      </form>
    <?php else: ?>
      <form method="post" action="/client/user/settings/2fa">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="2fa_start">
        <button type="submit" class="btn" style="width:100%;">Setup Two-Factor Authentication</button>
      </form>
    <?php endif; ?>
  </div>
</div>

<?php elseif ($sec === 'devices'): ?>
<div class="grid-2">
  <div class="card">
    <h3>Hardware Binding (HWID)</h3>
    <p style="margin-bottom:14px;">Your license locks to the first Windows x64 machine you sign in from. Clear the lock here before switching PCs.</p>
    <div class="kv"><span class="k">Current HWID</span><span class="v"><?= $current_user['hwid'] ? htmlspecialchars($current_user['hwid']) : 'Unbound' ?></span></div>
    <div class="kv"><span class="k">Last Client Hash</span><span class="v"><?= $current_user['client_hash'] ? htmlspecialchars(substr($current_user['client_hash'], 0, 16)) . '...' : 'N/A' ?></span></div>
    <div class="kv"><span class="k">Last Client Login</span><span class="v"><?= $current_user['last_login'] ? date('Y-m-d H:i', (int)$current_user['last_login']) : 'Never' ?></span></div>
    <form method="post" action="/client/user/settings/hwid-reset" style="margin-top:16px;">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="reset_hwid">
      <button type="submit" class="btn btn-outline" style="width:100%;">Clear HWID Lock</button>
    </form>
  </div>

  <div class="card">
    <h3>Active Web Sessions</h3>
    <p style="margin-bottom:14px;">If you signed in on another browser or public device, revoke all other sessions immediately.</p>
    <div class="kv"><span class="k">Current IP</span><span class="v"><?= htmlspecialchars(nk_client_ip_web()) ?></span></div>
    <div class="kv"><span class="k">Session Generation</span><span class="v">#<?= (int)($current_user['session_version'] ?? 1) ?></span></div>
    <div class="kv"><span class="k">Browser</span><span class="v" style="font-size:11.5px;"><?= htmlspecialchars(substr((string)($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'), 0, 48)) ?></span></div>
    <form method="post" action="/client/user/settings/sessions-reset" style="margin-top:16px;">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="logout_all">
      <button type="submit" class="btn btn-danger" style="width:100%;">Log Out All Other Devices</button>
    </form>
  </div>
</div>

<?php elseif ($sec === 'notifications'): ?>
<div class="card" style="max-width:640px;">
  <h3>Security &amp; Billing Notifications</h3>
  <p style="margin-bottom:16px;">Choose which account events trigger alerts.</p>
  <form method="post" action="/client/user/settings/notifications">
    <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
    <input type="hidden" name="form_action" value="update_notifications">
    <label style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;background:var(--editor);border:1px solid var(--border);border-radius:10px;cursor:pointer;">
      <div>
        <div style="font-size:13.5px;color:var(--text);font-weight:600;">Email Login Alerts</div>
        <div style="font-size:12px;color:var(--muted);font-weight:400;">Notify when a new sign-in occurs from an unrecognized IP.</div>
      </div>
      <input type="checkbox" name="notify_email_login" value="1" <?= !empty($current_user['notify_email_login']) ? 'checked' : '' ?> style="width:18px;height:18px;">
    </label>
    <label style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;background:var(--editor);border:1px solid var(--border);border-radius:10px;cursor:pointer;margin-top:12px;">
      <div>
        <div style="font-size:13.5px;color:var(--text);font-weight:600;">Telegram / Order Updates</div>
        <div style="font-size:12px;color:var(--muted);font-weight:400;">Receive instant status updates for upgrade orders and license renewals.</div>
      </div>
      <input type="checkbox" name="notify_telegram" value="1" <?= !empty($current_user['notify_telegram']) ? 'checked' : '' ?> style="width:18px;height:18px;">
    </label>
    <button type="submit" class="btn" style="margin-top:18px;">Save Preferences</button>
  </form>
</div>

<?php elseif ($sec === 'api'): ?>
<div class="grid-2">
  <div class="card">
    <h3>License Key &amp; Personal API Token</h3>
    <p style="margin-bottom:14px;">Keep your License Key and Personal API Token private.</p>
    <div class="kv"><span class="k">License Key</span><span class="v" style="color:var(--gold);"><?= htmlspecialchars($current_user['license_key']) ?></span></div>
    <div class="kv"><span class="k">API Token</span><span class="v"><?= !empty($current_user['api_token']) ? htmlspecialchars(substr((string)$current_user['api_token'], 0, 18)) . '...' : 'Not generated' ?></span></div>
    <?php if (!empty($current_user['api_token'])): ?>
      <div style="margin-top:12px;padding:10px 12px;background:var(--editor);border:1px solid var(--border);border-radius:8px;word-break:break-all;" class="mono">
        <span style="font-size:12px;color:var(--gold);"><?= htmlspecialchars((string)$current_user['api_token']) ?></span>
      </div>
    <?php endif; ?>
    <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px;">
      <form method="post" action="/client/user/settings/api">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="gen_api_token">
        <button type="submit" class="btn btn-sm"><?= !empty($current_user['api_token']) ? 'Rotate API Token' : 'Generate API Token' ?></button>
      </form>
      <?php if (!empty($current_user['api_token'])): ?>
      <form method="post" action="/client/user/settings/api">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="form_action" value="revoke_api_token">
        <button type="submit" class="btn btn-danger btn-sm">Revoke</button>
      </form>
      <?php endif; ?>
    </div>
  </div>
  <div class="card">
    <h3>API Endpoints</h3>
    <p style="margin-bottom:14px;">Authenticated client &amp; verification endpoints on <span class="mono">client.mmovn.space</span>:</p>
    <div class="kv"><span class="k">Challenge</span><span class="v">/api/challenge</span></div>
    <div class="kv"><span class="k">Client Login</span><span class="v">/api/login</span></div>
    <div class="kv"><span class="k">Verify Session</span><span class="v">/api/verify</span></div>
    <div class="kv"><span class="k">Payload Sync</span><span class="v">/api/download</span></div>
  </div>
</div>
<?php endif; ?>
<?php
nk_render_app_shell_end();
