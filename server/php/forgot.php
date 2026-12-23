<?php
// NexusKing/server/forgot.php
// Dedicated Password Recovery (OTP dispatch via Mail API + OTP verification & reset)

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

if ($current_user) {
    header('Location: ' . ($is_admin ? '/client/admin/overview' : '/client/user/dashboard'));
    exit;
}

$err = '';
$msg = '';
$step = ($_GET['step'] ?? '') === 'verify' ? 'verify' : 'request';
$account_val = trim((string)($_POST['account'] ?? $_GET['account'] ?? ''));
$reset_done = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $ip = nk_client_ip_web();
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token. Please refresh and try again.';
    } elseif ($step === 'request' || ($_POST['form_action'] ?? '') === 'request_otp') {
        if (!nk_web_rate_limit($pdo, 'forgot_req:' . $ip, 5, 300)) {
            http_response_code(429);
            $err = 'Too many recovery requests. Please wait 5 minutes and try again.';
        } elseif (!nk_captcha_verify()) {
            $err = 'Security verification failed. Please try again.';
        } elseif ($account_val === '') {
            $err = 'Please enter your username or recovery email address.';
        } else {
            $stmt = $pdo->prepare('SELECT id, username, email, status FROM users WHERE username = ? OR LOWER(email) = LOWER(?) LIMIT 1');
            $stmt->execute([$account_val, $account_val]);
            $u = $stmt->fetch();

            if ($u && $u['status'] === 'active' && !empty($u['email']) && filter_var($u['email'], FILTER_VALIDATE_EMAIL)) {
                $otp = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
                $now = time();
                $pdo->prepare('UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL')
                    ->execute([$now, (int)$u['id']]);
                $otp_hash = hash_hmac('sha256', $otp, NK_SERVER_SECRET);
                $pdo->prepare('INSERT INTO password_resets (user_id, email, otp_hash, attempts, expires_at, created_at) VALUES (?, ?, ?, 0, ?, ?)')
                    ->execute([(int)$u['id'], $u['email'], $otp_hash, $now + 300, $now]);

                $mail_res = nk_send_recovery_otp((string)$u['email'], $otp);
                if (!$mail_res['ok']) {
                    $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                        ->execute([$u['username'], $ip, 'password_reset_mail_err', substr($mail_res['error'], 0, 120), $now]);
                } else {
                    $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                        ->execute([$u['username'], $ip, 'password_reset_requested', 'otp_sent_5m', $now]);
                }
            }
            // Always return the exact same message so attackers cannot enumerate existing accounts or emails
            $step = 'verify';
            $msg = 'A 6-digit verification code has been sent to the associated recovery email (valid for 5 minutes).';
        }
    } elseif ($step === 'verify' || ($_POST['form_action'] ?? '') === 'verify_otp') {
        $step = 'verify';
        $otp_in   = preg_replace('/\s+/', '', (string)($_POST['otp_code'] ?? ''));
        $new_pass = (string)($_POST['new_password'] ?? '');
        $cnf_pass = (string)($_POST['confirm_password'] ?? '');

        if (!nk_web_rate_limit($pdo, 'forgot_ver:' . $ip, 10, 300)) {
            http_response_code(429);
            $err = 'Too many verification attempts. Please wait 5 minutes and try again.';
        } elseif ($account_val === '' || !preg_match('/^\d{6}$/', $otp_in)) {
            $err = 'Enter your account identifier and the 6-digit numeric OTP code.';
        } elseif (strlen($new_pass) < 8) {
            $err = 'New password must be at least 8 characters.';
        } elseif ($new_pass !== $cnf_pass) {
            $err = 'Passwords do not match.';
        } else {
            $stmt = $pdo->prepare('SELECT id, username, status FROM users WHERE username = ? OR LOWER(email) = LOWER(?) LIMIT 1');
            $stmt->execute([$account_val, $account_val]);
            $u = $stmt->fetch();

            if (!$u || $u['status'] !== 'active') {
                $err = 'Invalid or expired verification code.';
            } else {
                $now = time();
                $rstmt = $pdo->prepare('SELECT id, otp_hash, attempts, expires_at FROM password_resets WHERE user_id = ? AND used_at IS NULL ORDER BY id DESC LIMIT 1');
                $rstmt->execute([(int)$u['id']]);
                $pr = $rstmt->fetch();

                if (!$pr || (int)$pr['expires_at'] < $now) {
                    $err = 'Invalid or expired verification code.';
                } elseif ((int)$pr['attempts'] >= 5) {
                    $pdo->prepare('UPDATE password_resets SET used_at = ? WHERE id = ?')->execute([$now, (int)$pr['id']]);
                    $err = 'Invalid or expired verification code.';
                } else {
                    $pdo->prepare('UPDATE password_resets SET attempts = attempts + 1 WHERE id = ?')->execute([(int)$pr['id']]);
                    $expected = hash_hmac('sha256', $otp_in, NK_SERVER_SECRET);
                    if (!hash_equals((string)$pr['otp_hash'], $expected)) {
                        $err = 'Invalid or expired verification code.';
                    } else {
                        $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?')
                            ->execute([password_hash($new_pass, PASSWORD_BCRYPT, ['cost' => 11]), (int)$u['id']]);
                        $pdo->prepare('UPDATE password_resets SET used_at = ? WHERE id = ?')
                            ->execute([$now, (int)$pr['id']]);
                        $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                            ->execute([$u['username'], $ip, 'password_reset_success', 'otp_verified', $now]);
                        $reset_done = true;
                        $msg = 'Your password has been updated successfully. You can now sign in with your new password.';
                    }
                }
            }
        }
    }
}

nk_render_head('Reset Password — NexusKing', 'Recover access to your NexusKing Portal account using a 6-digit email verification code.');
nk_render_public_nav();
?>
<main>
  <div class="auth-wrap">
    <?php if ($err): ?><div class="alert alert-err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
    <?php if ($msg): ?><div class="alert alert-ok"><?= htmlspecialchars($msg) ?></div><?php endif; ?>

    <div class="auth-card">
      <div class="auth-head">
        <?= nk_brand_svg() ?>
        <div>
          <h1 class="auth-title"><?= $reset_done ? 'Password Updated' : ($step === 'verify' ? 'Verify OTP Code' : 'Reset Password') ?></h1>
          <div class="auth-sub"><?= $reset_done ? 'Recovery complete' : ($step === 'verify' ? 'Enter the 6-digit code sent to your email' : 'We will send a 6-digit OTP to your bound email') ?></div>
        </div>
      </div>

      <?php if ($reset_done): ?>
        <a href="/client/auth/login" class="btn" style="width:100%;padding:11px 18px;margin-top:8px;">
          <span>Sign In Now</span>
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
        </a>
      <?php elseif ($step === 'verify'): ?>
        <form method="post" action="/client/auth/forgot-password/verify">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="verify_otp">
          <label for="nkRecAcct">Username or Recovery Email</label>
          <div class="input-wrap">
            <span class="input-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
            </span>
            <input id="nkRecAcct" type="text" name="account" value="<?= htmlspecialchars($account_val) ?>" placeholder="username or you@gmail.com" required>
          </div>
          <label for="nkOtp">6-Digit Verification Code</label>
          <div class="input-wrap">
            <span class="input-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            </span>
            <input id="nkOtp" type="text" name="otp_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="e.g. 849201" autocomplete="one-time-code" required autofocus>
          </div>
          <label for="nkNewPass">New Password</label>
          <div class="input-wrap has-toggle">
            <span class="input-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            </span>
            <input id="nkNewPass" type="password" name="new_password" placeholder="Minimum 8 characters" minlength="8" autocomplete="new-password" required>
            <button type="button" class="pw-toggle" data-target="nkNewPass" aria-label="Show password">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
            </button>
          </div>
          <label for="nkCnfPass">Confirm New Password</label>
          <div class="input-wrap has-toggle">
            <span class="input-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            </span>
            <input id="nkCnfPass" type="password" name="confirm_password" placeholder="Re-enter new password" minlength="8" autocomplete="new-password" required>
            <button type="button" class="pw-toggle" data-target="nkCnfPass" aria-label="Show password">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
            </button>
          </div>
          <button type="submit" class="btn" style="margin-top:22px;width:100%;padding:11px 18px;">
            <span>Verify &amp; Reset Password</span>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
          </button>
        </form>
        <div class="auth-foot">
          <span>Did not receive the code?</span>
          <a href="/client/auth/forgot-password" style="color:var(--gold);font-weight:600;">Request New Code &rarr;</a>
        </div>
      <?php else: ?>
        <form method="post" action="/client/auth/forgot-password/request">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="request_otp">
          <label for="nkForgotAcct">Username or Recovery Email</label>
          <div class="input-wrap">
            <span class="input-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>
            </span>
            <input id="nkForgotAcct" type="text" name="account" value="<?= htmlspecialchars($account_val) ?>" placeholder="username or you@gmail.com" autocomplete="username" required autofocus>
          </div>
          <?= nk_captcha_html() ?>
          <button type="submit" class="btn" style="margin-top:20px;width:100%;padding:11px 18px;">
            <span>Send Verification Code</span>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
          </button>
        </form>
        <div class="auth-foot">
          <span>Remembered your password?</span>
          <a href="/client/auth/login" style="color:var(--gold);font-weight:600;">Sign In &rarr;</a>
        </div>
      <?php endif; ?>
    </div>
    <div style="text-align:center;margin-top:20px;font-size:12.5px;color:var(--dim);">
      <a href="/client/auth/login" style="color:var(--muted);">&larr; Back to Sign In</a>
    </div>
  </div>
</main>
<script>
document.querySelectorAll('.pw-toggle').forEach(function(b){
  b.addEventListener('click', function(){
    var inp = document.getElementById(b.getAttribute('data-target'));
    if (!inp) return;
    inp.type = inp.type === 'password' ? 'text' : 'password';
  });
});
</script>
<?php
nk_render_public_footer();
