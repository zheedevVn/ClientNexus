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
  <style>
    /* From Uiverse.io by Cksunandh - https://uiverse.io/Cksunandh/splendid-bat-80
       MIT License, Copyright (c) Cksunandh (Sunandh ck), Cksunandh (Sunandh ck) */
    .nk-login-wrap { width: 100%; max-width: 500px; margin: 18px auto 36px; padding: 0 16px; }
    .nk-login-container {
      background: linear-gradient(165deg, rgba(24, 34, 60, 0.56), rgba(12, 18, 36, 0.72));
      backdrop-filter: blur(22px) saturate(150%);
      -webkit-backdrop-filter: blur(22px) saturate(150%);
      border: none;
      border-radius: 16px;
      box-shadow:
        rgba(255, 255, 255, 0.05) 0px -23px 25px 0px inset,
        rgba(140, 172, 240, 0.08) 0px -36px 30px 0px inset,
        rgba(0, 0, 0, 0.25) 0px -79px 40px 0px inset,
        rgba(0, 0, 0, 0.12) 0px 2px 1px,
        rgba(0, 0, 0, 0.15) 0px 4px 2px,
        rgba(0, 0, 0, 0.18) 0px 8px 4px,
        rgba(0, 0, 0, 0.22) 0px 16px 8px,
        rgba(0, 0, 0, 0.26) 0px 32px 16px;
      padding: 32px 36px;
      max-width: 468px;
      width: 100%;
      text-align: center;
      margin: 0 auto;
    }
    .nk-login-logo { display: flex; justify-content: center; margin-bottom: 4px; }
    .nk-login-logo svg { width: 46px; height: 46px; }
    .nk-login-form { display: flex; flex-direction: column; }
    .nk-login-heading { color: #ffffff; font-weight: 600; font-size: 32px; margin: 6px 0 4px; letter-spacing: -0.5px; }
    .nk-login-sub { color: var(--muted); font-weight: 400; font-size: 14px; margin: 0 0 20px; }
    .nk-login-group { position: relative; margin-bottom: 12px; text-align: left; }
    .nk-login-group input,
    .nk-login-captcha input {
      background: rgba(8, 12, 24, 0.42);
      border: none !important;
      padding: 13px 16px;
      font-size: 14.5px;
      border-radius: 10px;
      color: var(--text);
      width: 100%;
      box-shadow:
        rgba(140, 172, 240, 0.08) 0px -18px 20px 0px inset,
        rgba(0, 0, 0, 0.25) 0px -36px 30px 0px inset,
        rgba(0, 0, 0, 0.14) 0px 4px 8px;
      transition: box-shadow 0.2s ease, background 0.2s ease;
    }
    .nk-login-group.has-toggle input { padding-right: 44px; }
    .nk-login-group input::placeholder,
    .nk-login-captcha input::placeholder { color: rgba(180, 194, 224, 0.55); }
    .nk-login-group input:focus,
    .nk-login-captcha input:focus {
      outline: none;
      background: rgba(8, 12, 24, 0.58);
      box-shadow:
        rgba(140, 172, 240, 0.14) 0px -18px 20px 0px inset,
        rgba(0, 0, 0, 0.25) 0px -36px 30px 0px inset,
        0 4px 14px rgba(0, 0, 0, 0.28);
    }
    .nk-login-group input:-webkit-autofill,
    .nk-login-group input:-webkit-autofill:focus {
      -webkit-text-fill-color: var(--text);
      -webkit-box-shadow: 0 0 0 1000px rgba(14, 21, 40, 0.92) inset !important;
      transition: background-color 5000s ease-in-out 0s;
    }
    .nk-login-group .pw-toggle { position: absolute; right: 10px; top: 50%; transform: translateY(-50%); background: transparent; border: none; color: var(--muted); cursor: pointer; padding: 6px; display: inline-flex; align-items: center; justify-content: center; }
    .nk-login-captcha { text-align: left; margin: 2px 0 16px; }
    .nk-login-captcha > div { margin-top: 0 !important; }
    .nk-login-captcha label { margin: 0 0 6px !important; font-size: 12px; color: var(--muted); font-weight: 600; display: block; }
    .nk-login-captcha img { height: 46px !important; width: 142px !important; border: none !important; border-radius: 10px !important; }
    .nk-login-captcha input { height: 46px; }
    .nk-login-actions { display: flex; justify-content: center; margin-top: 2px; }
    .nk-login-container .btn {
      width: 100%;
      padding: 12px 18px;
      border-radius: 10px;
      background: linear-gradient(135deg, var(--gold-hov), var(--gold));
      color: #0B0D11;
      font-weight: 700;
      border: none;
      text-shadow: none;
      box-shadow: 0 6px 18px rgba(0, 0, 0, 0.28);
    }
    .nk-login-container .btn:hover {
      color: #0B0D11;
      background: linear-gradient(135deg, var(--gold-hov), var(--gold));
      filter: brightness(1.06);
      border-color: transparent;
      box-shadow: 0 10px 22px rgba(0, 0, 0, 0.35);
      transform: translateY(-2px);
    }
    .nk-login-container .btn:active { transform: translateY(1px); box-shadow: none; }
    .nk-login-bottom { display: flex; flex-direction: column; align-items: center; gap: 6px; margin-top: 18px; color: var(--muted); font-size: 13.5px; font-weight: 400; }
    .nk-login-bottom p { margin: 0; }
    .nk-login-bottom a { color: var(--gold); text-decoration: none; font-weight: 600; transition: color 0.2s ease; }
    .nk-login-bottom a:hover { color: var(--gold-hov); text-decoration: underline; }
    @media (max-width: 500px) {
      .nk-login-container { padding: 26px 18px; }
      .nk-login-heading { font-size: 26px; }
      .nk-login-logo svg { width: 40px; height: 40px; }
    }
  </style>
  <div class="nk-login-wrap">
    <?php if ($err): ?><div class="alert alert-err" style="margin-bottom:16px;"><?= htmlspecialchars($err) ?></div><?php endif; ?>
    <?php if ($msg): ?><div class="alert alert-ok" style="margin-bottom:16px;"><?= htmlspecialchars($msg) ?></div><?php endif; ?>

    <div class="nk-login-container">
      <div class="nk-login-logo"><?= nk_brand_svg() ?></div>
      <h1 class="nk-login-heading"><?= $reset_done ? 'Password Updated' : ($step === 'verify' ? 'Verify OTP Code' : 'Reset Password') ?></h1>
      <p class="nk-login-sub"><?= $reset_done ? 'Recovery complete' : ($step === 'verify' ? 'Enter the 6-digit code sent to your email' : 'We will send a 6-digit OTP to your bound email') ?></p>

      <?php if ($reset_done): ?>
        <div class="nk-login-actions">
          <a href="/client/auth/login" class="btn">
            <span>Sign In Now</span>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
          </a>
        </div>
      <?php elseif ($step === 'verify'): ?>
        <form class="nk-login-form" method="post" action="/client/auth/forgot-password/verify">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="verify_otp">
          <div class="nk-login-group">
            <input id="nkRecAcct" type="text" name="account" value="<?= htmlspecialchars($account_val) ?>" placeholder="username or you@gmail.com" required>
          </div>
          <div class="nk-login-group">
            <input id="nkOtp" type="text" name="otp_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="6-digit OTP (e.g. 849201)" autocomplete="one-time-code" style="letter-spacing:1.5px;font-family:JetBrains Mono,monospace;" required autofocus>
          </div>
          <div class="nk-login-group has-toggle">
            <input id="nkNewPass" type="password" name="new_password" placeholder="New password (min 8 characters)" minlength="8" autocomplete="new-password" required>
            <button type="button" class="pw-toggle" data-target="nkNewPass" aria-label="Show password">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
            </button>
          </div>
          <div class="nk-login-group has-toggle">
            <input id="nkCnfPass" type="password" name="confirm_password" placeholder="Confirm new password" minlength="8" autocomplete="new-password" required>
            <button type="button" class="pw-toggle" data-target="nkCnfPass" aria-label="Show password">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
            </button>
          </div>
          <div class="nk-login-actions" style="margin-top:6px;">
            <button type="submit" class="btn">
              <span>Verify &amp; Reset Password</span>
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
            </button>
          </div>
        </form>
        <div class="nk-login-bottom">
          <p><span>Did not receive the code?</span> <a href="/client/auth/forgot-password">Request New Code</a></p>
        </div>
      <?php else: ?>
        <form class="nk-login-form" method="post" action="/client/auth/forgot-password/request">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <input type="hidden" name="form_action" value="request_otp">
          <div class="nk-login-group">
            <input id="nkForgotAcct" type="text" name="account" value="<?= htmlspecialchars($account_val) ?>" placeholder="username or you@gmail.com" autocomplete="username" required autofocus>
          </div>
          <div class="nk-login-captcha">
            <?= nk_captcha_html() ?>
          </div>
          <div class="nk-login-actions">
            <button type="submit" class="btn">
              <span>Send Verification Code</span>
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
            </button>
          </div>
        </form>
        <div class="nk-login-bottom">
          <p><span>Remembered your password?</span> <a href="/client/auth/login">Sign In</a></p>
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
