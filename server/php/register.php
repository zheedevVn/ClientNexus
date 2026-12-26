<?php
// NexusKing/server/register.php
// Dedicated Account Registration sub-page & action

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

if ($current_user) {
    header('Location: /client/user/dashboard');
    exit;
}

$err = '';
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $ip = nk_client_ip_web();
    if (nk_get_setting('allow_register', '1') !== '1') {
        $err = 'Public registration is currently paused by administrator.';
    } elseif (!nk_verify_csrf()) {
        $err = 'Invalid security token. Please refresh and try again.';
    } elseif (!nk_web_rate_limit($pdo, 'reg:' . $ip, 5, 600)) {
        http_response_code(429);
        $err = 'Too many registration attempts. Please try again later.';
    } elseif (!nk_captcha_verify()) {
        $err = 'Security verification failed. Please try again.';
    } else {
        $u_new = trim((string)($_POST['reg_username'] ?? ''));
        $e_new = trim((string)($_POST['reg_email'] ?? ''));
        $p_new = (string)($_POST['reg_password'] ?? '');
        $p_cnf = (string)($_POST['reg_password_confirm'] ?? '');
        if (!preg_match('/^[a-zA-Z0-9_]{3,24}$/', $u_new) || strlen($p_new) < 8) {
            $err = 'Username must be 3-24 alphanumeric/_ characters and password at least 8 characters.';
        } elseif ($e_new !== '' && (!filter_var($e_new, FILTER_VALIDATE_EMAIL) || strlen($e_new) > 100)) {
            $err = 'Please enter a valid recovery email address.';
        } elseif ($p_new !== $p_cnf) {
            $err = 'Passwords do not match.';
        } else {
            $chk = $pdo->prepare('SELECT id FROM users WHERE username = ?');
            $chk->execute([$u_new]);
            if ($chk->fetch()) {
                $err = 'Username is already registered.';
            } else {
                $key = 'NK-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                $pdo->prepare('INSERT INTO users (username, email, password_hash, license_key, tier, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
                    ->execute([$u_new, ($e_new !== '' ? $e_new : null), password_hash($p_new, PASSWORD_BCRYPT, ['cost' => 11]), $key, 'Standard', 'active', time()]);
                $new_uid = (int)$pdo->lastInsertId();
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$u_new, $ip, 'web_register', 'portal_auto_login', time()]);
                session_regenerate_id(true);
                $_SESSION['nk_uid'] = $new_uid;
                header('Location: /client/user/dashboard');
                exit;
            }
        }
    }
}

nk_render_head('Register — NexusKing', 'Create a free NexusKing account and receive your Standard license key.');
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
      <h1 class="nk-login-heading">Create Account</h1>
      <p class="nk-login-sub">Standard License Provisioning</p>
      <form class="nk-login-form" method="post" action="/client/auth/register/submit">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <div class="nk-login-group">
          <input id="nkRegUser" type="text" name="reg_username" placeholder="Username (3-24 alphanumeric or _)" pattern="[a-zA-Z0-9_]{3,24}" autocomplete="username" required autofocus>
        </div>
        <div class="nk-login-group">
          <input id="nkRegEmail" type="email" name="reg_email" maxlength="100" placeholder="you@gmail.com (for password recovery)" autocomplete="email">
        </div>
        <div class="nk-login-group has-toggle">
          <input id="nkRegPass" type="password" name="reg_password" placeholder="Minimum 8 characters" minlength="8" autocomplete="new-password" required>
          <button type="button" class="pw-toggle" data-target="nkRegPass" aria-label="Show password">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <div class="nk-login-group has-toggle">
          <input id="nkRegPassConf" type="password" name="reg_password_confirm" placeholder="Re-enter password" minlength="8" autocomplete="new-password" required>
          <button type="button" class="pw-toggle" data-target="nkRegPassConf" aria-label="Show password">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <div class="nk-login-captcha">
          <?= nk_captcha_html() ?>
        </div>
        <div class="nk-login-actions">
          <button type="submit" class="btn">
            <span>Create Account</span>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
          </button>
        </div>
      </form>
      <div class="nk-login-bottom">
        <p><span>Already have an account?</span> <a href="/client/auth/login">Sign In</a></p>
      </div>
    </div>
    <div style="text-align:center;margin-top:20px;font-size:12.5px;color:var(--dim);">
      <a href="/" style="color:var(--muted);">&larr; Back to Overview</a>
    </div>
  </div>
</main>
<script>
document.querySelectorAll('.pw-toggle').forEach(function(btn){
  btn.addEventListener('click',function(){
    var inp=document.getElementById(btn.getAttribute('data-target'));
    if(!inp)return;
    var show=inp.type==='password';
    inp.type=show?'text':'password';
    btn.setAttribute('aria-label',show?'Hide password':'Show password');
    btn.style.color=show?'var(--gold)':'var(--muted)';
  });
});
</script>
</body>
</html>
