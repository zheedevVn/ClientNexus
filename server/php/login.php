<?php
// NexusKing/server/login.php
// Dedicated Sign In sub-page & authentication action

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

if ($current_user) {
    header('Location: ' . ($is_admin ? '/client/admin/overview' : '/client/user/dashboard'));
    exit;
}

if (isset($_GET['act']) && in_array($_GET['act'], ['passkey_options', 'passkey_verify'], true)) {
    header('Content-Type: application/json; charset=utf-8');
    $ip = nk_client_ip_web();
    $raw = file_get_contents('php://input');
    $in = json_decode((string)$raw, true) ?: [];
    $csrf_ok = hash_equals($_SESSION['csrf'], (string)($in['csrf'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''));
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !$csrf_ok) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'Invalid CSRF token.']);
        exit;
    }
    $rp_id = preg_replace('/:\d+$/', '', (string)($_SERVER['HTTP_HOST'] ?? 'client.mmovn.space'));
    if ($_GET['act'] === 'passkey_options') {
        $chal = nk_b64url_encode(random_bytes(32));
        $_SESSION['nk_pk_auth_chal'] = $chal;
        echo json_encode([
            'ok' => true,
            'options' => [
                'challenge' => $chal,
                'rpId' => $rp_id,
                'timeout' => 60000,
                'userVerification' => 'preferred',
            ],
        ]);
        exit;
    }
    if (!nk_web_rate_limit($pdo, 'pk_login:' . $ip, 15, 300)) {
        http_response_code(429);
        echo json_encode(['ok' => false, 'error' => 'Too many attempts.']);
        exit;
    }
    $expected_chal = (string)($_SESSION['nk_pk_auth_chal'] ?? '');
    unset($_SESSION['nk_pk_auth_chal']);
    $cred_id = trim((string)($in['id'] ?? ''));
    $client_raw = nk_b64url_decode((string)($in['clientDataJSON'] ?? ''));
    $auth_raw = nk_b64url_decode((string)($in['authenticatorData'] ?? ''));
    $sig_raw = nk_b64url_decode((string)($in['signature'] ?? ''));
    $client_json = json_decode($client_raw, true);

    if ($expected_chal === '' || $cred_id === '' || !$client_json || strlen($auth_raw) < 37 || $sig_raw === '') {
        echo json_encode(['ok' => false, 'error' => 'Invalid passkey assertion.']);
        exit;
    }
    if (($client_json['type'] ?? '') !== 'webauthn.get'
        || !hash_equals($expected_chal, (string)($client_json['challenge'] ?? ''))
        || ($client_json['origin'] ?? '') !== ('https://' . $rp_id)) {
        echo json_encode(['ok' => false, 'error' => 'Challenge or origin mismatch.']);
        exit;
    }
    $rp_hash_expected = hash('sha256', $rp_id, true);
    if (!hash_equals($rp_hash_expected, substr($auth_raw, 0, 32)) || (ord($auth_raw[32]) & 0x01) === 0) {
        echo json_encode(['ok' => false, 'error' => 'RP ID or User Present check failed.']);
        exit;
    }
    $stmt = $pdo->prepare('SELECT p.id AS pk_id, p.public_key_pem, u.* FROM passkeys p JOIN users u ON u.id = p.user_id WHERE p.credential_id = ? LIMIT 1');
    $stmt->execute([$cred_id]);
    $row = $stmt->fetch();
    if (!$row || $row['status'] !== 'active') {
        echo json_encode(['ok' => false, 'error' => 'Passkey not found or account suspended.']);
        exit;
    }
    $signed_data = $auth_raw . hash('sha256', $client_raw, true);
    $ok = openssl_verify($signed_data, $sig_raw, (string)$row['public_key_pem'], OPENSSL_ALGO_SHA256);
    if ($ok !== 1) {
        echo json_encode(['ok' => false, 'error' => 'Passkey signature verification failed.']);
        exit;
    }
    $pdo->prepare('UPDATE passkeys SET last_used = ? WHERE id = ?')->execute([time(), (int)$row['pk_id']]);
    session_regenerate_id(true);
    $_SESSION['nk_uid'] = (int)$row['id'];
    $_SESSION['nk_sv']  = (int)($row['session_version'] ?? 1);
    $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
        ->execute([$row['username'], $ip, 'web_login_passkey', 'fido2_auth', time()]);
    $is_adm = in_array($row['username'], ['mmovn1', 'hoducminh'], true);
    echo json_encode(['ok' => true, 'redirect' => $is_adm ? '/client/admin/overview' : '/client/user/dashboard']);
    exit;
}

$err = '';
$need_2fa = !empty($_SESSION['nk_2fa_uid']) && (int)($_SESSION['nk_2fa_exp'] ?? 0) > time();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $ip = nk_client_ip_web();
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token. Please refresh and try again.';
    } elseif (!empty($_POST['cancel_2fa'])) {
        unset($_SESSION['nk_2fa_uid'], $_SESSION['nk_2fa_exp']);
        $need_2fa = false;
    } elseif ($need_2fa && isset($_POST['totp_code'])) {
        if (!nk_web_rate_limit($pdo, '2fa:' . $ip, 10, 300)) {
            http_response_code(429);
            $err = 'Too many 2FA attempts. Please wait 5 minutes.';
        } else {
            $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
            $stmt->execute([(int)$_SESSION['nk_2fa_uid']]);
            $u = $stmt->fetch();
            $code_in = strtoupper(trim((string)($_POST['totp_code'] ?? '')));
            $ok_2fa = false;
            if ($u && $u['status'] === 'active') {
                if (nk_totp_verify((string)($u['totp_secret'] ?? ''), $code_in, 1)) {
                    $ok_2fa = true;
                } elseif (!empty($u['recovery_codes'])) {
                    $hashes = json_decode((string)$u['recovery_codes'], true);
                    if (is_array($hashes)) {
                        foreach ($hashes as $idx => $h) {
                            if (password_verify($code_in, (string)$h)) {
                                unset($hashes[$idx]);
                                $pdo->prepare('UPDATE users SET recovery_codes = ? WHERE id = ?')
                                    ->execute([json_encode(array_values($hashes)), (int)$u['id']]);
                                $ok_2fa = true;
                                break;
                            }
                        }
                    }
                }
            }
            if ($ok_2fa) {
                unset($_SESSION['nk_2fa_uid'], $_SESSION['nk_2fa_exp']);
                session_regenerate_id(true);
                $_SESSION['nk_uid'] = (int)$u['id'];
                $_SESSION['nk_sv']  = (int)($u['session_version'] ?? 1);
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$u['username'], $ip, 'web_login_2fa', 'portal_auth', time()]);
                $is_adm = in_array($u['username'], ['mmovn1', 'hoducminh'], true);
                header('Location: ' . ($is_adm ? '/client/admin/overview' : '/client/user/dashboard'));
                exit;
            } else {
                $err = 'Invalid 2FA or recovery code.';
            }
        }
    } elseif (!nk_web_rate_limit($pdo, 'login:' . $ip, 10, 300)) {
        http_response_code(429);
        $err = 'Too many login attempts. Please wait 5 minutes and try again.';
    } elseif (!nk_captcha_verify()) {
        $err = 'Security verification failed. Please try again.';
    } else {
        $user_in = trim((string)($_POST['username'] ?? ''));
        $pass_in = (string)($_POST['password'] ?? '');
        $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ? OR (email IS NOT NULL AND email != '' AND LOWER(email) = LOWER(?)) LIMIT 1");
        $stmt->execute([$user_in, $user_in]);
        $u = $stmt->fetch();

        if ($u && $pass_in !== '' && password_verify($pass_in, $u['password_hash'])) {
            if ($u['status'] !== 'active') {
                $err = 'Account is currently suspended. Contact support.';
            } elseif (!empty($u['totp_enabled']) && !empty($u['totp_secret'])) {
                $_SESSION['nk_2fa_uid'] = (int)$u['id'];
                $_SESSION['nk_2fa_exp'] = time() + 300;
                $need_2fa = true;
            } else {
                session_regenerate_id(true);
                $_SESSION['nk_uid'] = (int)$u['id'];
                $_SESSION['nk_sv']  = (int)($u['session_version'] ?? 1);
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$u['username'], $ip, 'web_login', 'portal_auth', time()]);
                if (nk_get_setting('tg_notify_login', '0') === '1') {
                    nk_send_telegram("<b>[NexusKing Login]</b>\nUser: <code>" . htmlspecialchars($u['username']) . "</code>\nIP: <code>" . htmlspecialchars($ip) . "</code>");
                }
                $is_adm = in_array($u['username'], ['mmovn1', 'hoducminh'], true);
                header('Location: ' . ($is_adm ? '/client/admin/overview' : '/client/user/dashboard'));
                exit;
            }
        } else {
            $err = 'Invalid username, email, or password.';
        }
    }
}

nk_render_head('Sign In — NexusKing', 'Sign in to the NexusKing portal with your username or email and password.');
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
    .nk-login-actions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-top: 2px; }
    .nk-login-actions.single { grid-template-columns: minmax(0, 1fr); }
    .nk-login-container .btn {
      width: 100%;
      padding: 12px 16px;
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
    .nk-login-container .btn.btn-outline {
      background: rgba(255, 255, 255, 0.08);
      color: var(--text);
      font-weight: 600;
      border: none;
      box-shadow: none;
    }
    .nk-login-container .btn.btn-outline:hover {
      color: #ffffff;
      background: rgba(255, 255, 255, 0.15);
      border-color: transparent;
      filter: none;
      box-shadow: 0 8px 18px rgba(0, 0, 0, 0.28);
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
      .nk-login-actions { grid-template-columns: 1fr; }
    }
  </style>
  <div class="nk-login-wrap">
    <?php if ($err): ?><div class="alert alert-err" style="margin-bottom:16px;"><?= htmlspecialchars($err) ?></div><?php endif; ?>
    <div class="nk-login-container">
      <div class="nk-login-logo"><?= nk_brand_svg() ?></div>
      <h1 class="nk-login-heading"><?= $need_2fa ? 'Two-Factor Verification' : 'Welcome back' ?></h1>
      <p class="nk-login-sub"><?= $need_2fa ? 'Enter your 6-digit authenticator or recovery code' : 'Sign in to your NexusKing Portal' ?></p>

      <?php if ($need_2fa): ?>
      <form class="nk-login-form" method="post" action="/client/auth/login/submit">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <div class="nk-login-group">
          <input id="nkTotp" type="text" name="totp_code" maxlength="16" placeholder="000000" autocomplete="one-time-code" style="letter-spacing:2px;font-family:JetBrains Mono,monospace;text-align:center;" required autofocus>
        </div>
        <div class="nk-login-actions single">
          <button type="submit" class="btn">Verify &amp; Sign In</button>
        </div>
      </form>
      <form method="post" action="/client/auth/login/submit" style="margin-top:10px;">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="cancel_2fa" value="1">
        <button type="submit" class="btn btn-outline btn-sm">Use Another Account</button>
      </form>
      <?php else: ?>
      <form class="nk-login-form" method="post" action="/client/auth/login/submit">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <div class="nk-login-group">
          <input id="nkUser" type="text" name="username" placeholder="username or you@gmail.com" autocomplete="username" required autofocus>
        </div>
        <div class="nk-login-group has-toggle">
          <input id="nkPass" type="password" name="password" placeholder="Enter your password" autocomplete="current-password" required>
          <button type="button" class="pw-toggle" data-target="nkPass" aria-label="Show password">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <div class="nk-login-captcha">
          <?= nk_captcha_html() ?>
        </div>
        <div class="nk-login-actions">
          <button type="submit" class="btn">
            <span>Sign In</span>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
          </button>
          <button type="button" id="nkPasskeyLoginBtn" class="btn btn-outline">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
            <span>Sign in with Passkey</span>
          </button>
        </div>
      </form>
      <div id="nkPkErr" class="alert alert-err" style="display:none;margin-top:12px;margin-bottom:0;text-align:left;"></div>
      <?php endif; ?>
      <div class="nk-login-bottom">
        <p><span>New to NexusKing?</span> <a href="/client/auth/register">Create Account</a></p>
        <p><a href="/client/auth/forgot-password">Forgot password?</a></p>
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
(function(){
  var btn=document.getElementById('nkPasskeyLoginBtn'), errEl=document.getElementById('nkPkErr');
  if(!btn)return;
  function showErr(m){if(errEl){errEl.textContent=m;errEl.style.display='block';}}
  function b64uToBuf(s){
    s=s.replace(/-/g,'+').replace(/_/g,'/');
    while(s.length%4)s+='=';
    var bin=atob(s), buf=new Uint8Array(bin.length);
    for(var i=0;i<bin.length;i++)buf[i]=bin.charCodeAt(i);
    return buf.buffer;
  }
  function bufToB64u(buf){
    var bytes=new Uint8Array(buf), s='';
    for(var i=0;i<bytes.length;i++)s+=String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  }
  btn.addEventListener('click', async function(){
    if(!window.PublicKeyCredential||!navigator.credentials){
      showErr('Passkeys are not supported in this browser.');
      return;
    }
    if(errEl)errEl.style.display='none';
    btn.disabled=true;
    try{
      var csrf=<?= json_encode($_SESSION['csrf']) ?>;
      var r1=await fetch('/client/auth/passkey/options',{
        method:'POST',
        headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},
        body:JSON.stringify({csrf:csrf})
      });
      var j1=await r1.json();
      if(!j1.ok)throw new Error(j1.error||'Failed to start passkey login.');
      var opt=j1.options;
      opt.challenge=b64uToBuf(opt.challenge);
      var cred=await navigator.credentials.get({publicKey:opt});
      var r2=await fetch('/client/auth/passkey/verify',{
        method:'POST',
        headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},
        body:JSON.stringify({
          csrf:csrf,
          id:cred.id,
          clientDataJSON:bufToB64u(cred.response.clientDataJSON),
          authenticatorData:bufToB64u(cred.response.authenticatorData),
          signature:bufToB64u(cred.response.signature)
        })
      });
      var j2=await r2.json();
      if(!j2.ok)throw new Error(j2.error||'Passkey verification failed.');
      window.location.href=j2.redirect||'/client/user/dashboard';
    }catch(e){
      showErr(e&&e.message?e.message:'Passkey sign-in cancelled.');
      btn.disabled=false;
    }
  });
})();
</script>
</body>
</html>
