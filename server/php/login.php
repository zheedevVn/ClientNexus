<?php
// NexusKing/server/login.php
// Dedicated Sign In sub-page & authentication action

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

if ($current_user) {
    header('Location: ' . ($is_admin ? '/client/admin/overview' : '/client/user/dashboard'));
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
  <div class="auth-wrap">
    <?php if ($err): ?><div class="alert alert-err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
    <div class="auth-card">
      <div class="auth-head">
        <?= nk_brand_svg() ?>
        <div>
          <h1 class="auth-title"><?= $need_2fa ? 'Two-Factor Verification' : 'Welcome back' ?></h1>
          <div class="auth-sub"><?= $need_2fa ? 'Enter your 6-digit authenticator or recovery code' : 'Sign in to your NexusKing Portal' ?></div>
        </div>
      </div>
      <?php if ($need_2fa): ?>
      <form method="post" action="/client/auth/login/submit">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <label for="nkTotp">Authenticator / Recovery Code</label>
        <div class="input-wrap">
          <span class="input-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          </span>
          <input id="nkTotp" type="text" name="totp_code" maxlength="16" placeholder="000000" autocomplete="one-time-code" style="letter-spacing:2px;font-family:JetBrains Mono,monospace;" required autofocus>
        </div>
        <button type="submit" class="btn" style="margin-top:20px;width:100%;padding:11px 18px;">Verify &amp; Sign In</button>
      </form>
      <form method="post" action="/client/auth/login/submit" style="margin-top:10px;">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="cancel_2fa" value="1">
        <button type="submit" class="btn btn-outline btn-sm" style="width:100%;">Use Another Account</button>
      </form>
      <?php else: ?>
      <form method="post" action="/client/auth/login/submit">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <label for="nkUser">Username or Email</label>
        <div class="input-wrap">
          <span class="input-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
          </span>
          <input id="nkUser" type="text" name="username" placeholder="username or you@gmail.com" autocomplete="username" required autofocus>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;margin-top:14px;">
          <label for="nkPass" style="margin:0;">Password</label>
          <a href="/client/auth/forgot-password" style="font-size:12px;color:var(--gold);font-weight:500;">Forgot password?</a>
        </div>
        <div class="input-wrap has-toggle">
          <span class="input-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          </span>
          <input id="nkPass" type="password" name="password" placeholder="Enter your password" autocomplete="current-password" required>
          <button type="button" class="pw-toggle" data-target="nkPass" aria-label="Show password">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <?= nk_captcha_html() ?>
        <button type="submit" class="btn" style="margin-top:20px;width:100%;padding:11px 18px;">
          <span>Sign In</span>
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
        </button>
      </form>
      <?php endif; ?>
      <div class="auth-foot">
        <span>New to NexusKing?</span>
        <a href="/client/auth/register" style="color:var(--gold);font-weight:600;">Create Account &rarr;</a>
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
