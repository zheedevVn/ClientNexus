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
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $ip = nk_client_ip_web();
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token. Please refresh and try again.';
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
            } else {
                session_regenerate_id(true);
                $_SESSION['nk_uid'] = (int)$u['id'];
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$u['username'], $ip, 'web_login', 'portal_auth', time()]);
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
          <h1 class="auth-title">Welcome back</h1>
          <div class="auth-sub">Sign in to your NexusKing Portal</div>
        </div>
      </div>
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
