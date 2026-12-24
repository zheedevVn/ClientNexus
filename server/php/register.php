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
  <div class="auth-wrap">
    <?php if ($err): ?><div class="alert alert-err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
    <?php if ($msg): ?><div class="alert alert-ok"><?= htmlspecialchars($msg) ?></div><?php endif; ?>
    <div class="auth-card">
      <div class="auth-head">
        <?= nk_brand_svg() ?>
        <div>
          <h1 class="auth-title">Create Account</h1>
          <div class="auth-sub">Standard License Provisioning</div>
        </div>
      </div>
      <form method="post" action="/client/auth/register/submit">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <label for="nkRegUser">Username</label>
        <div class="input-wrap">
          <span class="input-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
          </span>
          <input id="nkRegUser" type="text" name="reg_username" placeholder="3-24 alphanumeric or underscore" pattern="[a-zA-Z0-9_]{3,24}" autocomplete="username" required autofocus>
        </div>
        <label for="nkRegEmail">Recovery Email <span style="color:var(--dim);font-weight:400;">(recommended)</span></label>
        <div class="input-wrap">
          <span class="input-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>
          </span>
          <input id="nkRegEmail" type="email" name="reg_email" maxlength="100" placeholder="you@gmail.com (for password recovery)" autocomplete="email">
        </div>
        <label for="nkRegPass">Password</label>
        <div class="input-wrap has-toggle">
          <span class="input-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          </span>
          <input id="nkRegPass" type="password" name="reg_password" placeholder="Minimum 8 characters" minlength="8" autocomplete="new-password" required>
          <button type="button" class="pw-toggle" data-target="nkRegPass" aria-label="Show password">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <label for="nkRegPassConf">Confirm Password</label>
        <div class="input-wrap has-toggle">
          <span class="input-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          </span>
          <input id="nkRegPassConf" type="password" name="reg_password_confirm" placeholder="Re-enter password" minlength="8" autocomplete="new-password" required>
          <button type="button" class="pw-toggle" data-target="nkRegPassConf" aria-label="Show password">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <?= nk_captcha_html() ?>
        <button type="submit" class="btn" style="margin-top:20px;width:100%;padding:11px 18px;">
          <span>Create Account</span>
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
        </button>
      </form>
      <div class="auth-foot">
        <span>Already have an account?</span>
        <a href="/client/auth/login" style="color:var(--gold);font-weight:600;">Sign In &rarr;</a>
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
