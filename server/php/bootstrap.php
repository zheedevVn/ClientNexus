<?php
// NexusKing/server/bootstrap.php
// Shared session, security headers, auth helpers, and UI shell for all server pages

declare(strict_types=1);

require_once __DIR__ . '/config.php';

ini_set('display_errors', '0');
ini_set('log_errors', '1');
ini_set('session.use_strict_mode', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_secure', '1');
ini_set('session.cookie_samesite', 'Strict');
session_start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-Permitted-Cross-Domain-Policies: none');
header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://img.vietqr.io; frame-src 'self' https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

$pdo = nk_get_db();

function nk_is_cloudflare_ip(string $ip): bool {
    if ($ip === '127.0.0.1' || $ip === '::1') return true;
    $long = ip2long($ip);
    if ($long === false) return false;
    static $cidrs = [
        ['173.245.48.0', 20], ['103.21.244.0', 22], ['103.22.200.0', 22], ['103.31.4.0', 22],
        ['141.101.64.0', 18], ['108.162.192.0', 18], ['190.93.240.0', 20], ['188.114.96.0', 20],
        ['197.234.240.0', 22], ['198.41.128.0', 17], ['162.158.0.0', 15], ['104.16.0.0', 13],
        ['104.24.0.0', 14], ['172.64.0.0', 13], ['131.0.72.0', 22],
    ];
    foreach ($cidrs as [$net, $bits]) {
        $mask = -1 << (32 - $bits);
        if (($long & $mask) === (ip2long($net) & $mask)) return true;
    }
    return false;
}

function nk_client_ip_web(): string {
    $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    if (nk_is_cloudflare_ip($remote) && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        $cf = trim((string)$_SERVER['HTTP_CF_CONNECTING_IP']);
        if (filter_var($cf, FILTER_VALIDATE_IP)) {
            return $cf;
        }
    }
    return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '0.0.0.0';
}

function nk_web_rate_limit(PDO $pdo, string $bucket, int $max_req = 10, int $window = 300): bool {
    $now = time();
    $key = substr('web_' . $bucket, 0, 64);
    $stmt = $pdo->prepare('SELECT attempts, window_start FROM rate_limits WHERE ip = ?');
    $stmt->execute([$key]);
    $row = $stmt->fetch();

    if (!$row || ($now - (int)$row['window_start']) >= $window) {
        $pdo->prepare('INSERT OR REPLACE INTO rate_limits (ip, attempts, window_start) VALUES (?, 1, ?)')
            ->execute([$key, $now]);
        return true;
    }

    if ((int)$row['attempts'] >= $max_req) {
        return false;
    }

    $pdo->prepare('UPDATE rate_limits SET attempts = attempts + 1 WHERE ip = ?')
        ->execute([$key]);
    return true;
}

function nk_ddos_guard(PDO $pdo): void {
    $ip = nk_client_ip_web();
    if (!nk_web_rate_limit($pdo, 'flood:' . $ip, 45, 10)) {
        http_response_code(429);
        header('Retry-After: 30');
        echo '<!doctype html><html><head><meta charset="utf-8"><title>429 Too Many Requests</title></head>'
           . '<body style="margin:0;background:#07090F;color:#EEF1F7;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;">'
           . '<div style="text-align:center;padding:32px;border:1px solid #252A36;border-radius:12px;background:#10121B;max-width:420px;">'
           . '<h2 style="margin:0 0 8px;color:#C8A45D;">Rate Limit Reached</h2>'
           . '<p style="margin:0;color:#8F98AA;font-size:14px;">Too many requests detected from your IP. Please wait 30 seconds and try again.</p>'
           . '</div></body></html>';
        exit;
    }
}

nk_ddos_guard($pdo);

$current_user = null;
if (!empty($_SESSION['nk_uid'])) {
    $stmt = $pdo->prepare('SELECT id, username, display_name, email, discord, license_key, tier, hwid, status, client_hash, last_login, created_at FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([(int)$_SESSION['nk_uid']]);
    $current_user = $stmt->fetch() ?: null;
    if (!$current_user || $current_user['status'] !== 'active') {
        unset($_SESSION['nk_uid']);
        $current_user = null;
    }
}
$is_admin = $current_user && in_array($current_user['username'], ['mmovn1', 'hoducminh'], true);

function nk_tier_rank_web(string $tier): int {
    return match ($tier) {
        'Enterprise' => 4,
        'Ultimate'   => 3,
        'Pro'        => 2,
        default      => 1,
    };
}

function nk_verify_csrf(): bool {
    $csrf = (string)($_POST['csrf'] ?? '');
    return hash_equals($_SESSION['csrf'], $csrf);
}

function nk_turnstile_enabled(): bool {
    return NK_TURNSTILE_SITE_KEY !== '' && NK_TURNSTILE_SECRET_KEY !== '';
}

function nk_captcha_html(): string {
    if (nk_turnstile_enabled()) {
        $sk = htmlspecialchars(NK_TURNSTILE_SITE_KEY, ENT_QUOTES, 'UTF-8');
        return '<div style="margin-top:16px;">'
             . '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
             . '<div class="cf-turnstile" data-sitekey="' . $sk . '" data-theme="dark"></div>'
             . '</div>';
    }
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $code = '';
    for ($i = 0; $i < 5; $i++) {
        $code .= $chars[random_int(0, strlen($chars) - 1)];
    }
    $_SESSION['nk_captcha_ans'] = $code;
    $_SESSION['nk_captcha_exp'] = time() + 300;

    $svg = '<svg xmlns="http://www.w3.org/2000/svg" width="144" height="42" viewBox="0 0 144 42">'
         . '<rect width="144" height="42" rx="6" fill="#0D1017"/>'
         . '<line x1="6" y1="' . random_int(8, 34) . '" x2="138" y2="' . random_int(8, 34) . '" stroke="rgba(200,164,93,0.32)" stroke-width="1.2"/>'
         . '<line x1="12" y1="' . random_int(6, 36) . '" x2="132" y2="' . random_int(6, 36) . '" stroke="rgba(91,141,239,0.28)" stroke-width="1.1"/>';
    for ($i = 0; $i < 5; $i++) {
        $x = 16 + $i * 25;
        $y = random_int(25, 31);
        $rot = random_int(-14, 14);
        $col = ($i % 2 === 0) ? '#E2C078' : '#EEF1F7';
        $svg .= '<text x="' . $x . '" y="' . $y . '" fill="' . $col . '" font-family="monospace" font-size="20" font-weight="700" transform="rotate(' . $rot . ' ' . $x . ' ' . $y . ')">' . $code[$i] . '</text>';
    }
    $svg .= '</svg>';
    $b64 = base64_encode($svg);

    return '<div style="margin-top:14px;">'
         . '<label for="nkCaptcha" style="margin-top:0;">Security Verification</label>'
         . '<div style="display:flex;gap:10px;align-items:center;">'
         . '<img src="data:image/svg+xml;base64,' . $b64 . '" alt="Security Captcha" style="height:42px;width:144px;border-radius:6px;border:1px solid var(--border);flex-shrink:0;">'
         . '<div class="input-wrap" style="flex:1;margin:0;"><input id="nkCaptcha" type="text" name="nk_captcha" maxlength="8" placeholder="Enter code" autocomplete="off" style="padding-left:12px;text-transform:uppercase;letter-spacing:2px;font-family:JetBrains Mono,monospace;" required></div>'
         . '</div></div>';
}

function nk_captcha_verify(): bool {
    if (nk_turnstile_enabled()) {
        $tok = trim((string)($_POST['cf-turnstile-response'] ?? ''));
        if ($tok === '') return false;
        $payload = http_build_query([
            'secret'   => NK_TURNSTILE_SECRET_KEY,
            'response' => $tok,
            'remoteip' => nk_client_ip_web(),
        ]);
        $raw = false;
        if (function_exists('curl_init')) {
            $ch = curl_init('https://challenges.cloudflare.com/turnstile/v0/siteverify');
            curl_setopt_array($ch, [
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $payload,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => 6,
                CURLOPT_SSL_VERIFYPEER => true,
            ]);
            $raw = curl_exec($ch);
            curl_close($ch);
        }
        if (!is_string($raw)) return false;
        $j = json_decode($raw, true);
        return is_array($j) && !empty($j['success']);
    }

    $ans = (string)($_SESSION['nk_captcha_ans'] ?? '');
    $exp = (int)($_SESSION['nk_captcha_exp'] ?? 0);
    unset($_SESSION['nk_captcha_ans'], $_SESSION['nk_captcha_exp']);
    $in = strtoupper(trim((string)($_POST['nk_captcha'] ?? '')));
    if ($ans === '' || $exp < time() || $in === '') return false;
    return hash_equals($ans, $in);
}

function nk_send_recovery_otp(string $email, string $otp): array {
    $url = NK_MAIL_API_URL . '?=' . rawurlencode($email) . '/otp/' . rawurlencode($otp) . '/khoiphuc';
    $headers = [
        'x-api-key: ' . NK_MAIL_API_KEY,
        'Authorization: Bearer ' . NK_MAIL_API_KEY,
        'Accept: application/json',
    ];
    $raw = false;
    $http_code = 0;
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 12,
            CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $raw = curl_exec($ch);
        $http_code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
    } else {
        $ctx = stream_context_create([
            'http' => [
                'method'  => 'GET',
                'header'  => implode("\r\n", $headers) . "\r\n",
                'timeout' => 12,
                'ignore_errors' => true,
            ],
        ]);
        $raw = @file_get_contents($url, false, $ctx);
    }
    if (!is_string($raw) || $raw === '') {
        return ['ok' => false, 'error' => 'Mail service unreachable (HTTP ' . $http_code . ').'];
    }
    $data = json_decode($raw, true);
    if (is_array($data) && (($data['trang_thai'] ?? '') === 'thanh_cong' || ($data['ok'] ?? false) === true)) {
        return ['ok' => true];
    }
    $msg = is_array($data) ? (string)($data['thong_bao'] ?? $data['error'] ?? 'Failed to dispatch verification code.') : 'Invalid mail API response.';
    return ['ok' => false, 'error' => $msg];
}

function nk_require_auth(): array {
    global $current_user;
    if (!$current_user) {
        header('Location: /client/auth/login');
        exit;
    }
    return $current_user;
}

function nk_require_admin(): array {
    global $current_user, $is_admin;
    if (!$current_user) {
        header('Location: /client/auth/login');
        exit;
    }
    if (!$is_admin) {
        header('Location: /client/user/dashboard');
        exit;
    }
    return $current_user;
}

function nk_render_head(string $title, string $description = 'NexusKing — Unified desktop execution environment, multi-tab manager, and cloud licensing platform.'): void {
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">

<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="description" content="<?= htmlspecialchars($description) ?>">
<title><?= htmlspecialchars($title) ?></title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #080C18; --bg-alt: #0D1324; --surface: rgba(18, 26, 46, 0.48); --surface-2: rgba(28, 39, 68, 0.62);
    --editor: rgba(12, 17, 32, 0.68); --border: rgba(140, 172, 240, 0.16); --border-soft: rgba(140, 172, 240, 0.09);
    --text: #F2F5FC; --muted: #9BA7C0; --dim: #66738E;
    --gold: #C8A45D; --gold-hov: #DFBE7B; --gold-dim: rgba(200,164,93,0.14);
    --ok: #4F9D69; --ok-dim: rgba(79,157,105,0.14);
    --warn: #C45B5B; --warn-dim: rgba(196,91,91,0.14);
    --radius: 10px;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html { scroll-behavior: smooth; overflow-x: clip; color-scheme: dark; background: #080C18; }
  @supports not selector(::-webkit-scrollbar) {
    * { scrollbar-width: thin; scrollbar-color: rgba(200,164,93,0.38) rgba(11,14,21,0.5); }
  }
  ::-webkit-scrollbar { width: 7px; height: 7px; }
  ::-webkit-scrollbar-track { background: rgba(11,14,21,0.45); border-radius: 999px; }
  ::-webkit-scrollbar-thumb { background: rgba(143,152,170,0.28); border-radius: 999px; }
  ::-webkit-scrollbar-thumb:hover { background: rgba(200,164,93,0.68); }
  ::-webkit-scrollbar-corner { background: transparent; }
  ::-webkit-scrollbar-button { display: none; width: 0; height: 0; }
  ::selection { background: rgba(200, 164, 93, 0.26); color: #FFF3D1; }
  ::-moz-selection { background: rgba(200, 164, 93, 0.26); color: #FFF3D1; }
  body {
    background: radial-gradient(ellipse 130% 75% at 50% 0%, #111B38 0%, #090E1E 54%, #070A15 100%);
    color: var(--text); font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.6; min-height: 100dvh; overflow-x: clip;
    -webkit-font-smoothing: antialiased;
    -webkit-user-select: none; user-select: none;
  }
  input, textarea, select, pre, code, .kv .v, .faq-body {
    -webkit-user-select: text; user-select: text;
  }
  h1, h2, h3, .brand, .sec-title, .metric-val, .price-num {
    font-family: "Space Grotesk", "Inter", -apple-system, sans-serif;
  }
  #nkCosmos { position: fixed; inset: 0; width: 100vw; height: 100dvh; z-index: 0; pointer-events: none; display: block; }
  main, footer, .app-shell { position: relative; z-index: 1; }
  a { color: inherit; text-decoration: none; }
  code, .mono { font-family: "JetBrains Mono", Consolas, "Cascadia Code", monospace; }
  .navbar { position: sticky; top: 0; z-index: 50; background: rgba(10, 15, 28, 0.56); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); border-bottom: 1px solid var(--border-soft); }
  .nav-inner { max-width: 1200px; margin: 0 auto; padding: 14px 24px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16.5px; letter-spacing: 0.4px; flex-shrink: 0; white-space: nowrap; }
  .brand-mark { width: 28px; height: 28px; border-radius: 4px; background: linear-gradient(135deg, var(--gold), #8C7341); color: #0B0D11; display: grid; place-items: center; font-weight: 800; font-size: 13px; }
  .brand span { color: var(--gold); }
  .nav-links { display: flex; align-items: center; gap: 26px; font-size: 13.5px; color: var(--muted); font-weight: 500; }
  .nav-links a { transition: color 0.15s ease; }
  .nav-links a:hover { color: var(--text); }
  .nav-actions { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .nav-toggle { display: none; align-items: center; justify-content: center; width: 36px; height: 36px; border-radius: var(--radius); border: 1px solid var(--border); background: var(--surface); color: var(--text); cursor: pointer; flex-shrink: 0; }
  .nav-drawer { display: none; border-top: 1px solid var(--border); background: rgba(11, 16, 30, 0.9); backdrop-filter: blur(12px); padding: 12px 16px 16px; }
  .nav-drawer.open { display: grid; gap: 6px; }
  .nav-drawer a { padding: 9px 12px; border-radius: 6px; font-size: 13.5px; color: var(--muted); font-weight: 500; }
  .nav-drawer a:hover { background: var(--surface); color: var(--text); }
  .btn { display: inline-flex; align-items: center; justify-content: center; gap: 8px; padding: 9px 18px; border-radius: var(--radius); border: 1px solid transparent; font-size: 13px; font-weight: 600; white-space: nowrap; cursor: pointer; transition: transform 0.15s ease, background-color 0.15s ease, border-color 0.15s ease, box-shadow 0.15s ease; background: linear-gradient(135deg, var(--gold-hov), var(--gold)); color: #0B0D11; box-shadow: 0 4px 18px rgba(200,164,93,0.22); }
  .btn:hover { background: linear-gradient(135deg, #E2C587, var(--gold-hov)); transform: translateY(-1px); box-shadow: 0 6px 24px rgba(200,164,93,0.34); }
  .btn:active { transform: translateY(0); }
  .btn-outline { background: rgba(255,255,255,0.03); color: var(--text); border-color: var(--border); box-shadow: none; }
  .btn-outline:hover { background: var(--surface-2); border-color: rgba(200,164,93,0.45); box-shadow: none; }
  .btn-danger { background: var(--warn-dim); color: var(--warn); border-color: rgba(196,91,91,0.35); box-shadow: none; }
  .btn-danger:hover { background: rgba(196,91,91,0.24); }
  .btn-sm { padding: 6px 12px; font-size: 12px; }
  .pill { display: inline-flex; align-items: center; gap: 7px; padding: 4px 11px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; border: 1px solid var(--border); background: var(--surface); }
  .pill-ok { color: var(--ok); border-color: rgba(79,157,105,0.35); background: var(--ok-dim); }
  .pill-gold { color: var(--gold); border-color: rgba(200,164,93,0.35); background: var(--gold-dim); }
  .pill-warn { color: var(--warn); border-color: rgba(196,91,91,0.35); background: var(--warn-dim); }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; flex-shrink: 0; }
  @keyframes nkFadeIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
  @keyframes nkOrbit { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
  @keyframes nkTitleShimmer { 0%,100% { background-position: 0% 50%; } 50% { background-position: 100% 50%; } }
  @keyframes nkBarGrow { from { transform: scaleY(0); opacity: 0.3; } to { transform: scaleY(1); opacity: 1; } }
  @keyframes nkLineDraw { from { stroke-dashoffset: 1000; } to { stroke-dashoffset: 0; } }
  @keyframes nkArcSweep { from { stroke-dasharray: 0 999; } }
  @keyframes nkProgGrow { from { transform: scaleX(0); } to { transform: scaleX(1); } }
  @keyframes nkFlowDash { to { stroke-dashoffset: -20; } }
  .nk-bar { transform-box: fill-box; transform-origin: bottom; animation: nkBarGrow 0.65s cubic-bezier(0.22,1,0.36,1) both; transition: filter 0.15s ease; cursor: pointer; }
  .nk-bar:hover { filter: brightness(1.22); }
  .nk-line-draw { stroke-dasharray: 1000; stroke-dashoffset: 1000; animation: nkLineDraw 0.95s ease-out 0.2s forwards; }
  .nk-arc { animation: nkArcSweep 0.85s cubic-bezier(0.22,1,0.36,1) both; }
  .nk-prog { transform-origin: left; animation: nkProgGrow 0.75s cubic-bezier(0.22,1,0.36,1) both; }
  .nk-flow-line { stroke-dasharray: 5 5; animation: nkFlowDash 1.1s linear infinite; }
  .container { max-width: 1200px; margin: 0 auto; padding: 0 24px; }
  .hero { position: relative; padding: 72px 0 64px; display: grid; grid-template-columns: 1.08fr 0.92fr; gap: 44px; align-items: center; }
  .hero > * { min-width: 0; position: relative; z-index: 1; }
  .hero-orbit { position: relative; }
  .orbit-ring { position: absolute; inset: -24px; border-radius: 50%; border: 1px solid rgba(200,164,93,0.18); pointer-events: none; z-index: 0; animation: nkOrbit 28s linear infinite; will-change: transform; }
  .orbit-ring::before { content: ""; position: absolute; top: -3px; left: 50%; width: 6px; height: 6px; margin-left: -3px; border-radius: 50%; background: var(--gold); box-shadow: 0 0 12px rgba(200,164,93,0.95); }
  .orbit-ring-2 { position: absolute; inset: -48px; border-radius: 50%; border: 1px dashed rgba(120,165,240,0.16); pointer-events: none; z-index: 0; animation: nkOrbit 44s linear infinite reverse; will-change: transform; }
  .hero-eyebrow { display: inline-flex; align-items: center; gap: 10px; font-size: 12px; font-weight: 600; letter-spacing: 1px; text-transform: uppercase; color: var(--gold); text-shadow: 0 0 16px rgba(200,164,93,0.35); }
  .hero-eyebrow::before { content: ""; width: 24px; height: 1px; background: linear-gradient(90deg, transparent, var(--gold)); }
  .hero h1 { font-size: clamp(30px, 4.1vw, 48px); line-height: 1.12; font-weight: 700; letter-spacing: -0.025em; margin: 14px 0 18px; background: linear-gradient(135deg, #FFFFFF 0%, #DFEBFF 55%, #A6C2F5 100%); -webkit-background-clip: text; -webkit-text-fill-color: transparent; filter: drop-shadow(0 4px 24px rgba(100,150,255,0.18)); }
  .hero h1 span { background: linear-gradient(110deg, #C8A45D 0%, #FFF2C8 35%, #E7C278 65%, #C8A45D 100%); background-size: 220% auto; -webkit-background-clip: text; -webkit-text-fill-color: transparent; animation: nkTitleShimmer 5.5s ease-in-out infinite; filter: drop-shadow(0 0 18px rgba(200,164,93,0.32)); }
  .hero p { color: var(--muted); font-size: 16px; max-width: 540px; margin-bottom: 28px; }
  .hero-cta { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 30px; }
  .hero-metrics { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; padding-top: 24px; border-top: 1px solid var(--border-soft); }
  .metric-val { font-size: 19px; font-weight: 700; color: var(--text); }
  .metric-lbl { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .preview-win { position: relative; z-index: 1; min-width: 0; max-width: 100%; background: rgba(14, 20, 36, 0.56); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); border: 1px solid rgba(200,164,93,0.26); border-radius: 12px; overflow: hidden; box-shadow: 0 24px 60px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.08); }
  .preview-bar { background: rgba(10, 15, 28, 0.62); border-bottom: 1px solid var(--border-soft); padding: 10px 14px; display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 12px; color: var(--muted); }
  .preview-dots { display: flex; gap: 6px; flex-shrink: 0; }
  .preview-dots i { width: 9px; height: 9px; border-radius: 50%; background: rgba(140,172,240,0.28); display: block; }
  .preview-tabs { display: flex; gap: 4px; background: rgba(9, 13, 25, 0.45); border-bottom: 1px solid var(--border-soft); padding: 6px 10px; overflow-x: auto; }
  .preview-tab { background: transparent; border: 1px solid transparent; color: var(--muted); font-family: "JetBrains Mono", Consolas, monospace; font-size: 11.5px; padding: 5px 10px; border-radius: 5px; cursor: pointer; white-space: nowrap; transition: background-color 0.14s ease, color 0.14s ease, border-color 0.14s ease; }
  .preview-tab:hover { color: var(--text); background: rgba(255,255,255,0.04); }
  .preview-tab.active { background: var(--surface-2); color: var(--gold); border-color: rgba(200,164,93,0.3); }
  .preview-code { background: rgba(10, 15, 29, 0.48); padding: 18px; min-height: 196px; font-size: 12.5px; line-height: 1.68; color: #DCE3F2; white-space: pre-wrap; word-break: break-word; overflow-x: auto; margin: 0; }
  .c-kw { color: #6EB5FF; } .c-str { color: #E2A890; } .c-com { color: #74B868; } .c-fn { color: #EAE8B0; }
  .preview-console { background: rgba(9, 13, 24, 0.58); border-top: 1px solid var(--border-soft); padding: 10px 16px; font-size: 11.5px; color: var(--muted); display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .preview-foot { background: rgba(10, 15, 28, 0.62); border-top: 1px solid var(--border-soft); padding: 10px 16px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; font-size: 11.5px; color: var(--ok); }
  .icon-btn { display: inline-flex; align-items: center; gap: 6px; background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 4px 10px; border-radius: 5px; font-size: 11.5px; font-weight: 600; cursor: pointer; transition: border-color 0.14s ease, background-color 0.14s ease; }
  .icon-btn:hover { border-color: rgba(200,164,93,0.45); background: var(--surface-2); }
  section.band { padding: 72px 0; border-top: 1px solid var(--border-soft); position: relative; }
  .sec-head { margin-bottom: 36px; }
  .sec-kicker { display: inline-flex; align-items: center; gap: 8px; font-size: 12px; text-transform: uppercase; letter-spacing: 1.5px; color: var(--gold); font-weight: 700; text-shadow: 0 0 14px rgba(200,164,93,0.3); }
  .sec-kicker::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--gold); box-shadow: 0 0 8px rgba(200,164,93,0.85); }
  .sec-title { position: relative; display: inline-block; font-size: 29px; font-weight: 700; letter-spacing: -0.015em; margin-top: 8px; padding-bottom: 10px; background: linear-gradient(120deg, #FFFFFF 0%, #D9E6FF 54%, #E6C47E 100%); -webkit-background-clip: text; -webkit-text-fill-color: transparent; filter: drop-shadow(0 2px 14px rgba(120,165,240,0.16)); }
  .sec-title::after { content: ""; position: absolute; left: 0; bottom: 0; width: 64px; height: 2px; border-radius: 2px; background: linear-gradient(90deg, var(--gold), rgba(110,165,255,0.6), transparent); transition: width 0.35s ease; }
  section.band.visible .sec-title::after { width: 96px; }
  .sec-sub { color: var(--muted); font-size: 14.5px; margin-top: 8px; max-width: 620px; }
  .grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr)); gap: 18px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 20px; }
  .card { position: relative; min-width: 0; contain: layout style; background: linear-gradient(165deg, rgba(24, 34, 60, 0.42), rgba(13, 19, 36, 0.54)); backdrop-filter: blur(12px); -webkit-backdrop-filter: blur(12px); border: 1px solid rgba(140, 172, 240, 0.16); border-radius: 12px; padding: 22px; box-shadow: inset 0 1px 0 rgba(255,255,255,0.07), 0 12px 32px rgba(4,8,20,0.32); transition: border-color 0.18s ease, transform 0.18s ease, background 0.18s ease; }
  .card:hover { border-color: rgba(200,164,93,0.48); transform: translateY(-2px); background: linear-gradient(165deg, rgba(28, 40, 70, 0.52), rgba(15, 22, 42, 0.62)); }
  .card h3 { font-size: 16px; font-weight: 600; margin-bottom: 8px; color: #F5F8FF; }
  .card p { font-size: 13.5px; color: var(--muted); line-height: 1.58; }
  .card-icon { width: 40px; height: 40px; border-radius: 9px; margin-bottom: 14px; background: linear-gradient(135deg, rgba(200,164,93,0.2), rgba(200,164,93,0.05)); border: 1px solid rgba(200,164,93,0.38); color: var(--gold); display: grid; place-items: center; flex-shrink: 0; }
  .card-icon svg { width: 18px; height: 18px; stroke: currentColor; fill: none; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
  .card-head { display: flex; align-items: center; gap: 13px; margin-bottom: 12px; }
  .card-head .card-icon { margin-bottom: 0; }
  .card-head h3 { margin-bottom: 0; font-size: 16.5px; }
  .card-tag { font-family: "JetBrains Mono", Consolas, monospace; font-size: 10.5px; color: var(--gold); letter-spacing: 0.8px; text-transform: uppercase; opacity: 0.92; margin-bottom: 2px; }
  .card-meta { margin-top: 16px; padding-top: 12px; border-top: 1px solid rgba(140,172,240,0.1); display: flex; align-items: center; justify-content: space-between; gap: 8px; font-family: "JetBrains Mono", Consolas, monospace; font-size: 11px; color: var(--muted); }
  .card-meta span { display: inline-flex; align-items: center; gap: 6px; }
  .card-meta span::before { content: ""; width: 5px; height: 5px; border-radius: 50%; background: var(--gold); opacity: 0.7; }
  .step-num { font-size: 11px; font-weight: 700; letter-spacing: 1px; color: var(--gold); text-transform: uppercase; margin-bottom: 8px; }
  .price-card { display: flex; flex-direction: column; justify-content: space-between; }
  .price-card.featured { border-color: rgba(200,164,93,0.55); background: linear-gradient(180deg, rgba(200,164,93,0.11), rgba(16, 23, 42, 0.58)); }
  .price-num { font-size: 32px; font-weight: 700; margin: 12px 0; }
  .price-num span { font-size: 13px; color: var(--muted); font-weight: 400; }
  .feat-list { list-style: none; margin: 16px 0 24px; display: grid; gap: 9px; font-size: 13.5px; color: var(--muted); }
  .feat-list li::before { content: "\2713  "; color: var(--gold); font-weight: 700; }
  .faq-list { display: grid; gap: 12px; }
  .faq-item { background: rgba(20, 29, 52, 0.44); backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; transition: border-color 0.15s ease; }
  .faq-item[open] { border-color: rgba(200,164,93,0.38); }
  .faq-item summary { list-style: none; padding: 16px 20px; font-size: 14.5px; font-weight: 600; cursor: pointer; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .faq-item summary::-webkit-details-marker { display: none; }
  .faq-item summary svg { width: 16px; height: 16px; stroke: var(--gold); fill: none; stroke-width: 2; flex-shrink: 0; transition: transform 0.18s ease; }
  .faq-item[open] summary svg { transform: rotate(180deg); }
  .faq-body { padding: 0 20px 16px; font-size: 13.5px; color: var(--muted); border-top: 1px solid var(--border-soft); padding-top: 12px; }
  .reveal { opacity: 0; transform: translateY(12px); transition: opacity 0.4s ease, transform 0.4s ease; }
  .reveal.visible { opacity: 1; transform: translateY(0); }
  @media (prefers-reduced-motion: reduce) {
    .reveal { opacity: 1; transform: none; transition: none; }
  }
  label { display: block; font-size: 12.5px; color: var(--muted); margin: 14px 0 6px; font-weight: 600; }
  input[type="text"], input[type="email"], input[type="password"], select, textarea { width: 100%; padding: 11px 13px; border-radius: var(--radius); background: var(--editor); border: 1px solid var(--border); color: var(--text); font-size: 14px; outline: none; transition: border-color 0.15s ease, box-shadow 0.15s ease; }
  input:focus, select:focus, textarea:focus { border-color: var(--gold); box-shadow: 0 0 0 3px rgba(200,164,93,0.14); }
  .input-wrap { position: relative; display: flex; align-items: center; }
  .input-wrap input { padding-left: 38px; }
  .input-wrap.has-toggle input { padding-right: 40px; }
  .input-icon { position: absolute; left: 12px; width: 16px; height: 16px; color: var(--dim); pointer-events: none; display: grid; place-items: center; transition: color 0.15s ease; }
  .input-wrap:focus-within .input-icon { color: var(--gold); }
  .pw-toggle { position: absolute; right: 8px; width: 28px; height: 28px; border: none; background: transparent; color: var(--muted); border-radius: 5px; display: grid; place-items: center; cursor: pointer; transition: color 0.15s ease, background-color 0.15s ease; }
  .pw-toggle:hover { color: var(--text); background: rgba(255,255,255,0.05); }
  .auth-wrap { max-width: 440px; margin: 0 auto; min-height: calc(100vh - 68px); display: flex; flex-direction: column; justify-content: center; padding: 36px 20px 56px; }
  .auth-card { background: rgba(15, 19, 28, 0.92); border: 1px solid var(--border); border-radius: 12px; padding: 30px 28px 24px; box-shadow: 0 24px 64px rgba(0,0,0,0.58), inset 0 1px 0 rgba(255,255,255,0.05); }
  .auth-head { display: flex; align-items: center; gap: 14px; padding-bottom: 18px; margin-bottom: 6px; border-bottom: 1px solid var(--border-soft); }
  .auth-title { font-family: "Space Grotesk", "Inter", sans-serif; font-size: 20px; font-weight: 700; line-height: 1.2; letter-spacing: -0.01em; }
  .auth-sub { font-size: 12.5px; color: var(--muted); margin-top: 3px; }
  .auth-foot { margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--border-soft); display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 13px; color: var(--muted); }
  textarea { font-family: "JetBrains Mono", Consolas, monospace; min-height: 130px; resize: vertical; }
  .alert { padding: 11px 15px; border-radius: var(--radius); margin-bottom: 18px; font-size: 13px; }
  .alert-err { background: var(--warn-dim); border: 1px solid rgba(196,91,91,0.45); color: #F1A6A6; }
  .alert-ok { background: var(--ok-dim); border: 1px solid rgba(79,157,105,0.45); color: #9DE0B4; }
  .app-shell { display: grid; grid-template-columns: 252px 1fr; min-height: 100vh; transition: grid-template-columns 0.2s ease; }
  .app-shell.collapsed { grid-template-columns: 68px 1fr; }
  .sidebar { position: sticky; top: 0; height: 100vh; background: var(--bg-alt); border-right: 1px solid var(--border); display: flex; flex-direction: column; justify-content: space-between; overflow: hidden; }
  .app-shell.collapsed .side-brand { padding: 0; justify-content: center; }
  .app-shell.collapsed .side-brand .brand > div { display: none; }
  .app-shell.collapsed .side-body { padding: 14px 8px; }
  .app-shell.collapsed .side-lbl { display: none; }
  .app-shell.collapsed .side-link { justify-content: center; padding: 10px 0; }
  .app-shell.collapsed .side-link-l { gap: 0; justify-content: center; }
  .app-shell.collapsed .side-link-l span,
  .app-shell.collapsed .side-link > .mono { display: none; }
  .app-shell.collapsed .side-foot { padding: 12px 8px; }
  .app-shell.collapsed .side-user { justify-content: center; padding: 4px 0 10px; }
  .app-shell.collapsed .side-user > div:last-child { display: none; }
  .app-shell.collapsed .side-foot form button { padding: 8px 0; }
  .app-shell.collapsed .side-foot form button span { display: none; }
  .side-brand { height: 56px; padding: 0 20px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; }
  .side-body { flex: 1; padding: 18px 12px; overflow-y: auto; }
  .side-lbl { font-size: 10.5px; font-weight: 700; letter-spacing: 0.9px; color: var(--dim); padding: 0 10px 8px; text-transform: uppercase; }
  .side-nav { display: grid; gap: 3px; margin-bottom: 20px; }
  .side-link { position: relative; display: flex; align-items: center; justify-content: space-between; padding: 9px 12px; border-radius: 6px; font-size: 13.5px; font-weight: 500; color: var(--muted); transition: background 0.14s ease, color 0.14s ease; }
  .side-link-l { display: flex; align-items: center; gap: 10px; }
  .side-link svg { width: 16px; height: 16px; stroke: currentColor; fill: none; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; opacity: 0.85; }
  .side-link:hover { background: rgba(255,255,255,0.04); color: var(--text); }
  .side-link.active { background: rgba(200,164,93,0.12); color: var(--gold); font-weight: 600; }
  .side-link.active::before { content: ""; position: absolute; left: 0; top: 7px; bottom: 7px; width: 3px; border-radius: 0 3px 3px 0; background: var(--gold); }
  .side-link.active svg { opacity: 1; }
  .side-foot { padding: 14px 12px; border-top: 1px solid var(--border); background: rgba(11,13,17,0.45); }
  .side-user { display: flex; align-items: center; gap: 10px; padding: 6px 6px 12px; }
  .side-avatar { width: 32px; height: 32px; border-radius: 50%; background: var(--gold-dim); border: 1px solid rgba(200,164,93,0.4); color: var(--gold); display: grid; place-items: center; font-weight: 700; font-size: 13px; flex-shrink: 0; }
  .main-pane { display: flex; flex-direction: column; min-width: 0; }
  .topbar { min-height: 56px; position: sticky; top: 0; z-index: 20; background: rgba(15,17,21,0.96); border-bottom: 1px solid var(--border); padding: 10px 28px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
  .desk-side-toggle { display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; border-radius: var(--radius); border: 1px solid var(--border); background: var(--surface); color: var(--muted); cursor: pointer; flex-shrink: 0; transition: color 0.15s ease, border-color 0.15s ease, background-color 0.15s ease; }
  .desk-side-toggle:hover { color: var(--gold); border-color: rgba(200,164,93,0.45); background: var(--surface-2); }
  .content { padding: 28px; max-width: 1280px; width: 100%; margin: 0 auto; animation: nkFadeIn 0.22s ease-out; }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr)); gap: 16px; margin-bottom: 24px; }
  .kpi { contain: layout style; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; transition: border-color 0.16s ease, transform 0.15s ease; }
  .kpi:hover { border-color: rgba(200,164,93,0.35); transform: translateY(-2px); }
  .kpi-lbl { font-size: 12px; color: var(--muted); }
  .kpi-val { font-size: 22px; font-weight: 700; margin-top: 6px; }
  .kv { display: flex; justify-content: space-between; gap: 12px; padding: 10px 0; border-bottom: 1px solid var(--border-soft); font-size: 13px; }
  .kv:last-child { border-bottom: none; }
  .kv .k { color: var(--muted); flex-shrink: 0; }
  .kv .v { font-family: "JetBrains Mono", Consolas, monospace; word-break: break-all; text-align: right; min-width: 0; }
  .table-wrap { overflow-x: auto; max-width: 100%; -webkit-overflow-scrolling: touch; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border-soft); vertical-align: middle; }
  .table-wrap th, .table-wrap td { white-space: nowrap; }
  th { color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.6px; }
  .side-toggle { display: none; align-items: center; justify-content: center; width: 34px; height: 34px; border-radius: var(--radius); border: 1px solid var(--border); background: var(--surface); color: var(--text); cursor: pointer; flex-shrink: 0; }
  footer { border-top: 1px solid var(--border-soft); background: rgba(9, 13, 25, 0.52); backdrop-filter: blur(12px); -webkit-backdrop-filter: blur(12px); padding: 48px 0 28px; color: var(--muted); font-size: 13px; }
  .foot-grid { display: grid; grid-template-columns: 1.4fr 1fr; gap: 36px; padding-bottom: 32px; border-bottom: 1px solid var(--border-soft); }
  .foot-desc { margin-top: 12px; max-width: 340px; font-size: 13px; color: var(--muted); line-height: 1.6; }
  .foot-cols { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 24px; }
  .foot-col h4 { font-family: "Space Grotesk", "Inter", sans-serif; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; color: var(--text); margin-bottom: 12px; }
  .foot-col a { display: block; padding: 4px 0; color: var(--muted); font-size: 13px; transition: color 0.15s ease; }
  .foot-col a:hover { color: var(--gold); }
  .foot-bottom { padding-top: 20px; display: flex; justify-content: space-between; align-items: center; gap: 12px; font-size: 12.5px; color: var(--dim); }
  .foot-copy { color: var(--muted); }
  .foot-status { display: inline-flex; align-items: center; gap: 7px; color: var(--ok); font-size: 12px; font-weight: 500; white-space: nowrap; }
  @media (max-width: 860px) {
    .hero { grid-template-columns: 1fr; padding: 40px 0; gap: 32px; }
    .nav-links { display: none; }
    .nav-toggle { display: inline-flex; }
    .foot-grid { grid-template-columns: 1fr; gap: 28px; }
    .app-shell, .app-shell.collapsed { grid-template-columns: 1fr; }
    .app-shell.collapsed .sidebar { width: auto; overflow: visible; opacity: 1; pointer-events: auto; }
    .desk-side-toggle { display: none; }
    .sidebar { position: static; height: auto; border-right: none; border-bottom: 1px solid var(--border); }
    .side-brand { justify-content: space-between; padding: 0 16px; }
    .side-toggle { display: inline-flex; }
    .side-body, .side-foot { display: none; }
    .sidebar.open .side-body, .sidebar.open .side-foot { display: block; }
  }
  @media (max-width: 640px) {
    .nav-inner { padding: 10px 12px; gap: 8px; }
    .brand { font-size: 14.5px; gap: 7px; }
    .brand svg { width: 24px; height: 24px; }
    .nav-actions { gap: 6px; }
    .nav-actions .pill, .nav-hide-sm { display: none; }
    .nav-actions .btn-sm { padding: 5px 10px; font-size: 11.5px; }
    .lang-btn { padding: 3px 6px; font-size: 10.5px; }
    .nav-toggle { width: 32px; height: 32px; }
    .container { padding: 0 16px; }
    .hero { padding: 28px 0 36px; gap: 24px; }
    .hero p { font-size: 15px; }
    .hero-cta { gap: 10px; }
    .hero-cta .btn { flex: 1 1 140px; padding: 10px 14px; }
    .hero-metrics { gap: 10px; }
    .metric-val { font-size: 16px; }
    .metric-lbl { font-size: 11px; }
    section.band { padding: 48px 0; }
    .sec-title { font-size: 24px; }
    .card { padding: 18px; }
    .auth-wrap { padding: 40px 16px 64px; }
    .auth-card { padding: 22px 18px 20px; }
    .topbar { padding: 10px 16px; }
    .content { padding: 18px 16px; }
  }
  .lang-switch { display: inline-flex; align-items: center; padding: 2px; border-radius: 999px; border: 1px solid var(--border); background: rgba(12, 17, 32, 0.72); flex-shrink: 0; }
  .lang-btn { border: none; background: transparent; color: var(--muted); font-size: 11px; font-weight: 700; padding: 4px 8px; border-radius: 999px; cursor: pointer; letter-spacing: 0.4px; transition: background-color 0.15s ease, color 0.15s ease; }
  .lang-btn:hover { color: var(--text); }
  .lang-btn.active { background: linear-gradient(135deg, var(--gold-hov), var(--gold)); color: #0B0D11; }
</style>
</head>
<body>
<canvas id="nkCosmos" aria-hidden="true"></canvas>
<script>
(function(){
  var c=document.getElementById('nkCosmos');
  if(!c||!c.getContext)return;
  var ctx=c.getContext('2d'),bg=document.createElement('canvas'),bgCtx=bg.getContext('2d');
  var w=0,h=0,dpr=1,stars=[],flares=[],meteors=[],raf=0,lastT=0;
  var reduced=false;

  function paintBackdrop(){
    bgCtx.setTransform(dpr,0,0,dpr,0,0);
    bgCtx.clearRect(0,0,w,h);

    // 1. Milky Way diagonal nebula band + dark dust rift
    bgCtx.save();
    bgCtx.translate(w*0.5,h*0.44);
    bgCtx.rotate(-0.42);
    var bandH=Math.max(w,h)*0.34;
    var mw=bgCtx.createLinearGradient(0,-bandH,0,bandH);
    mw.addColorStop(0,'rgba(22,42,82,0)');
    mw.addColorStop(0.28,'rgba(36,72,138,0.11)');
    mw.addColorStop(0.5,'rgba(200,164,93,0.08)');
    mw.addColorStop(0.72,'rgba(44,90,164,0.12)');
    mw.addColorStop(1,'rgba(22,42,82,0)');
    bgCtx.fillStyle=mw;
    bgCtx.fillRect(-w*1.5,-bandH,w*3,bandH*2);

    // Static Milky Way stardust cluster (160 micro-stars baked into bg)
    for(var d=0;d<160;d++){
      var dx=(Math.random()-0.5)*w*1.8;
      var dy=(Math.random()-0.5)*h*0.44;
      var da=(0.12+Math.random()*0.42)*(1-Math.min(1,Math.abs(dy)/(h*0.24)));
      var dr=0.35+Math.random()*0.75;
      bgCtx.fillStyle=(Math.random()<0.3?'rgba(235,200,130,':'rgba(195,218,255,')+da.toFixed(3)+')';
      bgCtx.beginPath();bgCtx.arc(dx,dy,dr,0,Math.PI*2);bgCtx.fill();
    }
    bgCtx.restore();

    // 2. Soft nebula clouds
    var clouds=[
      {x:w*0.16,y:h*0.22,r:Math.max(w,h)*0.40,c1:'rgba(200,164,93,0.11)',c2:'rgba(200,164,93,0)'},
      {x:w*0.84,y:h*0.18,r:Math.max(w,h)*0.44,c1:'rgba(48,96,178,0.18)',c2:'rgba(48,96,178,0)'},
      {x:w*0.52,y:h*0.78,r:Math.max(w,h)*0.42,c1:'rgba(30,66,134,0.13)',c2:'rgba(30,66,134,0)'}
    ];
    for(var i=0;i<clouds.length;i++){
      var cl=clouds[i],g=bgCtx.createRadialGradient(cl.x,cl.y,0,cl.x,cl.y,cl.r);
      g.addColorStop(0,cl.c1);g.addColorStop(1,cl.c2);
      bgCtx.fillStyle=g;bgCtx.beginPath();bgCtx.arc(cl.x,cl.y,cl.r,0,Math.PI*2);bgCtx.fill();
    }

    // 3. Distant Spiral Galaxy (upper-left sky)
    var gx=w<640?w*0.18:w*0.15,gy=w<640?h*0.24:h*0.22,gr=w<640?52:86;
    bgCtx.save();
    bgCtx.translate(gx,gy);
    bgCtx.rotate(-0.38);
    bgCtx.scale(1,0.54);
    bgCtx.globalCompositeOperation='lighter';

    // Outer galactic halo
    var gh=bgCtx.createRadialGradient(0,0,0,0,0,gr*1.25);
    gh.addColorStop(0,'rgba(220,185,120,0.16)');
    gh.addColorStop(0.35,'rgba(72,118,204,0.11)');
    gh.addColorStop(0.7,'rgba(36,68,136,0.04)');
    gh.addColorStop(1,'rgba(20,40,80,0)');
    bgCtx.fillStyle=gh;
    bgCtx.beginPath();bgCtx.arc(0,0,gr*1.25,0,Math.PI*2);bgCtx.fill();

    // Volumetric spiral nebula puffs along 2 main arms
    for(var arm=0;arm<2;arm++){
      var baseA=arm*Math.PI;
      for(var p=0;p<36;p++){
        var pf=p/36,ang=baseA+pf*3.3,rad=6+pf*gr*0.95;
        var px2=Math.cos(ang)*rad+(Math.random()-0.5)*7;
        var py2=Math.sin(ang)*rad+(Math.random()-0.5)*7;
        var pr2=(1-pf*0.55)*(w<640?10:15);
        var pa=(1-pf)*0.075;
        var pg2=bgCtx.createRadialGradient(px2,py2,0,px2,py2,pr2);
        var pCol=pf<0.32?'235,198,132':(pf<0.68?'120,168,245':'85,135,220');
        pg2.addColorStop(0,'rgba('+pCol+','+pa.toFixed(3)+')');
        pg2.addColorStop(1,'rgba('+pCol+',0)');
        bgCtx.fillStyle=pg2;
        bgCtx.beginPath();bgCtx.arc(px2,py2,pr2,0,Math.PI*2);bgCtx.fill();
      }
    }

    // Luminous galactic bulge / core
    var gc=bgCtx.createRadialGradient(0,0,0,0,0,gr*0.42);
    gc.addColorStop(0,'rgba(255,242,210,0.48)');
    gc.addColorStop(0.28,'rgba(225,186,114,0.26)');
    gc.addColorStop(0.65,'rgba(110,152,225,0.08)');
    gc.addColorStop(1,'rgba(44,82,150,0)');
    bgCtx.fillStyle=gc;
    bgCtx.beginPath();bgCtx.arc(0,0,gr*0.42,0,Math.PI*2);bgCtx.fill();

    // Organic Gaussian-scattered stardust across arms
    for(var arm2=0;arm2<2;arm2++){
      var baseA2=arm2*Math.PI;
      for(var s=0;s<110;s++){
        var frac=Math.pow(Math.random(),0.85);
        var ang2=baseA2+frac*3.5+(Math.random()+Math.random()-1)*0.45;
        var rad2=3+frac*gr*1.05+(Math.random()+Math.random()-1)*8;
        var sx=Math.cos(ang2)*rad2,sy=Math.sin(ang2)*rad2;
        var sa=(1-frac*0.7)*(0.12+Math.random()*0.38);
        var sr=0.35+Math.random()*0.85;
        bgCtx.fillStyle=(frac<0.35?'rgba(248,220,162,':'rgba(182,212,255,')+sa.toFixed(3)+')';
        bgCtx.beginPath();bgCtx.arc(sx,sy,sr,0,Math.PI*2);bgCtx.fill();
      }
    }
    bgCtx.restore();

    // 4. Distant Crescent Moon (lower-left sky)
    var mx=w<640?w*0.14:w*0.11,my=w<640?h*0.80:h*0.76,mr=w<640?13:19;
    bgCtx.save();
    bgCtx.translate(mx,my);
    var mg=bgCtx.createRadialGradient(-mr*0.3,-mr*0.3,1,0,0,mr*1.8);
    mg.addColorStop(0,'rgba(210,226,255,0.16)');
    mg.addColorStop(1,'rgba(210,226,255,0)');
    bgCtx.fillStyle=mg;bgCtx.beginPath();bgCtx.arc(0,0,mr*1.8,0,Math.PI*2);bgCtx.fill();
    bgCtx.fillStyle='rgba(16,22,36,0.9)';
    bgCtx.beginPath();bgCtx.arc(0,0,mr,0,Math.PI*2);bgCtx.fill();
    bgCtx.strokeStyle='rgba(220,234,255,0.42)';
    bgCtx.lineWidth=1.5;
    bgCtx.beginPath();bgCtx.arc(0,0,mr,-2.35,-0.25);bgCtx.stroke();
    bgCtx.restore();

    // 5. Detailed Ringed Gas Giant (upper-right sky)
    var px=w<640?w*0.82:w*0.85,py=w<640?h*0.16:h*0.21,pr=w<640?28:46;
    bgCtx.save();
    bgCtx.translate(px,py);

    // Outer ambient planet glow
    var ag=bgCtx.createRadialGradient(0,0,pr*0.6,0,0,pr*2.5);
    ag.addColorStop(0,'rgba(80,126,204,0.16)');
    ag.addColorStop(1,'rgba(80,126,204,0)');
    bgCtx.fillStyle=ag;bgCtx.beginPath();bgCtx.arc(0,0,pr*2.5,0,Math.PI*2);bgCtx.fill();

    // Back rings (outer gold + Cassini gap + inner ice-blue)
    bgCtx.save();
    bgCtx.rotate(-0.34);
    bgCtx.beginPath();bgCtx.ellipse(0,0,pr*2.35,pr*0.58,0,Math.PI,Math.PI*2);
    bgCtx.strokeStyle='rgba(200,164,93,0.22)';bgCtx.lineWidth=w<640?4:6;bgCtx.stroke();
    bgCtx.beginPath();bgCtx.ellipse(0,0,pr*1.92,pr*0.46,0,Math.PI,Math.PI*2);
    bgCtx.strokeStyle='rgba(165,198,250,0.18)';bgCtx.lineWidth=w<640?2:3;bgCtx.stroke();
    bgCtx.beginPath();bgCtx.ellipse(0,0,pr*1.58,pr*0.36,0,Math.PI,Math.PI*2);
    bgCtx.strokeStyle='rgba(200,164,93,0.14)';bgCtx.lineWidth=1.2;bgCtx.stroke();
    bgCtx.restore();

    // Planet sphere + clipped atmospheric cloud bands
    bgCtx.save();
    bgCtx.beginPath();bgCtx.arc(0,0,pr,0,Math.PI*2);bgCtx.clip();
    var pg=bgCtx.createRadialGradient(-pr*0.35,-pr*0.35,pr*0.1,0,0,pr);
    pg.addColorStop(0,'rgba(82,118,180,0.52)');
    pg.addColorStop(0.55,'rgba(24,34,58,0.78)');
    pg.addColorStop(1,'rgba(7,10,16,0.96)');
    bgCtx.fillStyle=pg;bgCtx.fillRect(-pr,-pr,pr*2,pr*2);
    bgCtx.rotate(-0.18);
    var bands=[
      {y:-pr*0.45,h:pr*0.14,c:'rgba(200,164,93,0.11)'},
      {y:-pr*0.15,h:pr*0.18,c:'rgba(130,170,235,0.10)'},
      {y:pr*0.16,h:pr*0.12,c:'rgba(200,164,93,0.09)'},
      {y:pr*0.40,h:pr*0.14,c:'rgba(100,140,210,0.08)'}
    ];
    for(var b=0;b<bands.length;b++){
      bgCtx.fillStyle=bands[b].c;
      bgCtx.fillRect(-pr*1.2,bands[b].y,pr*2.4,bands[b].h);
    }
    bgCtx.restore();

    // Golden sunlit atmospheric limb
    bgCtx.strokeStyle='rgba(235,202,135,0.38)';
    bgCtx.lineWidth=1.4;
    bgCtx.beginPath();bgCtx.arc(0,0,pr,-2.45,-0.28);bgCtx.stroke();

    // Front rings
    bgCtx.save();
    bgCtx.rotate(-0.34);
    bgCtx.beginPath();bgCtx.ellipse(0,0,pr*2.35,pr*0.58,0,0,Math.PI);
    bgCtx.strokeStyle='rgba(223,190,123,0.36)';bgCtx.lineWidth=w<640?4:6;bgCtx.stroke();
    bgCtx.beginPath();bgCtx.ellipse(0,0,pr*1.92,pr*0.46,0,0,Math.PI);
    bgCtx.strokeStyle='rgba(190,218,255,0.26)';bgCtx.lineWidth=w<640?2:3;bgCtx.stroke();
    bgCtx.beginPath();bgCtx.ellipse(0,0,pr*1.58,pr*0.36,0,0,Math.PI);
    bgCtx.strokeStyle='rgba(223,190,123,0.18)';bgCtx.lineWidth=1.2;bgCtx.stroke();
    bgCtx.restore();
    bgCtx.restore();
  }

  function resize(){
    dpr=Math.min(window.devicePixelRatio||1,1.5);
    w=c.clientWidth||window.innerWidth;h=c.clientHeight||window.innerHeight;
    c.width=Math.floor(w*dpr);c.height=Math.floor(h*dpr);
    bg.width=c.width;bg.height=c.height;
    ctx.setTransform(dpr,0,0,dpr,0,0);
    paintBackdrop();

    var count=Math.min(95,Math.max(45,Math.floor((w*h)/15000)));
    stars=[];
    for(var i=0;i<count;i++){
      var gold=Math.random()<0.28;
      stars.push({
        x:Math.random()*w,y:Math.random()*h,
        r:0.45+Math.random()*0.95,
        a:0.18+Math.random()*0.48,
        tw:0.6+Math.random()*1.6,
        ph:Math.random()*Math.PI*2,
        vy:-(0.08+Math.random()*0.18),
        col:gold?'224,188,116':'200,220,255'
      });
    }
    var flareCount=w<640?12:20;
    flares=[];
    for(var f=0;f<flareCount;f++){
      var fGold=Math.random()<0.45;
      flares.push({
        x:Math.random()*w,y:Math.random()*h,
        size:5+Math.random()*8.5,
        a:0.45+Math.random()*0.45,
        tw:0.8+Math.random()*1.5,
        ph:Math.random()*Math.PI*2,
        col:fGold?'240,206,136':'215,232,255'
      });
    }
  }

  function drawStarFlare(x,y,size,col,alpha){
    ctx.save();
    ctx.translate(x,y);
    var hg=ctx.createRadialGradient(0,0,0,0,0,size*1.3);
    hg.addColorStop(0,'rgba('+col+','+(alpha*0.45).toFixed(3)+')');
    hg.addColorStop(1,'rgba('+col+',0)');
    ctx.fillStyle=hg;
    ctx.beginPath();ctx.arc(0,0,size*1.3,0,Math.PI*2);ctx.fill();
    ctx.fillStyle='rgba('+col+','+alpha.toFixed(3)+')';
    ctx.beginPath();
    ctx.moveTo(0,-size);
    ctx.quadraticCurveTo(0.8,-0.8,size,0);
    ctx.quadraticCurveTo(0.8,0.8,0,size);
    ctx.quadraticCurveTo(-0.8,0.8,-size,0);
    ctx.quadraticCurveTo(-0.8,-0.8,0,-size);
    ctx.fill();
    ctx.restore();
  }

  function spawnMeteor(){
    if(meteors.length>=2||Math.random()>0.025)return;
    var ice=Math.random()<0.35;
    meteors.push({
      x:Math.random()*w*0.85,y:Math.random()*h*0.35,
      vx:5.5+Math.random()*4.0,vy:2.4+Math.random()*2.2,
      life:0,max:32+Math.random()*18,
      col:ice?'185,220,255':'245,212,145'
    });
  }

  var ptrX=0,ptrY=0,curX=0,curY=0;
  window.addEventListener('pointermove',function(e){
    ptrX=(e.clientX/Math.max(1,w)-0.5)*2;
    ptrY=(e.clientY/Math.max(1,h)-0.5)*2;
  },{passive:true});

  function drawPortal(px,py,rad,sec,c1,c2,c3,dir){
    ctx.save();
    ctx.translate(px,py);

    // 1. Deep volumetric gravitational corona
    var halo=ctx.createRadialGradient(0,0,rad*0.2,0,0,rad*2.1);
    halo.addColorStop(0,'rgba('+c1+',0.24)');
    halo.addColorStop(0.38,'rgba('+c2+',0.12)');
    halo.addColorStop(0.7,'rgba('+c3+',0.05)');
    halo.addColorStop(1,'rgba(0,0,0,0)');
    ctx.fillStyle=halo;
    ctx.beginPath();ctx.arc(0,0,rad*2.1,0,Math.PI*2);ctx.fill();

    // 2. Continuous 5-arm logarithmic accretion disk
    ctx.save();
    ctx.scale(1,0.54);
    for(var arm=0;arm<5;arm++){
      var baseA=arm*(Math.PI*2/5)+sec*0.26*dir;
      ctx.beginPath();
      for(var st=0;st<=42;st++){
        var frac=st/42;
        var ang=baseA+frac*4.2*dir;
        var rr=rad*(0.40+frac*0.95);
        var x=Math.cos(ang)*rr,y=Math.sin(ang)*rr;
        if(st===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);
      }
      var sg=ctx.createRadialGradient(0,0,rad*0.38,0,0,rad*1.36);
      sg.addColorStop(0,'rgba(255,245,215,0.55)');
      sg.addColorStop(0.3,'rgba('+c1+',0.42)');
      sg.addColorStop(0.7,'rgba('+c2+',0.18)');
      sg.addColorStop(1,'rgba('+c2+',0)');
      ctx.strokeStyle=sg;
      ctx.lineWidth=arm%2===0?1.9:1.1;
      ctx.stroke();
    }
    ctx.restore();

    // 3. Gravitational lensing top/bottom bent light arcs
    ctx.save();
    ctx.rotate(-0.20*dir);
    var lg1=ctx.createRadialGradient(0,0,rad*0.36,0,0,rad*0.86);
    lg1.addColorStop(0,'rgba(255,246,220,0.55)');
    lg1.addColorStop(0.45,'rgba('+c1+',0.26)');
    lg1.addColorStop(1,'rgba('+c2+',0)');
    ctx.strokeStyle=lg1;ctx.lineWidth=2.6;
    ctx.beginPath();ctx.ellipse(0,-rad*0.06,rad*0.56,rad*0.44,0,Math.PI*1.10,Math.PI*1.90);ctx.stroke();
    ctx.beginPath();ctx.ellipse(0,rad*0.08,rad*0.52,rad*0.38,0,Math.PI*0.12,Math.PI*0.88);ctx.stroke();
    ctx.restore();

    // 4. Clipped Parallel-Universe Window inside event horizon (nebula + ringed exoplanet + micro-stars)
    var hr=rad*0.40;
    ctx.save();
    ctx.beginPath();ctx.arc(0,0,hr,0,Math.PI*2);ctx.clip();
    var ubg=ctx.createRadialGradient(-hr*0.25,-hr*0.25,1,0,0,hr*1.25);
    ubg.addColorStop(0,'rgba('+c3+',0.92)');
    ubg.addColorStop(0.55,'rgba(14,18,38,0.97)');
    ubg.addColorStop(1,'rgba(4,6,12,1)');
    ctx.fillStyle=ubg;ctx.fillRect(-hr,-hr,hr*2,hr*2);
    // Micro-stars inside parallel universe
    var ms=[[-0.45,-0.35,1.0],[0.38,-0.42,0.8],[-0.20,0.48,0.9],[0.48,0.32,0.7],[-0.55,0.12,0.7]];
    for(var m=0;m<ms.length;m++){
      ctx.fillStyle='rgba(255,248,225,0.85)';
      ctx.beginPath();ctx.arc(hr*ms[m][0],hr*ms[m][1],ms[m][2],0,Math.PI*2);ctx.fill();
    }
    // Mini ringed exoplanet inside portal
    ctx.save();
    ctx.translate(hr*0.16,hr*0.12);
    ctx.rotate(-0.35);
    ctx.strokeStyle='rgba('+c1+',0.65)';ctx.lineWidth=1.1;
    ctx.beginPath();ctx.ellipse(0,0,hr*0.48,hr*0.14,0,Math.PI,Math.PI*2);ctx.stroke();
    var epg=ctx.createRadialGradient(-hr*0.08,-hr*0.08,1,0,0,hr*0.24);
    epg.addColorStop(0,'rgba(255,244,210,0.95)');epg.addColorStop(1,'rgba('+c2+',0.85)');
    ctx.fillStyle=epg;ctx.beginPath();ctx.arc(0,0,hr*0.23,0,Math.PI*2);ctx.fill();
    ctx.beginPath();ctx.ellipse(0,0,hr*0.48,hr*0.14,0,0,Math.PI);ctx.stroke();
    ctx.restore();
    ctx.restore();

    // 5. Crisp photon ring around horizon
    ctx.strokeStyle='rgba(255,246,220,0.78)';
    ctx.lineWidth=1.4;
    ctx.beginPath();ctx.arc(0,0,hr,0,Math.PI*2);ctx.stroke();

    // 6. Dual orbiting satellites with continuous fading arc tails
    for(var sat=0;sat<2;sat++){
      var oAng=sec*(0.62-sat*0.22)*(sat===0?dir:-dir)+sat*2.4;
      var orbitR=rad*(0.92+sat*0.16);
      ctx.save();
      ctx.scale(1,0.54);
      for(var seg=0;seg<12;seg++){
        var dA=sat===0?dir:-dir;
        var a1=oAng-seg*0.08*dA,a2=oAng-(seg+1)*0.08*dA;
        ctx.strokeStyle='rgba('+(sat===0?c1:c2)+','+((1-seg/12)*0.48).toFixed(2)+')';
        ctx.lineWidth=1.7*(1-seg/14);
        ctx.beginPath();
        ctx.moveTo(Math.cos(a1)*orbitR,Math.sin(a1)*orbitR);
        ctx.lineTo(Math.cos(a2)*orbitR,Math.sin(a2)*orbitR);
        ctx.stroke();
      }
      ctx.fillStyle='rgba(255,248,228,0.94)';
      ctx.beginPath();ctx.arc(Math.cos(oAng)*orbitR,Math.sin(oAng)*orbitR,sat===0?2.2:1.6,0,Math.PI*2);ctx.fill();
      ctx.restore();
    }

    ctx.restore();
  }

  function draw(t){
    if(document.hidden){raf=0;return;}
    var dt=lastT?Math.min(40,t-lastT):16;lastT=t;
    curX+=(ptrX-curX)*0.05;curY+=(ptrY-curY)*0.05;
    ctx.clearRect(0,0,w,h);
    ctx.drawImage(bg,0,0,w,h);
    var sec=t*0.001;

    // Detailed Multiverse Portals (clear of galaxy, moon, and ringed planet)
    drawPortal(w*0.82+curX*14,h*0.75+curY*10,w<640?44:66,sec,'229,197,125','115,172,248','68,48,122',1);
    drawPortal(w*0.52-curX*10,h*0.14-curY*8,w<640?28:42,sec,'138,205,255','198,162,92','24,72,108',-1);

    for(var i=0;i<stars.length;i++){
      var s=stars[i];
      if(!reduced){
        s.y+=s.vy*(dt/16);
        if(s.y<-4){s.y=h+4;s.x=Math.random()*w;}
      }
      var sx=s.x+curX*(s.r*9),sy=s.y+curY*(s.r*9);
      var alpha=reduced?s.a:s.a*(0.55+0.45*Math.sin(sec*s.tw+s.ph));
      ctx.fillStyle='rgba('+s.col+','+alpha.toFixed(3)+')';
      ctx.beginPath();ctx.arc(sx,sy,s.r,0,Math.PI*2);ctx.fill();
    }

    // Quantum constellation threads between nearby flares
    ctx.lineWidth=0.6;
    for(var a=0;a<flares.length;a++){
      var fa1=flares[a];
      for(var b=a+1;b<flares.length;b++){
        var fa2=flares[b];
        var dx=fa1.x-fa2.x,dy=fa1.y-fa2.y;
        var d2=dx*dx+dy*dy;
        if(d2<28000){
          var la=(1-d2/28000)*0.11;
          ctx.strokeStyle='rgba(200,164,93,'+la.toFixed(3)+')';
          ctx.beginPath();
          ctx.moveTo(fa1.x+curX*12,fa1.y+curY*12);
          ctx.lineTo(fa2.x+curX*12,fa2.y+curY*12);
          ctx.stroke();
        }
      }
    }

    for(var f=0;f<flares.length;f++){
      var fl=flares[f];
      var fa=reduced?fl.a:fl.a*(0.45+0.55*Math.sin(sec*fl.tw+fl.ph));
      var fs=reduced?fl.size:fl.size*(0.85+0.15*Math.sin(sec*fl.tw+fl.ph));
      drawStarFlare(fl.x+curX*12,fl.y+curY*12,fs,fl.col,fa);
    }

    if(!reduced){
      spawnMeteor();
      for(var m=meteors.length-1;m>=0;m--){
        var mt=meteors[m];
        mt.x+=mt.vx*(dt/16);mt.y+=mt.vy*(dt/16);mt.life+=dt/16;
        var p=mt.life/mt.max;
        if(p>=1){meteors.splice(m,1);continue;}
        var op=(1-p)*0.88;
        var g=ctx.createLinearGradient(mt.x,mt.y,mt.x-mt.vx*15,mt.y-mt.vy*15);
        g.addColorStop(0,'rgba(255,248,230,'+op.toFixed(3)+')');
        g.addColorStop(0.35,'rgba('+mt.col+','+(op*0.6).toFixed(3)+')');
        g.addColorStop(1,'rgba('+mt.col+',0)');
        ctx.strokeStyle=g;ctx.lineWidth=1.7;
        ctx.beginPath();ctx.moveTo(mt.x,mt.y);ctx.lineTo(mt.x-mt.vx*15,mt.y-mt.vy*15);ctx.stroke();
        drawStarFlare(mt.x,mt.y,4.2,mt.col,op);
      }
      raf=requestAnimationFrame(draw);
    }
  }
  resize();
  if(reduced){draw(0);}else{raf=requestAnimationFrame(draw);}
  var rto;
  window.addEventListener('resize',function(){clearTimeout(rto);rto=setTimeout(function(){resize();if(reduced)draw(0);},150);});
  document.addEventListener('visibilitychange',function(){if(!document.hidden&&!reduced&&!raf){lastT=0;raf=requestAnimationFrame(draw);}});
})();
</script>
<?php
}

function nk_brand_svg(): string {
    return '<svg width="28" height="28" viewBox="0 0 64 64" fill="none" style="flex-shrink:0;" aria-hidden="true">'
        . '<defs>'
        . '<linearGradient id="nkHexStroke" x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">'
        . '<stop offset="0%" stop-color="#E6C782"/>'
        . '<stop offset="100%" stop-color="#6E592E"/>'
        . '</linearGradient>'
        . '<linearGradient id="nkGoldFill" x1="18" y1="16" x2="46" y2="48" gradientUnits="userSpaceOnUse">'
        . '<stop offset="0%" stop-color="#F2D796"/>'
        . '<stop offset="100%" stop-color="#C8A45D"/>'
        . '</linearGradient>'
        . '</defs>'
        . '<path d="M32 4L56 18V46L32 60L8 46V18L32 4Z" fill="#0E131E" stroke="url(#nkHexStroke)" stroke-width="2.5"/>'
        . '<path d="M21 43V21L32 33L43 21V43" stroke="url(#nkGoldFill)" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/>'
        . '<path d="M32 11L34.2 16.8L40 19L34.2 21.2L32 27L29.8 21.2L24 19L29.8 16.8L32 11Z" fill="url(#nkGoldFill)"/>'
        . '</svg>';
}

function nk_lang_switcher_html(): string {
    return '<div class="lang-switch" role="group" aria-label="Language">'
        . '<button type="button" class="lang-btn" data-nk-lang="en">EN</button>'
        . '<button type="button" class="lang-btn" data-nk-lang="vi">VI</button>'
        . '</div>';
}

function nk_render_i18n_script(): void {
?>
<script>
(function(){
  if(window.__nkI18nInit)return;
  window.__nkI18nInit=true;
  var VI={
    "Capabilities":"Tính năng",
    "Workflow":"Quy trình",
    "Security":"Bảo mật",
    "Licensing":"Bảng giá",
    "FAQ":"Hỏi đáp",
    "Dashboard":"Bảng điều khiển",
    "Payloads":"Payload",
    "Open Console":"Mở bảng điều khiển",
    "Sign In":"Đăng nhập",
    "Create Account":"Tạo tài khoản",
    "Precision":"Thực Thi",
    "Execution":"Chính Xác",
    "& Multi-Tab Control.":"& Điều Khiển Đa Tab.",
    "A unified desktop client and cloud licensing platform with multi-instance Roblox tab management, automated session logging, and synchronized account control.":"Nền tảng client máy tính và bản quyền cloud hợp nhất với trình quản lý nhiều tab Roblox song song, tự động ghi nhật ký phiên và đồng bộ tài khoản.",
    "Download Client (.exe)":"Tải Client (.exe)",
    "Sign In to Portal":"Đăng nhập Portal",
    "Multi-Tab":"Đa Tab",
    "Concurrent Instances":"Chạy song song nhiều tab",
    "Cloud Sync":"Đồng bộ Cloud",
    "Authenticated Delivery":"Truyền tải xác thực",
    "HWID Locked":"Khóa HWID",
    "Device-Bound Access":"Bảo vệ theo thiết bị",
    "ACTIVE":"HOẠT ĐỘNG",
    "Copy":"Sao chép",
    "Copied":"Đã chép",
    "Run Sim":"Chạy thử",
    "Ready · Click Run Sim to test workspace attach":"Sẵn sàng · Bấm Chạy thử để kiểm tra kết nối",
    "● Synced: client.mmovn.space":"● Đã đồng bộ: client.mmovn.space",
    "TLS 1.3 · Verified":"TLS 1.3 · Đã xác thực",
    "Core Capabilities":"Tính năng cốt lõi",
    "Engineered for Speed and Control":"Tối ưu Tốc độ và Kiểm soát",
    "Unified workspace management, multi-tab control, and synchronized cloud licensing built for Windows x64.":"Quản lý không gian làm việc hợp nhất, điều khiển đa tab và bản quyền cloud đồng bộ cho Windows x64.",
    "Concurrency":"Đa luồng",
    "Multi-Tab Manager":"Quản lý Đa Tab",
    "Launch, switch, attach, and close multiple independent Roblox tabs from a single control panel with isolated script states.":"Mở, chuyển đổi, attach và đóng nhiều tab Roblox độc lập từ một bảng điều khiển duy nhất với trạng thái script tách biệt.",
    "Auto-Attach":"Tự động Attach",
    "Isolated Runtime":"Môi trường tách biệt",
    "Telemetry":"Giám sát",
    "Session Logging":"Nhật ký phiên",
    "Automatic attach-triggered execution logs and organized workspace tabs for clean script debugging and audit history.":"Tự động ghi nhật ký thực thi khi attach và sắp xếp tab gọn gàng giúp theo dõi lịch sử dễ dàng.",
    "Real-Time Output":"Log thời gian thực",
    "Audit Trail":"Lưu vết đầy đủ",
    "Delivery":"Phân phối",
    "Cloud-Gated Sync":"Đồng bộ qua Cloud",
    "Access your payloads and runtime modules only after active server authentication and device HWID verification.":"Chỉ mở khóa payload và module thực thi sau khi xác thực máy chủ và kiểm tra HWID thiết bị.",
    "HWID Verified":"Đã xác minh HWID",
    "From Portal Sign-In to Active Session":"Từ Đăng nhập đến Phiên hoạt động",
    "Three streamlined steps keep your desktop client synchronized with your web account.":"Ba bước đơn giản giúp đồng bộ client máy tính với tài khoản web của bạn.",
    "Step 01":"Bước 01",
    "Create & Bind Account":"Tạo & Liên kết tài khoản",
    "Step 02":"Bước 02",
    "Authenticate Desktop Client":"Xác thực Desktop Client",
    "Step 03":"Bước 03",
    "Attach & Execute":"Attach & Thực thi",
    "Open multiple workspace tabs, pull synced cloud payloads, and monitor live session telemetry directly from your dashboard.":"Mở nhiều tab làm việc, tải payload đồng bộ từ cloud và theo dõi trạng thái phiên trực tiếp trên bảng điều khiển.",
    "Platform Security":"Bảo mật nền tảng",
    "Protected Account & Device Access":"Bảo vệ Tài khoản & Thiết bị",
    "Every session is verified against the central portal before unlocking client features.":"Mọi phiên làm việc đều được xác minh với máy chủ trung tâm trước khi mở khóa tính năng.",
    "Encryption":"Mã hóa",
    "Centralized Authentication":"Xác thực tập trung",
    "Device Lock":"Khóa thiết bị",
    "HWID Self-Service":"Tự quản lý HWID",
    "Hardware-bound licenses protect your account against unauthorized sharing while allowing instant self-service resets from your web dashboard.":"Bản quyền khóa theo phần cứng giúp chống chia sẻ trái phép nhưng vẫn cho phép bạn tự đặt lại ngay trên web.",
    "1-Click Reset":"Đặt lại 1 chạm",
    "Portal Managed":"Quản lý trên Portal",
    "Synchronized Account Tiers":"Các gói tài khoản đồng bộ",
    "One account across the web management portal and the native Windows client.":"Một tài khoản dùng chung cho cả cổng quản lý web và ứng dụng Windows.",
    "Licensing Tiers":"Các gói bản quyền",
    "Standard":"Tiêu chuẩn",
    "/ month":"/ tháng",
    "/ 1 month":"/ 1 tháng",
    "/ 3 months":"/ 3 tháng",
    "1 HWID-bound Windows device":"Khóa HWID cho 1 máy Windows",
    "Server-gated Core Runtime":"Core Runtime đồng bộ từ máy chủ",
    "Attach-triggered session logging":"Tự động ghi nhật ký khi Attach",
    "Core runtime payload":"Payload thực thi cơ bản",
    "Single workstation HWID lock":"Khóa HWID 1 máy tính",
    "Web portal HWID self-reset":"Tự đặt lại HWID trên web",
    "Create Free Account":"Tạo tài khoản miễn phí",
    "Pro · Full Features":"Pro · Đầy đủ tính năng",
    "Full access to all features & payloads":"Mở khóa toàn bộ tính năng & payload",
    "Encrypted AES-256-GCM bundles":"Gói payload mã hóa AES-256-GCM",
    "Multi-tab instance presets":"Lưu cấu hình đa tab",
    "30-day audit telemetry retention":"Lưu nhật ký kiểm tra 30 ngày",
    "30-day audit telemetry":"Lưu nhật ký kiểm tra 30 ngày",
    "Get Pro (1 Month)":"Chọn gói Pro (1 tháng)",
    "Ultimate · +2 Bonus Months":"Ultimate · Tặng +2 tháng",
    "Everything in Pro (Full Features)":"Toàn bộ quyền lợi gói Pro",
    "Includes +2 bonus months (3 months total)":"Tặng thêm 2 tháng (tổng 3 tháng)",
    "Priority zero-queue cloud sync":"Đồng bộ Cloud ưu tiên không chờ",
    "Priority support & fast HWID recovery":"Hỗ trợ ưu tiên & khôi phục HWID nhanh",
    "Get Ultimate (3 Months)":"Chọn gói Ultimate (3 tháng)",
    "Frequently Asked Questions":"Câu hỏi thường gặp",
    "Quick answers about licensing, hardware binding, and desktop synchronization.":"Giải đáp nhanh về bản quyền, khóa phần cứng và đồng bộ ứng dụng.",
    "How does HWID binding and self-reset work?":"Cơ chế khóa HWID và tự đặt lại hoạt động thế nào?",
    "Can I sign in with a license key instead of a password?":"Có thể đăng nhập bằng License Key thay cho mật khẩu không?",
    "What happens when a new payload version is published?":"Khi có phiên bản payload mới thì cập nhật ra sao?",
    "Unified Windows x64 execution environment, multi-tab workspace manager, and cloud-synchronized licensing portal.":"Môi trường thực thi Windows x64 hợp nhất, quản lý đa tab và cổng bản quyền đồng bộ cloud.",
    "Platform":"Nền tảng",
    "Portal":"Cổng kết nối",
    "System Online":"Hệ thống trực tuyến",
    "Welcome back":"Chào mừng trở lại",
    "Sign in to your NexusKing Portal":"Đăng nhập vào NexusKing Portal",
    "Username or Email":"Tên đăng nhập hoặc Email",
    "Password":"Mật khẩu",
    "Forgot password?":"Quên mật khẩu?",
    "Security Verification":"Xác minh bảo mật",
    "New to NexusKing?":"Chưa có tài khoản NexusKing?",
    "Create Account →":"Tạo tài khoản →",
    "← Back to Overview":"← Quay lại trang chủ",
    "Standard License Provisioning":"Cấp License gói Tiêu chuẩn",
    "Username":"Tên đăng nhập",
    "Recovery Email":"Email khôi phục",
    "(recommended)":"(khuyên dùng)",
    "Confirm Password":"Xác nhận mật khẩu",
    "Already have an account?":"Đã có tài khoản?",
    "Sign In →":"Đăng nhập →",
    "Reset Password":"Đặt lại mật khẩu",
    "We will send a 6-digit OTP to your bound email":"Hệ thống sẽ gửi mã OTP 6 số tới email đã liên kết",
    "Send Verification Code":"Gửi mã xác minh",
    "Remembered your password?":"Đã nhớ mật khẩu?",
    "← Back to Sign In":"← Quay lại đăng nhập",
    "Verify OTP Code":"Xác minh mã OTP",
    "Enter the 6-digit code sent to your email":"Nhập mã 6 chữ số đã gửi về email của bạn",
    "6-Digit Verification Code":"Mã xác minh 6 số",
    "New Password":"Mật khẩu mới",
    "Confirm New Password":"Xác nhận mật khẩu mới",
    "Verify & Reset Password":"Xác minh & Đặt lại mật khẩu",
    "Did not receive the code?":"Chưa nhận được mã?",
    "Request New Code →":"Gửi lại mã mới →",
    "Dimension Not Found":"Không tìm thấy trang",
    "The portal route you requested does not exist, has been relocated, or is restricted in this sector.":"Đường dẫn bạn truy cập không tồn tại, đã được di chuyển hoặc bị giới hạn.",
    "Back to Overview":"Về trang chủ",
    "Client Downloads":"Tải Client",
    "Desktop Client · Windows x64":"Client Máy tính · Windows x64",
    "Ready":"Sẵn sàng",
    "Unavailable":"Chưa sẵn sàng",
    "Native Win32 execution client with license-key-only authentication, HWID device binding, and encrypted payload sync.":"Client Win32 xác thực bằng License Key, khóa thiết bị HWID và đồng bộ payload mã hóa.",
    "Version":"Phiên bản",
    "File Size":"Dung lượng",
    "Updated (UTC)":"Cập nhật (UTC)",
    "Download NexusKing.exe":"Tải NexusKing.exe",
    "Sign In for License Key":"Đăng nhập để lấy Key",
    "Quick Setup":"Hướng dẫn nhanh",
    "Activation Guide":"Hướng dẫn kích hoạt",
    "Follow these 3 steps to authenticate your Windows workstation:":"Làm theo 3 bước sau để kích hoạt trên máy tính Windows:",
    "1. Download":"1. Tải về",
    "2. License Key":"2. Mã License",
    "3. HWID Lock":"3. Khóa HWID",
    "Binds on first sign-in":"Tự khóa ở lần đăng nhập đầu",
    "Personal Account":"Tài khoản cá nhân",
    "Overview":"Tổng quan",
    "Payloads & Sync":"Payload & Đồng bộ",
    "Plans & Billing":"Gói & Thanh toán",
    "Security & Audit":"Bảo mật & Nhật ký",
    "Account Settings":"Cài đặt tài khoản",
    "Administration":"Quản trị",
    "Admin Console":"Quản trị hệ thống",
    "Users & Keys":"Người dùng & Key",
    "Sign Out":"Đăng xuất",
    "Account Overview":"Tổng quan tài khoản",
    "License & Client Binding":"License & Liên kết thiết bị",
    "License Key":"Mã License",
    "Bound HWID":"HWID đã khóa",
    "Last Client Hash":"Hash Client gần nhất",
    "Last Client Login":"Đăng nhập Client gần nhất",
    "Reset HWID Binding":"Đặt lại khóa HWID",
    "Desktop Client Quick Sync":"Đồng bộ nhanh Desktop Client",
    "Browse Payloads":"Xem Payloads",
    "Upgrade Plan":"Nâng cấp gói",
    "Submit Upgrade Order":"Gửi đơn nâng cấp",
    "Target Plan":"Gói muốn nâng cấp",
    "Payment Method":"Phương thức thanh toán",
    "Transaction Reference / Note":"Mã giao dịch / Ghi chú",
    "Submit Upgrade Request":"Gửi yêu cầu nâng cấp",
    "Recent Orders":"Đơn nâng cấp gần đây",
    "Account Security & Audit History":"Lịch sử bảo mật & hoạt động tài khoản",
    "Profile & Contact Information":"Thông tin hồ sơ & liên hệ",
    "Display Name":"Tên hiển thị",
    "Email Address":"Địa chỉ Email",
    "Save Profile":"Lưu hồ sơ",
    "Change Account Password":"Đổi mật khẩu tài khoản",
    "Current Password":"Mật khẩu hiện tại",
    "Update Password":"Cập nhật mật khẩu",
    "Hardware Binding":"Liên kết phần cứng (HWID)",
    "Clear HWID Lock":"Xóa khóa HWID",
    "Admin Overview":"Tổng quan Admin",
    "Server Payloads":"Payload trên Server",
    "Global Audit":"Nhật ký toàn hệ thống",
    "Client Dashboard":"Bảng điều khiển người dùng",
    "Administrator":"Quản trị viên"
  };
  var BLOCK_VI={
    "Register on the portal to receive your unique NK-XXXX license key. Your first client login locks safely to your machine HWID.":"Đăng ký trên web để nhận mã <span class=\"mono\">NK-XXXX</span> riêng. Lần đăng nhập đầu tiên sẽ tự khóa an toàn theo HWID máy của bạn.",
    "Launch NexusKing.exe and sign in with your license key or portal credentials over encrypted TLS 1.3.":"Mở <span class=\"mono\">NexusKing.exe</span> và đăng nhập bằng License Key qua kết nối mã hóa TLS 1.3.",
    "Sign in with your account credentials or issued license key, synchronized directly with client.mmovn.space using BCrypt and AES-256-GCM payload bundles.":"Đăng nhập bằng tài khoản hoặc mã License, đồng bộ trực tiếp với <span class=\"mono\">client.mmovn.space</span> bằng BCrypt và gói mã hóa AES-256-GCM.",
    "Your license binds automatically to the first Windows x64 machine you log in from. If you upgrade hardware or switch PCs, open your web dashboard and click Reset HWID Binding to clear the lock immediately.":"License tự động gắn với máy Windows x64 đầu tiên bạn đăng nhập. Nếu đổi máy hoặc nâng cấp phần cứng, vào bảng điều khiển bấm <strong>Đặt lại khóa HWID</strong> để mở khóa ngay.",
    "Yes. Both the web portal and NexusKing.exe accept either your username:password pair or your issued NK-XXXX-XXXX-XXXX license key.":"Có. Cổng web dùng tên đăng nhập/email, còn <span class=\"mono\">NexusKing.exe</span> xác thực nhanh bằng mã <span class=\"mono\">NK-XXXX-XXXX-XXXX</span> của bạn.",
    "Authorized payloads are delivered directly from client.mmovn.space after session verification, ensuring your desktop workspace stays up to date without manual file replacement.":"Payload hợp lệ được tải trực tiếp từ <span class=\"mono\">client.mmovn.space</span> sau khi xác minh phiên, giúp ứng dụng luôn cập nhật mà không cần chép tay."
  };
  var PH_VI={
    "username or you@gmail.com":"tên đăng nhập hoặc you@gmail.com",
    "Enter your password":"Nhập mật khẩu của bạn",
    "Minimum 8 characters":"Tối thiểu 8 ký tự",
    "Re-enter password":"Nhập lại mật khẩu",
    "Enter code":"Nhập mã",
    "you@gmail.com (for password recovery)":"you@gmail.com (để khôi phục mật khẩu)",
    "Optional transfer memo":"Nội dung chuyển khoản (tuỳ chọn)"
  };
  var origText=new WeakMap();
  var origHtml=new WeakMap();
  var origPh=new WeakMap();
  function norm(s){return s.replace(/\s+/g,' ').trim();}
  function applyLang(lang){
    try{localStorage.setItem('nk_lang',lang);}catch(e){}
    document.cookie='nk_lang='+lang+'; path=/; max-age=31536000; SameSite=Lax';
    document.documentElement.lang=lang;
    document.querySelectorAll('[data-nk-lang]').forEach(function(b){
      b.classList.toggle('active',b.getAttribute('data-nk-lang')===lang);
    });
    document.querySelectorAll('.card p, .faq-body').forEach(function(el){
      if(!origHtml.has(el))origHtml.set(el,el.innerHTML);
      var key=norm(el.getAttribute('data-en-txt')||el.textContent);
      if(!el.getAttribute('data-en-txt'))el.setAttribute('data-en-txt',key);
      if(lang==='vi'&&BLOCK_VI[key]){
        el.innerHTML=BLOCK_VI[key];
      }else if(lang==='en'){
        el.innerHTML=origHtml.get(el);
      }
    });
    var w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT,null,false);
    var n;
    while((n=w.nextNode())){
      var p=n.parentElement;
      if(!p||p.tagName==='SCRIPT'||p.tagName==='STYLE'||p.tagName==='CODE'||p.tagName==='PRE'||p.closest('.preview-code')||p.closest('.kv .v'))continue;
      if(!origText.has(n))origText.set(n,n.nodeValue);
      var raw=origText.get(n),t=norm(raw);
      if(!t)continue;
      if(lang==='vi'&&VI[t]){
        var lead=(raw.match(/^\s*/)||[''])[0],trail=(raw.match(/\s*$/)||[''])[0];
        n.nodeValue=lead+VI[t]+trail;
      }else if(lang==='en'){
        n.nodeValue=raw;
      }
    }
    document.querySelectorAll('input[placeholder]').forEach(function(el){
      if(!origPh.has(el))origPh.set(el,el.getAttribute('placeholder'));
      var ph=origPh.get(el);
      if(lang==='vi'&&PH_VI[ph])el.setAttribute('placeholder',PH_VI[ph]);
      else if(lang==='en')el.setAttribute('placeholder',ph);
    });
  }
  function getLang(){
    try{var s=localStorage.getItem('nk_lang');if(s==='vi'||s==='en')return s;}catch(e){}
    var m=document.cookie.match(/(?:^|;\s*)nk_lang=(vi|en)/);
    return m?m[1]:'en';
  }
  document.addEventListener('click',function(e){
    var b=e.target.closest('[data-nk-lang]');
    if(!b)return;
    applyLang(b.getAttribute('data-nk-lang'));
  });
  if(document.readyState==='loading'){
    document.addEventListener('DOMContentLoaded',function(){applyLang(getLang());});
  }else{
    applyLang(getLang());
  }
})();
</script>
<?php
}

function nk_render_public_nav(): void {
    global $current_user;
?>
  <header class="navbar">
    <div class="nav-inner">
      <a href="/" class="brand">
        <?= nk_brand_svg() ?>
        <div>NEXUS<span>KING</span></div>
      </a>
      <nav class="nav-links" aria-label="Primary">
        <a href="/#features">Capabilities</a>
        <a href="/#workflow">Workflow</a>
        <a href="/#architecture">Security</a>
        <a href="/#pricing">Licensing</a>
        <a href="/#faq">FAQ</a>
        <?php if ($current_user): ?>
          <a href="/client/user/dashboard">Dashboard</a>
        <?php endif; ?>
      </nav>
      <div class="nav-actions">
        <?= nk_lang_switcher_html() ?>
        <?php if ($current_user): ?>
          <a href="/client/user/dashboard" class="btn btn-sm">Open Console</a>
        <?php else: ?>
          <a href="/client/auth/login" class="btn btn-outline btn-sm">Sign In</a>
          <a href="/client/auth/register" class="btn btn-sm nav-hide-sm">Create Account</a>
        <?php endif; ?>
        <button type="button" class="nav-toggle" id="nkNavToggle" aria-label="Toggle navigation" aria-expanded="false">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
        </button>
      </div>
    </div>
    <nav class="nav-drawer" id="nkNavDrawer" aria-label="Mobile Navigation">
      <a href="/#features">Capabilities</a>
      <a href="/#workflow">Workflow</a>
      <a href="/#architecture">Security</a>
      <a href="/#pricing">Licensing</a>
      <a href="/#faq">FAQ</a>
      <?php if ($current_user): ?>
        <a href="/client/user/dashboard">Dashboard</a>
        <a href="/client/user/payloads">Payloads</a>
      <?php else: ?>
        <a href="/client/auth/login">Sign In</a>
        <a href="/client/auth/register">Create Account</a>
      <?php endif; ?>
    </nav>
  </header>
  <script>
  (function(){
    var t=document.getElementById('nkNavToggle'),d=document.getElementById('nkNavDrawer');
    if(!t||!d)return;
    t.addEventListener('click',function(){
      var o=d.classList.toggle('open');
      t.setAttribute('aria-expanded',o?'true':'false');
    });
    d.querySelectorAll('a').forEach(function(a){
      a.addEventListener('click',function(){d.classList.remove('open');t.setAttribute('aria-expanded','false');});
    });
  })();
  </script>
  <?php nk_render_i18n_script(); ?>
<?php
}

function nk_render_app_shell_start(string $active, string $heading, int $payload_count = 0): void {
    global $current_user, $is_admin;
?>
  <div class="app-shell">
    <aside class="sidebar">
      <div style="display:flex;flex-direction:column;min-height:0;flex:1;">
        <div class="side-brand">
          <a href="/client/user/dashboard" class="brand">
            <?= nk_brand_svg() ?>
            <div>NEXUS<span>KING</span></div>
          </a>
          <button type="button" class="side-toggle" aria-label="Toggle menu" aria-expanded="false">
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
          </button>
        </div>
        <div class="side-body">
          <div class="side-lbl">Personal Account</div>
          <nav class="side-nav">
            <a class="side-link <?= $active === 'dashboard' ? 'active' : '' ?>" href="/client/user/dashboard" title="Overview">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg><span>Overview</span></span>
            </a>
            <a class="side-link <?= $active === 'payloads' ? 'active' : '' ?>" href="/client/user/payloads" title="Payloads &amp; Sync">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg><span>Payloads &amp; Sync</span></span>
              <?php if ($payload_count > 0): ?><span class="mono" style="font-size:11px;opacity:0.85;"><?= $payload_count ?></span><?php endif; ?>
            </a>
            <a class="side-link <?= $active === 'downloads' ? 'active' : '' ?>" href="/client/user/downloads" title="Client Downloads">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><span>Client Downloads</span></span>
            </a>
            <a class="side-link <?= $active === 'plans' ? 'active' : '' ?>" href="/client/user/plans" title="Plans &amp; Billing">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg><span>Plans &amp; Billing</span></span>
            </a>
            <a class="side-link <?= $active === 'security' ? 'active' : '' ?>" href="/client/user/security" title="Security &amp; Audit">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span>Security &amp; Audit</span></span>
            </a>
            <a class="side-link <?= $active === 'settings' ? 'active' : '' ?>" href="/client/user/settings" title="Account Settings">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.79 1.02 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg><span>Account Settings</span></span>
            </a>
          </nav>
          <?php if ($is_admin): ?>
          <div class="side-lbl">Administration</div>
          <nav class="side-nav">
            <a class="side-link" href="/client/admin/overview" title="Admin Console">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg><span>Admin Console</span></span>
            </a>
            <a class="side-link" href="/client/admin/users" title="Users &amp; Keys">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg><span>Users &amp; Keys</span></span>
            </a>
          </nav>
          <?php endif; ?>
        </div>
      </div>
      <div class="side-foot">
        <div class="side-user">
          <?php $dn = trim((string)($current_user['display_name'] ?? '')) ?: $current_user['username']; ?>
          <div class="side-avatar" title="<?= htmlspecialchars($dn) ?>"><?= htmlspecialchars(strtoupper(substr($dn, 0, 1))) ?></div>
          <div style="min-width:0;">
            <div style="font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;"><?= htmlspecialchars($dn) ?></div>
            <div style="font-size:11px;color:var(--gold);"><?= htmlspecialchars($current_user['tier']) ?> Tier</div>
          </div>
        </div>
        <form method="post" action="/client/auth/logout">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <button type="submit" class="btn btn-outline btn-sm" style="width:100%;" title="Sign Out"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg><span>Sign Out</span></button>
        </form>
      </div>
    </aside>
    <div class="main-pane">
      <header class="topbar">
        <div style="display:flex;align-items:center;gap:12px;">
          <button type="button" class="desk-side-toggle" title="Toggle Sidebar" aria-label="Toggle Sidebar">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/></svg>
          </button>
          <div style="font-weight:600;font-size:15px;"><?= htmlspecialchars($heading) ?></div>
        </div>
        <div style="display:flex;align-items:center;gap:10px;font-size:12px;color:var(--muted);">
          <?= nk_lang_switcher_html() ?>
          <span class="dot" style="width:6px;height:6px;color:var(--ok);"></span>
          <span class="mono"><?= htmlspecialchars(NK_CLIENT_VERSION) ?></span>
        </div>
      </header>
      <main class="content">
<?php
}

function nk_render_admin_shell_start(string $heading, int $user_count = 0, int $payload_count = 0, string $active_tab = 'overview'): void {
    global $current_user;
?>
  <div class="app-shell">
    <aside class="sidebar">
      <div style="display:flex;flex-direction:column;min-height:0;flex:1;">
        <div class="side-brand">
          <a href="/client/admin/overview" class="brand">
            <?= nk_brand_svg() ?>
            <div>NEXUS<span>ADMIN</span></div>
          </a>
          <button type="button" class="side-toggle" aria-label="Toggle menu" aria-expanded="false">
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
          </button>
        </div>
        <div class="side-body">
          <div class="side-lbl">Administration</div>
          <nav class="side-nav">
            <a class="side-link <?= $active_tab === 'overview' ? 'active' : '' ?>" href="/client/admin/overview" data-admin-tab="overview" title="Admin Overview">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg><span>Admin Overview</span></span>
            </a>
            <a class="side-link <?= $active_tab === 'users' ? 'active' : '' ?>" href="/client/admin/users" data-admin-tab="users" title="Users &amp; Keys">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg><span>Users &amp; Keys</span></span>
              <span class="mono" style="font-size:11px;opacity:0.85;"><?= $user_count ?></span>
            </a>
            <a class="side-link <?= $active_tab === 'payloads' ? 'active' : '' ?>" href="/client/admin/payloads" data-admin-tab="payloads" title="Server Payloads">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg><span>Server Payloads</span></span>
              <span class="mono" style="font-size:11px;opacity:0.85;"><?= $payload_count ?></span>
            </a>
            <a class="side-link <?= $active_tab === 'audit' ? 'active' : '' ?>" href="/client/admin/audit" data-admin-tab="audit" title="Global Audit">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg><span>Global Audit</span></span>
            </a>
          </nav>
          <div class="side-lbl">User Portal</div>
          <nav class="side-nav">
            <a class="side-link" href="/client/user/dashboard" title="Client Dashboard">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg><span>Client Dashboard</span></span>
            </a>
          </nav>
        </div>
      </div>
      <div class="side-foot">
        <div class="side-user">
          <div class="side-avatar" title="<?= htmlspecialchars($current_user['username']) ?>"><?= htmlspecialchars(strtoupper(substr($current_user['username'], 0, 1))) ?></div>
          <div style="min-width:0;">
            <div style="font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;"><?= htmlspecialchars($current_user['username']) ?></div>
            <div style="font-size:11px;color:var(--gold);">Administrator</div>
          </div>
        </div>
        <form method="post" action="/client/auth/logout">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
          <button type="submit" class="btn btn-outline btn-sm" style="width:100%;" title="Sign Out"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg><span>Sign Out</span></button>
        </form>
      </div>
    </aside>
    <div class="main-pane">
      <header class="topbar">
        <div style="display:flex;align-items:center;gap:12px;">
          <button type="button" class="desk-side-toggle" title="Toggle Sidebar" aria-label="Toggle Sidebar">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/></svg>
          </button>
          <div id="nkAdminHeading" style="font-weight:600;font-size:15px;"><?= htmlspecialchars($heading) ?></div>
        </div>
        <div style="display:flex;align-items:center;gap:10px;font-size:12px;color:var(--gold);font-weight:600;">
          <?= nk_lang_switcher_html() ?>
          <span class="dot" style="width:6px;height:6px;"></span>
          <span>Admin</span>
          <span class="mono" style="color:var(--muted);font-weight:500;">&middot; <?= htmlspecialchars(NK_CLIENT_VERSION) ?></span>
        </div>
      </header>
      <main class="content">
<?php
}

function nk_render_app_shell_end(): void {
?>
</main></div></div>
<script>
(function(){
  var shell=document.querySelector('.app-shell');
  try{
    if(shell&&localStorage.getItem('nk_sidebar_collapsed')==='1'){
      shell.classList.add('collapsed');
    }
  }catch(e){}
  document.querySelectorAll('.desk-side-toggle').forEach(function(btn){
    btn.addEventListener('click',function(){
      if(!shell)return;
      var col=shell.classList.toggle('collapsed');
      try{localStorage.setItem('nk_sidebar_collapsed',col?'1':'0');}catch(e){}
    });
  });
  document.querySelectorAll('.side-toggle').forEach(function(btn){
    btn.addEventListener('click',function(){
      var sb=btn.closest('.sidebar');
      if(!sb)return;
      var o=sb.classList.toggle('open');
      btn.setAttribute('aria-expanded',o?'true':'false');
    });
  });
})();
</script>
<?php nk_render_i18n_script(); ?>
</body></html>
<?php
}
