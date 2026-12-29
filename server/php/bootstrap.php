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

function nk_get_all_settings(): array {
    global $pdo;
    static $cache = null;
    if ($cache !== null) return $cache;
    $cache = [];
    try {
        foreach ($pdo->query('SELECT k, v FROM site_settings')->fetchAll() as $row) {
            $cache[(string)$row['k']] = (string)$row['v'];
        }
    } catch (Throwable $e) {}
    return $cache;
}

function nk_get_setting(string $key, string $default = ''): string {
    $all = nk_get_all_settings();
    return array_key_exists($key, $all) ? $all[$key] : $default;
}

function nk_set_setting(string $key, string $val): void {
    global $pdo;
    $pdo->prepare('INSERT OR REPLACE INTO site_settings (k, v, updated_at) VALUES (?, ?, ?)')
        ->execute([$key, $val, time()]);
}

function nk_send_telegram(string $text): bool {
    $token = trim(nk_get_setting('tg_bot_token'));
    $chat  = trim(nk_get_setting('tg_chat_id'));
    if ($token === '' || $chat === '' || !function_exists('curl_init')) return false;
    $ch = curl_init('https://api.telegram.org/bot' . rawurlencode($token) . '/sendMessage');
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 4,
        CURLOPT_POSTFIELDS     => http_build_query([
            'chat_id'    => $chat,
            'text'       => $text,
            'parse_mode' => 'HTML',
        ]),
    ]);
    $res = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    return $res !== false && $code >= 200 && $code < 300;
}

function nk_base32_decode(string $b32): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper(preg_replace('/[^A-Z2-7]/', '', $b32));
    $bits = '';
    for ($i = 0, $len = strlen($b32); $i < $len; $i++) {
        $pos = strpos($alphabet, $b32[$i]);
        if ($pos === false) continue;
        $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    for ($i = 0; $i + 8 <= strlen($bits); $i += 8) {
        $out .= chr(bindec(substr($bits, $i, 8)));
    }
    return $out;
}

function nk_totp_generate_secret(int $len = 16): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $s = '';
    for ($i = 0; $i < $len; $i++) {
        $s .= $alphabet[random_int(0, 31)];
    }
    return $s;
}

function nk_totp_code(string $secret, int $time_slice): string {
    $key = nk_base32_decode($secret);
    if ($key === '') return '';
    $time = pack('N*', 0) . pack('N*', $time_slice);
    $hm = hash_hmac('sha1', $time, $key, true);
    $offset = ord(substr($hm, -1)) & 0x0F;
    $part = substr($hm, $offset, 4);
    $val = unpack('N', $part)[1] & 0x7FFFFFFF;
    return str_pad((string)($val % 1000000), 6, '0', STR_PAD_LEFT);
}

function nk_totp_verify(string $secret, string $code, int $window = 1): bool {
    $code = preg_replace('/\D/', '', $code);
    if (strlen($code) !== 6 || $secret === '') return false;
    $slice = (int)floor(time() / 30);
    for ($i = -$window; $i <= $window; $i++) {
        if (hash_equals(nk_totp_code($secret, $slice + $i), $code)) {
            return true;
        }
    }
    return false;
}

function nk_b64url_encode(string $bin): string {
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function nk_b64url_decode(string $str): string {
    $pad = strlen($str) % 4;
    if ($pad) $str .= str_repeat('=', 4 - $pad);
    $res = base64_decode(strtr($str, '-_', '+/'), true);
    return $res === false ? '' : $res;
}

$current_user = null;
if (!empty($_SESSION['nk_uid'])) {
    $stmt = $pdo->prepare('SELECT id, username, display_name, email, discord, license_key, tier, role, created_by, tier_expires_at, hwid, status, client_hash, last_login, created_at, totp_enabled, totp_secret, recovery_codes, notify_email_login, notify_telegram, api_token, session_version, hwid_reset_count, hwid_reset_date FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([(int)$_SESSION['nk_uid']]);
    $current_user = $stmt->fetch() ?: null;
    $sv_ok = !$current_user || !isset($_SESSION['nk_sv']) || (int)$_SESSION['nk_sv'] === (int)($current_user['session_version'] ?? 1);
    if (!$current_user || $current_user['status'] !== 'active' || !$sv_ok) {
        unset($_SESSION['nk_uid'], $_SESSION['nk_sv']);
        $current_user = null;
    }
}
function nk_user_role(?array $u): string {
    if (!$u) return 'user';
    if (($u['username'] ?? '') === 'hoducminh') return 'super_admin';
    $r = strtolower(trim((string)($u['role'] ?? '')));
    if (in_array($r, ['super_admin', 'admin', 'reseller', 'user'], true)) return $r;
    if (($u['username'] ?? '') === 'mmovn1') return 'admin';
    return 'user';
}

function nk_role_rank(string $role): int {
    return match ($role) {
        'super_admin' => 4,
        'admin'       => 3,
        'reseller'    => 2,
        default       => 1,
    };
}

function nk_role_label(string $role): string {
    return match ($role) {
        'super_admin' => function_exists('nk_t') ? nk_t('Super Admin', 'Super Admin') : 'Super Admin',
        'admin'       => function_exists('nk_t') ? nk_t('Admin', 'Admin') : 'Admin',
        'reseller'    => function_exists('nk_t') ? nk_t('Reseller', 'Đại lý') : 'Đại lý',
        default       => function_exists('nk_t') ? nk_t('Member', 'Thành viên') : 'Thành viên',
    };
}

function nk_allowed_admin_tabs(?array $u): array {
    $role = nk_user_role($u);
    if ($role === 'super_admin') {
        return ['overview', 'users', 'payloads', 'site', 'contact', 'api', 'bot', 'cron', 'audit'];
    }
    if ($role === 'admin') {
        return ['overview', 'users', 'payloads', 'audit'];
    }
    if ($role === 'reseller') {
        return ['overview', 'users'];
    }
    return [];
}

function nk_assignable_roles(?array $actor): array {
    $role = nk_user_role($actor);
    if ($role === 'super_admin') return ['admin', 'reseller', 'user'];
    if ($role === 'admin')       return ['reseller', 'user'];
    if ($role === 'reseller')    return ['user'];
    return [];
}

function nk_can_manage_target(?array $actor, ?array $target): bool {
    if (!$actor || !$target) return false;
    if (($target['username'] ?? '') === 'hoducminh') return false;
    $actorRole  = nk_user_role($actor);
    $targetRole = nk_user_role($target);
    if ($actorRole === 'super_admin') {
        return (int)($actor['id'] ?? 0) !== (int)($target['id'] ?? -1);
    }
    if ($actorRole === 'admin') {
        return in_array($targetRole, ['reseller', 'user'], true);
    }
    if ($actorRole === 'reseller') {
        return $targetRole === 'user' && (int)($target['created_by'] ?? 0) === (int)($actor['id'] ?? -1);
    }
    return false;
}

$nk_role        = nk_user_role($current_user);
$is_super_admin = ($current_user && $nk_role === 'super_admin');
$is_sub_admin   = ($current_user && $nk_role === 'admin');
$is_reseller    = ($current_user && $nk_role === 'reseller');
$is_admin       = ($current_user && nk_role_rank($nk_role) >= 2);

if (nk_get_setting('maintenance_mode', '0') === '1' && !$is_admin) {
    $script = basename((string)($_SERVER['SCRIPT_NAME'] ?? ''));
    if (!in_array($script, ['login.php', 'logout.php', 'api.php'], true)) {
        http_response_code(503);
        header('Retry-After: 300');
        $mmsg = nk_get_setting('maintenance_message', 'System is undergoing scheduled maintenance. Please check back shortly.');
        $sname = nk_get_setting('site_name', 'NexusKing');
        ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Maintenance — <?= htmlspecialchars($sname) ?></title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600&family=Space+Grotesk:wght@600;700&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --gold: #C8A45D;
    --gold-hov: #E2BE74;
    --text: #EEF1F7;
    --muted: #9BA7BD;
  }
  body {
    min-height: 100dvh;
    background: radial-gradient(ellipse 130% 75% at 50% 0%, #111B38 0%, #090E1E 54%, #070A15 100%);
    color: var(--text);
    font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    overflow: hidden;
    position: relative;
    -webkit-font-smoothing: antialiased;
  }
  .nk-m-glow {
    position: fixed;
    width: 480px;
    height: 480px;
    border-radius: 50%;
    filter: blur(110px);
    pointer-events: none;
    z-index: 0;
  }
  .nk-m-glow-1 { top: -140px; left: -100px; background: rgba(61, 126, 174, 0.22); }
  .nk-m-glow-2 { bottom: -160px; right: -100px; background: rgba(200, 164, 93, 0.14); }
  .nk-m-card {
    position: relative;
    z-index: 1;
    width: 100%;
    max-width: 440px;
    padding: 36px 28px 30px;
    border-radius: 18px;
    background: linear-gradient(160deg, rgba(24, 36, 66, 0.52), rgba(11, 17, 34, 0.72));
    backdrop-filter: blur(22px) saturate(150%);
    -webkit-backdrop-filter: blur(22px) saturate(150%);
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.12);
    text-align: center;
    animation: nkMIn 0.45s cubic-bezier(0.22, 1, 0.36, 1) both;
  }
  @keyframes nkMIn {
    from { opacity: 0; transform: translateY(14px) scale(0.98); }
    to { opacity: 1; transform: translateY(0) scale(1); }
  }
  /* From Uiverse.io by maxyme_2567 - https://uiverse.io/maxyme_2567/honest-warthog-95
     MIT License, Copyright (c) maxyme_2567 (maxyme jarrier) */
  .nk-m-planet-wrap {
    position: fixed;
    inset: 0;
    z-index: 0;
    display: grid;
    place-items: center;
    pointer-events: none;
    overflow: hidden;
    opacity: 0.72;
  }
  .nk-m-planet {
    font-size: max(1.9vw, 2.4vh);
    position: relative;
    width: 62em;
    height: 28em;
    background:
      linear-gradient(
          90deg,
          transparent 55em,
          #a3aeccd0 55em 56em,
          transparent 56em
        )
        0 2em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 36em,
          #3d4d74 36em 37em,
          transparent 37em 41em,
          #3d4d74 41em 42em,
          transparent 42em 46em,
          #3d4d74 46em 47em,
          transparent 47em 53em,
          #3d4d74d0 53em 54em,
          transparent 54em
        )
        0 3em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 20em,
          #a3aeccd0 20em 21em,
          transparent 21em 32em,
          #3d4d74 32em 33em,
          transparent 33em 49em,
          #a3aeccd0 49em 50em,
          #3d4d74 50em 51em,
          transparent 51em
        )
        0 4em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 17em,
          #3d4d74 17em 18em,
          transparent 18em 22em,
          #3d4d74 22em 23em,
          transparent 23em
        )
        0 5em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 12em,
          #3d4d74 12em 14em,
          transparent 14em 17em,
          #c1b082 17em 18em,
          #a17c4c 18em 20em,
          #68799e 20em 25em,
          transparent 25em 53em,
          #3d4d74 53em 54em,
          transparent 54em
        )
        0 6em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 8em,
          #3d4d74 8em 9em,
          transparent 9em 15em,
          #c1b082 15em 16em,
          #a17c4c 16em 17em,
          transparent 17em 18em,
          #c1b082 18em 19em,
          #a17c4c 19em 20em,
          #68799e 20em 22em,
          transparent 22em 41em,
          #3d4d74 41em 42em,
          transparent 42em 50em,
          #a3aeccd0 50em 51em,
          transparent 51em 54em,
          #7584a8 54em 55em,
          transparent 55em
        )
        0 7em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 4em,
          #a3aeccd0 4em 5em,
          transparent 5em 15em,
          #a17c4c 15em 16em,
          transparent 16em 17em,
          #a17c4c 17em 18em,
          #68799e 18em 19em,
          #c1b082 19em 20em,
          #a17c4c 20em 21em,
          #c1b082 21em 22em,
          transparent 22em 45em,
          #3d4d74 45em 46em,
          transparent 46em
        )
        0 8em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 4em,
          #3d4d74 4em 5em,
          transparent 5em 14em,
          #f3e0ac 14em 15em,
          #94a5ca 15em 16em,
          #c1b082 16em 17em,
          #68799e 17em 18em,
          #c1b082 18em 20em,
          transparent 20em 49em,
          #3d4d74 49em 50em,
          transparent 50em
        )
        0 9em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 12em,
          #7584a8 12em 13em,
          transparent 13em 14em,
          #f3e0ac 14em 15em,
          #94a5ca 15em 16em,
          #d1a872 16em 17em,
          transparent 17em 18em,
          #d1a872 18em 19em,
          transparent 19em 53em,
          #3d4d74 53em 54em,
          transparent 54em
        )
        0 10em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 5em,
          #f4fcffe6 5em 6em,
          transparent 6em 14em,
          #3d4d74 14em 15em,
          #d1a872 15em 16em,
          #f3e0ac 16em 17em,
          #94a5ca 17em 18em,
          #d1a872 18em 19em,
          transparent 19em 40em,
          #68799e 40em 41em,
          #c1b082 41em 42em,
          transparent 42em 52em,
          #7584a8 52em 53em,
          transparent 53em 57em,
          #3d4d74d0 57em 58em,
          transparent 58em
        )
        0 11em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 2em,
          #7584a8 2em 3em,
          transparent 3em 15em,
          #f3e0ac 15em 16em,
          #94a5ca 16em 17em,
          #d1a872 17em 18em,
          #f3e0ac 18em 20em,
          transparent 20em 41em,
          #c1b082 41em 42em,
          #a17c4c 42em 43em,
          transparent 43em 56em,
          #3d4d74 56em 57em,
          transparent 57em
        )
        0 12em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 16em,
          #f3e0ac 16em 17em,
          #94a5ca 17em 18em,
          #d1a872 18em 19em,
          #f3e0ac 19em 21em,
          transparent 21em 40em,
          #c1b082 40em 42em,
          #a17c4c 42em 43em,
          #68799e 43em 44em,
          #c1b082 44em 45em,
          transparent 45em
        )
        0 13em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 11em,
          #3d4d74 11em 12em,
          transparent 12em 17em,
          #f3e0ac 17em 18em,
          #94a5ca 18em 19em,
          #d1a872 19em 20em,
          #f3e0ac 20em 22em,
          transparent 22em 41em,
          #c1b082 41em 43em,
          #a17c4c 43em 44em,
          #68799e 44em 45em,
          #c1b082 45em 46em,
          transparent 46em 50em,
          #7584a8 50em 51em,
          transparent 51em 59em,
          #3d4d74 59em 60em,
          transparent 60em
        )
        0 14em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 4em,
          #7584a8 4em 5em,
          transparent 5em 19em,
          #d1a872 19em 20em,
          #f3e0ac 20em 21em,
          transparent 21em 42em,
          #c1b082 42em 44em,
          #a17c4c 44em 45em,
          #68799e 45em 46em,
          #c1b082 46em 47em,
          transparent 47em
        )
        0 15em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 8em,
          #7584a8 8em 9em,
          transparent 9em 16em,
          #a3aeccd0 16em 17em,
          transparent 17em 20em,
          #f1db9e 20em 21em,
          #8296c1 21em 22em,
          transparent 22em 43em,
          #a17c4c 43em 44em,
          #68799e 44em 45em,
          #c1b082 45em 46em,
          #a17c4c 46em 47em,
          #3d4d74 47em 48em,
          transparent 48em 59em,
          #7584a8 59em 60em,
          transparent 60em
        )
        0 16em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 43em,
          #a17c4c 43em 44em,
          transparent 44em 45em,
          #a17c4c 45em 46em,
          #68799e 46em 47em,
          #c1b082 47em 48em,
          transparent 48em 52em,
          #3d4d74d0 52em 53em,
          transparent 53em
        )
        0 17em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 11em,
          #7584a8 11em 12em,
          transparent 12em 42em,
          #f1db9e 42em 44em,
          #8296c1 44em 45em,
          #f1db9e 45em 46em,
          #68799e 46em 47em,
          #c1b082 47em 48em,
          transparent 48em 56em,
          #3d4d74d0 56em 57em,
          transparent 57em
        )
        0 18em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 13em,
          #a3aeccd0 13em 14em,
          transparent 14em 15em,
          #7584a8 15em 16em,
          transparent 16em 40em,
          #f1db9e 40em 41em,
          #c99a5b 41em 42em,
          #f1db9e 42em 43em,
          #8296c1 43em 44em,
          #c99a5b 44em 45em,
          transparent 45em 46em,
          #c99a5b 46em 47em,
          transparent 47em 49em,
          #3d4d74 49em 50em,
          transparent 50em 57em,
          #7584a8 57em 58em,
          transparent 58em
        )
        0 19em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 19em,
          #7584a8 19em 20em,
          transparent 20em 40em,
          #8296c1 40em 42em,
          #c99a5b 42em 43em,
          #f1db9e 43em 44em,
          transparent 44em 45em,
          #c99a5b 45em 46em,
          #f1db9e 46em 47em,
          transparent 47em 49em,
          #7584a8 49em 50em,
          transparent 50em 52em,
          #7584a8 52em 53em,
          transparent 53em 55em,
          #a3aeccd0 55em 56em,
          transparent 56em
        )
        0 20em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 7em,
          #7584a8 7em 8em,
          transparent 8em 37em,
          #8296c1 37em 42em,
          #c99a5b 42em 44em,
          #f1db9e 44em 45em,
          transparent 45em 48em,
          #7584a8 48em 49em,
          transparent 49em
        )
        0 21em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 41em,
          #7584a8 41em 42em,
          transparent 42em 46em,
          #7584a8 46em 47em,
          transparent 47em
        )
        0 22em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 10em,
          #7584a8 10em 11em,
          transparent 11em 28em,
          #7584a8 28em 29em,
          transparent 29em
        )
        0 23em/62em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 1em,
          #a3aeccd0 1em 2em,
          transparent 2em 14em,
          #7584a8 14em 15em,
          transparent 15em 19em,
          #7584a8 19em 20em,
          transparent 20em 24em,
          #7584a8 24em 25em,
          transparent 25em 54em,
          #3d4d74d0 54em 55em,
          transparent 55em
        )
        0 24em/62em 1em no-repeat,
      linear-gradient(90deg, transparent 5em, #f4fcffe6 5em 6em, transparent 6em)
        0 26em/62em 1em no-repeat;
  }
  .nk-m-planet::before {
    content: "";
    position: absolute;
    left: 21em;
    top: 4em;
    width: 20em;
    height: 20em;
    clip-path: polygon(
      6em 1em,
      6em 2em,
      4em 2em,
      4em 3em,
      3em 3em,
      3em 4em,
      2em 4em,
      2em 5em,
      2em 5em,
      2em 6em,
      1em 6em,
      1em 7em,
      1em 7em,
      1em 8em,
      1em 8em,
      1em 9em,
      1em 9em,
      1em 10em,
      1em 10em,
      1em 11em,
      1em 11em,
      1em 12em,
      1em 12em,
      1em 13em,
      1em 13em,
      1em 14em,
      2em 14em,
      2em 15em,
      2em 15em,
      2em 16em,
      3em 16em,
      3em 17em,
      4em 17em,
      4em 18em,
      6em 18em,
      6em 19em,
      14em 19em,
      14em 18em,
      16em 18em,
      16em 17em,
      17em 17em,
      17em 16em,
      18em 16em,
      18em 15em,
      18em 15em,
      18em 14em,
      19em 14em,
      19em 13em,
      19em 13em,
      19em 12em,
      19em 12em,
      19em 11em,
      19em 11em,
      19em 10em,
      19em 10em,
      19em 9em,
      19em 9em,
      19em 8em,
      19em 8em,
      19em 7em,
      19em 7em,
      19em 6em,
      18em 6em,
      18em 5em,
      18em 5em,
      18em 4em,
      17em 4em,
      17em 3em,
      16em 3em,
      16em 2em,
      14em 2em,
      14em 1em
    );
    background:
      linear-gradient(
          90deg,
          transparent 6em,
          #ffffff24 6em 8em,
          transparent 8em 9em,
          #ffffff24 9em 10em,
          transparent 10em
        )
        0 1em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 4em,
          #ffffff24 4em 9em,
          transparent 9em 10em,
          #ffffff24 10em 11em,
          transparent 11em 15em,
          #01041180 15em 16em,
          transparent 16em
        )
        0 2em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 3em,
          #ffffff24 3em 10em,
          transparent 10em 11em,
          #ffffff24 11em 12em,
          transparent 12em 16em,
          #01041180 16em 17em,
          transparent 17em
        )
        0 3em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 2em,
          #ffffff24 2em 11em,
          transparent 11em 15em,
          #01041180 15em 17em,
          #010411cc 17em 18em,
          transparent 18em
        )
        0 4em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 2em,
          #ffffff24 2em 10em,
          transparent 10em 16em,
          #01041180 16em 18em,
          transparent 18em
        )
        0 5em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 2em,
          #ffffff24 2em 9em,
          transparent 9em 10em,
          #ffffff24 10em 11em,
          transparent 11em 15em,
          #01041180 15em 17em,
          #010411cc 17em 19em,
          transparent 19em
        )
        0 6em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 1em,
          #ffffff24 1em 10em,
          transparent 10em 16em,
          #01041180 16em 18em,
          #010411cc 18em 19em,
          transparent 19em
        )
        0 7em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 2em,
          #ffffff24 2em 7em,
          transparent 7em 8em,
          #ffffff24 8em 9em,
          transparent 9em 15em,
          #01041180 15em 17em,
          #010411cc 17em 19em,
          transparent 19em
        )
        0 8em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 1em,
          #ffffff24 1em 8em,
          transparent 8em 9em,
          #ffffff24 9em 10em,
          transparent 10em 16em,
          #01041180 16em 18em,
          #010411cc 18em 19em,
          transparent 19em
        )
        0 9em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 2em,
          #ffffff24 2em 3em,
          transparent 3em 4em,
          #ffffff24 4em 5em,
          transparent 5em 6em,
          #ffffff24 6em 7em,
          transparent 7em 15em,
          #01041180 15em 17em,
          #010411cc 17em 19em,
          transparent 19em
        )
        0 10em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 1em,
          #d1a872 1em 2em,
          transparent 2em 3em,
          #ffffff24 3em 4em,
          transparent 4em 5em,
          #ffffff24 5em 6em,
          transparent 6em 7em,
          #ffffff24 7em 8em,
          transparent 8em 14em,
          #01041180 14em 17em,
          #010411cc 17em 19em,
          transparent 19em
        )
        0 11em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 1em,
          #c99a5b 1em 2em,
          #f1db9e 2em 4em,
          transparent 4em 13em,
          #01041180 13em 15em,
          #010411cc 15em 19em,
          transparent 19em
        )
        0 12em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 1em,
          #d1a872 1em 2em,
          transparent 2em 3em,
          #c99a5b 3em 4em,
          #f1db9e 4em 6em,
          transparent 6em 12em,
          #01041180 12em 16em,
          #010411cc 16em 19em,
          transparent 19em
        )
        0 13em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 3em,
          #f1db9e 3em 4em,
          #8296c1 4em 5em,
          #c99a5b 5em 6em,
          #8296c1 6em 7em,
          #c99a5b 7em 8em,
          #f1db9e 8em 9em,
          #01041180 9em 10em,
          transparent 10em 11em,
          #01041180 11em 15em,
          #010411cc 15em 18em,
          transparent 18em
        )
        0 14em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 2em,
          #01041180 2em 3em,
          transparent 3em 6em,
          #c99a5b 6em 7em,
          transparent 7em 8em,
          #c99a5b 8em 9em,
          #8296c1 9em 10em,
          #f1db9e 10em 11em,
          #c99a5b 11em 12em,
          #f1db9e 12em 14em,
          #010411cc 14em 18em,
          transparent 18em
        )
        0 15em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 3em,
          #7584a8 3em 4em,
          #01041180 4em 6em,
          transparent 6em 7em,
          #01041180 7em 9em,
          #c99a5b 9em 10em,
          #8296c1 10em 11em,
          #f1db9e 11em 12em,
          #c99a5b 12em 14em,
          #8296c1 14em 15em,
          #010411cc 15em 17em,
          transparent 17em
        )
        0 16em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 4em,
          #01041180 4em 7em,
          #7584a8 7em 8em,
          #01041180 8em 10em,
          #010411cc 10em 12em,
          #7584a8 12em 13em,
          #f1db9e 13em 14em,
          #c99a5b 14em 16em,
          transparent 16em
        )
        0 17em/20em 1em no-repeat,
      linear-gradient(
          90deg,
          transparent 6em,
          #010411cc 6em 11em,
          #7584a8 11em 12em,
          #010411cc 12em 14em,
          transparent 14em
        )
        0 18em/20em 1em no-repeat,
      linear-gradient(90deg, #e5eaf3) 0 0em/40em 1em repeat-x,
      linear-gradient(90deg, #e5eaf3) 0 1em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #3c698c 1em,
          #8296c1 1em 3em,
          #e5eaf3 3em 6em,
          #1d3550 6em 8em,
          #3c698c 8em 9em,
          #1d3550 9em 13em,
          #3c698c 13em 14em,
          #e5eaf3 14em 17em,
          #698cbc 17em 18em,
          #8296c1 18em 20em,
          #e5eaf3 20em 26em,
          #1d3550 26em 27em,
          #e5eaf3 27em 29em,
          #3c698c 29em 32em,
          #698cbc 32em 33em,
          #3c698c 33em 34em,
          #1d3550 34em 36em,
          #3c698c 36em 37em,
          #1d3550 37em
        )
        0 2em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #3c698c 2em,
          #698cbc 2em 3em,
          #3c698c 3em 4em,
          #1d3550 4em 5em,
          #3c698c 5em 6em,
          #1d3550 6em 7em,
          #3c698c 7em 8em,
          #698cbc 8em 9em,
          #8296c1 9em 11em,
          #3c698c 11em 12em,
          #698cbc 12em 13em,
          #3c698c 13em 14em,
          #698cbc 14em 15em,
          #e5eaf3 15em 17em,
          #8296c1 17em 18em,
          #e5eaf3 18em 19em,
          #8296c1 19em 20em,
          #698cbc 20em 21em,
          #8296c1 21em 23em,
          #698cbc 23em 27em,
          #1d3550 27em 28em,
          #e5eaf3 28em 32em,
          #1d3550 32em 33em,
          #698cbc 33em 34em,
          #1d3550 34em 36em,
          #698cbc 36em 37em,
          #e5eaf3 37em 38em,
          #8296c1 38em 39em,
          #1d3550 39em
        )
        0 3em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #698cbc 1em,
          #1d3550 1em 5em,
          #8296c1 5em 6em,
          #e5eaf3 6em 7em,
          #698cbc 7em 8em,
          #8296c1 8em 10em,
          #e5eaf3 10em 11em,
          #698cbc 11em 13em,
          #1d3550 13em 15em,
          #698cbc 15em 16em,
          #e5eaf3 16em 21em,
          #3c698c 21em 22em,
          #1d3550 22em 23em,
          #8296c1 23em 24em,
          #e5eaf3 24em 26em,
          #3c698c 26em 27em,
          #8296c1 27em 29em,
          #e5eaf3 29em 31em,
          #698cbc 31em 32em,
          #3c698c 32em 33em,
          #698cbc 33em 34em,
          #3c698c 34em 35em,
          #1d3550 35em 36em,
          #698cbc 36em 37em,
          #8296c1 37em 39em,
          #698cbc 39em
        )
        0 4em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #698cbc 1em,
          #1d3550 1em 4em,
          #3c698c 4em 5em,
          #698cbc 5em 6em,
          #e5eaf3 6em 8em,
          #8296c1 8em 11em,
          #3c698c 11em 13em,
          #1d3550 13em 15em,
          #698cbc 15em 16em,
          #8296c1 16em 17em,
          #e5eaf3 17em 21em,
          #3c698c 21em 22em,
          #1d3550 22em 23em,
          #698cbc 23em 24em,
          #8296c1 24em 26em,
          #1d3550 26em 27em,
          #698cbc 27em 28em,
          #8296c1 28em 29em,
          #698cbc 29em 33em,
          #8296c1 33em 34em,
          #3c698c 34em 35em,
          #1d3550 35em 36em,
          #3c698c 36em 38em,
          #8296c1 38em 39em,
          #698cbc 39em
        )
        0 5em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #1d3550 2em,
          #3c698c 2em 3em,
          #1d3550 3em 5em,
          #698cbc 5em 7em,
          #8296c1 7em 8em,
          #e5eaf3 8em 9em,
          #3c698c 9em 11em,
          #1d3550 11em 12em,
          #698cbc 12em 13em,
          #1d3550 13em 16em,
          #698cbc 16em 17em,
          #8296c1 17em 18em,
          #698cbc 18em 20em,
          #8296c1 20em 21em,
          #698cbc 21em 22em,
          #1d3550 22em 23em,
          #e5eaf3 23em 24em,
          #8296c1 24em 25em,
          #698cbc 25em 26em,
          #1d3550 26em 27em,
          #3c698c 27em 28em,
          #1d3550 28em 29em,
          #3c698c 29em 31em,
          #8296c1 31em 33em,
          #e5eaf3 33em 34em,
          #8296c1 34em 35em,
          #3c698c 35em 36em,
          #1d3550 36em 38em,
          #3c698c 38em 39em,
          #1d3550 39em
        )
        0 6em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #1d3550 1em,
          #3c698c 1em 2em,
          #1d3550 2em 3em,
          #3c698c 3em 4em,
          #1d3550 4em 5em,
          #698cbc 5em 6em,
          #3c698c 6em 7em,
          #e5eaf3 7em 12em,
          #8296c1 12em 13em,
          #1d3550 13em 17em,
          #3c698c 17em 18em,
          #1d3550 18em 19em,
          #8296c1 19em 21em,
          #698cbc 21em 22em,
          #e5eaf3 22em 24em,
          #698cbc 24em 27em,
          #1d3550 27em 30em,
          #698cbc 30em 31em,
          #8296c1 31em 32em,
          #e5eaf3 32em 33em,
          #8296c1 33em 34em,
          #e5eaf3 34em 35em,
          #1d3550 35em
        )
        0 7em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #1d3550 5em,
          #3c698c 5em 6em,
          #698cbc 6em 7em,
          #e5eaf3 7em 8em,
          #8296c1 8em 9em,
          #3c698c 9em 10em,
          #1d3550 10em 12em,
          #8296c1 12em 13em,
          #1d3550 13em 14em,
          #698cbc 14em 17em,
          #1d3550 17em 19em,
          #3c698c 19em 21em,
          #8296c1 21em 22em,
          #e5eaf3 22em 24em,
          #3c698c 24em 25em,
          #1d3550 25em 26em,
          #3c698c 26em 28em,
          #1d3550 28em 29em,
          #3c698c 29em 30em,
          #698cbc 30em 34em,
          #8296c1 34em 35em,
          #698cbc 35em 36em,
          #3c698c 36em 38em,
          #1d3550 38em
        )
        0 8em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #698cbc 1em,
          #1d3550 1em 3em,
          #e5eaf3 3em 4em,
          #1d3550 4em 5em,
          #8296c1 5em 7em,
          #e5eaf3 7em 8em,
          #1d3550 8em 11em,
          #3c698c 11em 12em,
          #e5eaf3 12em 13em,
          #698cbc 13em 14em,
          #e5eaf3 14em 16em,
          #8296c1 16em 17em,
          #698cbc 17em 19em,
          #1d3550 19em 21em,
          #8296c1 21em 23em,
          #e5eaf3 23em 24em,
          #1d3550 24em 27em,
          #698cbc 27em 28em,
          #3c698c 28em 30em,
          #698cbc 30em 31em,
          #1d3550 31em 32em,
          #3c698c 32em 33em,
          #8296c1 33em 35em,
          #e5eaf3 35em 38em,
          #3c698c 38em
        )
        0 9em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #698cbc 1em,
          #3c698c 1em 2em,
          #e5eaf3 2em 5em,
          #8296c1 5em 8em,
          #1d3550 8em 11em,
          #3c698c 11em 12em,
          #e5eaf3 12em 13em,
          #8296c1 13em 14em,
          #e5eaf3 14em 16em,
          #8296c1 16em 17em,
          #698cbc 17em 19em,
          #1d3550 19em 21em,
          #8296c1 21em 22em,
          #e5eaf3 22em 23em,
          #3c698c 23em 25em,
          #1d3550 25em 27em,
          #698cbc 27em 29em,
          #3c698c 29em 31em,
          #1d3550 31em 32em,
          #e5eaf3 32em 33em,
          #8296c1 33em 34em,
          #698cbc 34em 35em,
          #e5eaf3 35em 39em,
          #698cbc 39em
        )
        0 10em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #3c698c 1em,
          #1d3550 1em 2em,
          #698cbc 2em 3em,
          #3c698c 3em 4em,
          #8296c1 4em 5em,
          #698cbc 5em 6em,
          #e5eaf3 6em 7em,
          #3c698c 7em 9em,
          #698cbc 9em 11em,
          #1d3550 11em 12em,
          #3c698c 12em 13em,
          #698cbc 13em 14em,
          #8296c1 14em 16em,
          #698cbc 16em 17em,
          #3c698c 17em 18em,
          #1d3550 18em 21em,
          #698cbc 21em 22em,
          #8296c1 22em 24em,
          #698cbc 24em 25em,
          #1d3550 25em 27em,
          #8296c1 27em 28em,
          #3c698c 28em 29em,
          #e5eaf3 29em 34em,
          #3c698c 34em 35em,
          #8296c1 35em 36em,
          #e5eaf3 36em 38em,
          #8296c1 38em 39em,
          #3c698c 39em
        )
        0 11em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #698cbc 2em,
          #1d3550 2em 3em,
          #8296c1 3em 4em,
          #698cbc 4em 5em,
          #3c698c 5em 6em,
          #698cbc 6em 7em,
          #1d3550 7em 9em,
          #8296c1 9em 11em,
          #1d3550 11em 12em,
          #3c698c 12em 13em,
          #1d3550 13em 15em,
          #8296c1 15em 16em,
          #e5eaf3 16em 17em,
          #698cbc 17em 18em,
          #1d3550 18em 19em,
          #3c698c 19em 20em,
          #1d3550 20em 22em,
          #3c698c 22em 23em,
          #8296c1 23em 24em,
          #698cbc 24em 25em,
          #1d3550 25em 27em,
          #698cbc 27em 28em,
          #3c698c 28em 29em,
          #1d3550 29em 30em,
          #e5eaf3 30em 34em,
          #3c698c 34em 35em,
          #8296c1 35em 36em,
          #e5eaf3 36em 39em,
          #1d3550 39em
        )
        0 12em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #698cbc 1em,
          #3c698c 1em 2em,
          #1d3550 2em 4em,
          #698cbc 4em 7em,
          #3c698c 7em 8em,
          #1d3550 8em 9em,
          #3c698c 9em 10em,
          #1d3550 10em 15em,
          #698cbc 15em 16em,
          #8296c1 16em 17em,
          #3c698c 17em 19em,
          #1d3550 19em 20em,
          #3c698c 20em 21em,
          #1d3550 21em 22em,
          #698cbc 22em 23em,
          #8296c1 23em 25em,
          #1d3550 25em 27em,
          #3c698c 27em 28em,
          #698cbc 28em 29em,
          #3c698c 29em 30em,
          #e5eaf3 30em 31em,
          #698cbc 31em 32em,
          #e5eaf3 32em 34em,
          #3c698c 34em 35em,
          #8296c1 35em 38em,
          #698cbc 38em
        )
        0 13em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #8296c1 1em,
          #1d3550 1em 4em,
          #3c698c 4em 5em,
          #698cbc 5em 6em,
          #8296c1 6em 7em,
          #3c698c 7em 8em,
          #1d3550 8em 11em,
          #3c698c 11em 12em,
          #e5eaf3 12em 13em,
          #1d3550 13em 16em,
          #3c698c 16em 17em,
          #1d3550 17em 20em,
          #3c698c 20em 22em,
          #698cbc 22em 23em,
          #8296c1 23em 24em,
          #698cbc 24em 25em,
          #3c698c 25em 26em,
          #1d3550 26em 29em,
          #3c698c 29em 33em,
          #8296c1 33em 35em,
          #e5eaf3 35em 37em,
          #8296c1 37em
        )
        0 14em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #e5eaf3 1em,
          #1d3550 1em 4em,
          #3c698c 4em 6em,
          #698cbc 6em 7em,
          #1d3550 7em 20em,
          #698cbc 20em 21em,
          #8296c1 21em 22em,
          #3c698c 22em 25em,
          #698cbc 25em 26em,
          #1d3550 26em 29em,
          #3c698c 29em 30em,
          #698cbc 30em 33em,
          #e5eaf3 33em 36em,
          #8296c1 36em 37em,
          #698cbc 37em
        )
        0 15em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #8296c1 1em,
          #3c698c 1em 2em,
          #1d3550 2em 3em,
          #3c698c 3em 4em,
          #698cbc 4em 7em,
          #8296c1 7em 8em,
          #698cbc 8em 9em,
          #3c698c 9em 10em,
          #1d3550 10em 11em,
          #698cbc 11em 12em,
          #1d3550 12em 14em,
          #3c698c 14em 15em,
          #698cbc 15em 16em,
          #1d3550 16em 18em,
          #3c698c 18em 22em,
          #1d3550 22em 24em,
          #698cbc 24em 25em,
          #3c698c 25em 26em,
          #698cbc 26em 27em,
          #8296c1 27em 28em,
          #1d3550 28em 29em,
          #3c698c 29em 30em,
          #698cbc 30em 33em,
          #3c698c 33em 34em,
          #698cbc 34em 35em,
          #3c698c 35em 36em,
          #1d3550 36em 38em,
          #8296c1 38em
        )
        0 16em/40em 1em repeat-x,
      linear-gradient(
          90deg,
          #698cbc 1em,
          #3c698c 1em 2em,
          #1d3550 2em 5em,
          #3c698c 5em 6em,
          #698cbc 6em 7em,
          #8296c1 7em 8em,
          #3c698c 8em 9em,
          #698cbc 9em 10em,
          #8296c1 10em 12em,
          #3c698c 12em 16em,
          #1d3550 16em 20em,
          #3c698c 20em 21em,
          #1d3550 21em 24em,
          #e5eaf3 24em 28em,
          #8296c1 28em 29em,
          #698cbc 29em 30em,
          #3c698c 30em 31em,
          #1d3550 31em 39em,
          #698cbc 39em
        )
        0 17em/40em 1em repeat-x,
      linear-gradient(90deg, #e5eaf3) 0 18em/40em 1em repeat-x,
      linear-gradient(90deg, #e5eaf3) 0 19em/40em 1em repeat-x;
    background-color: #1d3550;
    animation: nkMPlanetSpin 4s steps(40) infinite;
  }
  .nk-m-planet::after {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    width: 1em;
    height: 1em;
    pointer-events: none;
    animation: nkMMoons 6s step-end infinite;
  }
  
  @keyframes nkMPlanetSpin {
    to {
      background-position-x: 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        40em, 40em, 40em, 40em, 40em, 40em, 40em, 40em, 40em, 40em, 40em, 40em,
        40em, 40em, 40em, 40em, 40em, 40em, 40em, 40em;
    }
  }
  
  @keyframes nkMMoons {
    0% {
      box-shadow:
        45em 21em 0 #d4d6dd,
        45em 23em 0 #6b6e7a,
        45em 22em 0 #c2c4cf,
        44em 22em 0 #c2c4cf,
        46em 22em 0 #c2c4cf,
        6em 17em 0 #f5e6bb,
        8em 19em 0 #857a5f,
        7em 18em 0 1em #f1db9e,
        5em 18em 0 #f1db9e,
        9em 18em 0 #f1db9e,
        7em 16em 0 #f1db9e,
        7em 20em 0 #f1db9e,
        45em 7em 0 #a8b6d4,
        45em 9em 0 #485472,
        45em 8em 0 #8296c1,
        44em 8em 0 #8296c1,
        46em 8em 0 #8296c1;
    }
    2.083% {
      box-shadow:
        43em 21em 0 #d4d6dd,
        43em 23em 0 #6b6e7a,
        43em 22em 0 #c2c4cf,
        42em 22em 0 #c2c4cf,
        44em 22em 0 #c2c4cf,
        7em 16em 0 #f5e6bb,
        9em 18em 0 #857a5f,
        8em 17em 0 1em #f1db9e,
        6em 17em 0 #f1db9e,
        10em 17em 0 #f1db9e,
        8em 15em 0 #f1db9e,
        8em 19em 0 #f1db9e,
        41em 6em 0 #a8b6d4,
        41em 8em 0 #485472,
        41em 7em 0 #8296c1,
        40em 7em 0 #8296c1,
        42em 7em 0 #8296c1;
    }
    4.167% {
      box-shadow:
        41em 21em 0 #d4d6dd,
        41em 23em 0 #6b6e7a,
        41em 22em 0 #c2c4cf,
        40em 22em 0 #c2c4cf,
        42em 22em 0 #c2c4cf,
        8em 14em 0 #f5e6bb,
        10em 16em 0 #857a5f,
        9em 15em 0 1em #f1db9e,
        7em 15em 0 #f1db9e,
        11em 15em 0 #f1db9e,
        9em 13em 0 #f1db9e,
        9em 17em 0 #f1db9e,
        38em 6em 0 #a8b6d4,
        38em 8em 0 #485472,
        38em 7em 0 #8296c1,
        37em 7em 0 #8296c1,
        39em 7em 0 #8296c1;
    }
    6.25% {
      box-shadow:
        39em 20em 0 #d4d6dd,
        39em 22em 0 #6b6e7a,
        39em 21em 0 #c2c4cf,
        38em 21em 0 #c2c4cf,
        40em 21em 0 #c2c4cf,
        10em 13em 0 #f5e6bb,
        12em 15em 0 #857a5f,
        11em 14em 0 1em #f1db9e,
        9em 14em 0 #f1db9e,
        13em 14em 0 #f1db9e,
        11em 12em 0 #f1db9e,
        11em 16em 0 #f1db9e;
    }
    8.333% {
      box-shadow:
        37em 20em 0 #d4d6dd,
        37em 22em 0 #6b6e7a,
        37em 21em 0 #c2c4cf,
        36em 21em 0 #c2c4cf,
        38em 21em 0 #c2c4cf,
        11em 11em 0 #f5e6bb,
        13em 13em 0 #857a5f,
        12em 12em 0 1em #f1db9e,
        10em 12em 0 #f1db9e,
        14em 12em 0 #f1db9e,
        12em 10em 0 #f1db9e,
        12em 14em 0 #f1db9e;
    }
    10.417% {
      box-shadow:
        35em 20em 0 #d4d6dd,
        35em 22em 0 #6b6e7a,
        35em 21em 0 #c2c4cf,
        34em 21em 0 #c2c4cf,
        36em 21em 0 #c2c4cf,
        13em 10em 0 #f5e6bb,
        15em 12em 0 #857a5f,
        14em 11em 0 1em #f1db9e,
        12em 11em 0 #f1db9e,
        16em 11em 0 #f1db9e,
        14em 9em 0 #f1db9e,
        14em 13em 0 #f1db9e;
    }
    12.5% {
      box-shadow:
        32em 19em 0 #d4d6dd,
        32em 21em 0 #6b6e7a,
        32em 20em 0 #c2c4cf,
        31em 20em 0 #c2c4cf,
        33em 20em 0 #c2c4cf,
        16em 9em 0 #f5e6bb,
        18em 11em 0 #857a5f,
        17em 10em 0 1em #f1db9e,
        15em 10em 0 #f1db9e,
        19em 10em 0 #f1db9e,
        17em 8em 0 #f1db9e,
        17em 12em 0 #f1db9e,
        23em 5em 0 #a8b6d4,
        23em 7em 0 #485472,
        23em 6em 0 #8296c1,
        22em 6em 0 #8296c1,
        24em 6em 0 #8296c1;
    }
    14.583% {
      box-shadow:
        30em 18em 0 #d4d6dd,
        30em 20em 0 #6b6e7a,
        30em 19em 0 #c2c4cf,
        29em 19em 0 #c2c4cf,
        31em 19em 0 #c2c4cf,
        18em 7em 0 #f5e6bb,
        20em 9em 0 #857a5f,
        19em 8em 0 1em #f1db9e,
        17em 8em 0 #f1db9e,
        21em 8em 0 #f1db9e,
        19em 6em 0 #f1db9e,
        19em 10em 0 #f1db9e,
        19em 5em 0 #a8b6d4,
        19em 7em 0 #485472,
        19em 6em 0 #8296c1,
        18em 6em 0 #8296c1,
        20em 6em 0 #8296c1;
    }
    16.667% {
      box-shadow:
        27em 18em 0 #d4d6dd,
        27em 20em 0 #6b6e7a,
        27em 19em 0 #c2c4cf,
        26em 19em 0 #c2c4cf,
        28em 19em 0 #c2c4cf,
        21em 6em 0 #f5e6bb,
        23em 8em 0 #857a5f,
        22em 7em 0 1em #f1db9e,
        20em 7em 0 #f1db9e,
        24em 7em 0 #f1db9e,
        22em 5em 0 #f1db9e,
        22em 9em 0 #f1db9e,
        16em 5em 0 #a8b6d4,
        16em 7em 0 #485472,
        16em 6em 0 #8296c1,
        15em 6em 0 #8296c1,
        17em 6em 0 #8296c1;
    }
    18.75% {
      box-shadow:
        25em 17em 0 #d4d6dd,
        25em 19em 0 #6b6e7a,
        25em 18em 0 #c2c4cf,
        24em 18em 0 #c2c4cf,
        26em 18em 0 #c2c4cf,
        13em 5em 0 #a8b6d4,
        13em 7em 0 #485472,
        13em 6em 0 #8296c1,
        12em 6em 0 #8296c1,
        14em 6em 0 #8296c1;
    }
    20.833% {
      box-shadow:
        23em 16em 0 #d4d6dd,
        23em 18em 0 #6b6e7a,
        23em 17em 0 #c2c4cf,
        22em 17em 0 #c2c4cf,
        24em 17em 0 #c2c4cf,
        10em 6em 0 #a8b6d4,
        10em 8em 0 #485472,
        10em 7em 0 #8296c1,
        9em 7em 0 #8296c1,
        11em 7em 0 #8296c1;
    }
    22.917% {
      box-shadow:
        21em 15em 0 #d4d6dd,
        21em 17em 0 #6b6e7a,
        21em 16em 0 #c2c4cf,
        20em 16em 0 #c2c4cf,
        22em 16em 0 #c2c4cf,
        7em 6em 0 #a8b6d4,
        7em 8em 0 #485472,
        7em 7em 0 #8296c1,
        6em 7em 0 #8296c1,
        8em 7em 0 #8296c1;
    }
    25% {
      box-shadow:
        19em 14em 0 #d4d6dd,
        19em 16em 0 #6b6e7a,
        19em 15em 0 #c2c4cf,
        18em 15em 0 #c2c4cf,
        20em 15em 0 #c2c4cf,
        33em 3em 0 #f5e6bb,
        35em 5em 0 #857a5f,
        34em 4em 0 1em #f1db9e,
        32em 4em 0 #f1db9e,
        36em 4em 0 #f1db9e,
        34em 2em 0 #f1db9e,
        34em 6em 0 #f1db9e,
        5em 7em 0 #a8b6d4,
        5em 9em 0 #485472,
        5em 8em 0 #8296c1,
        4em 8em 0 #8296c1,
        6em 8em 0 #8296c1;
    }
    27.083% {
      box-shadow:
        17em 13em 0 #d4d6dd,
        17em 15em 0 #6b6e7a,
        17em 14em 0 #c2c4cf,
        16em 14em 0 #c2c4cf,
        18em 14em 0 #c2c4cf,
        36em 2em 0 #f5e6bb,
        38em 4em 0 #857a5f,
        37em 3em 0 1em #f1db9e,
        35em 3em 0 #f1db9e,
        39em 3em 0 #f1db9e,
        37em 1em 0 #f1db9e,
        37em 5em 0 #f1db9e,
        4em 8em 0 #a8b6d4,
        4em 10em 0 #485472,
        4em 9em 0 #8296c1,
        3em 9em 0 #8296c1,
        5em 9em 0 #8296c1;
    }
    29.167% {
      box-shadow:
        15em 11em 0 #d4d6dd,
        15em 13em 0 #6b6e7a,
        15em 12em 0 #c2c4cf,
        14em 12em 0 #c2c4cf,
        16em 12em 0 #c2c4cf,
        39em 2em 0 #f5e6bb,
        41em 4em 0 #857a5f,
        40em 3em 0 1em #f1db9e,
        38em 3em 0 #f1db9e,
        42em 3em 0 #f1db9e,
        40em 1em 0 #f1db9e,
        40em 5em 0 #f1db9e,
        2em 9em 0 #a8b6d4,
        2em 11em 0 #485472,
        2em 10em 0 #8296c1,
        1em 10em 0 #8296c1,
        3em 10em 0 #8296c1;
    }
    31.25% {
      box-shadow:
        14em 10em 0 #d4d6dd,
        14em 12em 0 #6b6e7a,
        14em 11em 0 #c2c4cf,
        13em 11em 0 #c2c4cf,
        15em 11em 0 #c2c4cf,
        42em 2em 0 #f5e6bb,
        44em 4em 0 #857a5f,
        43em 3em 0 1em #f1db9e,
        41em 3em 0 #f1db9e,
        45em 3em 0 #f1db9e,
        43em 1em 0 #f1db9e,
        43em 5em 0 #f1db9e,
        2em 9em 0 #a8b6d4,
        2em 11em 0 #485472,
        2em 10em 0 #8296c1,
        1em 10em 0 #8296c1,
        3em 10em 0 #8296c1;
    }
    33.333% {
      box-shadow:
        13em 9em 0 #d4d6dd,
        13em 11em 0 #6b6e7a,
        13em 10em 0 #c2c4cf,
        12em 10em 0 #c2c4cf,
        14em 10em 0 #c2c4cf,
        44em 2em 0 #f5e6bb,
        46em 4em 0 #857a5f,
        45em 3em 0 1em #f1db9e,
        43em 3em 0 #f1db9e,
        47em 3em 0 #f1db9e,
        45em 1em 0 #f1db9e,
        45em 5em 0 #f1db9e,
        2em 10em 0 #a8b6d4,
        2em 12em 0 #485472,
        2em 11em 0 #8296c1,
        1em 11em 0 #8296c1,
        3em 11em 0 #8296c1;
    }
    35.417% {
      box-shadow:
        12em 8em 0 #d4d6dd,
        12em 10em 0 #6b6e7a,
        12em 9em 0 #c2c4cf,
        11em 9em 0 #c2c4cf,
        13em 9em 0 #c2c4cf,
        46em 2em 0 #f5e6bb,
        48em 4em 0 #857a5f,
        47em 3em 0 1em #f1db9e,
        45em 3em 0 #f1db9e,
        49em 3em 0 #f1db9e,
        47em 1em 0 #f1db9e,
        47em 5em 0 #f1db9e,
        2em 11em 0 #a8b6d4,
        2em 13em 0 #485472,
        2em 12em 0 #8296c1,
        1em 12em 0 #8296c1,
        3em 12em 0 #8296c1;
    }
    37.5% {
      box-shadow:
        12em 8em 0 #d4d6dd,
        12em 10em 0 #6b6e7a,
        12em 9em 0 #c2c4cf,
        11em 9em 0 #c2c4cf,
        13em 9em 0 #c2c4cf,
        48em 2em 0 #f5e6bb,
        50em 4em 0 #857a5f,
        49em 3em 0 1em #f1db9e,
        47em 3em 0 #f1db9e,
        51em 3em 0 #f1db9e,
        49em 1em 0 #f1db9e,
        49em 5em 0 #f1db9e,
        3em 12em 0 #a8b6d4,
        3em 14em 0 #485472,
        3em 13em 0 #8296c1,
        2em 13em 0 #8296c1,
        4em 13em 0 #8296c1;
    }
    39.583% {
      box-shadow:
        12em 7em 0 #d4d6dd,
        12em 9em 0 #6b6e7a,
        12em 8em 0 #c2c4cf,
        11em 8em 0 #c2c4cf,
        13em 8em 0 #c2c4cf,
        50em 3em 0 #f5e6bb,
        52em 5em 0 #857a5f,
        51em 4em 0 1em #f1db9e,
        49em 4em 0 #f1db9e,
        53em 4em 0 #f1db9e,
        51em 2em 0 #f1db9e,
        51em 6em 0 #f1db9e,
        4em 14em 0 #a8b6d4,
        4em 16em 0 #485472,
        4em 15em 0 #8296c1,
        3em 15em 0 #8296c1,
        5em 15em 0 #8296c1;
    }
    41.667% {
      box-shadow:
        12em 6em 0 #d4d6dd,
        12em 8em 0 #6b6e7a,
        12em 7em 0 #c2c4cf,
        11em 7em 0 #c2c4cf,
        13em 7em 0 #c2c4cf,
        51em 4em 0 #f5e6bb,
        53em 6em 0 #857a5f,
        52em 5em 0 1em #f1db9e,
        50em 5em 0 #f1db9e,
        54em 5em 0 #f1db9e,
        52em 3em 0 #f1db9e,
        52em 7em 0 #f1db9e,
        6em 15em 0 #a8b6d4,
        6em 17em 0 #485472,
        6em 16em 0 #8296c1,
        5em 16em 0 #8296c1,
        7em 16em 0 #8296c1;
    }
    43.75% {
      box-shadow:
        13em 5em 0 #d4d6dd,
        13em 7em 0 #6b6e7a,
        13em 6em 0 #c2c4cf,
        12em 6em 0 #c2c4cf,
        14em 6em 0 #c2c4cf,
        52em 5em 0 #f5e6bb,
        54em 7em 0 #857a5f,
        53em 6em 0 1em #f1db9e,
        51em 6em 0 #f1db9e,
        55em 6em 0 #f1db9e,
        53em 4em 0 #f1db9e,
        53em 8em 0 #f1db9e,
        8em 15em 0 #a8b6d4,
        8em 17em 0 #485472,
        8em 16em 0 #8296c1,
        7em 16em 0 #8296c1,
        9em 16em 0 #8296c1;
    }
    45.833% {
      box-shadow:
        14em 5em 0 #d4d6dd,
        14em 7em 0 #6b6e7a,
        14em 6em 0 #c2c4cf,
        13em 6em 0 #c2c4cf,
        15em 6em 0 #c2c4cf,
        53em 6em 0 #f5e6bb,
        55em 8em 0 #857a5f,
        54em 7em 0 1em #f1db9e,
        52em 7em 0 #f1db9e,
        56em 7em 0 #f1db9e,
        54em 5em 0 #f1db9e,
        54em 9em 0 #f1db9e,
        10em 16em 0 #a8b6d4,
        10em 18em 0 #485472,
        10em 17em 0 #8296c1,
        9em 17em 0 #8296c1,
        11em 17em 0 #8296c1;
    }
    47.917% {
      box-shadow:
        15em 5em 0 #d4d6dd,
        15em 7em 0 #6b6e7a,
        15em 6em 0 #c2c4cf,
        14em 6em 0 #c2c4cf,
        16em 6em 0 #c2c4cf,
        53em 7em 0 #f5e6bb,
        55em 9em 0 #857a5f,
        54em 8em 0 1em #f1db9e,
        52em 8em 0 #f1db9e,
        56em 8em 0 #f1db9e,
        54em 6em 0 #f1db9e,
        54em 10em 0 #f1db9e,
        13em 17em 0 #a8b6d4,
        13em 19em 0 #485472,
        13em 18em 0 #8296c1,
        12em 18em 0 #8296c1,
        14em 18em 0 #8296c1;
    }
    50% {
      box-shadow:
        16em 4em 0 #d4d6dd,
        16em 6em 0 #6b6e7a,
        16em 5em 0 #c2c4cf,
        15em 5em 0 #c2c4cf,
        17em 5em 0 #c2c4cf,
        53em 8em 0 #f5e6bb,
        55em 10em 0 #857a5f,
        54em 9em 0 1em #f1db9e,
        52em 9em 0 #f1db9e,
        56em 9em 0 #f1db9e,
        54em 7em 0 #f1db9e,
        54em 11em 0 #f1db9e,
        16em 18em 0 #a8b6d4,
        16em 20em 0 #485472,
        16em 19em 0 #8296c1,
        15em 19em 0 #8296c1,
        17em 19em 0 #8296c1;
    }
    52.083% {
      box-shadow:
        18em 4em 0 #d4d6dd,
        18em 6em 0 #6b6e7a,
        18em 5em 0 #c2c4cf,
        17em 5em 0 #c2c4cf,
        19em 5em 0 #c2c4cf,
        52em 9em 0 #f5e6bb,
        54em 11em 0 #857a5f,
        53em 10em 0 1em #f1db9e,
        51em 10em 0 #f1db9e,
        55em 10em 0 #f1db9e,
        53em 8em 0 #f1db9e,
        53em 12em 0 #f1db9e,
        20em 19em 0 #a8b6d4,
        20em 21em 0 #485472,
        20em 20em 0 #8296c1,
        19em 20em 0 #8296c1,
        21em 20em 0 #8296c1;
    }
    54.167% {
      box-shadow:
        20em 4em 0 #d4d6dd,
        20em 6em 0 #6b6e7a,
        20em 5em 0 #c2c4cf,
        19em 5em 0 #c2c4cf,
        21em 5em 0 #c2c4cf,
        51em 11em 0 #f5e6bb,
        53em 13em 0 #857a5f,
        52em 12em 0 1em #f1db9e,
        50em 12em 0 #f1db9e,
        54em 12em 0 #f1db9e,
        52em 10em 0 #f1db9e,
        52em 14em 0 #f1db9e,
        23em 19em 0 #a8b6d4,
        23em 21em 0 #485472,
        23em 20em 0 #8296c1,
        22em 20em 0 #8296c1,
        24em 20em 0 #8296c1;
    }
    56.25% {
      box-shadow:
        22em 5em 0 #d4d6dd,
        22em 7em 0 #6b6e7a,
        22em 6em 0 #c2c4cf,
        21em 6em 0 #c2c4cf,
        23em 6em 0 #c2c4cf,
        49em 12em 0 #f5e6bb,
        51em 14em 0 #857a5f,
        50em 13em 0 1em #f1db9e,
        48em 13em 0 #f1db9e,
        52em 13em 0 #f1db9e,
        50em 11em 0 #f1db9e,
        50em 15em 0 #f1db9e,
        27em 20em 0 #a8b6d4,
        27em 22em 0 #485472,
        27em 21em 0 #8296c1,
        26em 21em 0 #8296c1,
        28em 21em 0 #8296c1;
    }
    58.333% {
      box-shadow:
        24em 5em 0 #d4d6dd,
        24em 7em 0 #6b6e7a,
        24em 6em 0 #c2c4cf,
        23em 6em 0 #c2c4cf,
        25em 6em 0 #c2c4cf,
        48em 14em 0 #f5e6bb,
        50em 16em 0 #857a5f,
        49em 15em 0 1em #f1db9e,
        47em 15em 0 #f1db9e,
        51em 15em 0 #f1db9e,
        49em 13em 0 #f1db9e,
        49em 17em 0 #f1db9e,
        31em 20em 0 #a8b6d4,
        31em 22em 0 #485472,
        31em 21em 0 #8296c1,
        30em 21em 0 #8296c1,
        32em 21em 0 #8296c1;
    }
    60.417% {
      box-shadow:
        46em 15em 0 #f5e6bb,
        48em 17em 0 #857a5f,
        47em 16em 0 1em #f1db9e,
        45em 16em 0 #f1db9e,
        49em 16em 0 #f1db9e,
        47em 14em 0 #f1db9e,
        47em 18em 0 #f1db9e,
        35em 20em 0 #a8b6d4,
        35em 22em 0 #485472,
        35em 21em 0 #8296c1,
        34em 21em 0 #8296c1,
        36em 21em 0 #8296c1;
    }
    62.5% {
      box-shadow:
        43em 16em 0 #f5e6bb,
        45em 18em 0 #857a5f,
        44em 17em 0 1em #f1db9e,
        42em 17em 0 #f1db9e,
        46em 17em 0 #f1db9e,
        44em 15em 0 #f1db9e,
        44em 19em 0 #f1db9e,
        38em 20em 0 #a8b6d4,
        38em 22em 0 #485472,
        38em 21em 0 #8296c1,
        37em 21em 0 #8296c1,
        39em 21em 0 #8296c1;
    }
    64.583% {
      box-shadow:
        41em 18em 0 #f5e6bb,
        43em 20em 0 #857a5f,
        42em 19em 0 1em #f1db9e,
        40em 19em 0 #f1db9e,
        44em 19em 0 #f1db9e,
        42em 17em 0 #f1db9e,
        42em 21em 0 #f1db9e,
        42em 20em 0 #a8b6d4,
        42em 22em 0 #485472,
        42em 21em 0 #8296c1,
        41em 21em 0 #8296c1,
        43em 21em 0 #8296c1;
    }
    66.667% {
      box-shadow:
        38em 19em 0 #f5e6bb,
        40em 21em 0 #857a5f,
        39em 20em 0 1em #f1db9e,
        37em 20em 0 #f1db9e,
        41em 20em 0 #f1db9e,
        39em 18em 0 #f1db9e,
        39em 22em 0 #f1db9e,
        45em 20em 0 #a8b6d4,
        45em 22em 0 #485472,
        45em 21em 0 #8296c1,
        44em 21em 0 #8296c1,
        46em 21em 0 #8296c1;
    }
    68.75% {
      box-shadow:
        35em 20em 0 #f5e6bb,
        37em 22em 0 #857a5f,
        36em 21em 0 1em #f1db9e,
        34em 21em 0 #f1db9e,
        38em 21em 0 #f1db9e,
        36em 19em 0 #f1db9e,
        36em 23em 0 #f1db9e,
        48em 20em 0 #a8b6d4,
        48em 22em 0 #485472,
        48em 21em 0 #8296c1,
        47em 21em 0 #8296c1,
        49em 21em 0 #8296c1;
    }
    70.833% {
      box-shadow:
        32em 21em 0 #f5e6bb,
        34em 23em 0 #857a5f,
        33em 22em 0 1em #f1db9e,
        31em 22em 0 #f1db9e,
        35em 22em 0 #f1db9e,
        33em 20em 0 #f1db9e,
        33em 24em 0 #f1db9e,
        51em 19em 0 #a8b6d4,
        51em 21em 0 #485472,
        51em 20em 0 #8296c1,
        50em 20em 0 #8296c1,
        52em 20em 0 #8296c1;
    }
    72.917% {
      box-shadow:
        40em 10em 0 #d4d6dd,
        40em 12em 0 #6b6e7a,
        40em 11em 0 #c2c4cf,
        39em 11em 0 #c2c4cf,
        41em 11em 0 #c2c4cf,
        29em 22em 0 #f5e6bb,
        31em 24em 0 #857a5f,
        30em 23em 0 1em #f1db9e,
        28em 23em 0 #f1db9e,
        32em 23em 0 #f1db9e,
        30em 21em 0 #f1db9e,
        30em 25em 0 #f1db9e,
        54em 19em 0 #a8b6d4,
        54em 21em 0 #485472,
        54em 20em 0 #8296c1,
        53em 20em 0 #8296c1,
        55em 20em 0 #8296c1;
    }
    75% {
      box-shadow:
        42em 11em 0 #d4d6dd,
        42em 13em 0 #6b6e7a,
        42em 12em 0 #c2c4cf,
        41em 12em 0 #c2c4cf,
        43em 12em 0 #c2c4cf,
        26em 22em 0 #f5e6bb,
        28em 24em 0 #857a5f,
        27em 23em 0 1em #f1db9e,
        25em 23em 0 #f1db9e,
        29em 23em 0 #f1db9e,
        27em 21em 0 #f1db9e,
        27em 25em 0 #f1db9e,
        56em 18em 0 #a8b6d4,
        56em 20em 0 #485472,
        56em 19em 0 #8296c1,
        55em 19em 0 #8296c1,
        57em 19em 0 #8296c1;
    }
    77.083% {
      box-shadow:
        44em 12em 0 #d4d6dd,
        44em 14em 0 #6b6e7a,
        44em 13em 0 #c2c4cf,
        43em 13em 0 #c2c4cf,
        45em 13em 0 #c2c4cf,
        23em 23em 0 #f5e6bb,
        25em 25em 0 #857a5f,
        24em 24em 0 1em #f1db9e,
        22em 24em 0 #f1db9e,
        26em 24em 0 #f1db9e,
        24em 22em 0 #f1db9e,
        24em 26em 0 #f1db9e,
        57em 17em 0 #a8b6d4,
        57em 19em 0 #485472,
        57em 18em 0 #8296c1,
        56em 18em 0 #8296c1,
        58em 18em 0 #8296c1;
    }
    79.167% {
      box-shadow:
        46em 14em 0 #d4d6dd,
        46em 16em 0 #6b6e7a,
        46em 15em 0 #c2c4cf,
        45em 15em 0 #c2c4cf,
        47em 15em 0 #c2c4cf,
        20em 23em 0 #f5e6bb,
        22em 25em 0 #857a5f,
        21em 24em 0 1em #f1db9e,
        19em 24em 0 #f1db9e,
        23em 24em 0 #f1db9e,
        21em 22em 0 #f1db9e,
        21em 26em 0 #f1db9e,
        59em 16em 0 #a8b6d4,
        59em 18em 0 #485472,
        59em 17em 0 #8296c1,
        58em 17em 0 #8296c1,
        60em 17em 0 #8296c1;
    }
    81.25% {
      box-shadow:
        47em 15em 0 #d4d6dd,
        47em 17em 0 #6b6e7a,
        47em 16em 0 #c2c4cf,
        46em 16em 0 #c2c4cf,
        48em 16em 0 #c2c4cf,
        17em 23em 0 #f5e6bb,
        19em 25em 0 #857a5f,
        18em 24em 0 1em #f1db9e,
        16em 24em 0 #f1db9e,
        20em 24em 0 #f1db9e,
        18em 22em 0 #f1db9e,
        18em 26em 0 #f1db9e,
        59em 16em 0 #a8b6d4,
        59em 18em 0 #485472,
        59em 17em 0 #8296c1,
        58em 17em 0 #8296c1,
        60em 17em 0 #8296c1;
    }
    83.333% {
      box-shadow:
        48em 16em 0 #d4d6dd,
        48em 18em 0 #6b6e7a,
        48em 17em 0 #c2c4cf,
        47em 17em 0 #c2c4cf,
        49em 17em 0 #c2c4cf,
        15em 23em 0 #f5e6bb,
        17em 25em 0 #857a5f,
        16em 24em 0 1em #f1db9e,
        14em 24em 0 #f1db9e,
        18em 24em 0 #f1db9e,
        16em 22em 0 #f1db9e,
        16em 26em 0 #f1db9e,
        59em 15em 0 #a8b6d4,
        59em 17em 0 #485472,
        59em 16em 0 #8296c1,
        58em 16em 0 #8296c1,
        60em 16em 0 #8296c1;
    }
    85.417% {
      box-shadow:
        49em 17em 0 #d4d6dd,
        49em 19em 0 #6b6e7a,
        49em 18em 0 #c2c4cf,
        48em 18em 0 #c2c4cf,
        50em 18em 0 #c2c4cf,
        13em 23em 0 #f5e6bb,
        15em 25em 0 #857a5f,
        14em 24em 0 1em #f1db9e,
        12em 24em 0 #f1db9e,
        16em 24em 0 #f1db9e,
        14em 22em 0 #f1db9e,
        14em 26em 0 #f1db9e,
        59em 14em 0 #a8b6d4,
        59em 16em 0 #485472,
        59em 15em 0 #8296c1,
        58em 15em 0 #8296c1,
        60em 15em 0 #8296c1;
    }
    87.5% {
      box-shadow:
        49em 17em 0 #d4d6dd,
        49em 19em 0 #6b6e7a,
        49em 18em 0 #c2c4cf,
        48em 18em 0 #c2c4cf,
        50em 18em 0 #c2c4cf,
        11em 23em 0 #f5e6bb,
        13em 25em 0 #857a5f,
        12em 24em 0 1em #f1db9e,
        10em 24em 0 #f1db9e,
        14em 24em 0 #f1db9e,
        12em 22em 0 #f1db9e,
        12em 26em 0 #f1db9e,
        58em 13em 0 #a8b6d4,
        58em 15em 0 #485472,
        58em 14em 0 #8296c1,
        57em 14em 0 #8296c1,
        59em 14em 0 #8296c1;
    }
    89.583% {
      box-shadow:
        49em 18em 0 #d4d6dd,
        49em 20em 0 #6b6e7a,
        49em 19em 0 #c2c4cf,
        48em 19em 0 #c2c4cf,
        50em 19em 0 #c2c4cf,
        9em 22em 0 #f5e6bb,
        11em 24em 0 #857a5f,
        10em 23em 0 1em #f1db9e,
        8em 23em 0 #f1db9e,
        12em 23em 0 #f1db9e,
        10em 21em 0 #f1db9e,
        10em 25em 0 #f1db9e,
        57em 11em 0 #a8b6d4,
        57em 13em 0 #485472,
        57em 12em 0 #8296c1,
        56em 12em 0 #8296c1,
        58em 12em 0 #8296c1;
    }
    91.667% {
      box-shadow:
        49em 19em 0 #d4d6dd,
        49em 21em 0 #6b6e7a,
        49em 20em 0 #c2c4cf,
        48em 20em 0 #c2c4cf,
        50em 20em 0 #c2c4cf,
        8em 21em 0 #f5e6bb,
        10em 23em 0 #857a5f,
        9em 22em 0 1em #f1db9e,
        7em 22em 0 #f1db9e,
        11em 22em 0 #f1db9e,
        9em 20em 0 #f1db9e,
        9em 24em 0 #f1db9e,
        55em 10em 0 #a8b6d4,
        55em 12em 0 #485472,
        55em 11em 0 #8296c1,
        54em 11em 0 #8296c1,
        56em 11em 0 #8296c1;
    }
    93.75% {
      box-shadow:
        48em 20em 0 #d4d6dd,
        48em 22em 0 #6b6e7a,
        48em 21em 0 #c2c4cf,
        47em 21em 0 #c2c4cf,
        49em 21em 0 #c2c4cf,
        7em 20em 0 #f5e6bb,
        9em 22em 0 #857a5f,
        8em 21em 0 1em #f1db9e,
        6em 21em 0 #f1db9e,
        10em 21em 0 #f1db9e,
        8em 19em 0 #f1db9e,
        8em 23em 0 #f1db9e,
        53em 10em 0 #a8b6d4,
        53em 12em 0 #485472,
        53em 11em 0 #8296c1,
        52em 11em 0 #8296c1,
        54em 11em 0 #8296c1;
    }
    95.833% {
      box-shadow:
        47em 20em 0 #d4d6dd,
        47em 22em 0 #6b6e7a,
        47em 21em 0 #c2c4cf,
        46em 21em 0 #c2c4cf,
        48em 21em 0 #c2c4cf,
        6em 19em 0 #f5e6bb,
        8em 21em 0 #857a5f,
        7em 20em 0 1em #f1db9e,
        5em 20em 0 #f1db9e,
        9em 20em 0 #f1db9e,
        7em 18em 0 #f1db9e,
        7em 22em 0 #f1db9e,
        51em 9em 0 #a8b6d4,
        51em 11em 0 #485472,
        51em 10em 0 #8296c1,
        50em 10em 0 #8296c1,
        52em 10em 0 #8296c1;
    }
    97.917% {
      box-shadow:
        46em 20em 0 #d4d6dd,
        46em 22em 0 #6b6e7a,
        46em 21em 0 #c2c4cf,
        45em 21em 0 #c2c4cf,
        47em 21em 0 #c2c4cf,
        6em 18em 0 #f5e6bb,
        8em 20em 0 #857a5f,
        7em 19em 0 1em #f1db9e,
        5em 19em 0 #f1db9e,
        9em 19em 0 #f1db9e,
        7em 17em 0 #f1db9e,
        7em 21em 0 #f1db9e,
        48em 8em 0 #a8b6d4,
        48em 10em 0 #485472,
        48em 9em 0 #8296c1,
        47em 9em 0 #8296c1,
        49em 9em 0 #8296c1;
    }
  }
  /* From Uiverse.io by BlackisPlay - https://uiverse.io/BlackisPlay/sweet-frog-67
     MIT License, Copyright (c) BlackisPlay (BlackisPlay) */
  .nk-m-ghost-wrap {
    display: flex;
    align-items: center;
    justify-content: center;
    height: 112px;
    margin: 0 auto 14px;
  }
  .nk-m-ghost {
    --ghost-color: #D9B368;
    --ghost-pupil: #1D4ED8;
    position: relative;
    transform: scale(0.68);
    transform-origin: center center;
  }
  .nk-m-ghost-body {
    animation: nkGhostFloat infinite 0.5s;
    position: relative;
    width: 140px;
    height: 140px;
    display: grid;
    grid-template-columns: repeat(14, 1fr);
    grid-template-rows: repeat(14, 1fr);
    grid-column-gap: 0px;
    grid-row-gap: 0px;
    grid-template-areas:
      "a1  a2  a3  a4  a5  top0  top0  top0  top0  a10 a11 a12 a13 a14"
      "b1  b2  b3  top1 top1 top1 top1 top1 top1 top1 top1 b12 b13 b14"
      "c1 c2 top2 top2 top2 top2 top2 top2 top2 top2 top2 top2 c13 c14"
      "d1 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 d14"
      "e1 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 e14"
      "f1 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 top3 f14"
      "top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4"
      "top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4"
      "top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4"
      "top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4"
      "top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4"
      "top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4 top4"
      "st0 st0 an4 st1 an7 st2 an10 an10 st3 an13 st4 an16 st5 st5"
      "an1 an2 an3 an5 an6 an8 an9 an9 an11 an12 an14 an15 an17 an18";
  }
  @keyframes nkGhostFloat {
    0%, 49% { transform: translateY(0px); }
    50%, 100% { transform: translateY(-10px); }
  }
  .nk-g-top0, .nk-g-top1, .nk-g-top2, .nk-g-top3, .nk-g-top4,
  .nk-g-st0, .nk-g-st1, .nk-g-st2, .nk-g-st3, .nk-g-st4, .nk-g-st5 {
    background-color: var(--ghost-color);
  }
  .nk-g-top0 { grid-area: top0; }
  .nk-g-top1 { grid-area: top1; }
  .nk-g-top2 { grid-area: top2; }
  .nk-g-top3 { grid-area: top3; }
  .nk-g-top4 { grid-area: top4; }
  .nk-g-st0 { grid-area: st0; }
  .nk-g-st1 { grid-area: st1; }
  .nk-g-st2 { grid-area: st2; }
  .nk-g-st3 { grid-area: st3; }
  .nk-g-st4 { grid-area: st4; }
  .nk-g-st5 { grid-area: st5; }
  .nk-g-an1 { grid-area: an1; animation: nkGhostFlicker0 infinite 0.5s; }
  .nk-g-an18 { grid-area: an18; animation: nkGhostFlicker0 infinite 0.5s; }
  .nk-g-an2 { grid-area: an2; animation: nkGhostFlicker1 infinite 0.5s; }
  .nk-g-an17 { grid-area: an17; animation: nkGhostFlicker1 infinite 0.5s; }
  .nk-g-an3 { grid-area: an3; animation: nkGhostFlicker1 infinite 0.5s; }
  .nk-g-an16 { grid-area: an16; animation: nkGhostFlicker1 infinite 0.5s; }
  .nk-g-an4 { grid-area: an4; animation: nkGhostFlicker1 infinite 0.5s; }
  .nk-g-an15 { grid-area: an15; animation: nkGhostFlicker1 infinite 0.5s; }
  .nk-g-an6 { grid-area: an6; animation: nkGhostFlicker0 infinite 0.5s; }
  .nk-g-an12 { grid-area: an12; animation: nkGhostFlicker0 infinite 0.5s; }
  .nk-g-an7 { grid-area: an7; animation: nkGhostFlicker0 infinite 0.5s; }
  .nk-g-an13 { grid-area: an13; animation: nkGhostFlicker0 infinite 0.5s; }
  .nk-g-an9 { grid-area: an9; animation: nkGhostFlicker1 infinite 0.5s; }
  .nk-g-an10 { grid-area: an10; animation: nkGhostFlicker1 infinite 0.5s; }
  .nk-g-an8 { grid-area: an8; animation: nkGhostFlicker0 infinite 0.5s; }
  .nk-g-an11 { grid-area: an11; animation: nkGhostFlicker0 infinite 0.5s; }
  @keyframes nkGhostFlicker0 {
    0%, 49% { background-color: var(--ghost-color); }
    50%, 100% { background-color: transparent; }
  }
  @keyframes nkGhostFlicker1 {
    0%, 49% { background-color: transparent; }
    50%, 100% { background-color: var(--ghost-color); }
  }
  .nk-g-eye, .nk-g-eye1 {
    width: 40px;
    height: 50px;
    position: absolute;
    top: 30px;
  }
  .nk-g-eye { left: 10px; }
  .nk-g-eye1 { right: 30px; }
  .nk-g-eye::before, .nk-g-eye1::before {
    content: "";
    background-color: #ffffff;
    width: 20px;
    height: 50px;
    transform: translateX(10px);
    display: block;
    position: absolute;
  }
  .nk-g-eye::after, .nk-g-eye1::after {
    content: "";
    background-color: #ffffff;
    width: 40px;
    height: 30px;
    transform: translateY(10px);
    display: block;
    position: absolute;
  }
  .nk-g-pupil, .nk-g-pupil1 {
    width: 20px;
    height: 20px;
    background-color: var(--ghost-pupil);
    position: absolute;
    top: 50px;
    z-index: 1;
    animation: nkGhostEyes infinite 3s;
  }
  .nk-g-pupil { left: 10px; }
  .nk-g-pupil1 { right: 50px; }
  @keyframes nkGhostEyes {
    0%, 49% { transform: translateX(0px); }
    50%, 99% { transform: translateX(10px); }
    100% { transform: translateX(0px); }
  }
  .nk-g-shadow {
    background-color: #000000;
    width: 140px;
    height: 140px;
    position: absolute;
    border-radius: 50%;
    transform: rotateX(80deg);
    filter: blur(20px);
    top: 80%;
    animation: nkGhostShadow infinite 0.5s;
  }
  @keyframes nkGhostShadow {
    0%, 49% { opacity: 0.5; }
    50%, 100% { opacity: 0.2; }
  }
  .nk-m-tag {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 12px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.06);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.1);
    color: var(--gold-hov);
    font-family: "JetBrains Mono", Consolas, monospace;
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 1px;
    text-transform: uppercase;
    margin-bottom: 14px;
  }
  .nk-m-title {
    font-family: "Space Grotesk", "Inter", sans-serif;
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.5px;
    margin-bottom: 10px;
    background-image: linear-gradient(135deg, #ffffff 15%, #e2be74 70%, #c8a45d 100%);
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
  }
  .nk-m-desc {
    color: var(--muted);
    font-size: 14px;
    line-height: 1.65;
    margin-bottom: 26px;
  }
  .nk-m-actions {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .nk-m-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 10px 18px;
    border-radius: 8px;
    border: 1px solid transparent;
    background: rgba(255, 255, 255, 0.068);
    color: rgba(255, 255, 255, 0.88);
    text-shadow: 0 0 18px rgba(255, 255, 255, 0.28);
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    text-decoration: none;
    cursor: pointer;
    transition: 0.2s cubic-bezier(0.22, 1, 0.36, 1);
  }
  .nk-m-btn:hover {
    color: #fff;
    border-color: rgba(255, 255, 255, 0.55);
    background: linear-gradient(to bottom, rgba(255, 255, 255, 0.14), rgba(255, 255, 255, 0.24), rgba(255, 255, 255, 0.34));
    box-shadow: 0 5px rgba(255, 255, 255, 0.55);
    transform: translateY(-4px);
  }
  .nk-m-btn:active {
    transform: translateY(1px);
    box-shadow: none;
  }
  .nk-m-btn-gold {
    background: linear-gradient(135deg, rgba(226, 190, 116, 0.22), rgba(200, 164, 93, 0.12));
    color: var(--gold-hov);
    text-shadow: none;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.16);
  }
  @media (max-width: 480px) {
    .nk-m-card { padding: 30px 20px 24px; }
    .nk-m-title { font-size: 24px; }
    .nk-m-actions { flex-direction: column; }
    .nk-m-btn { width: 100%; }
    .nk-m-btn:hover { transform: none; box-shadow: none; }
  }
</style>
</head>
<body>
  <div class="nk-m-glow nk-m-glow-1"></div>
  <div class="nk-m-glow nk-m-glow-2"></div>
  <!-- From Uiverse.io by maxyme_2567 - https://uiverse.io/maxyme_2567/honest-warthog-95
       MIT License, Copyright (c) maxyme_2567 (maxyme jarrier) -->
  <div class="nk-m-planet-wrap" aria-hidden="true">
    <div class="nk-m-planet"></div>
  </div>
  <main class="nk-m-card">
    <!-- From Uiverse.io by BlackisPlay - https://uiverse.io/BlackisPlay/sweet-frog-67
         MIT License, Copyright (c) BlackisPlay (BlackisPlay) -->
    <div class="nk-m-ghost-wrap" aria-hidden="true">
      <div class="nk-m-ghost">
        <div class="nk-m-ghost-body">
          <div class="nk-g-pupil"></div>
          <div class="nk-g-pupil1"></div>
          <div class="nk-g-eye"></div>
          <div class="nk-g-eye1"></div>
          <div class="nk-g-top0"></div>
          <div class="nk-g-top1"></div>
          <div class="nk-g-top2"></div>
          <div class="nk-g-top3"></div>
          <div class="nk-g-top4"></div>
          <div class="nk-g-st0"></div>
          <div class="nk-g-st1"></div>
          <div class="nk-g-st2"></div>
          <div class="nk-g-st3"></div>
          <div class="nk-g-st4"></div>
          <div class="nk-g-st5"></div>
          <div class="nk-g-an1"></div>
          <div class="nk-g-an2"></div>
          <div class="nk-g-an3"></div>
          <div class="nk-g-an4"></div>
          <div class="nk-g-an5"></div>
          <div class="nk-g-an6"></div>
          <div class="nk-g-an7"></div>
          <div class="nk-g-an8"></div>
          <div class="nk-g-an9"></div>
          <div class="nk-g-an10"></div>
          <div class="nk-g-an11"></div>
          <div class="nk-g-an12"></div>
          <div class="nk-g-an13"></div>
          <div class="nk-g-an14"></div>
          <div class="nk-g-an15"></div>
          <div class="nk-g-an16"></div>
          <div class="nk-g-an17"></div>
          <div class="nk-g-an18"></div>
        </div>
        <div class="nk-g-shadow"></div>
      </div>
    </div>
    <div class="nk-m-tag">Scheduled Maintenance</div>
    <h1 class="nk-m-title"><?= htmlspecialchars($sname) ?></h1>
    <p class="nk-m-desc"><?= htmlspecialchars($mmsg) ?></p>
    <div class="nk-m-actions">
      <a href="/client/auth/login" class="nk-m-btn nk-m-btn-gold">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
        <span>Admin Sign In</span>
      </a>
      <button type="button" class="nk-m-btn" onclick="location.reload()">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
        <span>Refresh</span>
      </button>
    </div>
  </main>
</body>
</html>
<?php
        exit;
    }
}

function nk_tier_rank_web(string $tier): int {
    return match ($tier) {
        'Enterprise' => 4,
        'Ultimate'   => 3,
        'Pro'        => 2,
        default      => 1,
    };
}

function nk_hwid_daily_limit(string $tier): int {
    return match ($tier) {
        'Enterprise', 'Ultimate' => -1, // Unlimited
        'Pro'                    => 5,
        default                  => 1,  // Standard (Free)
    };
}

function nk_hwid_reset_status(array $user): array {
    $tier  = (string)($user['tier'] ?? 'Standard');
    $limit = nk_hwid_daily_limit($tier);
    $today = (new DateTimeImmutable('now', new DateTimeZone('Asia/Ho_Chi_Minh')))->format('Y-m-d');
    $used  = ((string)($user['hwid_reset_date'] ?? '') === $today) ? (int)($user['hwid_reset_count'] ?? 0) : 0;
    $rem   = ($limit === -1) ? null : max(0, $limit - $used);
    $label = ($limit === -1) ? 'Unlimited' : ($rem . ' / ' . $limit . ' left today');
    return ['limit' => $limit, 'used' => $used, 'remaining' => $rem, 'today' => $today, 'label' => $label];
}

function nk_try_reset_hwid(PDO $pdo, array &$user, string $ip, string $source = 'self_service'): array {
    $st = nk_hwid_reset_status($user);
    $tier = (string)($user['tier'] ?? 'Standard');
    if ($st['limit'] !== -1 && $st['used'] >= $st['limit']) {
        return [
            'ok'  => false,
            'msg' => "Daily HWID reset limit reached ({$st['used']}/{$st['limit']} today for {$tier} tier). Upgrade your plan for more resets.",
        ];
    }
    $new_count = $st['used'] + 1;
    $pdo->prepare('UPDATE users SET hwid = NULL, hwid_reset_count = ?, hwid_reset_date = ? WHERE id = ?')
        ->execute([$new_count, $st['today'], (int)$user['id']]);
    $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
        ->execute([$user['username'], $ip, 'hwid_reset', $source . " ({$new_count}/" . ($st['limit'] === -1 ? 'unlim' : $st['limit']) . ')', time()]);
    $user['hwid'] = null;
    $user['hwid_reset_count'] = $new_count;
    $user['hwid_reset_date']  = $st['today'];
    $rem_txt = ($st['limit'] === -1) ? 'Unlimited resets remaining.' : (max(0, $st['limit'] - $new_count) . "/{$st['limit']} resets left today.");
    return ['ok' => true, 'msg' => "HWID binding cleared. {$rem_txt}"];
}

function nk_render_activity_chart_svg(array $day_list, int $max_day, string $id = 'nkChart', int $svgW = 460, int $svgH = 182): string {
    $padL = 30; $padR = 14; $padT = 24; $padB = 26;
    $plotW = $svgW - $padL - $padR;
    $plotH = $svgH - $padT - $padB;
    $baseY = $padT + $plotH;
    $n = max(1, count($day_list));
    $slot = $plotW / $n;
    $barW = min(18, $slot * 0.34);

    $pts = [];
    foreach (array_values($day_list) as $idx => $d) {
        $cx = $padL + $idx * $slot + $slot / 2;
        $bh = $d['count'] > 0 ? max(5, ($d['count'] / max(1, $max_day)) * $plotH) : 0;
        $cy = $baseY - $bh;
        $pts[] = [
            'x' => round($cx, 1),
            'y' => round($cy, 1),
            'bh' => round($bh, 1),
            'c' => (int)$d['count'],
            'lbl' => (string)$d['label'],
        ];
    }

    // Smooth cubic bezier path (monotone-friendly tension)
    $lineD = '';
    $areaD = '';
    $cnt = count($pts);
    if ($cnt > 0) {
        $lineD = 'M ' . $pts[0]['x'] . ',' . $pts[0]['y'];
        for ($i = 0; $i < $cnt - 1; $i++) {
            $p0 = $pts[$i];
            $p1 = $pts[$i + 1];
            $dx = ($p1['x'] - $p0['x']) * 0.42;
            $c1x = round($p0['x'] + $dx, 1);
            $c2x = round($p1['x'] - $dx, 1);
            $lineD .= " C {$c1x},{$p0['y']} {$c2x},{$p1['y']} {$p1['x']},{$p1['y']}";
        }
        $areaD = $lineD . ' L ' . $pts[$cnt - 1]['x'] . ',' . $baseY . ' L ' . $pts[0]['x'] . ',' . $baseY . ' Z';
    }

    $out = '<svg viewBox="0 0 ' . $svgW . ' ' . $svgH . '" style="width:100%;height:auto;display:block;overflow:visible;" role="img" aria-label="7-Day Activity Chart">';
    $out .= '<defs>'
        . '<linearGradient id="' . $id . 'Area" x1="0" y1="0" x2="0" y2="1">'
        . '<stop offset="0%" stop-color="rgba(110,168,254,0.30)"/>'
        . '<stop offset="75%" stop-color="rgba(110,168,254,0.06)"/>'
        . '<stop offset="100%" stop-color="rgba(110,168,254,0)"/>'
        . '</linearGradient>'
        . '<linearGradient id="' . $id . 'Line" x1="0" y1="0" x2="1" y2="0">'
        . '<stop offset="0%" stop-color="#60A5FA"/>'
        . '<stop offset="55%" stop-color="#93C5FD"/>'
        . '<stop offset="100%" stop-color="#DFBE7B"/>'
        . '</linearGradient>'
        . '<linearGradient id="' . $id . 'Bar" x1="0" y1="0" x2="0" y2="1">'
        . '<stop offset="0%" stop-color="rgba(223,190,123,0.42)"/>'
        . '<stop offset="100%" stop-color="rgba(200,164,93,0.04)"/>'
        . '</linearGradient>'
        . '</defs>';

    for ($g = 0; $g <= 3; $g++) {
        $gy = round($padT + ($plotH * $g / 3), 1);
        $gval = (int)round($max_day * (1 - $g / 3));
        $dash = $g < 3 ? ' stroke-dasharray="3 4"' : '';
        $out .= '<line x1="' . $padL . '" y1="' . $gy . '" x2="' . ($svgW - $padR) . '" y2="' . $gy . '" stroke="rgba(140,172,240,0.12)" stroke-width="1"' . $dash . '/>';
        $out .= '<text x="' . ($padL - 7) . '" y="' . ($gy + 3) . '" text-anchor="end" fill="#66738E" font-size="9" font-family="JetBrains Mono, monospace">' . $gval . '</text>';
    }

    if ($areaD !== '') {
        $out .= '<path d="' . $areaD . '" fill="url(#' . $id . 'Area)"/>';
    }

    foreach ($pts as $idx => $p) {
        $bx = round($p['x'] - $barW / 2, 1);
        if ($p['bh'] > 0) {
            $out .= '<rect class="nk-bar" style="animation-delay:' . round($idx * 0.05, 2) . 's;" x="' . $bx . '" y="' . $p['y'] . '" width="' . round($barW, 1) . '" height="' . $p['bh'] . '" rx="4" fill="url(#' . $id . 'Bar)">'
                . '<title>' . htmlspecialchars($p['lbl']) . ': ' . $p['c'] . ' events</title></rect>';
        }
        $out .= '<text x="' . $p['x'] . '" y="' . ($svgH - 6) . '" text-anchor="middle" fill="#8F98AA" font-size="10" font-family="Inter, sans-serif">' . htmlspecialchars($p['lbl']) . '</text>';
    }

    if ($lineD !== '') {
        $out .= '<path class="nk-line-draw" d="' . $lineD . '" fill="none" stroke="url(#' . $id . 'Line)" stroke-width="2.4" stroke-linecap="round"/>';
    }

    foreach ($pts as $p) {
        if ($p['c'] > 0) {
            $out .= '<circle cx="' . $p['x'] . '" cy="' . $p['y'] . '" r="6" fill="rgba(147,197,253,0.18)"/>';
            $out .= '<circle cx="' . $p['x'] . '" cy="' . $p['y'] . '" r="3.4" fill="#F8FAFC" stroke="#60A5FA" stroke-width="2"/>';
            $out .= '<text x="' . $p['x'] . '" y="' . round($p['y'] - 10, 1) . '" text-anchor="middle" fill="#F2F5FC" font-size="10" font-weight="600" font-family="JetBrains Mono, monospace">' . $p['c'] . '</text>';
        } else {
            $out .= '<circle cx="' . $p['x'] . '" cy="' . $p['y'] . '" r="2.2" fill="#334155" stroke="#0B1020" stroke-width="1.2"/>';
        }
    }

    $out .= '</svg>';
    return $out;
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
         . '<div style="display:flex;gap:10px;align-items:center;min-width:0;width:100%;">'
         . '<img src="data:image/svg+xml;base64,' . $b64 . '" alt="Security Captcha" style="height:42px;width:136px;max-width:44%;object-fit:contain;border-radius:6px;border:1px solid var(--border);flex-shrink:0;">'
         . '<div class="input-wrap" style="flex:1;min-width:0;margin:0;"><input id="nkCaptcha" type="text" name="nk_captcha" maxlength="8" placeholder="Enter code" autocomplete="off" style="padding-left:12px;text-transform:uppercase;letter-spacing:1.5px;font-family:JetBrains Mono,monospace;" required></div>'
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

<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, viewport-fit=cover">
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
  html { scroll-behavior: smooth; overflow-x: clip; overscroll-behavior-x: none; max-width: 100%; color-scheme: dark; background: #080C18; }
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
  html { scroll-behavior: smooth; }
  body {
    background: radial-gradient(ellipse 130% 75% at 50% 0%, #111B38 0%, #090E1E 54%, #070A15 100%);
    color: var(--text); font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.6; min-height: 100dvh; overflow-x: clip;
    -webkit-font-smoothing: antialiased;
    -webkit-user-select: none; user-select: none;
    --nk-cur-arrow: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='24' height='24' viewBox='0 0 24 24'%3E%3Cpath d='M4 2l13 11.5-5.6.9 3.1 6.3-2.2 1.1-3.1-6.3L4 20V2z' fill='%230B0D11' stroke='%23FFFFFF' stroke-width='1.5' stroke-linejoin='round'/%3E%3C/svg%3E") 4 2, default;
    --nk-cur-hand: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='24' height='24' viewBox='0 0 24 24'%3E%3Cpath d='M9 2.5a1.5 1.5 0 0 1 3 0V10h1.2a1.5 1.5 0 0 1 1.5 1.5v.3a1.5 1.5 0 0 1 2.2 1.3v.4a1.5 1.5 0 0 1 2.1 1.4v2.6c0 2.8-2.1 5-5 5h-2.5c-2.2 0-4.1-1.2-5.1-3.1L4.6 15a1.4 1.4 0 0 1 2.3-1.5L9 15.2V2.5z' fill='%230B0D11' stroke='%23FFFFFF' stroke-width='1.4' stroke-linejoin='round'/%3E%3C/svg%3E") 9 2, pointer;
    --nk-cur-ibeam: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='24' height='24' viewBox='0 0 24 24'%3E%3Cpath d='M8 4h8M8 20h8M12 4v16' stroke='%23FFFFFF' stroke-width='3' stroke-linecap='round'/%3E%3Cpath d='M8.5 4h7M8.5 20h7M12 4v16' stroke='%230B0D11' stroke-width='1.4' stroke-linecap='round'/%3E%3C/svg%3E") 12 12, text;
    --nk-cur-cross: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='24' height='24' viewBox='0 0 24 24'%3E%3Cpath d='M12 3v18M3 12h18' stroke='%23FFFFFF' stroke-width='3' stroke-linecap='round'/%3E%3Cpath d='M12 3.5v17M3.5 12h17' stroke='%230B0D11' stroke-width='1.4' stroke-linecap='round'/%3E%3C/svg%3E") 12 12, crosshair;
    --nk-cur-menu: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='24' height='24' viewBox='0 0 24 24'%3E%3Cpath d='M3 2l9.5 8.5-4.1.7 2.2 4.6-1.7.8-2.2-4.6L3 15V2z' fill='%230B0D11' stroke='%23FFFFFF' stroke-width='1.3' stroke-linejoin='round'/%3E%3Crect x='13' y='11' width='9' height='10' rx='1.5' fill='%230B0D11' stroke='%23FFFFFF' stroke-width='1.2'/%3E%3Cpath d='M15 14h5M15 16.5h5M15 19h3.5' stroke='%23FFFFFF' stroke-width='1.1' stroke-linecap='round'/%3E%3C/svg%3E") 3 2, context-menu;
    cursor: var(--nk-cur-arrow);
  }
  a, button, summary, select, label, [role="button"], input[type="checkbox"], input[type="radio"], input[type="submit"], input[type="button"], .btn, .side-link, .nk-qlink, .nk-dd-btn, .nk-dd-opt, .nk-glass-cb, .nk-lock-sw, .nk-tgl-wrap, .nk-uiverse-dl, .nk-ed-act, .nk-u-view, .theme-switch__container, .mob-tab, .nk-fig-card, .nk-rev-radio, .nk-bar, .preview-tab, .icon-btn, .nav-toggle, .desk-side-toggle, .side-toggle, .pw-toggle, .nk-pag-btn, .nk-cookie-opt, .nk-cookie-pref, .nk-cookie-accept, .nk-btt-btn, .nk-modal-x, .nk-toast-x, .nk-learn-more {
    cursor: var(--nk-cur-hand) !important;
  }
  input:not([type="checkbox"]):not([type="radio"]):not([type="range"]), textarea, pre, code, .kv .v, .faq-body {
    -webkit-user-select: text; user-select: text;
    cursor: var(--nk-cur-ibeam);
  }
  .nk-key-copy, [data-copy-key], #nkCopySyncKey, #nkEdCopyKeyBtn {
    cursor: var(--nk-cur-menu) !important;
  }
  svg[role="img"], canvas {
    cursor: var(--nk-cur-cross);
  }
  :disabled, [aria-disabled="true"] {
    cursor: not-allowed !important;
  }
  h1, h2, h3, .brand, .sec-title, .metric-val, .price-num {
    font-family: "Space Grotesk", "Inter", -apple-system, sans-serif;
  }
  #nkNebula, #nkCosmos {
    position: fixed;
    top: -140px;
    left: -20px;
    width: calc(100vw + 40px);
    height: calc(100vh + 280px);
    height: calc(100lvh + 280px);
    z-index: 0;
    pointer-events: none;
    display: block;
    transform: translateZ(0);
  }
  main, footer, .app-shell { position: relative; z-index: 1; }
  a { color: inherit; text-decoration: none; }
  code, .mono { font-family: "JetBrains Mono", Consolas, "Cascadia Code", monospace; }
  .navbar { position: sticky; top: 0; z-index: 50; background: rgba(10, 15, 28, 0.56); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); border-bottom: 1px solid var(--border-soft); transition: transform 0.26s cubic-bezier(0.22, 1, 0.36, 1); will-change: transform; }
  .navbar.nk-hdr-hide, .topbar.nk-hdr-hide { transform: translateY(-100%); }
  .nav-inner { max-width: 1200px; margin: 0 auto; padding: 14px 24px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16.5px; letter-spacing: 0.4px; flex-shrink: 0; white-space: nowrap; }
  .brand-mark { width: 28px; height: 28px; border-radius: 4px; background: linear-gradient(135deg, var(--gold), #8C7341); color: #0B0D11; display: grid; place-items: center; font-weight: 800; font-size: 13px; }
  .brand span { color: var(--gold); }
  .nav-links { display: flex; align-items: center; gap: 26px; font-size: 13.5px; color: var(--muted); font-weight: 500; }
  .nav-links a { transition: color 0.15s ease; }
  .nav-links a:hover { color: var(--text); }
  .nav-actions { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .nav-toggle { display: none; align-items: center; justify-content: center; width: 36px; height: 36px; border-radius: 6px; border: 1px solid transparent; background: rgba(255, 255, 255, 0.068); color: rgba(255, 255, 255, 0.85); cursor: pointer; flex-shrink: 0; touch-action: manipulation; -webkit-tap-highlight-color: transparent; transition: 0.2s cubic-bezier(0.22, 1, 0.36, 1); }
  .nav-toggle:hover { color: #fff; border-color: rgba(255, 255, 255, 0.623); background: linear-gradient(to bottom, rgba(255, 255, 255, 0.144), rgba(255, 255, 255, 0.247), rgba(255, 255, 255, 0.39)); box-shadow: 0 3px rgba(255, 255, 255, 0.58); transform: translateY(-3px); }
  .nav-toggle:active { transform: translateY(2px); box-shadow: none; }
  @keyframes nkDrawerIn { from { opacity: 0; transform: translateY(-8px) scale(0.985); } to { opacity: 1; transform: translateY(0) scale(1); } }
  .nav-drawer { display: none; position: fixed; top: 64px; left: 12px; right: 12px; z-index: 60; border-radius: 14px; border: 1px solid rgba(140, 172, 240, 0.22); background: linear-gradient(165deg, rgba(22, 32, 58, 0.56), rgba(11, 16, 32, 0.68)); backdrop-filter: blur(22px) saturate(150%); -webkit-backdrop-filter: blur(22px) saturate(150%); padding: 14px; box-shadow: inset 0 1px 0 rgba(255,255,255,0.12), 0 24px 56px rgba(4, 8, 20, 0.55); }
  .nav-drawer.open { display: grid; gap: 12px; animation: nkDrawerIn 0.24s cubic-bezier(0.22, 1, 0.36, 1); }
  .nav-drawer-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
  .nav-drawer-item { display: flex; align-items: center; gap: 9px; padding: 10px 12px; border-radius: 6px; border: 1px solid transparent; background: rgba(255, 255, 255, 0.068); font-size: 13px; color: rgba(255, 255, 255, 0.85); text-shadow: 0 0 18px rgba(255, 255, 255, 0.32); font-weight: 600; touch-action: manipulation; transition: 0.2s cubic-bezier(0.22, 1, 0.36, 1); }
  .nav-drawer-item:hover { color: #fff; border-color: rgba(255, 255, 255, 0.623); background: linear-gradient(to bottom, rgba(255, 255, 255, 0.144), rgba(255, 255, 255, 0.247), rgba(255, 255, 255, 0.39)); box-shadow: 0 4px rgba(255, 255, 255, 0.58); transform: translateY(-4px); }
  .nav-drawer-item:active { transform: translateY(2px); box-shadow: none; }
  .nav-drawer-item svg { width: 15px; height: 15px; stroke: var(--gold); fill: none; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; }
  .nav-drawer-item.full { grid-column: 1 / -1; }
  .nav-drawer-cta { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; padding-top: 10px; border-top: 1px solid rgba(255, 255, 255, 0.08); }
  /* Global 3D Glass Button System (adapted from Uiverse.io by cybrejon - https://uiverse.io/cybrejon/old-termite-43) */
  .btn { position: relative; display: inline-flex; align-items: center; justify-content: center; gap: 8px; padding: 10px 16px; border-radius: 6px; border: 1px solid transparent; font-size: 13px; font-weight: 600; white-space: nowrap; cursor: pointer; touch-action: manipulation; -webkit-tap-highlight-color: transparent; transition: 0.2s cubic-bezier(0.22, 1, 0.36, 1); background: rgba(255, 255, 255, 0.068); color: rgba(255, 255, 255, 0.85); text-shadow: 0 0 20px rgba(255, 255, 255, 0.35); text-decoration: none; }
  .btn:hover { color: #fff; border-color: rgba(255, 255, 255, 0.623); background: linear-gradient(to bottom, rgba(255, 255, 255, 0.144), rgba(255, 255, 255, 0.247), rgba(255, 255, 255, 0.39)); box-shadow: 0 5px rgba(255, 255, 255, 0.623); transform: translateY(-5px); }
  .btn:hover::after, .nk-uiverse-dl:hover::after { content: ""; position: absolute; left: 0; right: 0; top: 0; bottom: -8px; background: transparent; }
  .btn:active { transform: translateY(2px); box-shadow: none; }
  .btn-outline { background: rgba(255, 255, 255, 0.068); color: rgba(255, 255, 255, 0.78); border-color: transparent; }
  .btn-outline:hover { color: #fff; border-color: rgba(255, 255, 255, 0.623); background: linear-gradient(to bottom, rgba(255, 255, 255, 0.12), rgba(255, 255, 255, 0.22), rgba(255, 255, 255, 0.34)); box-shadow: 0 5px rgba(255, 255, 255, 0.58); transform: translateY(-5px); }
  .btn-danger { background: rgba(196, 91, 91, 0.14); color: #f87171; border-color: rgba(196, 91, 91, 0.35); text-shadow: 0 0 16px rgba(248, 113, 113, 0.28); }
  .btn-danger:hover { color: #fff; border-color: rgba(248, 113, 113, 0.75); background: linear-gradient(to bottom, rgba(239, 68, 68, 0.18), rgba(239, 68, 68, 0.32), rgba(239, 68, 68, 0.45)); box-shadow: 0 5px rgba(248, 113, 113, 0.65); transform: translateY(-5px); }
  .btn-sm { padding: 6px 12px; font-size: 12px; }
  .btn-sm:hover { box-shadow: 0 3px rgba(255, 255, 255, 0.58); transform: translateY(-3px); }
  .btn-danger.btn-sm:hover { box-shadow: 0 3px rgba(248, 113, 113, 0.65); transform: translateY(-3px); }
  /* From Uiverse.io by cybrejon - https://uiverse.io/cybrejon/old-termite-43
     MIT License, Copyright (c) cybrejon (aocosmic) */
  .nk-uiverse-dl {
    position: relative;
    color: rgba(255, 255, 255, 0.692);
    padding: 10px 15px;
    display: inline-flex;
    justify-content: space-between;
    align-items: center;
    text-shadow: 0 0 20px rgba(255, 255, 255, 0.397);
    background: rgba(255, 255, 255, 0.068);
    overflow: visible;
    font-size: 0.9rem;
    font-weight: 600;
    gap: 8px;
    border-radius: 5px;
    margin: 0 5px;
    transition: 0.2s;
    border: 1px solid transparent;
    text-decoration: none;
    cursor: pointer;
    white-space: nowrap;
  }
  .nk-uiverse-dl:hover {
    color: #fff;
    border-color: rgba(255, 255, 255, 0.623);
    background: linear-gradient(
      to bottom,
      rgba(255, 255, 255, 0.144),
      rgba(255, 255, 255, 0.247),
      rgba(255, 255, 255, 0.39)
    );
    box-shadow: 0 6px rgba(255, 255, 255, 0.623);
    transform: translateY(-6px);
  }
  .nk-uiverse-dl:active {
    transform: translateY(2px);
    box-shadow: none;
  }
  .nk-uiverse-dl-sm { padding: 6px 12px; font-size: 12px; margin: 0; }
  .nk-uiverse-dl-sm svg { width: 18px; height: 18px; }
  /* From Uiverse.io by cssbuttons-io - https://uiverse.io/cssbuttons-io/massive-mayfly-74
     MIT License, Copyright (c) cssbuttons-io (cssbuttons.io) */
  .nk-learn-more { position: relative; display: inline-block; cursor: pointer; outline: none; border: 0; vertical-align: middle; text-decoration: none; background: transparent; padding: 0; font-size: 13.5px; font-family: inherit; width: 11.5rem; height: 2.75rem; flex-shrink: 0; }
  .nk-learn-more .nk-lm-circle { transition: all 0.45s cubic-bezier(0.65, 0, 0.076, 1); position: relative; display: block; margin: 0; width: 2.75rem; height: 2.75rem; background: linear-gradient(135deg, var(--gold-hov), var(--gold)); border-radius: 1.625rem; }
  .nk-learn-more .nk-lm-circle .nk-lm-icon { transition: all 0.45s cubic-bezier(0.65, 0, 0.076, 1); position: absolute; top: 0; bottom: 0; margin: auto; background: #0B0D11; }
  .nk-learn-more .nk-lm-circle .nk-lm-icon.nk-lm-arrow { transition: all 0.45s cubic-bezier(0.65, 0, 0.076, 1); left: 0.55rem; width: 1.125rem; height: 0.125rem; background: none; }
  .nk-learn-more .nk-lm-circle .nk-lm-icon.nk-lm-arrow::before { position: absolute; content: ""; top: 50%; right: 0.0625rem; width: 0.625rem; height: 0.625rem; margin-top: -0.3125rem; border-top: 0.125rem solid #0B0D11; border-right: 0.125rem solid #0B0D11; transform: rotate(45deg); }
  .nk-learn-more .nk-lm-text { transition: all 0.45s cubic-bezier(0.65, 0, 0.076, 1); position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; padding: 0 0.7rem 0 2.2rem; margin: 0; color: var(--text); font-weight: 700; font-size: 12.5px; letter-spacing: 0.6px; line-height: 1; text-align: center; text-transform: uppercase; white-space: nowrap; }
  .nk-learn-more:hover .nk-lm-circle, .nk-learn-more:focus-visible .nk-lm-circle, .nk-learn-more:active .nk-lm-circle, .nk-learn-more.is-anim .nk-lm-circle { width: 100%; }
  .nk-learn-more:hover .nk-lm-circle .nk-lm-icon.nk-lm-arrow, .nk-learn-more:focus-visible .nk-lm-circle .nk-lm-icon.nk-lm-arrow, .nk-learn-more:active .nk-lm-circle .nk-lm-icon.nk-lm-arrow, .nk-learn-more.is-anim .nk-lm-circle .nk-lm-icon.nk-lm-arrow { background: #0B0D11; transform: translate(0.85rem, 0); }
  .nk-learn-more:hover .nk-lm-text, .nk-learn-more:focus-visible .nk-lm-text, .nk-learn-more:active .nk-lm-text, .nk-learn-more.is-anim .nk-lm-text { color: #0B0D11; }
  /* From Uiverse.io by Shoh2008 - https://uiverse.io/Shoh2008/average-duck-41
     MIT License, Copyright (c) Shoh2008 (c0der) */
  .nk-tgl-wrap { display: inline-block; flex-shrink: 0; font-size: 13px; }
  .nk-tgl-wrap .nk-tgl { display: none; }
  .nk-tgl-wrap .nk-tgl,
  .nk-tgl-wrap .nk-tgl:after,
  .nk-tgl-wrap .nk-tgl:before,
  .nk-tgl-wrap .nk-tgl *,
  .nk-tgl-wrap .nk-tgl *:after,
  .nk-tgl-wrap .nk-tgl *:before,
  .nk-tgl-wrap .nk-tgl + .nk-tgl-btn { box-sizing: border-box; }
  .nk-tgl-wrap .nk-tgl + .nk-tgl-btn { outline: 0; display: block; width: 4em; height: 2em; position: relative; cursor: pointer; -webkit-user-select: none; -moz-user-select: none; -ms-user-select: none; user-select: none; margin: 0; }
  .nk-tgl-wrap .nk-tgl + .nk-tgl-btn:after,
  .nk-tgl-wrap .nk-tgl + .nk-tgl-btn:before { position: relative; display: block; content: ""; width: 50%; height: 100%; }
  .nk-tgl-wrap .nk-tgl + .nk-tgl-btn:after { left: 0; }
  .nk-tgl-wrap .nk-tgl + .nk-tgl-btn:before { display: none; }
  .nk-tgl-wrap .nk-tgl:checked + .nk-tgl-btn:after { left: 50%; }
  .nk-tgl-wrap .nk-tgl-skewed + .nk-tgl-btn { overflow: hidden; transform: skew(-10deg); -webkit-backface-visibility: hidden; backface-visibility: hidden; transition: all 0.2s ease; font-family: sans-serif; background: #888; border-radius: 3px; }
  .nk-tgl-wrap .nk-tgl-skewed + .nk-tgl-btn:after,
  .nk-tgl-wrap .nk-tgl-skewed + .nk-tgl-btn:before { transform: skew(10deg); display: inline-block; transition: all 0.2s ease; width: 100%; text-align: center; position: absolute; line-height: 2em; font-weight: bold; color: #fff; text-shadow: 0 1px 0 rgba(0, 0, 0, 0.4); font-size: 1em; }
  .nk-tgl-wrap .nk-tgl-skewed + .nk-tgl-btn:after { left: 100%; content: attr(data-tg-on); }
  .nk-tgl-wrap .nk-tgl-skewed + .nk-tgl-btn:before { left: 0; content: attr(data-tg-off); }
  .nk-tgl-wrap .nk-tgl-skewed + .nk-tgl-btn:active { background: #888; }
  .nk-tgl-wrap .nk-tgl-skewed + .nk-tgl-btn:active:before { left: -10%; }
  .nk-tgl-wrap .nk-tgl-skewed:checked + .nk-tgl-btn { background: #86d993; }
  .nk-tgl-wrap .nk-tgl-skewed:checked + .nk-tgl-btn:before { left: -100%; }
  .nk-tgl-wrap .nk-tgl-skewed:checked + .nk-tgl-btn:after { left: 0; }
  .nk-tgl-wrap .nk-tgl-skewed:checked + .nk-tgl-btn:active:after { left: 10%; }
  /* From Uiverse.io by Javierrocadev - https://uiverse.io/Javierrocadev/bright-catfish-97
     MIT License, Copyright (c) Javierrocadev (Javier Roca) */
  .nk-lock-sw { position: relative; display: inline-flex; align-items: center; cursor: pointer; flex-shrink: 0; user-select: none; }
  .nk-lock-sw input { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
  .nk-lock-track { position: relative; width: 64px; height: 32px; background: #fb7185; border-radius: 9999px; box-shadow: 0 4px 10px rgba(0, 0, 0, 0.3); transition: background-color 0.3s ease; outline: none; }
  .nk-lock-track::after { content: ""; position: absolute; top: 3px; left: 3px; width: 26px; height: 26px; border-radius: 9999px; background: #f9fafb; transition: transform 0.3s ease; z-index: 2; }
  .nk-lock-sw input:checked + .nk-lock-track { background: #10b981; }
  .nk-lock-sw input:checked + .nk-lock-track::after { transform: translateX(32px); }
  .nk-lock-sw:hover .nk-lock-track::after { transform: scale(0.95); }
  .nk-lock-sw:hover input:checked + .nk-lock-track::after { transform: translateX(32px) scale(0.95); }
  .nk-lock-ico { position: absolute; top: 3px; width: 26px; height: 26px; z-index: 1; fill: #111827; stroke: #111827; pointer-events: none; }
  .nk-lock-ico.is-unlock { left: 35px; }
  .nk-lock-ico.is-lock { left: 3px; }
  /* From Uiverse.io by kennyotsu - https://uiverse.io/kennyotsu/fast-emu-70
     MIT License, Copyright (c) kennyotsu (kotsu) */
  .nk-exp-wrap { width: 100%; max-width: 100%; font-size: 0.875rem; line-height: 1.25rem; display: flex; flex-direction: column; gap: 1rem; margin-bottom: 18px; }
  .nk-exp-alert { background-color: rgb(254, 252, 232); border-left: 4px solid rgb(250, 204, 21); border-radius: 0.375rem; padding: 1rem; box-shadow: 0 10px 26px rgba(0, 0, 0, 0.25); }
  .nk-exp-flex { display: flex; align-items: flex-start; }
  .nk-exp-ico { flex-shrink: 0; }
  .nk-exp-svg { height: 1.25rem; width: 1.25rem; color: rgb(250, 204, 21); display: block; }
  .nk-exp-body { margin-left: 0.75rem; color: rgb(202, 138, 4); font-size: 0.875rem; line-height: 1.35rem; }
  .nk-exp-body p { margin: 0; color: rgb(161, 98, 7); }
  .nk-exp-link { font-weight: 600; color: rgb(141, 56, 0); text-decoration: underline; margin-left: 4px; }
  .nk-exp-link:hover { color: rgb(202, 138, 4); }

  /* Custom Glass Dropdown (.nk-dd) */
  .nk-dd { position: relative; width: 100%; }
  .nk-dd-native { position: absolute; opacity: 0; pointer-events: none; width: 1px; height: 1px; }
  .nk-dd-btn { width: 100%; height: 38px; display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 0 12px; border-radius: 10px; background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.1); color: var(--text); font-size: 13px; font-weight: 500; cursor: pointer; font-family: inherit; transition: border-color 0.16s ease, background 0.16s ease; text-align: left; }
  .nk-dd-btn:hover, .nk-dd.open .nk-dd-btn { border-color: rgba(200,164,93,0.5); background: rgba(255,255,255,0.06); }
  .nk-dd-chev { width: 14px; height: 14px; color: var(--muted); transition: transform 0.2s ease; flex-shrink: 0; }
  .nk-dd.open .nk-dd-chev { transform: rotate(180deg); color: var(--gold); }
  .nk-dd-menu { position: absolute; left: 0; right: 0; top: calc(100% + 6px); z-index: 9999; background: rgba(14,20,36,0.98); backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px); border: 1px solid rgba(255,255,255,0.12); border-radius: 11px; padding: 5px; box-shadow: 0 18px 42px rgba(0,0,0,0.6); display: none; max-height: 220px; overflow-y: auto; animation: nkFadeIn 0.14s ease-out; }
  .nk-dd.open .nk-dd-menu { display: block; }
  .nk-dd-opt { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 10px; border-radius: 8px; border: none; background: transparent; color: var(--text); font-size: 12.5px; font-weight: 500; cursor: pointer; font-family: inherit; text-align: left; transition: background 0.14s ease, color 0.14s ease; }
  .nk-dd-opt:hover { background: rgba(255,255,255,0.06); }
  .nk-dd-opt.selected { background: rgba(200,164,93,0.12); color: var(--gold); font-weight: 600; }
  .nk-dd-opt svg { width: 14px; height: 14px; opacity: 0; flex-shrink: 0; }
  .nk-dd-opt.selected svg { opacity: 1; }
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
  .hero-metrics { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; padding-top: 22px; }
  .metric-val { font-size: 19px; font-weight: 700; color: var(--text); }
  .metric-lbl { font-size: 12px; color: var(--muted); margin-top: 2px; }
  @keyframes nkHeroIn { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: translateY(0); } }
  .hero-copy { animation: nkHeroIn 0.65s cubic-bezier(0.22, 1, 0.36, 1) both; }
  .preview-win { position: relative; z-index: 1; min-width: 0; max-width: 100%; background: rgba(14, 20, 36, 0.56); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); border: 1px solid rgba(200,164,93,0.26); border-radius: 12px; overflow: hidden; box-shadow: 0 24px 60px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.08); animation: nkHeroIn 0.75s 0.08s cubic-bezier(0.22, 1, 0.36, 1) both; transition: border-color 0.28s ease, transform 0.35s cubic-bezier(0.22, 1, 0.36, 1); }
  .preview-win:hover { border-color: rgba(180, 204, 250, 0.26); }
  .preview-bar { background: rgba(10, 15, 28, 0.62); border-bottom: 1px solid var(--border-soft); padding: 10px 14px; display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 12px; color: var(--muted); }
  .preview-dots { display: flex; gap: 6px; flex-shrink: 0; }
  .preview-dots i { width: 9px; height: 9px; border-radius: 50%; background: rgba(140,172,240,0.28); display: block; }
  .preview-tabs { display: flex; gap: 4px; background: rgba(9, 13, 25, 0.45); border-bottom: 1px solid var(--border-soft); padding: 6px 10px; overflow-x: auto; }
  .preview-tab { background: transparent; border: 1px solid transparent; color: var(--muted); font-family: "JetBrains Mono", Consolas, monospace; font-size: 11.5px; padding: 5px 10px; border-radius: 5px; cursor: pointer; white-space: nowrap; touch-action: manipulation; -webkit-tap-highlight-color: transparent; transition: background-color 0.2s ease, color 0.2s ease, border-color 0.2s ease, transform 0.18s cubic-bezier(0.22, 1, 0.36, 1); }
  .preview-tab:hover { color: var(--text); background: rgba(255,255,255,0.05); }
  .preview-tab:active { transform: scale(0.96); }
  .preview-tab.active { background: var(--surface-2); color: var(--gold); border-color: rgba(200,164,93,0.3); }
  .preview-code { background: rgba(10, 15, 29, 0.48); padding: 18px; min-height: 196px; font-size: 12.5px; line-height: 1.68; color: #DCE3F2; white-space: pre-wrap; word-break: break-word; overflow-x: auto; margin: 0; transition: opacity 0.18s ease; }
  .c-kw { color: #6EB5FF; } .c-str { color: #E2A890; } .c-com { color: #74B868; } .c-fn { color: #EAE8B0; }
  .preview-console { background: rgba(9, 13, 24, 0.58); border-top: 1px solid var(--border-soft); padding: 10px 16px; font-size: 11.5px; color: var(--muted); display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .preview-foot { background: rgba(10, 15, 28, 0.62); border-top: 1px solid var(--border-soft); padding: 10px 16px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; font-size: 11.5px; color: var(--ok); }
  .icon-btn { display: inline-flex; align-items: center; gap: 6px; background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 4px 10px; border-radius: 5px; font-size: 11.5px; font-weight: 600; cursor: pointer; touch-action: manipulation; -webkit-tap-highlight-color: transparent; transition: border-color 0.2s ease, background-color 0.2s ease, transform 0.18s cubic-bezier(0.22, 1, 0.36, 1); }
  .icon-btn:hover { border-color: rgba(200,164,93,0.45); background: var(--surface-2); }
  .icon-btn:active { transform: scale(0.95); }
  section.band { padding: 72px 0; position: relative; }
  .sec-head { display: flex; flex-direction: column; align-items: flex-start; gap: 10px; margin-bottom: 36px; }
  .sec-kicker { display: inline-flex; align-items: center; gap: 8px; padding: 5px 12px; border-radius: 999px; background: rgba(200, 164, 93, 0.10); border: 1px solid rgba(200, 164, 93, 0.28); font-size: 11px; text-transform: uppercase; letter-spacing: 1.4px; color: var(--gold); font-weight: 700; }
  .sec-kicker::before { content: ""; width: 5px; height: 5px; border-radius: 50%; background: var(--gold); }
  .sec-title { display: block; font-size: 30px; line-height: 1.22; font-weight: 700; letter-spacing: -0.02em; margin: 0; background: linear-gradient(120deg, #FFFFFF 0%, #DCE7FF 62%, #E6C47E 100%); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
  .sec-sub { color: var(--muted); font-size: 14.5px; margin: 0; max-width: 600px; line-height: 1.6; }
  .grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr)); gap: 18px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 20px; }
  .card { position: relative; min-width: 0; contain: layout style; background: linear-gradient(165deg, rgba(24, 34, 60, 0.42), rgba(13, 19, 36, 0.54)); backdrop-filter: blur(12px); -webkit-backdrop-filter: blur(12px); border: 1px solid rgba(140, 172, 240, 0.16); border-radius: 12px; padding: 22px; box-shadow: inset 0 1px 0 rgba(255,255,255,0.07), 0 12px 32px rgba(4,8,20,0.32); transform: translateZ(0); backface-visibility: hidden; will-change: transform; transition: border-color 0.28s ease, transform 0.28s cubic-bezier(0.22, 1, 0.36, 1), background 0.28s ease, box-shadow 0.28s ease; }
  .card:hover { border-color: rgba(255, 255, 255, 0.18); transform: translateY(-2px); background: linear-gradient(165deg, rgba(28, 40, 70, 0.44), rgba(15, 22, 42, 0.56)); box-shadow: inset 0 1px 0 rgba(255,255,255,0.14), 0 16px 38px rgba(4,8,20,0.38); }
  .card:hover::after { content: ""; position: absolute; left: -6px; right: -6px; top: -6px; bottom: -10px; background: transparent; z-index: -1; }
  .card h3 { font-size: 16px; font-weight: 600; margin-bottom: 8px; color: #F5F8FF; }
  .card p { font-size: 13.5px; color: var(--muted); line-height: 1.58; }
  .card-icon { width: 44px; height: 44px; border-radius: 12px; margin-bottom: 14px; background: linear-gradient(145deg, rgba(255, 255, 255, 0.09), rgba(255, 255, 255, 0.025)); border: none; box-shadow: 0 8px 18px rgba(0, 0, 0, 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.16); color: var(--gold); display: grid; place-items: center; flex-shrink: 0; transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.28s ease, background 0.28s ease; }
  .card:hover .card-icon { transform: scale(1.05); background: linear-gradient(145deg, rgba(255, 255, 255, 0.13), rgba(255, 255, 255, 0.04)); box-shadow: 0 10px 22px rgba(0, 0, 0, 0.42), inset 0 1px 0 rgba(255, 255, 255, 0.22); }
  .card-icon svg { width: 20px; height: 20px; stroke: currentColor; fill: none; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; }
  .card-head { display: flex; align-items: center; gap: 14px; margin-bottom: 14px; }
  .card-head .card-icon { margin-bottom: 0; }
  .card-head h3 { margin-bottom: 0; font-size: 17px; font-weight: 700; letter-spacing: -0.25px; color: #F8FAFC; line-height: 1.25; }
  .card-tag { display: inline-block; font-family: "JetBrains Mono", Consolas, monospace; font-size: 10px; font-weight: 600; color: var(--gold); letter-spacing: 0.9px; text-transform: uppercase; padding: 2px 8px; border-radius: 999px; background: rgba(255, 255, 255, 0.06); margin-bottom: 5px; }
  .card-meta { margin-top: 16px; padding-top: 12px; border-top: 1px solid rgba(140,172,240,0.1); display: flex; align-items: center; justify-content: space-between; gap: 8px; font-family: "JetBrains Mono", Consolas, monospace; font-size: 11px; color: var(--muted); }
  .card-meta span { display: inline-flex; align-items: center; gap: 6px; }
  .card-meta span::before { content: ""; width: 5px; height: 5px; border-radius: 50%; background: var(--gold); opacity: 0.7; }
  .step-num { font-size: 11px; font-weight: 700; letter-spacing: 1px; color: var(--gold); text-transform: uppercase; margin-bottom: 8px; }
  /* From Uiverse.io by mrhyddenn - https://uiverse.io/mrhyddenn/massive-earwig-94
     MIT License, Copyright (c) mrhyddenn */
  .price-card { display: flex; flex-direction: column; justify-content: space-between; border-radius: 18px; overflow: visible; box-shadow: 0 22px 46px rgba(0,0,0,0.45); }
  .price-card:hover { transform: translateY(-4px); box-shadow: 0 26px 56px rgba(0,0,0,0.56); }
  .price-card.featured { border-color: rgba(255,177,68,0.52); background: linear-gradient(170deg, rgba(255,177,68,0.12) 0%, rgba(16, 23, 42, 0.72) 100%); }
  .nk-plan-ribbon { position: absolute; overflow: hidden; width: 136px; height: 136px; top: -9px; left: -9px; display: flex; align-items: center; justify-content: center; pointer-events: none; z-index: 2; }
  .nk-plan-ribbon::before { content: attr(data-ribbon); position: absolute; width: 150%; height: 34px; background-image: linear-gradient(45deg, #3b4661 0%, #5b6a8c 51%, #3b4661 100%); transform: rotate(-45deg) translateY(-18px); display: flex; align-items: center; justify-content: center; color: #fff; font-size: 11px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; box-shadow: 0 5px 10px rgba(0,0,0,0.28); }
  .nk-plan-ribbon::after { content: ''; position: absolute; width: 9px; height: 9px; bottom: 0; left: 0; z-index: -1; box-shadow: 127px -127px #262e42; background-image: linear-gradient(45deg, #262e42 0%, #4b5876 51%, #262e42 100%); }
  .nk-plan-ribbon.is-pro::before { background-image: linear-gradient(45deg, #ff6547 0%, #ffb144 51%, #ff7053 100%); }
  .nk-plan-ribbon.is-pro::after { box-shadow: 127px -127px #cc3f47; background-image: linear-gradient(45deg, #FF512F 0%, #F09819 51%, #FF512F 100%); }
  .nk-plan-ribbon.is-ult::before { background-image: linear-gradient(45deg, #059669 0%, #34d399 51%, #10b981 100%); color: #052e16; }
  .nk-plan-ribbon.is-ult::after { box-shadow: 127px -127px #065f46; background-image: linear-gradient(45deg, #047857 0%, #10b981 51%, #047857 100%); }
  .price-num { font-size: 34px; font-weight: 700; margin: 28px 0 12px; padding-left: 36px; }
  .price-num span { font-size: 13px; color: var(--muted); font-weight: 400; }
  .feat-list { list-style: none; margin: 16px 0 24px; display: grid; gap: 9px; font-size: 13.5px; color: var(--muted); }
  .feat-list li::before { content: "\2713  "; color: var(--gold); font-weight: 700; }
  .faq-list { display: grid; gap: 14px; }
  .faq-item { background: linear-gradient(155deg, rgba(25, 42, 78, 0.34), rgba(14, 24, 48, 0.46)); backdrop-filter: blur(18px) saturate(145%); -webkit-backdrop-filter: blur(18px) saturate(145%); border: none; border-radius: 14px; box-shadow: 0 12px 28px rgba(0, 0, 0, 0.28), inset 0 1px 0 rgba(255, 255, 255, 0.1); overflow: hidden; transition: transform 0.24s cubic-bezier(0.22, 1, 0.36, 1), background 0.24s ease, box-shadow 0.24s ease; }
  .faq-item:hover { transform: translateY(-2px); background: linear-gradient(155deg, rgba(30, 50, 92, 0.42), rgba(16, 28, 56, 0.54)); box-shadow: 0 16px 34px rgba(0, 0, 0, 0.36), inset 0 1px 0 rgba(255, 255, 255, 0.16); }
  .faq-item[open] { background: linear-gradient(155deg, rgba(30, 50, 92, 0.48), rgba(16, 28, 56, 0.6)); box-shadow: 0 18px 38px rgba(0, 0, 0, 0.4), inset 0 1px 0 rgba(200, 164, 93, 0.26); }
  .faq-item summary { list-style: none; padding: 18px 22px; font-size: 15px; font-weight: 600; color: #F5F8FF; cursor: pointer; display: flex; align-items: center; justify-content: space-between; gap: 14px; touch-action: manipulation; -webkit-tap-highlight-color: transparent; transition: color 0.2s ease; }
  .faq-item summary:hover { color: #FFFFFF; }
  .faq-item summary::-webkit-details-marker { display: none; }
  .faq-item summary svg { width: 28px; height: 28px; padding: 6px; border-radius: 8px; background: rgba(255, 255, 255, 0.06); box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12); stroke: var(--gold); fill: none; stroke-width: 2; flex-shrink: 0; transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1), background 0.24s ease; }
  .faq-item[open] summary svg { transform: rotate(180deg); background: rgba(200, 164, 93, 0.14); }
  @keyframes nkFaqOpen { from { opacity: 0; transform: translateY(-4px); } to { opacity: 1; transform: translateY(0); } }
  .faq-item[open] .faq-body { animation: nkFaqOpen 0.26s cubic-bezier(0.22, 1, 0.36, 1); }
  .faq-body { padding: 0 22px 20px; font-size: 14px; line-height: 1.65; color: var(--muted); border-top: none; }
  .reveal { opacity: 1; transform: none; transition: opacity 0.6s cubic-bezier(0.22, 1, 0.36, 1), transform 0.6s cubic-bezier(0.22, 1, 0.36, 1); }
  html.nk-reveal-js .reveal:not(.visible) { opacity: 0; transform: translateY(24px); }
  .reveal.visible { opacity: 1; transform: translateY(0); }
  @keyframes nkScrollReveal {
    from { opacity: 0; transform: translateY(24px); }
    to { opacity: 1; transform: translateY(0); }
  }
  @supports (animation-timeline: view()) {
    @media (prefers-reduced-motion: no-preference) {
      .reveal {
        animation: nkScrollReveal linear both;
        animation-timeline: view();
        animation-range: entry 0% entry 140px;
        transition: none;
      }
      html.nk-reveal-js .reveal:not(.visible) { opacity: 1; transform: none; }
    }
  }
  .grid-3 .reveal:nth-child(2), .grid-2 .reveal:nth-child(2), .faq-list .reveal:nth-child(2) { transition-delay: 0.07s; }
  .grid-3 .reveal:nth-child(3), .grid-2 .reveal:nth-child(3), .faq-list .reveal:nth-child(3) { transition-delay: 0.14s; }
  .grid-3 .reveal:nth-child(4), .grid-2 .reveal:nth-child(4), .faq-list .reveal:nth-child(4) { transition-delay: 0.21s; }
  .grid-3 .reveal:nth-child(5), .faq-list .reveal:nth-child(5) { transition-delay: 0.28s; }
  .grid-3 .reveal:nth-child(6), .faq-list .reveal:nth-child(6) { transition-delay: 0.35s; }
  @media (prefers-reduced-motion: reduce) {
    html { scroll-behavior: auto; }
    .hero-copy, .preview-win { animation: none; }
    .reveal, html.nk-reveal-js .reveal:not(.visible) { opacity: 1; transform: none; transition: none; animation: none; transition-delay: 0s !important; }
    .navbar, .topbar { transition: none; }
    .navbar.nk-hdr-hide, .topbar.nk-hdr-hide { transform: none; }
  }
  label { display: block; font-size: 12.5px; color: var(--muted); margin: 14px 0 6px; font-weight: 600; }
  input[type="text"], input[type="email"], input[type="password"], select, textarea { width: 100%; max-width: 100%; min-width: 0; padding: 11px 13px; border-radius: var(--radius); background: var(--editor); border: 1px solid var(--border); color: var(--text); font-size: 16px; line-height: 1.4; outline: none; transition: border-color 0.18s ease, box-shadow 0.18s ease; }
  input:focus, select:focus, textarea:focus { border-color: var(--gold); box-shadow: 0 0 0 3px rgba(200,164,93,0.14); }
  input:-webkit-autofill, input:-webkit-autofill:hover, input:-webkit-autofill:focus { -webkit-box-shadow: 0 0 0 1000px var(--editor) inset !important; -webkit-text-fill-color: var(--text) !important; caret-color: var(--text); transition: background-color 5000s ease-in-out 0s; }
  .input-wrap { position: relative; display: flex; align-items: center; width: 100%; min-width: 0; }
  .input-wrap input { padding-left: 38px; }
  .input-wrap.has-toggle input { padding-right: 40px; }
  .input-icon { position: absolute; left: 12px; width: 16px; height: 16px; color: var(--dim); pointer-events: none; display: grid; place-items: center; transition: color 0.15s ease; }
  .input-wrap:focus-within .input-icon { color: var(--gold); }
  .pw-toggle { position: absolute; right: 8px; width: 28px; height: 28px; border: none; background: transparent; color: var(--muted); border-radius: 5px; display: grid; place-items: center; cursor: pointer; transition: color 0.15s ease, background-color 0.15s ease; }
  .pw-toggle:hover { color: var(--text); background: rgba(255,255,255,0.05); }
  .auth-wrap { width: 100%; max-width: 440px; margin: 0 auto; min-height: calc(100vh - 68px); display: flex; flex-direction: column; justify-content: center; padding: 36px 20px 56px; }
  .auth-card { width: 100%; max-width: 100%; min-width: 0; background: rgba(15, 19, 28, 0.92); border: 1px solid var(--border); border-radius: 12px; padding: 30px 28px 24px; box-shadow: 0 24px 64px rgba(0,0,0,0.58), inset 0 1px 0 rgba(255,255,255,0.05); }
  .auth-head { display: flex; align-items: center; gap: 14px; padding-bottom: 18px; margin-bottom: 6px; border-bottom: 1px solid var(--border-soft); }
  .auth-title { font-family: "Space Grotesk", "Inter", sans-serif; font-size: 20px; font-weight: 700; line-height: 1.2; letter-spacing: -0.01em; }
  .auth-sub { font-size: 12.5px; color: var(--muted); margin-top: 3px; }
  .auth-foot { margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--border-soft); display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 13px; color: var(--muted); }
  textarea { font-family: "JetBrains Mono", Consolas, monospace; min-height: 130px; resize: vertical; }
  @keyframes nkToastIn { from { opacity: 0; transform: translateX(calc(100% + 28px)); } to { opacity: 1; transform: translateX(0); } }
  @keyframes nkToastOut { from { opacity: 1; transform: translateX(0); } to { opacity: 0; transform: translateX(calc(100% + 28px)); } }
  @keyframes nkToastBar { from { transform: scaleX(1); } to { transform: scaleX(0); } }
  .alert { position: fixed; top: 68px; right: 16px; left: auto; z-index: 9999; width: auto; max-width: min(320px, calc(100vw - 32px)); padding: 10px 12px 12px; border-radius: 10px; margin: 0; font-size: 12.5px; font-weight: 500; line-height: 1.4; display: flex; align-items: center; gap: 9px; overflow: hidden; box-shadow: 0 14px 36px rgba(0,0,0,0.48); backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px); animation: nkToastIn 0.36s cubic-bezier(0.16, 1, 0.3, 1) both; will-change: transform, opacity; }
  .alert::after { content: ""; position: absolute; left: 0; right: 0; bottom: 0; height: 2px; background: currentColor; opacity: 0.45; transform-origin: left center; animation: nkToastBar 4.2s linear forwards; }
  .alert.nk-toast-out { animation: nkToastOut 0.34s cubic-bezier(0.4, 0, 1, 1) forwards; pointer-events: none; }
  .alert-err { background: rgba(38, 16, 22, 0.94); border: 1px solid rgba(239, 68, 68, 0.48); color: #FCA5A5; }
  .alert-ok { background: rgba(14, 34, 24, 0.94); border: 1px solid rgba(79, 157, 105, 0.52); color: #A7F3D0; }
  .nk-toast-ico { flex-shrink: 0; display: grid; place-items: center; }
  .nk-toast-txt { flex: 1; min-width: 0; }
  .nk-toast-x { flex-shrink: 0; width: 22px; height: 22px; border: none; border-radius: 6px; background: transparent; color: currentColor; opacity: 0.65; cursor: pointer; display: grid; place-items: center; font-size: 15px; line-height: 1; }
  .nk-toast-x:hover { opacity: 1; background: rgba(255,255,255,0.08); }
  .nk-pag-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border-soft); font-size: 12px; color: var(--muted); }
  .nk-pag-info { display: inline-flex; align-items: center; justify-content: center; gap: 8px; flex-wrap: wrap; font-variant-numeric: tabular-nums; }
  .nk-pag-size { width: auto; padding: 4px 8px; font-size: 12px; border-radius: 7px; }
  nav.nk-pag { display: inline-flex; align-items: center; justify-content: center; gap: 4px; flex-wrap: wrap; }
  @media (max-width: 680px) {
    .nk-pag-bar { flex-direction: column; justify-content: center; align-items: center; text-align: center; gap: 10px; }
  }
  .nk-pag-btn { min-width: 30px; height: 30px; padding: 0 8px; border-radius: 8px; border: 1px solid transparent; background: transparent; color: var(--muted); font-size: 12.5px; font-weight: 500; font-variant-numeric: tabular-nums; display: inline-flex; align-items: center; justify-content: center; text-decoration: none; cursor: pointer; transition: background-color 0.14s ease, color 0.14s ease, border-color 0.14s ease; }
  .nk-pag-btn:hover:not([aria-disabled="true"]):not([aria-current="page"]) { background: rgba(255,255,255,0.06); color: var(--text); border-color: var(--border-soft); }
  .nk-pag-btn[aria-current="page"] { background: linear-gradient(135deg, var(--gold-hov), var(--gold)); color: #0B0D11; font-weight: 700; border-color: transparent; }
  .nk-pag-btn[aria-disabled="true"] { opacity: 0.35; pointer-events: none; }
  .nk-pag-dots { min-width: 24px; height: 30px; display: inline-flex; align-items: center; justify-content: center; color: var(--dim); font-size: 13px; user-select: none; }
  .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0; }
  @keyframes nkSkelShimmer { 0% { background-position: -200% 0; } 100% { background-position: 200% 0; } }
  @keyframes nkSpin { to { transform: rotate(360deg); } }
  .nk-skel { background: linear-gradient(90deg, rgba(28, 39, 68, 0.42) 25%, rgba(64, 88, 145, 0.36) 50%, rgba(28, 39, 68, 0.42) 75%); background-size: 200% 100%; animation: nkSkelShimmer 1.4s ease-in-out infinite; border-radius: 8px; }
  .nk-skel-kpi { height: 86px; border: 1px solid var(--border-soft); border-radius: var(--radius); }
  .nk-skel-card { height: 220px; border: 1px solid var(--border-soft); border-radius: 12px; padding: 22px; display: grid; gap: 12px; align-content: start; background: rgba(18, 26, 46, 0.36); }
  .nk-skel-line { height: 14px; border-radius: 6px; }
  .nk-spinner-wrap { display: grid; place-items: center; padding: 56px 20px; gap: 12px; color: var(--muted); font-size: 13px; }
  .nk-spinner { width: 28px; height: 28px; border-radius: 50%; border: 2.5px solid rgba(140, 172, 240, 0.22); border-top-color: var(--gold); animation: nkSpin 0.75s linear infinite; }
  main.content { position: relative; }
  main.content[aria-busy="true"] > :not(.nk-busy-layer) { opacity: 0.12; transition: opacity 0.16s ease; pointer-events: none; }
  .nk-busy-layer { position: absolute; inset: 28px 28px auto 28px; z-index: 5; animation: nkFadeIn 0.16s ease-out; }
  @media (max-width: 640px) { .nk-busy-layer { inset: 18px 16px auto 16px; } }
  @media (prefers-reduced-motion: reduce) { .nk-skel { animation: none; } }
  .app-shell { display: grid; grid-template-columns: 252px 1fr; min-height: 100vh; transition: grid-template-columns 0.2s ease; }
  .app-shell.collapsed { grid-template-columns: 68px 1fr; }
  .sidebar { position: sticky; top: 0; height: 100vh; background: linear-gradient(180deg, rgba(14, 20, 38, 0.78), rgba(8, 12, 24, 0.90)); backdrop-filter: blur(22px) saturate(150%); -webkit-backdrop-filter: blur(22px) saturate(150%); border-right: 1px solid rgba(140, 172, 240, 0.16); display: flex; flex-direction: column; justify-content: space-between; overflow: hidden; }
  .app-shell.collapsed .side-brand { padding: 0; justify-content: center; }
  .app-shell.collapsed .side-brand .brand > div { display: none; }
  .app-shell.collapsed .side-body { padding: 14px 8px; }
  .app-shell.collapsed .side-lbl { display: none; }
  .app-shell.collapsed .side-link { justify-content: center; padding: 10px 0; }
  .app-shell.collapsed .side-link-l { gap: 0; justify-content: center; }
  .app-shell.collapsed .side-link-l span,
  .app-shell.collapsed .side-link > .mono { display: none; }
  .app-shell.collapsed .side-foot { padding: 12px 8px; }
  .app-shell.collapsed .side-user { justify-content: center; padding: 6px; margin-bottom: 10px; }
  .app-shell.collapsed .side-user > div:last-child { display: none; }
  .app-shell.collapsed .side-foot form button { padding: 8px 0; }
  .app-shell.collapsed .side-foot form button span { display: none; }
  .side-brand { height: 56px; padding: 0 20px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; }
  .side-body { flex: 1; padding: 18px 12px; overflow-y: auto; }
  .side-lbl { font-size: 10.5px; font-weight: 700; letter-spacing: 0.9px; color: var(--dim); padding: 0 10px 8px; text-transform: uppercase; }
  /* From Uiverse.io by ke1221 - https://uiverse.io/ke1221/ancient-walrus-24
     MIT License, Copyright (c) ke1221 */
  .side-nav { display: flex; flex-direction: column; gap: 8px; margin-bottom: 20px; }
  .side-link { position: relative; display: flex; align-items: center; justify-content: space-between; padding: 9px 12px; border-radius: 0.5em; font-size: 13.5px; font-weight: 500; color: var(--muted); background: rgba(20, 26, 42, 0.72); border: none; outline: none; box-shadow: 4px 4px 10px rgba(4, 6, 12, 0.75), -3px -3px 8px rgba(255, 255, 255, 0.035); cursor: pointer; transition: all 0.3s ease; }
  .side-link-l { display: flex; align-items: center; gap: 10px; }
  .side-link svg { width: 16px; height: 16px; stroke: currentColor; fill: none; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; opacity: 0.85; transition: opacity 0.2s ease, color 0.2s ease; }
  .side-link:not(.active):not(:active):hover, .side-link:not(.active):focus-visible { background: rgba(26, 33, 52, 0.88); border: none; color: var(--text); outline: none; }
  .side-link.active, .side-link.active:hover, .side-link:active, .side-link:focus { background: rgba(14, 18, 30, 0.92); border: none; outline: none; color: var(--gold); font-weight: 600; box-shadow: inset 4px 4px 10px rgba(3, 5, 10, 0.85), inset -3px -3px 8px rgba(255, 255, 255, 0.03); }
  .side-link.active svg { opacity: 1; }
  .nk-radio-nav { display: none; flex-direction: column; background: rgba(13, 17, 23, 0.72); border: 1px solid var(--border); border-radius: 8px; padding: 6px 6px 6px 14px; margin-bottom: 18px; gap: 2px; }
  .nk-radio-opt { position: relative; display: flex; align-items: center; gap: 9px; padding: 9px 10px; border-radius: 5px; font-size: 13px; font-weight: 500; color: var(--muted); text-decoration: none; cursor: pointer; transition: background-color 0.15s ease, color 0.15s ease; }
  .nk-radio-opt svg { width: 15px; height: 15px; stroke: currentColor; fill: none; stroke-width: 1.85; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; }
  .nk-radio-opt:not(:active):hover, .nk-radio-opt:focus-visible { background: rgba(255,255,255,0.06); color: var(--text); outline: none; }
  .nk-radio-opt.active, .nk-radio-opt:active { background: rgba(200,164,93,0.12); color: var(--gold); font-weight: 600; }
  .nk-radio-opt::before { content: ""; position: absolute; top: 10%; left: -10px; width: 4px; height: 80%; border-radius: 5px; background: var(--gold); opacity: 0; transition: opacity 0.16s ease, transform 0.16s ease; transform: scaleY(0.6); }
  .nk-radio-opt.active::before, .nk-radio-opt:focus-visible::before, .nk-radio-opt:active::before { opacity: 1; transform: scaleY(1); }
  @media (max-width: 900px) { .nk-radio-nav { display: flex; } }
  .side-foot { padding: 14px 12px; border-top: 1px solid var(--border); background: rgba(11,13,17,0.45); }
  .side-user { display: flex; align-items: center; gap: 10px; padding: 10px; margin-bottom: 10px; border-radius: 10px; background: rgba(255, 255, 255, 0.04); box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08), 0 6px 16px rgba(0, 0, 0, 0.25); }
  .side-avatar { width: 34px; height: 34px; border-radius: 50%; background: linear-gradient(145deg, rgba(200,164,93,0.22), rgba(200,164,93,0.08)); box-shadow: inset 0 1px 0 rgba(255,255,255,0.18), 0 4px 10px rgba(0,0,0,0.3); color: var(--gold); display: grid; place-items: center; font-weight: 700; font-size: 13px; flex-shrink: 0; }
  .main-pane { display: flex; flex-direction: column; min-width: 0; max-width: 100%; }
  .topbar { min-height: 56px; position: sticky; top: 0; z-index: 20; background: linear-gradient(180deg, rgba(16, 23, 44, 0.72), rgba(9, 13, 27, 0.86)); backdrop-filter: blur(22px) saturate(150%); -webkit-backdrop-filter: blur(22px) saturate(150%); border-bottom: 1px solid rgba(140, 172, 240, 0.16); padding: 10px 28px; display: flex; align-items: center; justify-content: space-between; flex-wrap: nowrap; gap: 12px; transition: transform 0.26s cubic-bezier(0.22, 1, 0.36, 1); will-change: transform; }
  .topbar-l { display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1; }
  .topbar-title { font-weight: 600; font-size: 15px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .topbar-r { display: flex; align-items: center; gap: 10px; flex-shrink: 0; font-size: 12px; color: var(--muted); }
  .topbar-ver { display: inline-flex; align-items: center; gap: 7px; white-space: nowrap; padding: 5px 12px; border-radius: 999px; background: rgba(255, 255, 255, 0.055); box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12), 0 4px 12px rgba(0, 0, 0, 0.24); font-size: 12px; line-height: 1; }
  .topbar-ver svg { width: 13px; height: 13px; stroke: currentColor; fill: none; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; }
  .desk-side-toggle { display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; border-radius: var(--radius); border: 1px solid var(--border); background: var(--surface); color: var(--muted); cursor: pointer; flex-shrink: 0; transition: color 0.15s ease, border-color 0.15s ease, background-color 0.15s ease; }
  .desk-side-toggle:hover { color: var(--gold); border-color: rgba(200,164,93,0.45); background: var(--surface-2); }
  .content { padding: 28px; max-width: 1280px; width: 100%; min-width: 0; overflow-x: hidden; margin: 0 auto; animation: nkFadeIn 0.22s ease-out; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; margin-bottom: 24px; }
  @media (max-width: 1024px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 420px) { .kpi-grid { grid-template-columns: 1fr; } }
  .kpi { contain: layout style; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; transition: border-color 0.16s ease, transform 0.15s ease; }
  .kpi:hover { border-color: rgba(255, 255, 255, 0.18); transform: translateY(-2px); }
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
  .side-backdrop { display: none; }
  .mob-tabbar { display: none; }
  @media (max-width: 860px) {
    .hero { grid-template-columns: 1fr; padding: 40px 0; gap: 32px; }
    .nav-links { display: none; }
    .nav-toggle { display: inline-flex; }
    .foot-grid { grid-template-columns: 1fr; gap: 28px; }
    .app-shell, .app-shell.collapsed { grid-template-columns: minmax(0, 1fr); }
    .app-shell.collapsed .sidebar { width: 268px; max-width: 84vw; overflow: hidden; opacity: 1; pointer-events: auto; }
    .app-shell.collapsed .side-brand { padding: 0 18px; justify-content: space-between; }
    .app-shell.collapsed .side-brand .brand > div { display: block; }
    .app-shell.collapsed .side-body { padding: 18px 12px; }
    .app-shell.collapsed .side-lbl,
    .app-shell.collapsed .side-link-l span,
    .app-shell.collapsed .side-link > .mono,
    .app-shell.collapsed .side-user > div:last-child,
    .app-shell.collapsed .side-foot form button span { display: inline; }
    .app-shell.collapsed .side-link { justify-content: space-between; padding: 9px 12px; }
    .app-shell.collapsed .side-link-l { gap: 10px; justify-content: flex-start; }
    .app-shell.collapsed .side-user { justify-content: flex-start; padding: 6px 6px 12px; }
    .app-shell.collapsed .side-foot form button { padding: 6px 12px; }
    .desk-side-toggle { display: inline-flex; }
    .app-shell.mob-open { z-index: 95; }
    .side-backdrop { display: block; position: fixed; inset: 0; z-index: 85; background: rgba(4, 7, 15, 0.62); backdrop-filter: blur(4px); -webkit-backdrop-filter: blur(4px); opacity: 0; pointer-events: none; transition: opacity 0.24s ease; }
    .app-shell.mob-open .side-backdrop { opacity: 1; pointer-events: auto; }
    .sidebar { position: fixed; top: 0; left: 0; bottom: 0; width: 268px; max-width: 84vw; height: 100dvh; z-index: 90; border-right: 1px solid var(--border); border-bottom: none; transform: translateX(-105%); transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1); box-shadow: 16px 0 48px rgba(0, 0, 0, 0.65); }
    .app-shell.mob-open .sidebar, .sidebar.open { transform: translateX(0); }
    .side-brand { justify-content: space-between; padding: 0 18px; }
    .side-toggle { display: inline-flex; }
    .side-body { display: block; }
    .side-foot { display: block; padding-bottom: calc(14px + env(safe-area-inset-bottom)); }
    .topbar { padding: 10px 14px; }
    .content { padding-bottom: calc(82px + env(safe-area-inset-bottom)); animation: none; }
    .mob-tabbar { position: fixed; left: 0; right: 0; bottom: 0; z-index: 70; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); align-items: stretch; padding: 6px 6px calc(6px + env(safe-area-inset-bottom)); background: linear-gradient(180deg, rgba(16, 23, 44, 0.72), rgba(9, 13, 27, 0.88)); backdrop-filter: blur(22px) saturate(150%); -webkit-backdrop-filter: blur(22px) saturate(150%); border-top: 1px solid rgba(140, 172, 240, 0.18); box-shadow: 0 -10px 30px rgba(4, 8, 20, 0.45); }
    .mob-tab { position: relative; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 3px; padding: 4px 2px; color: var(--muted); font-size: 10.5px; font-weight: 600; letter-spacing: 0.1px; text-decoration: none; touch-action: manipulation; -webkit-tap-highlight-color: transparent; }
    .mob-tab svg { width: 20px; height: 20px; stroke: currentColor; fill: none; stroke-width: 1.85; stroke-linecap: round; stroke-linejoin: round; }
    .mob-tab[aria-current="page"] { color: var(--gold); }
    .mob-tab-ico { position: relative; display: inline-flex; align-items: center; justify-content: center; }
    .mob-tab-badge { position: absolute; top: -4px; right: -9px; min-width: 16px; height: 16px; padding: 0 4px; border-radius: 999px; background: #E14D58; color: #FFFFFF; font-size: 9.5px; font-weight: 700; line-height: 16px; text-align: center; border: 1.5px solid #0B1020; }
  }
  /* From Uiverse.io by Galahhad - https://uiverse.io/Galahhad/strong-squid-82
     MIT License, Copyright (c) https://youtu.be/S6T6hrc8cQo, Galahhad (Galahad) */
  .nk-lang-wrap { display: inline-flex; align-items: center; gap: 7px; flex-shrink: 0; }
  .nk-lang-flag { display: inline-flex; align-items: center; justify-content: center; width: 22px; height: 15px; border-radius: 3px; overflow: hidden; box-shadow: 0 1px 4px rgba(0,0,0,0.4), 0 0 0 1px rgba(255,255,255,0.14); flex-shrink: 0; }
  .nk-lang-flag svg { display: block; width: 100%; height: 100%; }
  .nk-sky-switch {
    --toggle-size: 11px;
    --container-width: 5.625em;
    --container-height: 2.5em;
    --container-radius: 6.25em;
    --container-light-bg: #3D7EAE;
    --container-night-bg: #1D1F2C;
    --circle-container-diameter: 3.375em;
    --sun-moon-diameter: 2.125em;
    --sun-bg: #ECCA2F;
    --moon-bg: #C4C9D1;
    --spot-color: #959DB1;
    --circle-container-offset: calc((var(--circle-container-diameter) - var(--container-height)) / 2 * -1);
    --stars-color: #fff;
    --clouds-color: #F3FDFF;
    --back-clouds-color: #AACADF;
    --transition: .5s cubic-bezier(0, -0.02, 0.4, 1.25);
    --circle-transition: .3s cubic-bezier(0, -0.02, 0.35, 1.17);
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
    margin: 0;
  }
  .nk-sky-switch, .nk-sky-switch *, .nk-sky-switch *::before, .nk-sky-switch *::after {
    -webkit-box-sizing: border-box;
    box-sizing: border-box;
    margin: 0;
    padding: 0;
    font-size: var(--toggle-size);
  }
  .nk-sky-switch__cb { position: absolute; opacity: 0; width: 0; height: 0; pointer-events: none; margin: 0; }
  .nk-sky-switch__container {
    width: var(--container-width);
    height: var(--container-height);
    background-color: var(--container-light-bg);
    border-radius: var(--container-radius);
    overflow: hidden;
    cursor: pointer;
    box-shadow: 0em -0.062em 0.062em rgba(0,0,0,0.25), 0em 0.062em 0.125em rgba(255,255,255,0.45);
    transition: var(--transition);
    position: relative;
  }
  .nk-sky-switch__container::before {
    content: "";
    position: absolute;
    z-index: 1;
    inset: 0;
    box-shadow: 0em 0.05em 0.187em rgba(0,0,0,0.25) inset, 0em 0.05em 0.187em rgba(0,0,0,0.25) inset;
    border-radius: var(--container-radius);
  }
  .nk-sky-switch__circle-container {
    width: var(--circle-container-diameter);
    height: var(--circle-container-diameter);
    background-color: rgba(255,255,255,0.1);
    position: absolute;
    left: var(--circle-container-offset);
    top: var(--circle-container-offset);
    border-radius: var(--container-radius);
    box-shadow: inset 0 0 0 3.375em rgba(255,255,255,0.1), inset 0 0 0 3.375em rgba(255,255,255,0.1), 0 0 0 0.625em rgba(255,255,255,0.1), 0 0 0 1.25em rgba(255,255,255,0.1);
    display: flex;
    transition: var(--circle-transition);
    pointer-events: none;
  }
  .nk-sky-switch__sun-moon {
    pointer-events: auto;
    position: relative;
    z-index: 2;
    width: var(--sun-moon-diameter);
    height: var(--sun-moon-diameter);
    margin: auto;
    border-radius: var(--container-radius);
    background-color: var(--sun-bg);
    box-shadow: 0.062em 0.062em 0.062em 0em rgba(254,255,239,0.61) inset, 0em -0.062em 0.062em 0em #a1872a inset;
    filter: drop-shadow(0.062em 0.125em 0.125em rgba(0,0,0,0.25)) drop-shadow(0em 0.062em 0.125em rgba(0,0,0,0.25));
    overflow: hidden;
    transition: var(--transition);
  }
  .nk-sky-switch__moon {
    transform: translateX(100%);
    width: 100%;
    height: 100%;
    background-color: var(--moon-bg);
    border-radius: inherit;
    box-shadow: 0.062em 0.062em 0.062em 0em rgba(254,255,239,0.61) inset, 0em -0.062em 0.062em 0em #969696 inset;
    transition: var(--transition);
    position: relative;
  }
  .nk-sky-switch__spot {
    position: absolute;
    top: 0.75em;
    left: 0.312em;
    width: 0.75em;
    height: 0.75em;
    border-radius: var(--container-radius);
    background-color: var(--spot-color);
    box-shadow: 0em 0.0312em 0.062em rgba(0,0,0,0.25) inset;
  }
  .nk-sky-switch__spot:nth-of-type(2) { width: 0.375em; height: 0.375em; top: 0.937em; left: 1.375em; }
  .nk-sky-switch__spot:nth-last-of-type(3) { width: 0.25em; height: 0.25em; top: 0.312em; left: 0.812em; }
  .nk-sky-switch__clouds {
    width: 1.25em;
    height: 1.25em;
    background-color: var(--clouds-color);
    border-radius: var(--container-radius);
    position: absolute;
    bottom: -0.625em;
    left: 0.312em;
    box-shadow: 0.937em 0.312em var(--clouds-color), -0.312em -0.312em var(--back-clouds-color), 1.437em 0.375em var(--clouds-color), 0.5em -0.125em var(--back-clouds-color), 2.187em 0 var(--clouds-color), 1.25em -0.062em var(--back-clouds-color), 2.937em 0.312em var(--clouds-color), 2em -0.312em var(--back-clouds-color), 3.625em -0.062em var(--clouds-color), 2.625em 0em var(--back-clouds-color), 4.5em -0.312em var(--clouds-color), 3.375em -0.437em var(--back-clouds-color), 4.625em -1.75em 0 0.437em var(--clouds-color), 4em -0.625em var(--back-clouds-color), 4.125em -2.125em 0 0.437em var(--back-clouds-color);
    transition: 0.5s cubic-bezier(0, -0.02, 0.4, 1.25);
  }
  .nk-sky-switch__stars {
    position: absolute;
    color: var(--stars-color);
    top: -100%;
    left: 0.312em;
    width: 2.75em;
    height: auto;
    transition: var(--transition);
  }
  .nk-sky-switch__cb:checked + .nk-sky-switch__container { background-color: var(--container-night-bg); }
  .nk-sky-switch__cb:checked + .nk-sky-switch__container .nk-sky-switch__circle-container { left: calc(100% - var(--circle-container-offset) - var(--circle-container-diameter)); }
  .nk-sky-switch__cb:checked + .nk-sky-switch__container .nk-sky-switch__circle-container:hover { left: calc(100% - var(--circle-container-offset) - var(--circle-container-diameter) - 0.187em); }
  .nk-sky-switch__circle-container:hover { left: calc(var(--circle-container-offset) + 0.187em); }
  .nk-sky-switch__cb:checked + .nk-sky-switch__container .nk-sky-switch__moon { transform: translate(0); }
  .nk-sky-switch__cb:checked + .nk-sky-switch__container .nk-sky-switch__clouds { bottom: -4.062em; }
  .nk-sky-switch__cb:checked + .nk-sky-switch__container .nk-sky-switch__stars { top: 50%; transform: translateY(-50%); }
  /* From Uiverse.io by ilkhoeri - https://uiverse.io/ilkhoeri/thin-bobcat-83
     MIT License, Copyright (c) ilkhoeri (ilkhoeri) */
  @keyframes nkCookieIn { from { opacity: 0; transform: translateY(16px); } to { opacity: 1; transform: translateY(0); } }
  .nk-cookie-card { position: fixed; left: 18px; bottom: 18px; z-index: 9990; width: 90%; max-width: 375px; height: auto; border: none; border-radius: 1.125rem; background: linear-gradient(155deg, rgba(22, 32, 58, 0.62), rgba(10, 15, 30, 0.74)); backdrop-filter: blur(24px) saturate(160%); -webkit-backdrop-filter: blur(24px) saturate(160%); box-shadow: 0 24px 56px rgba(0, 0, 0, 0.52), inset 0 1px 0 rgba(255, 255, 255, 0.14); animation: nkCookieIn 0.32s cubic-bezier(0.22, 1, 0.36, 1) both; transition: opacity 0.24s ease, transform 0.24s ease; }
  .nk-cookie-card.is-out { opacity: 0; transform: translateY(12px); pointer-events: none; }
  .nk-cookie-inner { display: flex; flex-direction: column; align-items: center; justify-content: space-between; padding: 2rem 1.5rem 1.35rem; position: relative; }
  .nk-cookie-svg-wrap { position: relative; margin: -3.5rem auto 1.25rem; display: flex; align-items: center; justify-content: center; filter: drop-shadow(0 8px 16px rgba(0, 0, 0, 0.45)); }
  .nk-cookie-heading { font-size: 0.9rem; line-height: 1.25rem; font-weight: 600; margin: 0 0 0.45rem 0; text-align: left; margin-right: auto; color: var(--text); }
  .nk-cookie-desc { width: 100%; margin: 0 0 1rem 0; font-size: 0.85rem; line-height: 1.45; text-align: left; color: var(--muted); }
  .nk-cookie-desc a { font-size: 0.85rem; cursor: pointer; font-weight: 600; color: var(--gold); text-decoration: underline; text-underline-offset: 2px; transition: color 0.15s ease; }
  .nk-cookie-desc a:hover { color: var(--gold-hov); }
  .nk-cookie-prefs { display: none; width: 100%; margin-bottom: 1rem; padding: 0.625rem 0.75rem; border-radius: 0.5rem; background: rgba(255, 255, 255, 0.05); border: none; gap: 8px; font-size: 0.75rem; color: var(--muted); }
  .nk-cookie-prefs.open { display: grid; }
  .nk-cookie-opt { display: flex; align-items: center; justify-content: space-between; gap: 8px; cursor: pointer; }
  .nk-cookie-pref { margin-bottom: 0.5rem; font-size: 0.85rem; line-height: 1.25rem; margin-right: auto; color: var(--muted); cursor: pointer; font-weight: 600; transition: color 0.15s ease; border: none; background: transparent; padding: 0; text-underline-offset: 2px; }
  .nk-cookie-pref:hover { color: var(--text); text-decoration: underline; }
  .nk-cookie-accept { position: absolute; right: 1.5rem; bottom: 1.35rem; display: inline-flex; align-items: center; justify-content: center; padding: 0.5rem 1.75rem; width: max-content; white-space: nowrap; font-size: 0.85rem; line-height: 1.25rem; font-weight: 600; border-radius: 6px; border: 1px solid transparent; cursor: pointer; touch-action: manipulation; -webkit-tap-highlight-color: transparent; transition: 0.2s cubic-bezier(0.22, 1, 0.36, 1); background: rgba(255, 255, 255, 0.068); color: rgba(255, 255, 255, 0.85); text-shadow: 0 0 20px rgba(255, 255, 255, 0.35); }
  .nk-cookie-accept:hover { color: #fff; border-color: rgba(255, 255, 255, 0.623); background: linear-gradient(to bottom, rgba(255, 255, 255, 0.144), rgba(255, 255, 255, 0.247), rgba(255, 255, 255, 0.39)); box-shadow: 0 5px rgba(255, 255, 255, 0.623); transform: translateY(-5px); }
  .nk-cookie-accept:hover::after { content: ""; position: absolute; left: 0; right: 0; top: 0; bottom: -8px; background: transparent; }
  .nk-cookie-accept:active { transform: translateY(2px); box-shadow: none; }
  @media (max-width: 860px) {
    .nk-cookie-card { left: 12px; right: 12px; margin: 0 auto; width: calc(100vw - 24px); max-width: 360px; bottom: max(12px, env(safe-area-inset-bottom)); }
    .nk-cookie-card.has-tabbar { bottom: calc(66px + env(safe-area-inset-bottom)); }
  }
  /* From Uiverse.io by vinodjangid07 - https://uiverse.io/vinodjangid07/afraid-falcon-17
     MIT License, Copyright (c) vinodjangid07 (Vinod Jangid) */
  .nk-back-top {
    position: fixed;
    right: 20px;
    bottom: 20px;
    z-index: 9980;
    width: 48px;
    height: 48px;
    border-radius: 50%;
    background: linear-gradient(155deg, rgba(255, 255, 255, 0.14), rgba(255, 255, 255, 0.04));
    backdrop-filter: blur(20px) saturate(160%);
    -webkit-backdrop-filter: blur(20px) saturate(160%);
    border: none;
    font-weight: 600;
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow: 0 12px 28px rgba(0, 0, 0, 0.38), inset 0 1px 0 rgba(255, 255, 255, 0.28);
    cursor: pointer;
    transition: width 0.3s ease, border-radius 0.3s ease, background 0.3s ease, box-shadow 0.3s ease, opacity 0.25s ease, transform 0.25s ease;
    overflow: hidden;
    opacity: 0;
    transform: translateY(14px) scale(0.9);
    pointer-events: none;
  }
  .nk-back-top.is-visible {
    opacity: 1;
    transform: translateY(0) scale(1);
    pointer-events: auto;
  }
  .nk-back-top-icon {
    width: 12px;
    transition: transform 0.3s ease;
    pointer-events: none;
  }
  .nk-back-top-icon path {
    fill: var(--gold-hov);
    transition: fill 0.3s ease;
  }
  @media (hover: hover) and (pointer: fine) {
    .nk-back-top:hover {
      width: 140px;
      border-radius: 50px;
      background: linear-gradient(155deg, rgba(255, 255, 255, 0.24), rgba(200, 164, 93, 0.28));
      box-shadow: 0 14px 32px rgba(0, 0, 0, 0.44), inset 0 1px 0 rgba(255, 255, 255, 0.38);
      align-items: center;
    }
    .nk-back-top:hover .nk-back-top-icon {
      transform: translateY(-220%);
    }
    .nk-back-top:hover::before {
      font-size: 13px;
      opacity: 1;
      bottom: unset;
    }
  }
  .nk-back-top.is-visible:active {
    transform: scale(0.92);
  }
  .nk-back-top::before {
    position: absolute;
    bottom: -20px;
    content: attr(data-label);
    color: #ffffff;
    font-weight: 600;
    font-size: 0px;
    white-space: nowrap;
    text-shadow: 0 1px 6px rgba(0, 0, 0, 0.35);
    opacity: 0;
    transition: font-size 0.3s ease, opacity 0.3s ease, bottom 0.3s ease;
  }
  @media (max-width: 860px) {
    .nk-back-top { right: 14px; bottom: max(14px, env(safe-area-inset-bottom)); }
    .nk-back-top.has-tabbar { bottom: calc(68px + env(safe-area-inset-bottom)); }
  }
  @media (max-width: 640px) {
    .nav-inner { padding: 10px 12px; gap: 8px; }
    .brand { font-size: 14.5px; gap: 7px; }
    .brand svg { width: 24px; height: 24px; }
    .nav-actions { gap: 6px; align-items: center; }
    .nav-actions .pill, .nav-hide-sm { display: none; }
    .nav-actions .btn-sm { height: 30px; padding: 0 11px; font-size: 11.5px; line-height: 1; border-radius: 8px; }
    .nk-sky-switch { --toggle-size: 9.5px; }
    .nk-lang-code { font-size: 10px; }
    .nav-toggle { width: 30px; height: 30px; border-radius: 8px; }
    .btn:hover { transform: none; }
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
    .topbar { padding: 10px 14px; }
    .topbar-ver { display: none; }
    .content { padding: 18px 16px; padding-bottom: calc(82px + env(safe-area-inset-bottom)); }
  }
  /* From Uiverse.io by mobinkakei - https://uiverse.io/mobinkakei/proud-ladybug-46
     MIT License, Copyright (c) Aaron Iker - https://codepen.io/aaroniker/pen/omvYNZ */
  .nk-preloader { position: fixed; inset: 0; z-index: 99999; display: flex; align-items: center; justify-content: center; background: #070A15; transition: opacity 0.38s cubic-bezier(0.22, 1, 0.36, 1), visibility 0.38s ease; }
  .nk-preloader.is-done { opacity: 0; visibility: hidden; pointer-events: none; }
  .nk-preloader .nk-shape-loader { transform: scale(1.6); }
  .nk-shape-loader { --path: rgba(140, 172, 240, 0.36); --dot: #E7C278; --duration: 3s; width: 44px; height: 44px; position: relative; display: inline-block; }
  .nk-shape-loader:before { content: ""; width: 6px; height: 6px; border-radius: 50%; position: absolute; display: block; background: var(--dot); box-shadow: 0 0 10px rgba(231, 194, 120, 0.75); top: 37px; left: 19px; transform: translate(-18px, -18px); animation: nkDotRect var(--duration) cubic-bezier(0.785, 0.135, 0.15, 0.86) infinite; }
  .nk-shape-loader svg { display: block; width: 100%; height: 100%; }
  .nk-shape-loader svg circle { fill: none; stroke: var(--path); stroke-width: 10px; stroke-linejoin: round; stroke-linecap: round; stroke-dasharray: 150 50 150 50; stroke-dashoffset: 75; animation: nkPathCircle var(--duration) cubic-bezier(0.785, 0.135, 0.15, 0.86) infinite; }
  @keyframes nkDotRect { 25% { transform: translate(0, 0); } 50% { transform: translate(18px, -18px); } 75% { transform: translate(0, -36px); } 100% { transform: translate(-18px, -18px); } }
  @keyframes nkPathCircle { 25% { stroke-dashoffset: 125; } 50% { stroke-dashoffset: 175; } 75% { stroke-dashoffset: 225; } 100% { stroke-dashoffset: 275; } }
  @media (prefers-reduced-motion: reduce) { .nk-preloader { display: none !important; } }
</style>
</head>
<body>
<div id="nkPreloader" class="nk-preloader" role="status" aria-label="Loading">
  <div class="nk-shape-loader"><svg viewBox="0 0 80 80"><circle r="32" cy="40" cx="40"></circle></svg></div>
</div>
<script>
(function(){
  var pl=document.getElementById('nkPreloader');
  if(!pl)return;
  try{
    if(sessionStorage.getItem('nk_entered')==='1'){ pl.remove(); return; }
  }catch(e){}
  var t0=Date.now(), scheduled=false;
  function hidePl(){
    if(scheduled||pl.classList.contains('is-done'))return;
    scheduled=true;
    try{ sessionStorage.setItem('nk_entered','1'); }catch(e){}
    var wait=Math.max(0, 1100-(Date.now()-t0));
    setTimeout(function(){ pl.classList.add('is-done'); }, wait);
  }
  if(document.readyState==='complete'){ hidePl(); }
  else{
    window.addEventListener('load', hidePl);
    document.addEventListener('DOMContentLoaded', hidePl);
  }
  window.addEventListener('pageshow', function(e){ if(e.persisted) pl.classList.add('is-done'); });
  setTimeout(hidePl, 2500);
})();
</script>
<canvas id="nkNebula" aria-hidden="true"></canvas>
<canvas id="nkCosmos" aria-hidden="true"></canvas>
<script>
(function(){
  var nc=document.getElementById('nkNebula'), c=document.getElementById('nkCosmos');
  if(!c||!c.getContext)return;
  var ctx=c.getContext('2d');
  var gl=null, glProg=null, uTime=null, uRes=null;
  var w=0,h=0,dpr=1,stars=[],flares=[],meteors=[],nebulas=[],orbitDust=[],raf=0,lastT=0;
  var reduced=false;
  try{reduced=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches;}catch(e){}

  // Real-time WebGL FBM shader tuned to original deep midnight navy + royal sapphire + NexusGold Milky Way
  if(nc){
    try{
      gl=nc.getContext('webgl',{alpha:false,antialias:false,depth:false,stencil:false,preserveDrawingBuffer:false,powerPreference:'low-power'})||nc.getContext('experimental-webgl');
    }catch(e){gl=null;}
    if(gl){
      var vsSrc='attribute vec2 aPos;void main(){gl_Position=vec4(aPos,0.0,1.0);}';
      var fsSrc=[
        'precision mediump float;',
        'uniform float u_time;',
        'uniform vec2 u_res;',
        'float hash(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453123);}',
        'float noise(vec2 p){',
        '  vec2 i=floor(p),f=fract(p);',
        '  vec2 u=f*f*(3.0-2.0*f);',
        '  return mix(mix(hash(i),hash(i+vec2(1.0,0.0)),u.x),mix(hash(i+vec2(0.0,1.0)),hash(i+vec2(1.0,1.0)),u.x),u.y);',
        '}',
        'float fbm(vec2 p){',
        '  float v=0.0,a=0.5;',
        '  mat2 m=mat2(0.8,-0.6,0.6,0.8);',
        '  for(int i=0;i<4;i++){v+=a*noise(p);p=m*p*2.02;a*=0.5;}',
        '  return v;',
        '}',
        'void main(){',
        '  vec2 uv=(gl_FragCoord.xy-0.5*u_res)/min(u_res.x,u_res.y);',
        '  float t=u_time*0.065;',
        '  // Diagonal Milky Way band (-0.42 rad)',
        '  float ca=0.913, sa=-0.408;',
        '  vec2 mw=vec2(uv.x*ca-uv.y*sa, uv.x*sa+uv.y*ca);',
        '  float band=exp(-mw.y*mw.y*5.2);',
        '  vec2 q=vec2(fbm(uv*1.9+vec2(t*0.55,-t*0.35)),fbm(uv*1.9+vec2(-t*0.42,t*0.62)+3.7));',
        '  vec2 p2=uv*2.2+1.25*q+vec2(t*0.28,t*0.18);',
        '  float f=fbm(p2);',
        '  float ridge=pow(clamp(1.0-abs(fbm(p2*1.45-t*0.32)*2.0-1.0),0.0,1.0),2.6);',
        '  // Original NexusKing deep midnight navy (#060913) + royal sapphire (#24488A / #3060B2) + warm NexusGold (#C8A45D)',
        '  vec3 col=vec3(0.024,0.035,0.075);',
        '  col=mix(col,vec3(0.055,0.105,0.235),smoothstep(0.24,0.78,f));',
        '  col+=vec3(0.11,0.24,0.52)*band*smoothstep(0.25,0.85,f)*0.55;',
        '  col+=vec3(0.18,0.36,0.72)*smoothstep(0.42,0.92,q.y)*0.32;',
        '  col+=vec3(0.32,0.56,0.92)*ridge*band*0.24;',
        '  // Subtle warm NexusGold core & Milky Way dust glow',
        '  float goldBand=band*smoothstep(0.38,0.88,q.x);',
        '  col+=vec3(0.78,0.64,0.36)*goldBand*0.16;',
        '  // Dark cosmic dust rift along center',
        '  float rift=exp(-mw.y*mw.y*28.0)*smoothstep(0.40,0.82,fbm(mw*3.4-vec2(t*0.25)));',
        '  col*=1.0-rift*0.38;',
        '  gl_FragColor=vec4(col,1.0);',
        '}'
      ].join('\n');
      function compile(type,src){
        var s=gl.createShader(type);
        gl.shaderSource(s,src);
        gl.compileShader(s);
        if(!gl.getShaderParameter(s,gl.COMPILE_STATUS))return null;
        return s;
      }
      var vs=compile(gl.VERTEX_SHADER,vsSrc), fs=compile(gl.FRAGMENT_SHADER,fsSrc);
      if(vs&&fs){
        glProg=gl.createProgram();
        gl.attachShader(glProg,vs);
        gl.attachShader(glProg,fs);
        gl.linkProgram(glProg);
        if(gl.getProgramParameter(glProg,gl.LINK_STATUS)){
          gl.useProgram(glProg);
          var buf=gl.createBuffer();
          gl.bindBuffer(gl.ARRAY_BUFFER,buf);
          gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,-1,1,1,-1,1,1]),gl.STATIC_DRAW);
          var loc=gl.getAttribLocation(glProg,'aPos');
          gl.enableVertexAttribArray(loc);
          gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
          uTime=gl.getUniformLocation(glProg,'u_time');
          uRes=gl.getUniformLocation(glProg,'u_res');
        }else{gl=null;}
      }else{gl=null;}
    }
  }

  function resize(force){
    var nw=window.innerWidth||document.documentElement.clientWidth||1280;
    var baseH=Math.max(window.innerHeight||0,document.documentElement.clientHeight||0,720);
    if(!force&&w&&nw===w&&Math.abs(baseH-h)<180)return;
    w=nw; h=baseH;
    var ch=h+240;
    dpr=Math.min(window.devicePixelRatio||1,2);
    c.width=Math.floor(w*dpr);
    c.height=Math.floor(ch*dpr);
    ctx.setTransform(dpr,0,0,dpr,0,0);

    if(gl&&nc){
      var glScale=Math.min(0.65, 960/Math.max(w,1));
      nc.width=Math.max(240,Math.floor(w*glScale));
      nc.height=Math.max(240,Math.floor(ch*glScale));
      gl.viewport(0,0,nc.width,nc.height);
    }

    var area=w*ch;
    var count=Math.min(155,Math.max(68,Math.floor(area/11500)));
    stars=[];
    var tints=[[248,250,252],[214,228,255],[180,210,255],[235,200,130],[148,195,255]];
    for(var i=0;i<count;i++){
      var col=tints[i%tints.length];
      var depth=0.28+Math.random()*0.95;
      stars.push({
        x:Math.random()*w,
        y:Math.random()*ch,
        vx:(4+Math.random()*9)*depth,
        vy:(-2.5-Math.random()*5)*depth,
        r:(0.65+Math.random()*1.4)*depth,
        a:0.32+Math.random()*0.65,
        sp:0.8+Math.random()*1.9,
        ph:Math.random()*Math.PI*2,
        c:col,
        bright:i<26
      });
    }

    var flareCount=Math.min(24,Math.max(10,Math.floor(area/72000)));
    flares=[];
    for(var j=0;j<flareCount;j++){
      var fc=tints[j%tints.length];
      flares.push({
        x:Math.random()*w,
        y:Math.random()*ch,
        vx:2.5+Math.random()*4.5,
        vy:-1.8-Math.random()*3.2,
        s:5.5+Math.random()*9,
        a:0.42+Math.random()*0.5,
        sp:0.9+Math.random()*1.6,
        ph:Math.random()*Math.PI*2,
        c:fc
      });
    }

    orbitDust=[];
    for(var k=0;k<44;k++){
      orbitDust.push({
        g:k%2,
        ang:Math.random()*Math.PI*2,
        rad:0.42+Math.random()*0.92,
        sp:(0.18+Math.random()*0.26)*(k%2===0?1:-1),
        sz:0.7+Math.random()*1.1,
        gold:k%3===0
      });
    }

    if(!gl){
      nebulas=[
        {bx:0.22,by:0.30,rx:0.12,ry:0.08,r:Math.max(w,ch)*0.36,sp:0.15,ph:0.0,col:'rgba(48,96,178,0.16)'},
        {bx:0.76,by:0.26,rx:0.10,ry:0.09,r:Math.max(w,ch)*0.34,sp:0.12,ph:2.1,col:'rgba(200,164,93,0.10)'},
        {bx:0.50,by:0.68,rx:0.13,ry:0.08,r:Math.max(w,ch)*0.32,sp:0.14,ph:4.2,col:'rgba(30,66,134,0.14)'}
      ];
    }
  }

  function drawGalaxy(px,py,rad,sec,c1,c2,dir){
    ctx.save();
    ctx.translate(px,py);

    // Gravitational halo
    var halo=ctx.createRadialGradient(0,0,rad*0.15,0,0,rad*1.9);
    halo.addColorStop(0,'rgba('+c1+',0.18)');
    halo.addColorStop(0.45,'rgba('+c2+',0.08)');
    halo.addColorStop(1,'rgba(0,0,0,0)');
    ctx.fillStyle=halo;
    ctx.beginPath();ctx.arc(0,0,rad*1.9,0,Math.PI*2);ctx.fill();

    // Tilted 5-arm logarithmic spiral accretion disk
    ctx.save();
    ctx.rotate(-0.22*dir);
    ctx.scale(1,0.52);
    for(var arm=0;arm<5;arm++){
      var baseA=arm*(Math.PI*2/5)+sec*0.22*dir;
      ctx.beginPath();
      for(var st=0;st<=32;st++){
        var frac=st/32;
        var ang=baseA+frac*3.8*dir;
        var rr=rad*(0.24+frac*0.92);
        var x=Math.cos(ang)*rr,y=Math.sin(ang)*rr;
        if(st===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);
      }
      var sg=ctx.createRadialGradient(0,0,rad*0.2,0,0,rad*1.18);
      sg.addColorStop(0,'rgba(255,245,215,0.42)');
      sg.addColorStop(0.35,'rgba('+c1+',0.32)');
      sg.addColorStop(0.75,'rgba('+c2+',0.12)');
      sg.addColorStop(1,'rgba('+c2+',0)');
      ctx.strokeStyle=sg;
      ctx.lineWidth=arm%2===0?1.7:1.0;
      ctx.stroke();
    }

    // Subtle orbital ring
    ctx.strokeStyle='rgba('+c1+',0.14)';
    ctx.lineWidth=0.9;
    ctx.beginPath();
    ctx.arc(0,0,rad*0.78,0,Math.PI*2);
    ctx.stroke();

    // Bright core
    var core=ctx.createRadialGradient(0,0,0,0,0,rad*0.32);
    core.addColorStop(0,'rgba(255,248,225,0.75)');
    core.addColorStop(0.4,'rgba('+c1+',0.35)');
    core.addColorStop(1,'rgba('+c1+',0)');
    ctx.fillStyle=core;
    ctx.beginPath();ctx.arc(0,0,rad*0.32,0,Math.PI*2);ctx.fill();
    ctx.restore();

    ctx.restore();
  }

  function drawRingedPlanet(px,py,r,sec){
    ctx.save();
    ctx.translate(px,py);
    // Atmospheric glow
    var g=ctx.createRadialGradient(-r*0.3,-r*0.3,r*0.1,0,0,r);
    g.addColorStop(0,'rgba(120,165,240,0.45)');
    g.addColorStop(0.65,'rgba(36,72,138,0.32)');
    g.addColorStop(1,'rgba(10,18,38,0.12)');
    ctx.fillStyle=g;
    ctx.beginPath();ctx.arc(0,0,r,0,Math.PI*2);ctx.fill();

    // Tilted planetary ring
    ctx.save();
    ctx.rotate(-0.32+Math.sin(sec*0.15)*0.04);
    ctx.scale(1,0.30);
    ctx.strokeStyle='rgba(200,164,93,0.28)';
    ctx.lineWidth=1.4;
    ctx.beginPath();ctx.arc(0,0,r*1.85,0,Math.PI*2);ctx.stroke();
    ctx.strokeStyle='rgba(148,195,255,0.18)';
    ctx.lineWidth=0.9;
    ctx.beginPath();ctx.arc(0,0,r*1.52,0,Math.PI*2);ctx.stroke();
    ctx.restore();
    ctx.restore();
  }

  function spawnMeteor(){
    if(meteors.length>=3)return;
    var ch=h+240;
    var fromRight=Math.random()>0.3;
    var sx=fromRight?(w*0.3+Math.random()*w*0.8):(Math.random()*w*0.65);
    var sy=60+Math.random()*ch*0.35;
    var speed=680+Math.random()*460;
    var ang=fromRight?(Math.PI*0.78+Math.random()*0.12):(Math.PI*0.22-Math.random()*0.12);
    meteors.push({
      x:sx,y:sy,
      vx:Math.cos(ang)*speed,
      vy:Math.sin(ang)*speed,
      len:85+Math.random()*95,
      life:0,
      maxLife:0.75+Math.random()*0.55
    });
  }

  function drawFlare(f,tw){
    var alpha=f.a*(0.5+0.5*tw);
    var s=f.s*(0.82+0.25*tw);
    var col='rgba('+f.c[0]+','+f.c[1]+','+f.c[2]+','+alpha.toFixed(3)+')';
    ctx.save();
    ctx.translate(f.x,f.y);
    ctx.strokeStyle=col;
    ctx.lineWidth=1;
    ctx.beginPath();
    ctx.moveTo(-s,0); ctx.lineTo(s,0);
    ctx.moveTo(0,-s); ctx.lineTo(0,s);
    ctx.stroke();
    ctx.fillStyle='rgba(255,255,255,'+Math.min(1,alpha*1.25).toFixed(3)+')';
    ctx.beginPath();
    ctx.arc(0,0,1.5,0,Math.PI*2);
    ctx.fill();
    ctx.restore();
  }

  function draw(ts){
    if(!lastT)lastT=ts;
    var dt=Math.min(0.05,(ts-lastT)/1000);
    lastT=ts;
    var sec=ts*0.001;
    var ch=h+240;

    if(gl&&glProg){
      gl.uniform1f(uTime,reduced?2.5:sec);
      gl.uniform2f(uRes,nc.width,nc.height);
      gl.drawArrays(gl.TRIANGLES,0,6);
    }

    ctx.clearRect(0,0,w,ch);

    if(!gl){
      ctx.fillStyle='#060913';
      ctx.fillRect(0,0,w,ch);
      ctx.save();
      ctx.globalCompositeOperation='screen';
      for(var n=0;n<nebulas.length;n++){
        var nb=nebulas[n];
        var nx=(nb.bx+Math.cos(sec*nb.sp+nb.ph)*nb.rx)*w;
        var ny=(nb.by+Math.sin(sec*nb.sp*0.85+nb.ph)*nb.ry)*ch;
        var g=ctx.createRadialGradient(nx,ny,0,nx,ny,nb.r);
        g.addColorStop(0,nb.col);
        g.addColorStop(1,'rgba(0,0,0,0)');
        ctx.fillStyle=g;
        ctx.beginPath();
        ctx.arc(nx,ny,nb.r,0,Math.PI*2);
        ctx.fill();
      }
      ctx.restore();
    }

    // Spiral galaxies & ringed celestial body
    var g1x=w*0.82+Math.cos(sec*0.08)*18, g1y=ch*0.24+Math.sin(sec*0.07)*14;
    var g1r=Math.min(w,h)*0.16;
    drawGalaxy(g1x,g1y,g1r,sec,'200,164,93','56,112,205',1);

    var g2x=w*0.16+Math.sin(sec*0.06)*16, g2y=ch*0.66+Math.cos(sec*0.07)*14;
    var g2r=Math.min(w,h)*0.13;
    drawGalaxy(g2x,g2y,g2r,sec,'96,155,245','36,72,138',-1);

    drawRingedPlanet(w*0.18+Math.cos(sec*0.05)*10, ch*0.22+Math.sin(sec*0.04)*8, Math.max(16,Math.min(w,h)*0.032), sec);

    // Orbiting galaxy dust particles
    for(var od=0;od<orbitDust.length;od++){
      var p=orbitDust[od];
      var gx=p.g===0?g1x:g2x, gy=p.g===0?g1y:g2y, gr=p.g===0?g1r:g2r;
      var oa=p.ang+sec*p.sp;
      var ox=gx+Math.cos(oa)*gr*p.rad;
      var oy=gy+Math.sin(oa)*gr*p.rad*0.52;
      ctx.fillStyle=p.gold?'rgba(235,200,130,0.48)':'rgba(165,205,255,0.45)';
      ctx.beginPath();ctx.arc(ox,oy,p.sz,0,Math.PI*2);ctx.fill();
    }

    // Drifting starfield
    for(var i=0;i<stars.length;i++){
      var s=stars[i];
      if(!reduced){
        s.x+=s.vx*dt; s.y+=s.vy*dt;
        if(s.x>w+4)s.x=-4;
        if(s.y<-4)s.y=ch+4;
      }
      var tw=reduced?1:(0.5+0.5*Math.sin(sec*s.sp+s.ph));
      ctx.fillStyle='rgba('+s.c[0]+','+s.c[1]+','+s.c[2]+','+(s.a*tw).toFixed(3)+')';
      ctx.beginPath();
      ctx.arc(s.x,s.y,s.r,0,Math.PI*2);
      ctx.fill();
    }

    // Subtle constellation links between nearby bright stars
    ctx.lineWidth=0.6;
    for(var a=0;a<26&&a<stars.length;a++){
      for(var b=a+1;b<26&&b<stars.length;b++){
        var dx=stars[a].x-stars[b].x, dy=stars[a].y-stars[b].y;
        var dist=dx*dx+dy*dy;
        if(dist<19000){
          var la=(1-dist/19000)*0.14;
          ctx.strokeStyle='rgba(148,195,255,'+la.toFixed(3)+')';
          ctx.beginPath();
          ctx.moveTo(stars[a].x,stars[a].y);
          ctx.lineTo(stars[b].x,stars[b].y);
          ctx.stroke();
        }
      }
    }

    // Twinkling 4-point star flares
    for(var j=0;j<flares.length;j++){
      var f=flares[j];
      if(!reduced){
        f.x+=f.vx*dt; f.y+=f.vy*dt;
        if(f.x>w+14)f.x=-14;
        if(f.y<-14)f.y=ch+14;
      }
      var ftw=reduced?0.8:(0.45+0.55*Math.sin(sec*f.sp+f.ph));
      drawFlare(f,ftw);
    }

    // Shooting meteors
    if(!reduced){
      if(Math.random()<dt*0.55)spawnMeteor();
      for(var k=meteors.length-1;k>=0;k--){
        var m=meteors[k];
        m.life+=dt;
        m.x+=m.vx*dt;
        m.y+=m.vy*dt;
        if(m.life>=m.maxLife){meteors.splice(k,1);continue;}
        var mp=m.life/m.maxLife;
        var alpha=Math.sin(mp*Math.PI)*0.9;
        var mag=Math.hypot(m.vx,m.vy)||1;
        var tx=m.x-(m.vx/mag)*m.len;
        var ty=m.y-(m.vy/mag)*m.len;
        var mg=ctx.createLinearGradient(m.x,m.y,tx,ty);
        mg.addColorStop(0,'rgba(255,255,255,'+alpha.toFixed(3)+')');
        mg.addColorStop(0.3,'rgba(165,205,255,'+(alpha*0.7).toFixed(3)+')');
        mg.addColorStop(0.65,'rgba(200,164,93,'+(alpha*0.4).toFixed(3)+')');
        mg.addColorStop(1,'rgba(165,205,255,0)');
        ctx.strokeStyle=mg;
        ctx.lineWidth=1.8;
        ctx.beginPath();
        ctx.moveTo(m.x,m.y);
        ctx.lineTo(tx,ty);
        ctx.stroke();
      }
      raf=requestAnimationFrame(draw);
    }else{
      raf=0;
    }
  }

  resize(true);
  if(reduced){draw(0);}else{raf=requestAnimationFrame(draw);}
  var rto;
  window.addEventListener('resize',function(){clearTimeout(rto);rto=setTimeout(function(){resize(false);if(reduced)draw(0);},180);});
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
    $us_svg = '<svg viewBox="0 0 24 16" aria-hidden="true"><rect width="24" height="16" fill="#B22234"/><path d="M0 2.46h24M0 4.92h24M0 7.38h24M0 9.85h24M0 12.31h24M0 14.77h24" stroke="#FFF" stroke-width="1.23"/><rect width="10.5" height="8.6" fill="#3C3B6E"/><circle cx="2.2" cy="2.1" r=".55" fill="#FFF"/><circle cx="5.2" cy="2.1" r=".55" fill="#FFF"/><circle cx="8.2" cy="2.1" r=".55" fill="#FFF"/><circle cx="3.7" cy="4.3" r=".55" fill="#FFF"/><circle cx="6.7" cy="4.3" r=".55" fill="#FFF"/><circle cx="2.2" cy="6.5" r=".55" fill="#FFF"/><circle cx="5.2" cy="6.5" r=".55" fill="#FFF"/><circle cx="8.2" cy="6.5" r=".55" fill="#FFF"/></svg>';
    return '<div class="nk-lang-wrap" title="Switch language">'
        . '<span class="nk-lang-flag" data-nk-lang-flag>' . $us_svg . '</span>'
        . '<label class="nk-sky-switch" aria-label="Switch language EN/VI">'
        . '<input type="checkbox" class="nk-sky-switch__cb">'
        . '<div class="nk-sky-switch__container">'
        . '<div class="nk-sky-switch__clouds"></div>'
        . '<div class="nk-sky-switch__stars">'
        . '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 144 55" fill="none">'
        . '<path fill-rule="evenodd" clip-rule="evenodd" d="M135.831 3.00688C135.055 3.85027 134.111 4.29946 133 4.35447C134.111 4.40947 135.055 4.85867 135.831 5.71123C136.607 6.55462 136.996 7.56303 136.996 8.72727C136.996 7.95722 137.172 7.25134 137.525 6.59129C137.886 5.93124 138.372 5.39954 138.98 5.00535C139.598 4.60199 140.268 4.39114 141 4.35447C139.88 4.2903 138.936 3.85027 138.16 3.00688C137.384 2.16348 136.996 1.16425 136.996 0C136.996 1.16425 136.607 2.16348 135.831 3.00688ZM31 23.3545C32.1114 23.2995 33.0551 22.8503 33.8313 22.0069C34.6075 21.1635 34.9956 20.1642 34.9956 19C34.9956 20.1642 35.3837 21.1635 36.1599 22.0069C36.9361 22.8503 37.8798 23.2903 39 23.3545C38.2679 23.3911 37.5976 23.602 36.9802 24.0053C36.3716 24.3995 35.8864 24.9312 35.5248 25.5913C35.172 26.2513 34.9956 26.9572 34.9956 27.7273C34.9956 26.563 34.6075 25.5546 33.8313 24.7112C33.0551 23.8587 32.1114 23.4095 31 23.3545ZM0 36.3545C1.11136 36.2995 2.05513 35.8503 2.83131 35.0069C3.6075 34.1635 3.99559 33.1642 3.99559 32C3.99559 33.1642 4.38368 34.1635 5.15987 35.0069C5.93605 35.8503 6.87982 36.2903 8 36.3545C7.26792 36.3911 6.59757 36.602 5.98015 37.0053C5.37155 37.3995 4.88644 37.9312 4.52481 38.5913C4.172 39.2513 3.99559 39.9572 3.99559 40.7273C3.99559 39.563 3.6075 38.5546 2.83131 37.7112C2.05513 36.8587 1.11136 36.4095 0 36.3545ZM56.8313 24.0069C56.0551 24.8503 55.1114 25.2995 54 25.3545C55.1114 25.4095 56.0551 25.8587 56.8313 26.7112C57.6075 27.5546 57.9956 28.563 57.9956 29.7273C57.9956 28.9572 58.172 28.2513 58.5248 27.5913C58.8864 26.9312 59.3716 26.3995 59.9802 26.0053C60.5976 25.602 61.2679 25.3911 62 25.3545C60.8798 25.2903 59.9361 24.8503 59.1599 24.0069C58.3837 23.1635 57.9956 22.1642 57.9956 21C57.9956 22.1642 57.6075 23.1635 56.8313 24.0069ZM81 25.3545C82.1114 25.2995 83.0551 24.8503 83.8313 24.0069C84.6075 23.1635 84.9956 22.1642 84.9956 21C84.9956 22.1642 85.3837 23.1635 86.1599 24.0069C86.9361 24.8503 87.8798 25.2903 89 25.3545C88.2679 25.3911 87.5976 25.602 86.9802 26.0053C86.3716 26.3995 85.8864 26.9312 85.5248 27.5913C85.172 28.2513 84.9956 28.9572 84.9956 29.7273C84.9956 28.563 84.6075 27.5546 83.8313 26.7112C83.0551 25.8587 82.1114 25.4095 81 25.3545ZM136 36.3545C137.111 36.2995 138.055 35.8503 138.831 35.0069C139.607 34.1635 139.996 33.1642 139.996 32C139.996 33.1642 140.384 34.1635 141.16 35.0069C141.936 35.8503 142.88 36.2903 144 36.3545C143.268 36.3911 142.598 36.602 141.98 37.0053C141.372 37.3995 140.886 37.9312 140.525 38.5913C140.172 39.2513 139.996 39.9572 139.996 40.7273C139.996 39.563 139.607 38.5546 138.831 37.7112C138.055 36.8587 137.111 36.4095 136 36.3545ZM101.831 49.0069C101.055 49.8503 100.111 50.2995 99 50.3545C100.111 50.4095 101.055 50.8587 101.831 51.7112C102.607 52.5546 102.996 53.563 102.996 54.7273C102.996 53.9572 103.172 53.2513 103.525 52.5913C103.886 51.9312 104.372 51.3995 104.98 51.0053C105.598 50.602 106.268 50.3911 107 50.3545C105.88 50.2903 104.936 49.8503 104.16 49.0069C103.384 48.1635 102.996 47.1642 102.996 46C102.996 47.1642 102.607 48.1635 101.831 49.0069Z" fill="currentColor"></path>'
        . '</svg>'
        . '</div>'
        . '<div class="nk-sky-switch__circle-container">'
        . '<div class="nk-sky-switch__sun-moon">'
        . '<div class="nk-sky-switch__moon">'
        . '<div class="nk-sky-switch__spot"></div>'
        . '<div class="nk-sky-switch__spot"></div>'
        . '<div class="nk-sky-switch__spot"></div>'
        . '</div></div></div></div></label></div>';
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
    "Daily HWID Resets":"Lượt Reset HWID hôm nay",
    "1 HWID reset / day":"Reset HWID: 1 lần / ngày",
    "5 HWID resets / day":"Reset HWID: 5 lần / ngày",
    "Unlimited HWID resets":"Reset HWID không giới hạn",
    "Unlimited":"Không giới hạn",
    "Desktop Client Quick Sync":"Đồng bộ nhanh Desktop Client",
    "Portal Host":"Máy chủ Portal",
    "Auth Mode":"Phương thức xác thực",
    "License Key Only":"Chỉ dùng License Key",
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
    "Enterprise Admin Overview":"Tổng quan Quản trị",
    "Users & Keys":"Tài khoản & Key",
    "Users & License Keys":"Tài khoản & License Key",
    "Server Payloads":"Payload trên Server",
    "Site & Maintenance":"Trang web & Bảo trì",
    "Contact & Payment":"Liên hệ & Thanh toán",
    "API & Security":"API & Bảo mật",
    "Telegram Bot":"Bot Telegram",
    "Cron & Tasks":"Cron & Tác vụ",
    "Global Audit":"Nhật ký hệ thống",
    "Global Audit Stream":"Luồng nhật ký hệ thống",
    "Client Dashboard":"Bảng điều khiển người dùng",
    "CORE MANAGEMENT":"QUẢN LÝ CỐT LÕI",
    "SYSTEM & CONFIG":"HỆ THỐNG & CẤU HÌNH",
    "MONITORING":"GIÁM SÁT",
    "USER PORTAL":"CỔNG NGƯỜI DÙNG",
    "Users":"Tài khoản",
    "Site":"Trang web",
    "Audit":"Nhật ký",
    "Total Users":"Tổng tài khoản",
    "Active Accounts":"Tài khoản hoạt động",
    "Pending Orders":"Đơn chờ duyệt",
    "Approved Revenue":"Doanh thu đã duyệt",
    "Telemetry":"Đo lường",
    "7-Day Audit & Auth Activity":"Hoạt động xác thực & nhật ký 7 ngày",
    "UTC Daily":"Theo ngày UTC",
    "Distribution":"Phân bổ",
    "Tiers & Device Health":"Gói & Thiết bị",
    "HWID Bound Devices":"Thiết bị đã gắn HWID",
    "Recent Users":"Tài khoản gần đây",
    "Manage All →":"Quản lý tất cả →",
    "Latest Audit Activity":"Hoạt động nhật ký mới nhất",
    "Full Stream →":"Xem toàn bộ →",
    "All":"Tất cả",
    "Active":"Hoạt động",
    "+ Add User":"+ Thêm tài khoản",
    "Add New User":"Thêm tài khoản mới",
    "Account Role":"Vai trò tài khoản",
    "Subscription Tier & Days (opt)":"Gói & Số ngày (tuỳ chọn)",
    "Create Account & Key":"Tạo tài khoản & Key",
    "Cancel":"Hủy",
    "Account Status":"Trạng thái tài khoản",
    "Active accounts can sign in & sync.":"Tài khoản hoạt động có thể đăng nhập & đồng bộ.",
    "Save Role":"Lưu vai trò",
    "Save Tier":"Lưu gói",
    "User":"Người dùng",
    "Role":"Vai trò",
    "License Key":"Mã License",
    "Tier":"Gói",
    "Status":"Trạng thái",
    "Action":"Thao tác",
    "Edit":"Sửa",
    "You":"Bạn",
    "Plan Upgrade Orders":"Đơn nâng cấp gói",
    "Order":"Đơn hàng",
    "Requested":"Gói yêu cầu",
    "Method":"Phương thức",
    "Note":"Ghi chú",
    "Approve":"Duyệt",
    "Reject":"Từ chối",
    "Processed":"Đã xử lý",
    "No upgrade orders submitted yet.":"Chưa có đơn nâng cấp nào.",
    "Active Server Payloads":"Payload trên Server đang hoạt động",
    "Publish / Update Server Payload":"Phát hành / Cập nhật Payload",
    "Payload ID (slug)":"Mã Payload (slug)",
    "Display Title":"Tiêu đề hiển thị",
    "Minimum Tier":"Gói tối thiểu",
    "Lua Source Content":"Mã nguồn Lua",
    "Save & Sync Payload":"Lưu & Đồng bộ Payload",
    "Title":"Tiêu đề",
    "Ver":"Phiên bản",
    "Delete":"Xóa",
    "Site Identity & Maintenance Mode":"Nhận diện trang & Chế độ bảo trì",
    "Control global branding, announcements, registration access, and scheduled maintenance mode.":"Quản lý thương hiệu, thông báo toàn trang, quyền đăng ký và chế độ bảo trì hệ thống.",
    "Site Name":"Tên trang web",
    "Site Tagline":"Khẩu hiệu trang",
    "Global Announcement Banner (leave empty to hide)":"Banner thông báo toàn trang (để trống để ẩn)",
    "Allow New Account Registration":"Cho phép đăng ký tài khoản mới",
    "Disable to pause new public signups while keeping existing users active.":"Tắt để tạm dừng đăng ký mới nhưng vẫn giữ nguyên các tài khoản hiện có.",
    "Maintenance Mode (503 Lock)":"Chế độ bảo trì (Khóa 503)",
    "Shows maintenance screen to all non-admin visitors. Admins can still access everything.":"Hiển thị màn hình bảo trì cho toàn bộ khách ngoài Admin. Admin vẫn truy cập bình thường.",
    "Maintenance Message":"Thông báo bảo trì",
    "Save Site Settings":"Lưu cài đặt trang",
    "Contact Channels & Payment Info":"Kênh liên hệ & Thông tin thanh toán",
    "Update support links and bank transfer details used on Plans & Billing.":"Cập nhật liên kết hỗ trợ và thông tin chuyển khoản hiển thị tại trang Gói & Thanh toán.",
    "Support Email":"Email hỗ trợ",
    "Telegram Support":"Hỗ trợ Telegram",
    "Discord Invite / Handle":"Discord Invite / Handle",
    "Bank Name":"Tên ngân hàng",
    "Account Number":"Số tài khoản",
    "Account Holder Name":"Tên chủ tài khoản",
    "VietQR Bank Code":"Mã ngân hàng VietQR",
    "Save Contact & Payment":"Lưu liên hệ & thanh toán",
    "API, Client Version & Anti-DDoS Keys":"API, Phiên bản Client & Khóa Anti-DDoS",
    "Manage desktop client version tag, Mail OTP API key, and Cloudflare Turnstile keys.":"Quản lý nhãn phiên bản ứng dụng, khóa API Mail OTP và khóa Cloudflare Turnstile.",
    "Desktop Client Version Label":"Nhãn phiên bản ứng dụng Desktop",
    "Mail OTP API Key (optional override)":"Khóa API Mail OTP (tuỳ chọn ghi đè)",
    "Cloudflare Turnstile Site Key":"Cloudflare Turnstile Site Key",
    "Cloudflare Turnstile Secret Key":"Cloudflare Turnstile Secret Key",
    "Save API Settings":"Lưu cài đặt API",
    "Telegram Admin Bot":"Bot Telegram Quản trị",
    "Receive instant Telegram alerts for signups, upgrade orders, and logins.":"Nhận thông báo Telegram tức thì khi có đăng ký mới, đơn nâng cấp và đăng nhập.",
    "Bot Token":"Token Bot",
    "Admin Chat ID":"ID Chat Admin",
    "Notify on New Registration":"Thông báo khi có đăng ký mới",
    "Notify on Upgrade Orders":"Thông báo khi có đơn nâng cấp",
    "Notify on Admin / Portal Logins":"Thông báo khi có đăng nhập Admin / Portal",
    "Save Bot Configuration":"Lưu cấu hình Bot",
    "Test Bot Connection":"Kiểm tra kết nối Bot",
    "Send a live test message using the saved Bot Token & Chat ID to verify delivery.":"Gửi tin nhắn thử nghiệm bằng Bot Token & Chat ID đã lưu để kiểm tra kết nối.",
    "Send Test Telegram Message":"Gửi tin nhắn Telegram thử nghiệm",
    "Bot Status":"Trạng thái Bot",
    "Target Chat":"Chat đích",
    "Automated Maintenance & Cron":"Bảo trì tự động & Cron",
    "Configure log retention and trigger database cleanup tasks on demand.":"Cấu hình thời gian lưu nhật ký và chạy dọn dẹp cơ sở dữ liệu theo yêu cầu.",
    "Audit Log Retention (Days)":"Thời gian lưu nhật ký (Ngày)",
    "Save Retention Policy":"Lưu chính sách lưu trữ",
    "Run Tasks Now":"Chạy tác vụ ngay",
    "Execute maintenance routines immediately without waiting for server cron.":"Thực thi các tác vụ bảo trì ngay lập tức mà không cần chờ cron hệ thống.",
    "Run All Maintenance Tasks":"Chạy toàn bộ tác vụ bảo trì",
    "Prune Old Audit Logs":"Dọn nhật ký cũ",
    "Purge Expired Nonces, OTPs & Rate Limits":"Xóa Nonce, OTP & Rate Limit hết hạn",
    "Optimize & Vacuum SQLite Vault":"Tối ưu & Nén CSDL SQLite",
    "Last Run (UTC)":"Lần chạy cuối (UTC)",
    "SQLite Vault Size":"Dung lượng CSDL SQLite",
    "Login & Account Activity":"Hoạt động đăng nhập & tài khoản",
    "User sign-ins, 2FA/Passkey events, and profile/security updates.":"Lượt đăng nhập, sự kiện 2FA/Passkey và cập nhật hồ sơ/bảo mật.",
    "Event":"Sự kiện",
    "Detail":"Chi tiết",
    "IP Address":"Địa chỉ IP",
    "Time (UTC)":"Thời gian (UTC)",
    "Logins":"Đăng nhập",
    "Account Edits":"Chỉnh sửa tài khoản",
    "No login or account edit events recorded yet.":"Chưa có sự kiện đăng nhập hay chỉnh sửa tài khoản nào.",
    "Administrator":"Quản trị viên",
    "Direct Support & Profile":"Hỗ trợ trực tiếp & Hồ sơ",
    "Connect with Founder":"Kết nối với Founder",
    "Need license activation, reseller onboarding, or direct technical support? Reach out anytime through the verified channels below.":"Cần kích hoạt license, đăng ký đại lý hoặc hỗ trợ kỹ thuật trực tiếp? Liên hệ bất cứ lúc nào qua các kênh xác thực bên dưới.",
    "Your privacy is important to us":"Quyền riêng tư của bạn rất quan trọng",
    "We process your personal information to measure and improve our sites and services, to assist our campaigns and to provide personalised content.":"Chúng tôi xử lý cookie để đo lường và cải thiện trang web, dịch vụ và mang lại trải nghiệm cá nhân hóa trên NexusKing.",
    "For more information see our":"Xem thêm tại",
    "Privacy Policy":"Chính sách Bảo mật",
    "More Options":"Tùy chọn khác",
    "Accept":"Chấp nhận",
    "Save":"Lưu",
    "Essential & Security":"Cookie thiết yếu & Bảo mật",
    "Language & UI Preferences":"Ngôn ngữ & Giao diện"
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
    "Optional transfer memo":"Nội dung chuyển khoản (tuỳ chọn)",
    "e.g. v1.0.1 is now live with improved multi-tab stability!":"VD: v1.0.1 đã ra mắt với khả năng ổn định đa tab tốt hơn!",
    "e.g. client_01":"VD: client_01",
    "min 6 chars":"tối thiểu 6 ký tự",
    "Days":"Ngày",
    "Uses config.php secret if blank":"Dùng khóa trong config.php nếu để trống",
    "Leave blank for SVG Captcha":"Để trống để dùng SVG Captcha",
    "-- Server-delivered Lua script...":"-- Mã nguồn Lua tải từ server..."
  };
  var origText=new WeakMap();
  var origHtml=new WeakMap();
  var origPh=new WeakMap();
  function norm(s){return s.replace(/\s+/g,' ').trim();}
  function translateDom(lang){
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
      if(lang==='vi'){
        var tr=VI[t];
        if(!tr){
          var mc=t.match(/^(.+?)\s*\((\d+)\)$/);
          if(mc&&VI[mc[1]])tr=VI[mc[1]]+' ('+mc[2]+')';
        }
        if(tr){
          var lead=(raw.match(/^\s*/)||[''])[0],trail=(raw.match(/\s*$/)||[''])[0];
          n.nodeValue=lead+tr+trail;
        }
      }else if(lang==='en'){
        n.nodeValue=raw;
      }
    }
    document.querySelectorAll('input[placeholder], textarea[placeholder]').forEach(function(el){
      if(!origPh.has(el))origPh.set(el,el.getAttribute('placeholder'));
      var ph=origPh.get(el);
      if(lang==='vi'&&PH_VI[ph])el.setAttribute('placeholder',PH_VI[ph]);
      else if(lang==='en')el.setAttribute('placeholder',ph);
    });
  }
  function applyLang(lang, animate){
    var prev=document.documentElement.lang;
    try{localStorage.setItem('nk_lang',lang);}catch(e){}
    document.cookie='nk_lang='+lang+'; path=/; max-age=31536000; SameSite=Lax';
    document.documentElement.lang=lang;
    document.querySelectorAll('.lang-switch').forEach(function(sw){
      sw.setAttribute('data-lang',lang);
    });
    document.querySelectorAll('[data-nk-lang]').forEach(function(b){
      b.classList.toggle('active',b.getAttribute('data-nk-lang')===lang);
    });
    document.querySelectorAll('.nk-sky-switch__cb').forEach(function(cb){
      cb.checked=(lang==='vi');
    });
    var flagSvg=(lang==='vi')
      ?'<svg viewBox="0 0 24 16" aria-hidden="true"><rect width="24" height="16" fill="#DA251D"/><polygon points="12,3.2 13.4,7.4 17.8,7.4 14.2,10 15.6,14.2 12,11.6 8.4,14.2 9.8,10 6.2,7.4 10.6,7.4" fill="#FFCD00"/></svg>'
      :'<svg viewBox="0 0 24 16" aria-hidden="true"><rect width="24" height="16" fill="#B22234"/><path d="M0 2.46h24M0 4.92h24M0 7.38h24M0 9.85h24M0 12.31h24M0 14.77h24" stroke="#FFF" stroke-width="1.23"/><rect width="10.5" height="8.6" fill="#3C3B6E"/><circle cx="2.2" cy="2.1" r=".55" fill="#FFF"/><circle cx="5.2" cy="2.1" r=".55" fill="#FFF"/><circle cx="8.2" cy="2.1" r=".55" fill="#FFF"/><circle cx="3.7" cy="4.3" r=".55" fill="#FFF"/><circle cx="6.7" cy="4.3" r=".55" fill="#FFF"/><circle cx="2.2" cy="6.5" r=".55" fill="#FFF"/><circle cx="5.2" cy="6.5" r=".55" fill="#FFF"/><circle cx="8.2" cy="6.5" r=".55" fill="#FFF"/></svg>';
    document.querySelectorAll('[data-nk-lang-flag]').forEach(function(fl){
      fl.innerHTML=flagSvg;
    });
    if(animate && prev && prev!==lang){
      var anchor=null, beforeTop=0;
      var secs=document.querySelectorAll('main section, main .card');
      for(var si=0;si<secs.length;si++){
        var r=secs[si].getBoundingClientRect();
        if(r.bottom>80 && r.top<window.innerHeight*0.7){ anchor=secs[si]; beforeTop=r.top; break; }
      }
      translateDom(lang);
      if(anchor){
        var delta=anchor.getBoundingClientRect().top-beforeTop;
        if(Math.abs(delta)>1){
          window.__nkSuppressHdrHideUntil=Date.now()+400;
          window.scrollBy({top:delta,behavior:'instant'});
        }
      }
    }else{
      translateDom(lang);
    }
  }
  function getLang(){
    try{var s=localStorage.getItem('nk_lang');if(s==='vi'||s==='en')return s;}catch(e){}
    var m=document.cookie.match(/(?:^|;\s*)nk_lang=(vi|en)/);
    return m?m[1]:'en';
  }
  document.addEventListener('click',function(e){
    var b=e.target.closest('[data-nk-lang]');
    if(!b)return;
    applyLang(b.getAttribute('data-nk-lang'),true);
  });
  document.addEventListener('change',function(e){
    var cb=e.target.closest('.nk-sky-switch__cb');
    if(!cb)return;
    applyLang(cb.checked?'vi':'en',true);
  });
  window.nkApplyLang=function(){applyLang(getLang(),false);};
  if(document.readyState==='loading'){
    document.addEventListener('DOMContentLoaded',function(){applyLang(getLang(),false);});
  }else{
    applyLang(getLang(),false);
  }
})();
(function(){
  var hdr=document.querySelector('header.navbar, header.topbar');
  if(hdr){
    var lastY=window.scrollY||0, ticking=false;
    window.addEventListener('scroll',function(){
      if(ticking)return;
      ticking=true;
      requestAnimationFrame(function(){
        var y=window.scrollY||0;
        var drawerOpen=document.querySelector('.nav-drawer.open, .app-shell.mob-open');
        if(Date.now()<(window.__nkSuppressHdrHideUntil||0)){
          hdr.classList.remove('nk-hdr-hide');
          lastY=y;
          ticking=false;
          return;
        }
        if(drawerOpen||y<=16||y<lastY-2){
          hdr.classList.remove('nk-hdr-hide');
        }else if(y>64&&y>lastY+6){
          hdr.classList.add('nk-hdr-hide');
        }
        lastY=y;
        ticking=false;
      });
    },{passive:true});
  }

  var revs=document.querySelectorAll('.reveal');
  if(!revs.length)return;
  var supportsView=typeof CSS!=='undefined'&&CSS.supports&&CSS.supports('animation-timeline','view()');
  if(supportsView){
    revs.forEach(function(el){el.classList.add('visible');});
    return;
  }
  if('IntersectionObserver' in window){
    document.documentElement.classList.add('nk-reveal-js');
    var io=new IntersectionObserver(function(entries){
      entries.forEach(function(en){
        if(en.isIntersecting){
          en.target.classList.add('visible');
          io.unobserve(en.target);
        }
      });
    },{threshold:0.08,rootMargin:'0px 0px -24px 0px'});
    revs.forEach(function(el){io.observe(el);});
    setTimeout(function(){
      revs.forEach(function(el){
        var r=el.getBoundingClientRect();
        if(r.top<window.innerHeight+120) el.classList.add('visible');
      });
    },400);
    setTimeout(function(){
      revs.forEach(function(el){el.classList.add('visible');});
    },2200);
  }
})();
(function(){
  function enhanceAlert(el, idx){
    if(!el||el.dataset.nkToastInit==='1')return;
    if(el.style.display==='none')return;
    el.dataset.nkToastInit='1';
    if(el.parentNode!==document.body) document.body.appendChild(el);
    var isErr=el.classList.contains('alert-err');
    var txt=el.textContent.trim();
    var ico=isErr
      ?'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>'
      :'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>';
    el.innerHTML='<span class="nk-toast-ico">'+ico+'</span><span class="nk-toast-txt"></span><button type="button" class="nk-toast-x" aria-label="Dismiss">&times;</button>';
    el.querySelector('.nk-toast-txt').textContent=txt;
    var baseTop=document.querySelector('header.topbar, header.navbar')?66:16;
    el.style.top=(baseTop+(idx*52))+'px';
    function dismiss(){
      el.classList.add('nk-toast-out');
      setTimeout(function(){ if(el.parentNode) el.style.display='none'; },340);
    }
    el.querySelector('.nk-toast-x').addEventListener('click', dismiss);
    setTimeout(dismiss, 4200);
  }
  document.querySelectorAll('.alert').forEach(function(el, i){ enhanceAlert(el, i); });
  window.nkToast=function(msg, ok){
    var d=document.createElement('div');
    d.className='alert '+(ok?'alert-ok':'alert-err');
    d.textContent=msg;
    document.body.appendChild(d);
    enhanceAlert(d, 0);
  };
  window.nkCreatePaginator=function(cfg){
    var mount=typeof cfg.mount==='string'?document.getElementById(cfg.mount):cfg.mount;
    if(!mount)return null;
    var pageSizes=cfg.pageSizes||[10,25,50];
    var state={page:1,pageSize:cfg.pageSize||10,total:0};
    function getItems(){ return typeof cfg.getItems==='function'?cfg.getItems():[]; }
    function buildRange(cur, total){
      if(total<=5){
        var a=[]; for(var i=1;i<=total;i++) a.push(i); return a;
      }
      if(cur<=3) return [1,2,3,4,'...',total];
      if(cur>=total-2) return [1,'...',total-3,total-2,total-1,total];
      return [1,'...',cur-1,cur,cur+1,'...',total];
    }
    function render(){
      var items=getItems();
      state.total=items.length;
      var totalPages=Math.max(1, Math.ceil(state.total/state.pageSize));
      if(state.page>totalPages) state.page=totalPages;
      if(state.page<1) state.page=1;

      var startIdx=(state.page-1)*state.pageSize;
      var endIdx=startIdx+state.pageSize;
      if(typeof cfg.onPage==='function') cfg.onPage(items, startIdx, endIdx, state.page, totalPages);

      mount.innerHTML='';
      if(state.total===0) return;

      var bar=document.createElement('div');
      bar.className='nk-pag-bar';

      var info=document.createElement('div');
      info.className='nk-pag-info';
      var shownFrom=startIdx+1, shownTo=Math.min(endIdx, state.total);
      var lbl=document.createElement('span');
      lbl.textContent='Showing '+shownFrom+'–'+shownTo+' of '+state.total+' · Page '+state.page+' of '+totalPages;
      info.appendChild(lbl);

      var sel=document.createElement('select');
      sel.className='nk-pag-size';
      sel.setAttribute('aria-label','Rows per page');
      pageSizes.forEach(function(sz){
        var o=document.createElement('option');
        o.value=sz; o.textContent=sz+' / page';
        if(sz===state.pageSize) o.selected=true;
        sel.appendChild(o);
      });
      sel.addEventListener('change',function(){
        state.pageSize=parseInt(sel.value,10)||10;
        render();
      });
      info.appendChild(sel);
      bar.appendChild(info);

      var nav=document.createElement('nav');
      nav.className='nk-pag';
      nav.setAttribute('aria-label','pagination');

      function makeLink(label, targetPage, opts){
        var a=document.createElement('a');
        a.href='#page-'+targetPage;
        a.className='nk-pag-btn';
        a.textContent=label;
        if(opts&&opts.ariaLabel) a.setAttribute('aria-label', opts.ariaLabel);
        if(opts&&opts.active) a.setAttribute('aria-current','page');
        if(opts&&opts.disabled) a.setAttribute('aria-disabled','true');
        a.addEventListener('click',function(e){
          e.preventDefault();
          if(opts&&opts.disabled)return;
          state.page=targetPage;
          render();
        });
        return a;
      }

      nav.appendChild(makeLink('‹', Math.max(1, state.page-1), {ariaLabel:'Previous page', disabled:state.page<=1}));
      buildRange(state.page, totalPages).forEach(function(p){
        if(p==='...'){
          var sp=document.createElement('span');
          sp.className='nk-pag-dots';
          sp.setAttribute('aria-hidden','true');
          sp.innerHTML='&hellip;';
          nav.appendChild(sp);
        }else{
          nav.appendChild(makeLink(String(p), p, {active:p===state.page, ariaLabel:'Page '+p}));
        }
      });
      nav.appendChild(makeLink('›', Math.min(totalPages, state.page+1), {ariaLabel:'Next page', disabled:state.page>=totalPages}));

      bar.appendChild(nav);
      mount.appendChild(bar);
    }
    render();
    return {refresh:render, setPage:function(p){state.page=p;render();}};
  };
})();
(function(){
  try{ if(localStorage.getItem('nk_cookie_consent')) return; }catch(e){ return; }
  var card=document.createElement('div');
  card.className='nk-cookie-card'+(document.querySelector('.mob-tabbar')?' has-tabbar':'');
  card.setAttribute('role','dialog');
  card.setAttribute('aria-label','Cookie Notice');
  /* From Uiverse.io by ilkhoeri - https://uiverse.io/ilkhoeri/thin-bobcat-83
     MIT License, Copyright (c) ilkhoeri (ilkhoeri) */
  card.innerHTML=''
    +'<div class="nk-cookie-inner">'
    +  '<span class="nk-cookie-svg-wrap" aria-hidden="true">'
    +    '<svg xmlns="http://www.w3.org/2000/svg" fill="none" height="46" width="65">'
    +      '<path stroke="#000" fill="#EAB789" d="M49.157 15.69L44.58.655l-12.422 1.96L21.044.654l-8.499 2.615-6.538 5.23-4.576 9.153v11.114l4.576 8.5 7.846 5.23 10.46 1.96 7.845-2.614 9.153 2.615 11.768-2.615 7.846-7.846 1.96-5.884.655-7.191-7.846-1.308-6.537-3.922z"></path>'
    +      '<path fill="#9C6750" d="M32.286 3.749c-6.94 3.65-11.69 11.053-11.69 19.591 0 8.137 4.313 15.242 10.724 19.052a20.513 20.513 0 01-8.723 1.937c-11.598 0-21-9.626-21-21.5 0-11.875 9.402-21.5 21-21.5 3.495 0 6.79.874 9.689 2.42z" clip-rule="evenodd" fill-rule="evenodd"></path>'
    +      '<path fill="#634647" d="M64.472 20.305a.954.954 0 00-1.172-.824 4.508 4.508 0 01-3.958-.934.953.953 0 00-1.076-.11c-.46.252-.977.383-1.502.382a3.154 3.154 0 01-2.97-2.11.954.954 0 00-.833-.634 4.54 4.54 0 01-4.205-4.507c.002-.23.022-.46.06-.687a.952.952 0 00-.213-.767 3.497 3.497 0 01-.614-3.5.953.953 0 00-.382-1.138 3.522 3.522 0 01-1.5-3.992.951.951 0 00-.762-1.227A22.611 22.611 0 0032.3 2.16 22.41 22.41 0 0022.657.001a22.654 22.654 0 109.648 43.15 22.644 22.644 0 0032.167-22.847zM22.657 43.4a20.746 20.746 0 110-41.493c2.566-.004 5.11.473 7.501 1.407a22.64 22.64 0 00.003 38.682 20.6 20.6 0 01-7.504 1.404zm19.286 0a20.746 20.746 0 112.131-41.384 5.417 5.417 0 001.918 4.635 5.346 5.346 0 00-.133 1.182A5.441 5.441 0 0046.879 11a5.804 5.804 0 00-.028.568 6.456 6.456 0 005.38 6.345 5.053 5.053 0 006.378 2.472 6.412 6.412 0 004.05 1.12 20.768 20.768 0 01-20.716 21.897z"></path>'
    +      '<path fill="#644647" d="M54.962 34.3a17.719 17.719 0 01-2.602 2.378.954.954 0 001.14 1.53 19.637 19.637 0 002.884-2.634.955.955 0 00-1.422-1.274z"></path>'
    +      '<path stroke-width="1.8" stroke="#644647" fill="#845556" d="M44.5 32.829c-.512 0-1.574.215-2 .5-.426.284-.342.263-.537.736a2.59 2.59 0 104.98.99c0-.686-.458-1.241-.943-1.726-.485-.486-.814-.5-1.5-.5zm-30.916-2.5c-.296 0-.912.134-1.159.311-.246.177-.197.164-.31.459a1.725 1.725 0 00-.086.932c.058.312.2.6.41.825.21.226.477.38.768.442.291.062.593.03.867-.092s.508-.329.673-.594a1.7 1.7 0 00.253-.896c0-.428-.266-.774-.547-1.076-.281-.302-.471-.31-.869-.311zm17.805-11.375c-.143-.492-.647-1.451-1.04-1.78-.392-.33-.348-.255-.857-.31a2.588 2.588 0 10.441 5.06c.66-.194 1.064-.788 1.395-1.39.33-.601.252-.92.06-1.58zm-22 2c-.143-.492-.647-1.451-1.04-1.78-.391-.33-.347-.255-.856-.31a2.589 2.589 0 10.44 5.06c.66-.194 1.064-.788 1.395-1.39.33-.601.252-.92.06-1.58zM38.112 7.329c-.395 0-1.216.179-1.545.415-.328.236-.263.218-.415.611-.151.393-.19.826-.114 1.243.078.417.268.8.548 1.1.28.301.636.506 1.024.59.388.082.79.04 1.155-.123.366-.163.678-.438.898-.792.22-.354.337-.77.337-1.195 0-.57-.354-1.031-.73-1.434-.374-.403-.628-.415-1.158-.415zm-19.123.703c.023-.296-.062-.92-.219-1.18-.157-.26-.148-.21-.432-.347a1.726 1.726 0 00-.922-.159 1.654 1.654 0 00-.856.344 1.471 1.471 0 00-.501.73c-.085.285-.077.589.023.872.1.282.287.532.538.718a1.7 1.7 0 00.873.323c.427.033.793-.204 1.116-.46.324-.256.347-.445.38-.841z"></path>'
    +      '<path fill="#634647" d="M15.027 15.605a.954.954 0 00-1.553 1.108l1.332 1.863a.955.955 0 001.705-.77.955.955 0 00-.153-.34l-1.331-1.861z"></path>'
    +      '<path fill="#644647" d="M43.31 23.21a.954.954 0 101.553-1.11l-1.266-1.772a.954.954 0 10-1.552 1.11l1.266 1.772z"></path>'
    +      '<path fill="#634647" d="M19.672 35.374a.954.954 0 00-.954.953v2.363a.954.954 0 001.907 0v-2.362a.954.954 0 00-.953-.954z"></path>'
    +      '<path fill="#644647" d="M33.129 29.18l-2.803 1.065a.953.953 0 00-.053 1.764.957.957 0 00.73.022l2.803-1.065a.953.953 0 00-.677-1.783v-.003zm24.373-3.628l-2.167.823a.956.956 0 00-.054 1.764.954.954 0 00.73.021l2.169-.823a.954.954 0 10-.678-1.784v-.001z"></path>'
    +    '</svg>'
    +  '</span>'
    +  '<h5 class="nk-cookie-heading">Your privacy is important to us</h5>'
    +  '<p class="nk-cookie-desc">We process your personal information to measure and improve our sites and services, to assist our campaigns and to provide personalised content.<br>For more information see our <a href="/#faq">Privacy Policy</a></p>'
    +  '<div class="nk-cookie-prefs" id="nkCookiePrefs">'
    +    '<label class="nk-cookie-opt"><span>Essential &amp; Security</span><input type="checkbox" checked disabled></label>'
    +    '<label class="nk-cookie-opt"><span>Language &amp; UI Preferences</span><input type="checkbox" id="nkCookiePrefUi" checked></label>'
    +  '</div>'
    +  '<button type="button" class="nk-cookie-pref" id="nkCookiePrefBtn">More Options</button>'
    +  '<button type="button" class="nk-cookie-accept" id="nkCookieAcceptBtn">Accept</button>'
    +'</div>';
  document.body.appendChild(card);
  if(window.nkApplyLang) window.nkApplyLang();
  var prefs=card.querySelector('#nkCookiePrefs');
  var prefBtn=card.querySelector('#nkCookiePrefBtn');
  var accBtn=card.querySelector('#nkCookieAcceptBtn');
  var uiChk=card.querySelector('#nkCookiePrefUi');
  prefBtn.addEventListener('click',function(){
    var open=prefs.classList.toggle('open');
    var v=(document.documentElement.lang==='vi');
    accBtn.textContent=open?(v?'Lưu':'Save'):(v?'Chấp nhận':'Accept');
  });
  accBtn.addEventListener('click',function(){
    try{
      localStorage.setItem('nk_cookie_consent', JSON.stringify({essential:true, ui:uiChk?uiChk.checked:true, ts:Date.now()}));
    }catch(e){}
    card.classList.add('is-out');
    setTimeout(function(){ if(card.parentNode) card.remove(); }, 260);
  });
})();
/* From Uiverse.io by vinodjangid07 - https://uiverse.io/vinodjangid07/afraid-falcon-17
   MIT License, Copyright (c) vinodjangid07 (Vinod Jangid) */
(function(){
  var btn=document.createElement('button');
  btn.type='button';
  btn.className='nk-back-top'+(document.querySelector('.mob-tabbar')?' has-tabbar':'');
  btn.setAttribute('aria-label','Back to Top');
  function syncTopLabel(){
    var isVi=(document.documentElement.lang==='vi');
    var lbl=isVi?'Lên đầu trang':'Back to Top';
    btn.setAttribute('data-label',lbl);
    btn.setAttribute('aria-label',lbl);
  }
  syncTopLabel();
  btn.innerHTML='<svg class="nk-back-top-icon" viewBox="0 0 384 512" aria-hidden="true"><path d="M214.6 41.4c-12.5-12.5-32.8-12.5-45.3 0l-160 160c-12.5 12.5-12.5 32.8 0 45.3s32.8 12.5 45.3 0L160 141.2V448c0 17.7 14.3 32 32 32s32-14.3 32-32V141.2L329.4 246.6c12.5 12.5 32.8 12.5 45.3 0s12.5-32.8 0-45.3l-160-160z"></path></svg>';
  document.body.appendChild(btn);
  function onScroll(){
    btn.classList.toggle('is-visible', (window.scrollY||document.documentElement.scrollTop||0) >= 260);
  }
  window.addEventListener('scroll', onScroll, {passive:true});
  onScroll();
  btn.addEventListener('click',function(){
    window.scrollTo({top:0, behavior:'smooth'});
  });
  var obs=new MutationObserver(syncTopLabel);
  obs.observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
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
  </header>
    <nav class="nav-drawer" id="nkNavDrawer" aria-label="Mobile Navigation">
      <div class="nav-drawer-grid">
        <a class="nav-drawer-item" href="/#features">
          <svg viewBox="0 0 24 24"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
          <span>Capabilities</span>
        </a>
        <a class="nav-drawer-item" href="/#workflow">
          <svg viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
          <span>Workflow</span>
        </a>
        <a class="nav-drawer-item" href="/#architecture">
          <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          <span>Security</span>
        </a>
        <a class="nav-drawer-item" href="/#pricing">
          <svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg>
          <span>Licensing</span>
        </a>
        <a class="nav-drawer-item full" href="/#faq">
          <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
          <span>FAQ</span>
        </a>
      </div>
      <div class="nav-drawer-cta">
        <?php if ($current_user): ?>
          <a href="/client/user/dashboard" class="btn btn-sm" style="width:100%;">Dashboard</a>
          <a href="/client/user/payloads" class="btn btn-outline btn-sm" style="width:100%;">Payloads</a>
        <?php else: ?>
          <a href="/client/auth/login" class="btn btn-outline btn-sm" style="width:100%;">Sign In</a>
          <a href="/client/auth/register" class="btn btn-sm" style="width:100%;">Create Account</a>
        <?php endif; ?>
      </div>
    </nav>
  <script>
  (function(){
    var t=document.getElementById('nkNavToggle'),d=document.getElementById('nkNavDrawer');
    if(!t||!d)return;
    t.addEventListener('click',function(e){
      e.stopPropagation();
      var o=d.classList.toggle('open');
      t.setAttribute('aria-expanded',o?'true':'false');
    });
    d.querySelectorAll('a').forEach(function(a){
      a.addEventListener('click',function(){d.classList.remove('open');t.setAttribute('aria-expanded','false');});
    });
    document.addEventListener('click',function(e){
      if(d.classList.contains('open')&&!d.contains(e.target)&&!t.contains(e.target)){
        d.classList.remove('open');t.setAttribute('aria-expanded','false');
      }
    });
  })();
  </script>
  <?php nk_render_i18n_script(); ?>
<?php
}

function nk_render_app_shell_start(string $active, string $heading, int $payload_count = 0): void {
    global $current_user, $is_admin;
    $is_set = str_starts_with($active, 'settings');
    $badge  = $payload_count > 0 ? '<span class="mob-tab-badge">' . ($payload_count > 99 ? '99+' : $payload_count) . '</span>' : '';
    $GLOBALS['nk_mob_tabbar'] = '<nav class="mob-tabbar" aria-label="Bottom Navigation">'
        . '<a class="mob-tab" href="/client/user/dashboard"' . ($active === 'dashboard' ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg></span><span>Overview</span></a>'
        . '<a class="mob-tab" href="/client/user/payloads"' . ($active === 'payloads' ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>' . $badge . '</span><span>Payloads</span></a>'
        . '<a class="mob-tab" href="/client/user/plans"' . ($active === 'plans' ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg></span><span>Plans</span></a>'
        . '<a class="mob-tab" href="/client/user/settings"' . ($is_set ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.79 1.02 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg></span><span>Settings</span></a>'
        . '</nav>';
?>
  <div class="app-shell">
    <div class="side-backdrop" aria-hidden="true"></div>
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
          <div class="side-lbl">Workspace</div>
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
          </nav>

          <div class="side-lbl">Billing &amp; Activity</div>
          <nav class="side-nav">
            <a class="side-link <?= $active === 'plans' ? 'active' : '' ?>" href="/client/user/plans" title="Plans &amp; Billing">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg><span>Plans &amp; Billing</span></span>
            </a>
            <a class="side-link <?= $active === 'security' ? 'active' : '' ?>" href="/client/user/security" title="Security Logs">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg><span>Security Logs</span></span>
            </a>
          </nav>

          <div class="side-lbl">Account &amp; Security</div>
          <nav class="side-nav">
            <a class="side-link <?= ($active === 'settings' || $active === 'settings:profile') ? 'active' : '' ?>" href="/client/user/settings" title="Profile &amp; Contact">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg><span>Profile &amp; Contact</span></span>
            </a>
            <a class="side-link <?= $active === 'settings:security' ? 'active' : '' ?>" href="/client/user/settings/security" title="Password &amp; 2FA">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span>Password &amp; 2FA</span></span>
            </a>
            <a class="side-link <?= $active === 'settings:devices' ? 'active' : '' ?>" href="/client/user/settings/devices" title="Devices &amp; Sessions">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg><span>Devices &amp; Sessions</span></span>
            </a>
            <a class="side-link <?= $active === 'settings:notifications' ? 'active' : '' ?>" href="/client/user/settings/notifications" title="Notifications">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg><span>Notifications</span></span>
            </a>
            <a class="side-link <?= $active === 'settings:api' ? 'active' : '' ?>" href="/client/user/settings/api" title="Personal API &amp; Key">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg><span>Personal API &amp; Key</span></span>
            </a>
          </nav>

          <?php if ($is_admin): ?>
          <div class="side-lbl">Administration</div>
          <nav class="side-nav">
            <a class="side-link" href="/client/admin/overview" title="Admin Console">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg><span>Admin Console</span></span>
            </a>
            <?php if (nk_user_role($current_user) === 'super_admin'): ?>
            <a class="side-link" href="/client/admin/site" title="Site &amp; Maintenance">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.79 1.02 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg><span>Site &amp; Config</span></span>
            </a>
            <?php endif; ?>
          </nav>
          <?php endif; ?>
        </div>
      </div>
      <div class="side-foot">
        <div class="side-user">
          <?php $dn = trim((string)($current_user['display_name'] ?? '')) ?: $current_user['username']; ?>
          <div class="side-avatar" title="<?= htmlspecialchars($dn) ?>"><?= htmlspecialchars(strtoupper(substr($dn, 0, 1))) ?></div>
          <div style="flex:1;min-width:0;">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
              <div style="font-size:13px;font-weight:600;color:#F5F8FF;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;"><?= htmlspecialchars($dn) ?></div>
              <span class="mono" style="font-size:10px;font-weight:600;color:var(--muted);background:rgba(255,255,255,0.06);padding:2px 6px;border-radius:6px;flex-shrink:0;"><?= htmlspecialchars(nk_get_setting('client_version', NK_CLIENT_VERSION)) ?></span>
            </div>
            <div style="margin-top:2px;font-size:11px;font-weight:600;color:var(--gold);display:flex;align-items:center;gap:5px;">
              <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
              <span><?= htmlspecialchars($current_user['tier']) ?> Tier</span>
            </div>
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
        <div class="topbar-l">
          <button type="button" class="desk-side-toggle" title="Toggle Sidebar" aria-label="Toggle Sidebar">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/></svg>
          </button>
          <div class="topbar-title"><?= htmlspecialchars($heading) ?></div>
        </div>
        <div class="topbar-r">
          <?= nk_lang_switcher_html() ?>
        </div>
      </header>
      <main class="content">
<?= nk_render_expiry_alert($current_user) ?>
<?php
}

function nk_render_expiry_alert(?array $u): string {
    if (!$u) return '';
    $exp = (int)($u['tier_expires_at'] ?? 0);
    if ($exp <= 0) return '';
    $rem = $exp - time();
    if ($rem > 5 * 86400) return '';
    $tier = htmlspecialchars((string)($u['tier'] ?? 'Standard'));
    if ($rem <= 0) {
        $txt = nk_t("Your {$tier} plan has expired. Renew or upgrade to continue full access.", "Gói {$tier} của bạn đã hết hạn. Vui lòng gia hạn hoặc nâng cấp để tiếp tục sử dụng.");
    } else {
        $days = max(1, (int)ceil($rem / 86400));
        $txt = nk_t("Your {$tier} plan expires in {$days} day(s). Renew early to avoid interruption.", "Gói {$tier} của bạn chỉ còn {$days} ngày nữa sẽ hết hạn. Gia hạn ngay để tránh gián đoạn.");
    }
    $cta = nk_t('Upgrade To Premium', 'Gia hạn / Nâng cấp');
    return '<!-- From Uiverse.io by kennyotsu - https://uiverse.io/kennyotsu/fast-emu-70 | MIT License, Copyright (c) kennyotsu (kotsu) -->'
        . '<div class="nk-exp-wrap"><div class="nk-exp-alert"><div class="nk-exp-flex">'
        . '<div class="nk-exp-ico"><svg aria-hidden="true" fill="currentColor" viewBox="0 0 20 20" xmlns="http://www.w3.org/2000/svg" class="nk-exp-svg"><path clip-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" fill-rule="evenodd"></path></svg></div>'
        . '<div class="nk-exp-body"><p>' . htmlspecialchars($txt) . ' <a class="nk-exp-link" href="/client/user/plans">' . htmlspecialchars($cta) . '</a></p></div>'
        . '</div></div></div>';
}

function nk_render_admin_shell_start(string $heading, int $user_count = 0, int $payload_count = 0, string $active_tab = 'overview'): void {
    global $current_user, $nk_role;
    $allowed_tabs = nk_allowed_admin_tabs($current_user);
    $role_label = nk_role_label($nk_role ?? nk_user_role($current_user));
    $ubadge = $user_count > 0 ? '<span class="mob-tab-badge">' . ($user_count > 99 ? '99+' : $user_count) . '</span>' : '';
    $mob_tabs = '<nav class="mob-tabbar" aria-label="Bottom Navigation">'
        . '<a class="mob-tab" href="/client/admin/overview" data-admin-tab="overview"' . ($active_tab === 'overview' ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg></span><span>Overview</span></a>'
        . '<a class="mob-tab" href="/client/admin/users" data-admin-tab="users"' . ($active_tab === 'users' ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>' . $ubadge . '</span><span>Users</span></a>';
    if (in_array('site', $allowed_tabs, true)) {
        $mob_tabs .= '<a class="mob-tab" href="/client/admin/site" data-admin-tab="site"' . ($active_tab === 'site' ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span><span>Site</span></a>';
    } elseif (in_array('payloads', $allowed_tabs, true)) {
        $mob_tabs .= '<a class="mob-tab" href="/client/admin/payloads" data-admin-tab="payloads"' . ($active_tab === 'payloads' ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg></span><span>Payloads</span></a>';
    }
    if (in_array('audit', $allowed_tabs, true)) {
        $mob_tabs .= '<a class="mob-tab" href="/client/admin/audit" data-admin-tab="audit"' . ($active_tab === 'audit' ? ' aria-current="page"' : '') . '><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg></span><span>Audit</span></a>';
    } else {
        $mob_tabs .= '<a class="mob-tab" href="/client/user/dashboard"><span class="mob-tab-ico"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg></span><span>Portal</span></a>';
    }
    $mob_tabs .= '</nav>';
    $GLOBALS['nk_mob_tabbar'] = $mob_tabs;
?>
  <div class="app-shell">
    <div class="side-backdrop" aria-hidden="true"></div>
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
          <div class="side-lbl">Core Management</div>
          <nav class="side-nav">
            <a class="side-link <?= $active_tab === 'overview' ? 'active' : '' ?>" href="/client/admin/overview" data-admin-tab="overview" title="Admin Overview">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg><span>Admin Overview</span></span>
            </a>
            <a class="side-link <?= $active_tab === 'users' ? 'active' : '' ?>" href="/client/admin/users" data-admin-tab="users" title="Users &amp; Keys">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg><span>Users &amp; Keys</span></span>
              <span class="mono" style="font-size:11px;opacity:0.85;"><?= $user_count ?></span>
            </a>
            <?php if (in_array('payloads', $allowed_tabs, true)): ?>
            <a class="side-link <?= $active_tab === 'payloads' ? 'active' : '' ?>" href="/client/admin/payloads" data-admin-tab="payloads" title="Server Payloads">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg><span>Server Payloads</span></span>
              <span class="mono" style="font-size:11px;opacity:0.85;"><?= $payload_count ?></span>
            </a>
            <?php endif; ?>
          </nav>

          <?php if (array_intersect(['site', 'contact', 'api', 'bot', 'cron'], $allowed_tabs)): ?>
          <div class="side-lbl">System &amp; Config</div>
          <nav class="side-nav">
            <?php if (in_array('site', $allowed_tabs, true)): ?>
            <a class="side-link <?= $active_tab === 'site' ? 'active' : '' ?>" href="/client/admin/site" data-admin-tab="site" title="Site &amp; Maintenance">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg><span>Site &amp; Maintenance</span></span>
            </a>
            <?php endif; ?>
            <?php if (in_array('contact', $allowed_tabs, true)): ?>
            <a class="side-link <?= $active_tab === 'contact' ? 'active' : '' ?>" href="/client/admin/contact" data-admin-tab="contact" title="Contact &amp; Payment">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg><span>Contact &amp; Payment</span></span>
            </a>
            <?php endif; ?>
            <?php if (in_array('api', $allowed_tabs, true)): ?>
            <a class="side-link <?= $active_tab === 'api' ? 'active' : '' ?>" href="/client/admin/api" data-admin-tab="api" title="API &amp; Security">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg><span>API &amp; Security</span></span>
            </a>
            <?php endif; ?>
            <?php if (in_array('bot', $allowed_tabs, true)): ?>
            <a class="side-link <?= $active_tab === 'bot' ? 'active' : '' ?>" href="/client/admin/bot" data-admin-tab="bot" title="Telegram Bot">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg><span>Telegram Bot</span></span>
            </a>
            <?php endif; ?>
            <?php if (in_array('cron', $allowed_tabs, true)): ?>
            <a class="side-link <?= $active_tab === 'cron' ? 'active' : '' ?>" href="/client/admin/cron" data-admin-tab="cron" title="Cron &amp; Tasks">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg><span>Cron &amp; Tasks</span></span>
            </a>
            <?php endif; ?>
          </nav>
          <?php endif; ?>

          <?php if (in_array('audit', $allowed_tabs, true)): ?>
          <div class="side-lbl">Monitoring</div>
          <nav class="side-nav">
            <a class="side-link <?= $active_tab === 'audit' ? 'active' : '' ?>" href="/client/admin/audit" data-admin-tab="audit" title="Global Audit">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg><span>Global Audit</span></span>
            </a>
          </nav>
          <?php endif; ?>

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
          <div style="flex:1;min-width:0;">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
              <div style="font-size:13px;font-weight:600;color:#F5F8FF;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;"><?= htmlspecialchars($current_user['username']) ?></div>
              <span class="mono" style="font-size:10px;font-weight:600;color:var(--muted);background:rgba(255,255,255,0.06);padding:2px 6px;border-radius:6px;flex-shrink:0;"><?= htmlspecialchars(nk_get_setting('client_version', NK_CLIENT_VERSION)) ?></span>
            </div>
            <div style="margin-top:2px;font-size:11px;font-weight:600;color:var(--gold);display:flex;align-items:center;gap:5px;">
              <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              <span><?= htmlspecialchars($role_label) ?></span>
            </div>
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
        <div class="topbar-l">
          <button type="button" class="desk-side-toggle" title="Toggle Sidebar" aria-label="Toggle Sidebar">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/></svg>
          </button>
          <div id="nkAdminHeading" class="topbar-title"><?= htmlspecialchars($heading) ?></div>
        </div>
        <div class="topbar-r">
          <?= nk_lang_switcher_html() ?>
        </div>
      </header>
      <main class="content">
<?php
}

function nk_render_app_shell_end(): void {
?>
</main></div></div>
<?= $GLOBALS['nk_mob_tabbar'] ?? '' ?>
<script>
(function(){
  var shell=document.querySelector('.app-shell');
  try{
    if(shell&&localStorage.getItem('nk_sidebar_collapsed')==='1'){
      shell.classList.add('collapsed');
    }
  }catch(e){}
  function isMob(){return window.innerWidth<=860;}
  document.querySelectorAll('.desk-side-toggle').forEach(function(btn){
    btn.addEventListener('click',function(){
      if(!shell)return;
      if(isMob()){
        shell.classList.toggle('mob-open');
      }else{
        var col=shell.classList.toggle('collapsed');
        try{localStorage.setItem('nk_sidebar_collapsed',col?'1':'0');}catch(e){}
      }
    });
  });
  document.querySelectorAll('.side-toggle').forEach(function(btn){
    btn.addEventListener('click',function(){
      if(shell){
        var o=shell.classList.toggle('mob-open');
        btn.setAttribute('aria-expanded',o?'true':'false');
      }
    });
  });
  document.querySelectorAll('.side-backdrop').forEach(function(bd){
    bd.addEventListener('click',function(){
      if(shell)shell.classList.remove('mob-open');
    });
  });
  document.querySelectorAll('.sidebar .side-link').forEach(function(lnk){
    lnk.addEventListener('click',function(){
      if(shell&&isMob())shell.classList.remove('mob-open');
    });
  });

  window.nkSetBusy=function(el,busy,mode){
    if(!el)return;
    var old=el.querySelector(':scope > .nk-busy-layer');
    if(!busy){
      el.removeAttribute('aria-busy');
      if(old)old.remove();
      return;
    }
    el.setAttribute('aria-busy','true');
    if(old)old.remove();
    var layer=document.createElement('div');
    layer.className='nk-busy-layer';
    if(mode==='skeleton'){
      layer.setAttribute('aria-hidden','true');
      layer.innerHTML='<div class="kpi-grid"><div class="nk-skel nk-skel-kpi"></div><div class="nk-skel nk-skel-kpi"></div><div class="nk-skel nk-skel-kpi"></div><div class="nk-skel nk-skel-kpi"></div></div>'
        +'<div class="grid-2"><div class="nk-skel-card"><div class="nk-skel nk-skel-line" style="width:45%;height:18px;"></div><div class="nk-skel nk-skel-line" style="width:90%;"></div><div class="nk-skel nk-skel-line" style="width:76%;"></div><div class="nk-skel nk-skel-line" style="width:62%;"></div></div>'
        +'<div class="nk-skel-card"><div class="nk-skel nk-skel-line" style="width:48%;height:18px;"></div><div class="nk-skel nk-skel-line" style="width:88%;"></div><div class="nk-skel nk-skel-line" style="width:72%;"></div><div class="nk-skel nk-skel-line" style="width:55%;"></div></div></div>';
    }else{
      layer.innerHTML='<div class="nk-spinner-wrap"><div class="nk-shape-loader" role="status"><svg viewBox="0 0 80 80"><circle r="32" cy="40" cx="40"></circle></svg><span class="sr-only">Loading...</span></div><span>Loading...</span></div>';
    }
    el.prepend(layer);
  };

  var mainEl=document.querySelector('main.content');
  var navSeq=0;
  function syncNavActive(path){
    document.querySelectorAll('.sidebar a.side-link').forEach(function(lnk){
      var h=lnk.getAttribute('href')||'';
      lnk.classList.toggle('active', h===path || (path.indexOf('/client/user/settings')===0 && h===path));
    });
    document.querySelectorAll('.mob-tabbar a.mob-tab').forEach(function(lnk){
      var h=lnk.getAttribute('href')||'';
      var on=(h===path || (h==='/client/user/settings' && path.indexOf('/client/user/settings')===0));
      if(on) lnk.setAttribute('aria-current','page'); else lnk.removeAttribute('aria-current');
    });
  }
  function pjaxNavigate(href, push){
    if(!mainEl||!window.fetch||!window.DOMParser){ window.location.href=href; return; }
    var seq=++navSeq, tStart=Date.now();
    var knownCardRoutes=['/client/user/dashboard','/client/user/plans','/client/user/settings','/client/admin/overview'];
    var useSkel=knownCardRoutes.some(function(r){return href.indexOf(r)===0;});
    syncNavActive(href.split('?')[0]);
    nkSetBusy(mainEl,true,useSkel?'skeleton':'spinner');

    fetch(href, {credentials:'same-origin', headers:{'X-NK-PJAX':'1'}})
      .then(function(res){
        if(!res.ok || (res.url && res.url.indexOf('/client/auth/')!==-1 && href.indexOf('/client/auth/')===-1)){
          throw new Error('fallback');
        }
        return res.text();
      })
      .then(function(html){
        if(seq!==navSeq)return;
        var doc=new DOMParser().parseFromString(html,'text/html');
        var nextMain=doc.querySelector('main.content');
        if(!nextMain){ window.location.href=href; return; }
        var elapsed=Date.now()-tStart;
        var delay=Math.max(0, 260-elapsed);
        setTimeout(function(){
          if(seq!==navSeq)return;
          if(doc.title) document.title=doc.title;
          var nt=doc.querySelector('.topbar-title'), ct=document.querySelector('.topbar-title');
          if(nt&&ct) ct.textContent=nt.textContent;
          mainEl.innerHTML=nextMain.innerHTML;
          mainEl.querySelectorAll('script').forEach(function(oldS){
            var s=document.createElement('script');
            if(oldS.src) s.src=oldS.src; else s.textContent=oldS.textContent;
            oldS.parentNode.replaceChild(s, oldS);
          });
          nkSetBusy(mainEl,false);
          if(window.nkInitDropdowns) window.nkInitDropdowns(mainEl);
          if(window.nkApplyLang) window.nkApplyLang();
          window.scrollTo({top:0,behavior:'instant'});
          if(push) history.pushState({nkPjax:true},'',href);
        }, delay);
      })
      .catch(function(){ window.location.href=href; });
  }
  window.addEventListener('pageshow',function(){nkSetBusy(mainEl,false);});
  window.addEventListener('popstate',function(){
    if(mainEl) pjaxNavigate(window.location.pathname+window.location.search, false);
  });
  document.addEventListener('click',function(e){
    var a=e.target.closest('.mob-tabbar a, .sidebar a.side-link, .nk-radio-nav a.nk-radio-opt');
    if(!a||a.hasAttribute('data-admin-tab')||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey)return;
    var href=a.getAttribute('href')||'';
    if(!href||href.charAt(0)==='#'||href.indexOf('http')===0)return;
    if(href.indexOf('/client/admin/')===0 && window.location.pathname.indexOf('/client/admin/')===-1)return;
    if(window.location.pathname.indexOf('/client/admin/')===0 && href.indexOf('/client/admin/')===-1)return;
    e.preventDefault();
    pjaxNavigate(href, true);
  });
})();
</script>
<script>
(function(){
  function syncOne(sel){
    var wrap=sel&&sel.parentNode;
    if(!wrap||!wrap.classList.contains('nk-dd'))return;
    var lbl=wrap.querySelector('.nk-dd-lbl');
    var opt=sel.options[sel.selectedIndex];
    if(lbl&&opt) lbl.textContent=opt.textContent;
    wrap.querySelectorAll('.nk-dd-opt').forEach(function(b){
      b.classList.toggle('selected', b.getAttribute('data-val')===sel.value);
    });
  }
  window.nkSyncDropdown=syncOne;
  window.nkInitDropdowns=function(root){
    (root||document).querySelectorAll('select.nk-select-dd').forEach(function(sel){
      if(sel.dataset.nkDdInit) { syncOne(sel); return; }
      sel.dataset.nkDdInit='1';
      var wrap=document.createElement('div');
      wrap.className='nk-dd';
      sel.parentNode.insertBefore(wrap, sel);
      wrap.appendChild(sel);
      sel.classList.add('nk-dd-native');

      var btn=document.createElement('button');
      btn.type='button';
      btn.className='nk-dd-btn';
      btn.innerHTML='<span class="nk-dd-lbl"></span><svg class="nk-dd-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>';
      wrap.appendChild(btn);

      var menu=document.createElement('div');
      menu.className='nk-dd-menu';
      Array.prototype.forEach.call(sel.options, function(o){
        var ob=document.createElement('button');
        ob.type='button';
        ob.className='nk-dd-opt';
        ob.setAttribute('data-val', o.value);
        ob.innerHTML='<span></span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';
        ob.querySelector('span').textContent=o.textContent;
        ob.addEventListener('click',function(){
          sel.value=o.value;
          sel.dispatchEvent(new Event('change',{bubbles:true}));
          syncOne(sel);
          wrap.classList.remove('open');
        });
        menu.appendChild(ob);
      });
      wrap.appendChild(menu);

      btn.addEventListener('click',function(e){
        e.stopPropagation();
        var wasOpen=wrap.classList.contains('open');
        document.querySelectorAll('.nk-dd.open').forEach(function(d){ d.classList.remove('open'); });
        if(!wasOpen) wrap.classList.add('open');
      });
      sel.addEventListener('change',function(){ syncOne(sel); });
      syncOne(sel);
    });
  };
  document.addEventListener('click',function(e){
    if(!e.target.closest('.nk-dd')) document.querySelectorAll('.nk-dd.open').forEach(function(d){ d.classList.remove('open'); });
  });
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',function(){ window.nkInitDropdowns(); });
  else window.nkInitDropdowns();
})();
</script>
<?php nk_render_i18n_script(); ?>
</body></html>
<?php
}
