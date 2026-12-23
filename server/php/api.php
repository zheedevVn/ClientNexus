<?php
// NexusKing/server/api.php
// Hardened authentication, anti-tamper, and server-gated data download API

declare(strict_types=1);

require_once __DIR__ . '/config.php';

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

function nk_json_out(int $code, array $payload): void {
    http_response_code($code);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function nk_b64url_encode(string $data): string {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function nk_b64url_decode(string $data): string|false {
    $pad = strlen($data) % 4;
    if ($pad > 0) {
        $data .= str_repeat('=', 4 - $pad);
    }
    return base64_decode(strtr($data, '-_', '+/'), true);
}

function nk_client_ip(): string {
    $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    if (($remote === '127.0.0.1' || $remote === '::1') && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        $cf = trim((string)$_SERVER['HTTP_CF_CONNECTING_IP']);
        if (filter_var($cf, FILTER_VALIDATE_IP)) {
            return $cf;
        }
    }
    return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '0.0.0.0';
}

function nk_check_rate_limit(PDO $pdo, string $ip, int $max_req = 40, int $window = 60): void {
    $now = time();
    $stmt = $pdo->prepare('SELECT attempts, window_start FROM rate_limits WHERE ip = ?');
    $stmt->execute([$ip]);
    $row = $stmt->fetch();

    if (!$row || ($now - (int)$row['window_start']) >= $window) {
        $up = $pdo->prepare('INSERT OR REPLACE INTO rate_limits (ip, attempts, window_start) VALUES (?, 1, ?)');
        $up->execute([$ip, $now]);
        return;
    }

    if ((int)$row['attempts'] >= $max_req) {
        nk_json_out(429, ['ok' => false, 'error' => 'Rate limit exceeded. Try again shortly.']);
    }

    $upd = $pdo->prepare('UPDATE rate_limits SET attempts = attempts + 1 WHERE ip = ?');
    $upd->execute([$ip]);
}

function nk_audit(PDO $pdo, ?string $user, string $ip, string $action, string $detail): void {
    $stmt = $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)');
    $stmt->execute([$user, $ip, $action, $detail, time()]);
}

function nk_sign_token(array $claims): string {
    $b64 = nk_b64url_encode(json_encode($claims, JSON_UNESCAPED_SLASHES));
    $sig = hash_hmac('sha256', $b64, NK_SERVER_SECRET);
    return $b64 . '.' . $sig;
}

function nk_verify_token(string $token): ?array {
    $parts = explode('.', $token, 2);
    if (count($parts) !== 2) return null;
    [$b64, $sig] = $parts;
    $expected = hash_hmac('sha256', $b64, NK_SERVER_SECRET);
    if (!hash_equals($expected, $sig)) return null;

    $raw = nk_b64url_decode($b64);
    if ($raw === false) return null;
    $claims = json_decode($raw, true);
    if (!is_array($claims)) return null;
    if (empty($claims['exp']) || (int)$claims['exp'] < time()) return null;
    return $claims;
}

function nk_consume_nonce(PDO $pdo, string $nonce): bool {
    if (!preg_match('/^[a-f0-9]{32,64}$/', $nonce)) return false;
    $now = time();
    $pdo->prepare('DELETE FROM nonces WHERE expires_at < ?')->execute([$now]);

    $stmt = $pdo->prepare('SELECT nonce, expires_at FROM nonces WHERE nonce = ?');
    $stmt->execute([$nonce]);
    $row = $stmt->fetch();
    if (!$row || (int)$row['expires_at'] < $now) return false;

    $del = $pdo->prepare('DELETE FROM nonces WHERE nonce = ?');
    $del->execute([$nonce]);
    return $del->rowCount() === 1;
}

function nk_tier_rank(string $tier): int {
    return match ($tier) {
        'Enterprise' => 4,
        'Ultimate'   => 3,
        'Pro'        => 2,
        default      => 1,
    };
}

function nk_get_bearer_token(): string {
    $hdr = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (preg_match('/^Bearer\s+([A-Za-z0-9\-_\.]+)$/', trim($hdr), $m)) {
        return $m[1];
    }
    return '';
}

try {
    $pdo = nk_get_db();
} catch (Throwable $e) {
    nk_json_out(500, ['ok' => false, 'error' => 'Server vault unavailable.']);
}

$ip = nk_client_ip();
nk_check_rate_limit($pdo, $ip);

$action = (string)($_GET['action'] ?? $_POST['action'] ?? '');
$raw_body = file_get_contents('php://input');
$body = json_decode($raw_body ?: '{}', true);
if (!is_array($body)) $body = [];

if ($action === 'challenge') {
    $nonce = bin2hex(random_bytes(16));
    $now = time();
    $pdo->prepare('DELETE FROM nonces WHERE expires_at < ?')->execute([$now]);
    $pdo->prepare('INSERT INTO nonces (nonce, ip, expires_at) VALUES (?, ?, ?)')->execute([
        $nonce, $ip, $now + NK_NONCE_TTL_SEC
    ]);
    nk_json_out(200, [
        'ok' => true,
        'nonce' => $nonce,
        'ts' => $now,
        'server_version' => NK_CLIENT_VERSION,
    ]);
}

if ($action === 'login') {
    $username    = trim((string)($body['username'] ?? ''));
    $password    = (string)($body['password'] ?? '');
    $license_key = trim((string)($body['license_key'] ?? ''));
    $hwid        = strtolower(trim((string)($body['hwid'] ?? '')));
    $client_hash = strtolower(trim((string)($body['client_hash'] ?? '')));
    $nonce       = strtolower(trim((string)($body['nonce'] ?? '')));
    $ts          = (int)($body['ts'] ?? 0);
    $hmac        = strtolower(trim((string)($body['hmac'] ?? '')));

    if (abs(time() - $ts) > NK_MAX_TIMESTAMP_SKEW) {
        nk_audit($pdo, $username ?: $license_key, $ip, 'login_fail', 'timestamp_skew');
        nk_json_out(401, ['ok' => false, 'error' => 'Clock skew or expired request.']);
    }

    if (!preg_match('/^[a-f0-9]{64}$/', $hwid) || !preg_match('/^[a-f0-9]{64}$/', $client_hash)) {
        nk_audit($pdo, $username ?: $license_key, $ip, 'login_fail', 'invalid_hwid_or_hash');
        nk_json_out(400, ['ok' => false, 'error' => 'Invalid client fingerprint.']);
    }

    $id_part = ($username !== '') ? $username : $license_key;
    $msg = "login|{$id_part}|{$hwid}|{$client_hash}|{$nonce}|{$ts}";
    $expected_hmac = hash_hmac('sha256', $msg, NK_API_HMAC_SECRET);
    if (!hash_equals($expected_hmac, $hmac)) {
        nk_audit($pdo, $id_part, $ip, 'login_fail', 'hmac_mismatch');
        nk_json_out(403, ['ok' => false, 'error' => 'Client signature verification failed.']);
    }

    if (!nk_consume_nonce($pdo, $nonce)) {
        nk_audit($pdo, $id_part, $ip, 'login_fail', 'bad_nonce');
        nk_json_out(403, ['ok' => false, 'error' => 'Invalid or replayed nonce.']);
    }

    if (NK_ENFORCE_CLIENT_HASH !== '' && !hash_equals(strtolower(NK_ENFORCE_CLIENT_HASH), $client_hash)) {
        nk_audit($pdo, $id_part, $ip, 'login_fail', 'tampered_binary:' . $client_hash);
        nk_json_out(403, ['ok' => false, 'error' => 'Client integrity check failed.']);
    }

    $user = null;
    if ($username !== '' && $password !== '') {
        $stmt = $pdo->prepare('SELECT * FROM users WHERE username = ? LIMIT 1');
        $stmt->execute([$username]);
        $cand = $stmt->fetch();
        if ($cand && password_verify($password, $cand['password_hash'])) {
            $user = $cand;
        }
    } elseif ($license_key !== '') {
        $stmt = $pdo->prepare('SELECT * FROM users WHERE license_key = ? LIMIT 1');
        $stmt->execute([$license_key]);
        $user = $stmt->fetch() ?: null;
    }

    if (!$user) {
        nk_audit($pdo, $id_part, $ip, 'login_fail', 'invalid_credentials');
        nk_json_out(401, ['ok' => false, 'error' => 'Invalid account credentials or license key.']);
    }

    if ($user['status'] !== 'active') {
        nk_audit($pdo, $user['username'], $ip, 'login_fail', 'account_' . $user['status']);
        nk_json_out(403, ['ok' => false, 'error' => 'Account suspended or inactive.']);
    }

    if (!empty($user['hwid']) && !hash_equals($user['hwid'], $hwid)) {
        nk_audit($pdo, $user['username'], $ip, 'login_fail', 'hwid_mismatch');
        nk_json_out(403, ['ok' => false, 'error' => 'HWID mismatch. Reset HWID via web portal.']);
    }

    $now = time();
    $upd = $pdo->prepare('UPDATE users SET hwid = COALESCE(hwid, ?), client_hash = ?, last_login = ? WHERE id = ?');
    $upd->execute([$hwid, $client_hash, $now, $user['id']]);

    $exp = $now + NK_TOKEN_TTL_SEC;
    $jti = bin2hex(random_bytes(16));
    $claims = [
        'uid'  => (int)$user['id'],
        'usr'  => $user['username'],
        'tier' => $user['tier'],
        'hwid' => $hwid,
        'jti'  => $jti,
        'iat'  => $now,
        'exp'  => $exp,
    ];
    $token = nk_sign_token($claims);
    $server_sig = hash_hmac(
        'sha256',
        "srv_login|{$user['username']}|{$user['tier']}|{$exp}|{$nonce}",
        NK_API_HMAC_SECRET
    );
    nk_audit($pdo, $user['username'], $ip, 'login_ok', 'tier=' . $user['tier']);

    nk_json_out(200, [
        'ok'         => true,
        'username'   => $user['username'],
        'tier'       => $user['tier'],
        'token'      => $token,
        'expires_at' => $exp,
        'server_sig' => $server_sig,
    ]);
}

if ($action === 'verify') {
    $token = nk_get_bearer_token();
    $claims = nk_verify_token($token);
    if (!$claims) {
        nk_json_out(401, ['ok' => false, 'error' => 'Invalid or expired session token.']);
    }

    $hwid = strtolower(trim((string)($body['hwid'] ?? '')));
    if ($hwid === '' || !hash_equals($claims['hwid'], $hwid)) {
        nk_json_out(403, ['ok' => false, 'error' => 'Session HWID mismatch.']);
    }

    $stmt = $pdo->prepare('SELECT status, tier, hwid FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$claims['uid']]);
    $user = $stmt->fetch();
    if (!$user || $user['status'] !== 'active' || ($user['hwid'] && !hash_equals($user['hwid'], $hwid))) {
        nk_json_out(403, ['ok' => false, 'error' => 'Account no longer authorized.']);
    }

    nk_json_out(200, [
        'ok'       => true,
        'username' => $claims['usr'],
        'tier'     => $user['tier'],
        'exp'      => $claims['exp'],
    ]);
}

if ($action === 'download') {
    $token = nk_get_bearer_token();
    $claims = nk_verify_token($token);
    if (!$claims) {
        nk_audit($pdo, null, $ip, 'download_denied', 'missing_or_invalid_token');
        nk_json_out(401, ['ok' => false, 'error' => 'Server authentication required before downloading data.']);
    }

    $hwid       = strtolower(trim((string)($body['hwid'] ?? '')));
    $payload_id = trim((string)($body['payload_id'] ?? 'core_runtime'));
    $nonce      = strtolower(trim((string)($body['nonce'] ?? '')));
    $ts         = (int)($body['ts'] ?? 0);
    $hmac       = strtolower(trim((string)($body['hmac'] ?? '')));

    if (abs(time() - $ts) > NK_MAX_TIMESTAMP_SKEW || !hash_equals($claims['hwid'], $hwid)) {
        nk_audit($pdo, $claims['usr'], $ip, 'download_denied', 'skew_or_hwid');
        nk_json_out(403, ['ok' => false, 'error' => 'Session integrity verification failed.']);
    }

    $msg = "download|{$payload_id}|{$hwid}|{$nonce}|{$ts}";
    $expected_hmac = hash_hmac('sha256', $msg, NK_API_HMAC_SECRET);
    if (!hash_equals($expected_hmac, $hmac)) {
        nk_audit($pdo, $claims['usr'], $ip, 'download_denied', 'hmac_mismatch');
        nk_json_out(403, ['ok' => false, 'error' => 'Request signature mismatch.']);
    }

    if (!nk_consume_nonce($pdo, $nonce)) {
        nk_json_out(403, ['ok' => false, 'error' => 'Invalid or replayed nonce.']);
    }

    $ustmt = $pdo->prepare('SELECT status, hwid, tier FROM users WHERE id = ? LIMIT 1');
    $ustmt->execute([$claims['uid']]);
    $user = $ustmt->fetch();
    if (!$user || $user['status'] !== 'active' || ($user['hwid'] && !hash_equals($user['hwid'], $hwid))) {
        nk_json_out(403, ['ok' => false, 'error' => 'Account authorization revoked.']);
    }

    if ($payload_id === 'list') {
        $rows = $pdo->query('SELECT id, title, version, min_tier, updated_at FROM payloads ORDER BY id')->fetchAll();
        nk_json_out(200, ['ok' => true, 'payloads' => $rows]);
    }

    $pstmt = $pdo->prepare('SELECT id, title, version, min_tier, content FROM payloads WHERE id = ? LIMIT 1');
    $pstmt->execute([$payload_id]);
    $pl = $pstmt->fetch();
    if (!$pl) {
        nk_json_out(404, ['ok' => false, 'error' => 'Payload not found.']);
    }

    if (nk_tier_rank($user['tier']) < nk_tier_rank($pl['min_tier'])) {
        nk_audit($pdo, $claims['usr'], $ip, 'download_denied', 'tier_insufficient:' . $pl['id']);
        nk_json_out(403, ['ok' => false, 'error' => 'Your account tier does not include this payload.']);
    }

    $sha256 = hash('sha256', $pl['content']);
    $content_b64 = base64_encode($pl['content']);
    $server_sig = hash_hmac(
        'sha256',
        "srv_dl|{$pl['id']}|{$sha256}|{$nonce}",
        NK_API_HMAC_SECRET
    );
    nk_audit($pdo, $claims['usr'], $ip, 'download_ok', 'payload=' . $pl['id']);

    nk_json_out(200, [
        'ok'          => true,
        'id'          => $pl['id'],
        'title'       => $pl['title'],
        'version'     => $pl['version'],
        'sha256'      => $sha256,
        'content_b64' => $content_b64,
        'server_sig'  => $server_sig,
    ]);
}

if ($action === 'sync_trace') {
    $token = nk_get_bearer_token();
    $claims = nk_verify_token($token);
    if (!$claims) {
        nk_json_out(401, ['ok' => false, 'error' => 'Authentication required.']);
    }
    $summary = substr(trim((string)($body['summary'] ?? '')), 0, 512);
    nk_audit($pdo, $claims['usr'], $ip, 'trace_sync', $summary);
    nk_json_out(200, ['ok' => true]);
}

if ($action === 'release_upload') {
    $deploy_key = (string)($_SERVER['HTTP_X_DEPLOY_KEY'] ?? '');
    if ($deploy_key === '' || !hash_equals(NK_RELEASE_DEPLOY_SECRET, $deploy_key)) {
        nk_audit($pdo, null, $ip, 'release_upload_denied', 'invalid_deploy_key');
        nk_json_out(403, ['ok' => false, 'error' => 'Unauthorized deploy key.']);
    }
    $sz = strlen($raw_body);
    if ($sz < 10240 || $sz > 26214400 || substr($raw_body, 0, 2) !== 'MZ') {
        nk_json_out(400, ['ok' => false, 'error' => 'Invalid Windows PE executable payload.']);
    }
    $rel_dir = NK_DATA_DIR . '/releases';
    if (!is_dir($rel_dir)) {
        @mkdir($rel_dir, 0750, true);
    }
    // Auto-delete all previous release files so hosting storage never fills up
    foreach (glob($rel_dir . '/*.exe') ?: [] as $old_file) {
        @unlink($old_file);
    }
    $target = $rel_dir . '/NexusKing.exe';
    $tmp    = $rel_dir . '/NexusKing.exe.tmp';
    if (file_put_contents($tmp, $raw_body, LOCK_EX) === false || !@rename($tmp, $target)) {
        @unlink($tmp);
        nk_json_out(500, ['ok' => false, 'error' => 'Failed to persist release binary.']);
    }
    @chmod($target, 0640);
    $sha = hash('sha256', $raw_body);
    $ver = substr(preg_replace('/[^a-zA-Z0-9._\-]/', '', (string)($_SERVER['HTTP_X_RELEASE_VERSION'] ?? NK_CLIENT_VERSION)), 0, 32);
    @file_put_contents($rel_dir . '/meta.json', json_encode([
        'version'    => $ver ?: NK_CLIENT_VERSION,
        'sha256'     => $sha,
        'size'       => $sz,
        'updated_at' => time(),
    ], JSON_UNESCAPED_SLASHES));
    nk_audit($pdo, 'github-ci', $ip, 'release_uploaded', "ver={$ver},size={$sz}");
    nk_json_out(200, ['ok' => true, 'version' => $ver ?: NK_CLIENT_VERSION, 'sha256' => $sha, 'size' => $sz]);
}

if ($action === 'download_exe') {
    $target = NK_DATA_DIR . '/releases/NexusKing.exe';
    if (!is_file($target)) {
        nk_json_out(404, ['ok' => false, 'error' => 'No release build available yet.']);
    }
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="NexusKing.exe"');
    header('Content-Length: ' . (string)filesize($target));
    header('X-Content-Type-Options: nosniff');
    readfile($target);
    exit;
}

nk_json_out(400, ['ok' => false, 'error' => 'Unknown API action.']);
