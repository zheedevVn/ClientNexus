<?php
// NexusKing/server/config.php
// Server configuration, cryptographic secrets, and SQLite vault initialization

declare(strict_types=1);

// Store SQLite vault & secrets outside public webroot when parent directory is writable
$nk_parent = dirname(__DIR__);
$nk_private_dir = $nk_parent . '/nk_private';
if (@is_writable($nk_parent) || @is_dir($nk_private_dir)) {
    if (!is_dir($nk_private_dir)) {
        @mkdir($nk_private_dir, 0750, true);
    }
}
$nk_use_private = is_dir($nk_private_dir) && is_writable($nk_private_dir);

define('NK_DATA_DIR', $nk_use_private ? $nk_private_dir : (__DIR__ . '/data'));
define('NK_DB_PATH', NK_DATA_DIR . '/nk_vault.sqlite');

// Load secrets from environment variables or out-of-webroot secrets.php
$nk_secrets_file = $nk_private_dir . '/secrets.php';
$nk_secrets = is_file($nk_secrets_file) ? (array)@include $nk_secrets_file : [];

// Server-side signing secret for session tokens (never leaves the server)
define('NK_SERVER_SECRET', (string)(getenv('NK_SERVER_SECRET') ?: ($nk_secrets['NK_SERVER_SECRET'] ?? '9f4a8c2e7b1d6034a5e9f2c8d1b47063e8a2c5f9d4b71026e3a8c1f6d9b24057')));

// Shared client-server HMAC key for request integrity & anti-tamper verification
// Must match the reconstructed key in NexusKing/src/nk_auth.c
define('NK_API_HMAC_SECRET', (string)(getenv('NK_API_HMAC_SECRET') ?: ($nk_secrets['NK_API_HMAC_SECRET'] ?? '4e7b91c3a5082d6f1b4e8c0a3d7f9251')));

// Mail OTP service configuration (api-zhee.vercel.app)
define('NK_MAIL_API_URL', 'https://api-zhee.vercel.app/mail/gmail');
define('NK_MAIL_API_KEY', (string)(getenv('NK_MAIL_API_KEY') ?: ($nk_secrets['NK_MAIL_API_KEY'] ?? 'zs_3lmGJZBM4rQsacegeScUN-J5VPWPzEvG')));

// CI/CD deploy secret for automated GitHub Actions release uploads (never exposed publicly)
define('NK_RELEASE_DEPLOY_SECRET', (string)(getenv('NK_RELEASE_DEPLOY_SECRET') ?: ($nk_secrets['NK_RELEASE_DEPLOY_SECRET'] ?? 'nk_rel_7f3e9b1a4d6c8025f1e9a3c7b5d80412')));

define('NK_TOKEN_TTL_SEC', 3600);      // 1 hour session token lifetime
define('NK_NONCE_TTL_SEC', 90);        // 90 seconds challenge nonce lifetime
define('NK_MAX_TIMESTAMP_SKEW', 120);  // 2 minutes clock skew tolerance
define('NK_CLIENT_VERSION', 'v1.0.0');

// Optional: set to expected SHA-256 of NexusKing.exe to strictly enforce binary hash,
// or leave empty to log and track client hashes without blocking new builds.
define('NK_ENFORCE_CLIENT_HASH', '');

// Cloudflare Turnstile (Anti-Bot / Anti-DDoS). Leave empty to use built-in SVG Captcha automatically.
define('NK_TURNSTILE_SITE_KEY', (string)(getenv('NK_TURNSTILE_SITE_KEY') ?: ($nk_secrets['NK_TURNSTILE_SITE_KEY'] ?? '')));
define('NK_TURNSTILE_SECRET_KEY', (string)(getenv('NK_TURNSTILE_SECRET_KEY') ?: ($nk_secrets['NK_TURNSTILE_SECRET_KEY'] ?? '')));

function nk_get_db(): PDO {
    if (!is_dir(NK_DATA_DIR)) {
        mkdir(NK_DATA_DIR, 0750, true);
    }

    // One-time migration from legacy webroot data/ folder to out-of-webroot nk_private/
    $legacy_db = __DIR__ . '/data/nk_vault.sqlite';
    if (NK_DB_PATH !== $legacy_db && !file_exists(NK_DB_PATH) && is_file($legacy_db)) {
        @copy($legacy_db, NK_DB_PATH);
        @chmod(NK_DB_PATH, 0640);
    }

    $init_needed = !file_exists(NK_DB_PATH);
    $pdo = new PDO('sqlite:' . NK_DB_PATH, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    $pdo->exec('PRAGMA journal_mode = WAL;');
    $pdo->exec('PRAGMA foreign_keys = ON;');

    if ($init_needed) {
        nk_bootstrap_schema($pdo);
    }
    nk_ensure_extended_schema($pdo);
    nk_ensure_admin_accounts($pdo);
    return $pdo;
}

function nk_ensure_extended_schema(PDO $pdo): void {
    $cols = [];
    foreach ($pdo->query('PRAGMA table_info(users)')->fetchAll() as $col) {
        $cols[$col['name']] = true;
    }
    if (!isset($cols['display_name'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN display_name TEXT DEFAULT NULL');
    }
    if (!isset($cols['email'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN email TEXT DEFAULT NULL');
    }
    if (!isset($cols['discord'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN discord TEXT DEFAULT NULL');
    }
    if (!isset($cols['totp_secret'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN totp_secret TEXT DEFAULT NULL');
    }
    if (!isset($cols['totp_enabled'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0');
    }
    if (!isset($cols['recovery_codes'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN recovery_codes TEXT DEFAULT NULL');
    }
    if (!isset($cols['notify_email_login'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN notify_email_login INTEGER NOT NULL DEFAULT 1');
    }
    if (!isset($cols['notify_telegram'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN notify_telegram INTEGER NOT NULL DEFAULT 0');
    }
    if (!isset($cols['api_token'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN api_token TEXT DEFAULT NULL');
    }
    if (!isset($cols['session_version'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1');
    }
    if (!isset($cols['hwid_reset_count'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN hwid_reset_count INTEGER NOT NULL DEFAULT 0');
    }
    if (!isset($cols['hwid_reset_date'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN hwid_reset_date TEXT DEFAULT NULL');
    }
    if (!isset($cols['tier_expires_at'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN tier_expires_at INTEGER DEFAULT NULL');
    }
    if (!isset($cols['role'])) {
        $pdo->exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'");
    }
    if (!isset($cols['created_by'])) {
        $pdo->exec('ALTER TABLE users ADD COLUMN created_by INTEGER DEFAULT NULL');
    }
    $pdo->exec('
        CREATE TABLE IF NOT EXISTS plan_orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            requested_tier TEXT NOT NULL,
            payment_method TEXT NOT NULL,
            note TEXT DEFAULT NULL,
            status TEXT NOT NULL DEFAULT "pending",
            created_at INTEGER NOT NULL
        );
    ');
    $pdo->exec('
        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            email TEXT NOT NULL,
            otp_hash TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            expires_at INTEGER NOT NULL,
            used_at INTEGER DEFAULT NULL,
            created_at INTEGER NOT NULL
        );
    ');
    $pdo->exec('
        CREATE TABLE IF NOT EXISTS site_settings (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL DEFAULT "",
            updated_at INTEGER NOT NULL
        );
    ');
    $pdo->exec('
        CREATE TABLE IF NOT EXISTS passkeys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            credential_id TEXT NOT NULL UNIQUE,
            public_key_pem TEXT NOT NULL,
            sign_count INTEGER NOT NULL DEFAULT 0,
            label TEXT NOT NULL DEFAULT "Passkey",
            created_at INTEGER NOT NULL,
            last_used INTEGER DEFAULT NULL
        );
    ');
    $defaults = [
        'site_name'           => 'NexusKing',
        'site_tagline'        => 'Windows x64 Execution & Multi-Tab Control',
        'announcement_text'   => '',
        'maintenance_mode'    => '0',
        'maintenance_message' => 'System is undergoing scheduled maintenance. Please check back shortly.',
        'allow_register'      => '1',
        'contact_email'       => 'support@mmovn.space',
        'contact_discord'     => '',
        'contact_telegram'    => '@zheevipv1',
        'bank_name'           => 'MB Bank',
        'bank_code'           => 'MB',
        'bank_account_no'     => '0899256226',
        'bank_account_name'   => 'HO DUC MINH',
        'client_version'      => 'v1.0.0',
        'turnstile_site_key'  => '',
        'turnstile_secret_key'=> '',
        'mail_api_key'        => '',
        'tg_bot_token'        => '',
        'tg_chat_id'          => '',
        'tg_notify_register'  => '1',
        'tg_notify_order'     => '1',
        'tg_notify_login'     => '0',
        'cron_audit_days'     => '30',
        'cron_last_run'       => '0',
    ];
    $ins = $pdo->prepare('INSERT OR IGNORE INTO site_settings (k, v, updated_at) VALUES (?, ?, ?)');
    $now = time();
    foreach ($defaults as $dk => $dv) {
        $ins->execute([$dk, $dv, $now]);
    }
}

function nk_ensure_admin_accounts(PDO $pdo): void {
    $now = time();
    $stmt = $pdo->prepare('INSERT OR IGNORE INTO users (username, password_hash, license_key, tier, status, created_at) VALUES (?, ?, ?, ?, ?, ?)');
    $stmt->execute([
        'hoducminh',
        password_hash('Minh@minh123', PASSWORD_BCRYPT, ['cost' => 11]),
        'NK-HODUCMINH-2026-ADMIN',
        'Enterprise',
        'active',
        $now
    ]);
    $stmt->execute([
        'mmovn1',
        password_hash('Minh@minh123', PASSWORD_BCRYPT, ['cost' => 11]),
        'NK-MMOVN1-2026-KING',
        'Enterprise',
        'active',
        $now
    ]);
    $pdo->exec("UPDATE users SET role = 'super_admin', status = 'active' WHERE username = 'hoducminh'");
    $pdo->exec("UPDATE users SET role = 'admin' WHERE username = 'mmovn1' AND (role IS NULL OR role = '' OR role = 'user')");
}

function nk_bootstrap_schema(PDO $pdo): void {
    $pdo->exec('
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            license_key TEXT NOT NULL UNIQUE,
            tier TEXT NOT NULL DEFAULT "Standard",
            hwid TEXT DEFAULT NULL,
            status TEXT NOT NULL DEFAULT "active",
            client_hash TEXT DEFAULT NULL,
            last_login INTEGER DEFAULT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS nonces (
            nonce TEXT PRIMARY KEY,
            ip TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS rate_limits (
            ip TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL DEFAULT 0,
            window_start INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS payloads (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            version TEXT NOT NULL,
            min_tier TEXT NOT NULL DEFAULT "Standard",
            content TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            ip TEXT,
            action TEXT NOT NULL,
            detail TEXT,
            created_at INTEGER NOT NULL
        );
    ');

    $now = time();

    // Seed default owner account
    $stmt = $pdo->prepare('INSERT OR IGNORE INTO users (username, password_hash, license_key, tier, status, created_at) VALUES (?, ?, ?, ?, ?, ?)');
    $stmt->execute([
        'mmovn1',
        password_hash('Minh@minh123', PASSWORD_BCRYPT, ['cost' => 11]),
        'NK-MMOVN1-2026-KING',
        'Enterprise',
        'active',
        $now
    ]);

    // Seed protected server-only payloads (only downloadable after server auth)
    $p1 = "-- NexusKing Protected Runtime Core (Server-Authenticated)\r\n"
        . "-- Delivered exclusively via authenticated session\r\n"
        . "local Players = game:GetService(\"Players\")\r\n"
        . "local RunService = game:GetService(\"RunService\")\r\n"
        . "local LocalPlayer = Players.LocalPlayer\r\n\r\n"
        . "if LocalPlayer then\r\n"
        . "    print(\"[NexusKing::Core] Authenticated session active for\", LocalPlayer.Name)\r\n"
        . "end\r\n";

    $p2 = "-- NexusKing Deobfuscation & Execution Trace Module\r\n"
        . "-- Captures dynamic loadstring / string.char / table.concat reconstruction\r\n"
        . "local _orig_load = loadstring or load\r\n"
        . "print(\"[NexusKing::Trace] Reconstruction hooks armed.\")\r\n";

    $ins_p = $pdo->prepare('INSERT OR IGNORE INTO payloads (id, title, version, min_tier, content, updated_at) VALUES (?, ?, ?, ?, ?, ?)');
    $ins_p->execute(['core_runtime', 'NexusKing Core Runtime', '1.0.0', 'Standard', $p1, $now]);
    $ins_p->execute(['trace_module', 'Deobfuscation Trace Module', '1.0.0', 'Standard', $p2, $now]);
}
