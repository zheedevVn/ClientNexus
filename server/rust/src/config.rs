use rusqlite::{params, Connection};
use std::env;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const NK_TOKEN_TTL_SEC: i64 = 3600;
pub const NK_NONCE_TTL_SEC: i64 = 90;
pub const NK_MAX_TIMESTAMP_SKEW: i64 = 120;
pub const NK_CLIENT_VERSION: &str = "v1.0.0";

#[derive(Clone)]
pub struct Config {
    pub db_path: String,
    pub server_secret: String,
    pub api_hmac_secret: String,
    pub mail_api_url: String,
    pub mail_api_key: String,
    pub enforce_client_hash: String,
    pub bind_addr: String,
    pub cookie_secure: bool,
    pub trust_proxy: bool,
}

impl Config {
    pub fn from_env() -> Self {
        Self {
            db_path: env::var("NK_DB_PATH").unwrap_or_else(|_| "./nk_vault.sqlite".to_string()),
            server_secret: env::var("NK_SERVER_SECRET").unwrap_or_else(|_| {
                "9f4a8c2e7b1d6034a5e9f2c8d1b47063e8a2c5f9d4b71026e3a8c1f6d9b24057".to_string()
            }),
            api_hmac_secret: env::var("NK_API_HMAC_SECRET")
                .unwrap_or_else(|_| "4e7b91c3a5082d6f1b4e8c0a3d7f9251".to_string()),
            mail_api_url: env::var("NK_MAIL_API_URL")
                .unwrap_or_else(|_| "https://api-zhee.vercel.app/mail/gmail".to_string()),
            mail_api_key: env::var("NK_MAIL_API_KEY")
                .unwrap_or_else(|_| "zs_3lmGJZBM4rQsacegeScUN-J5VPWPzEvG".to_string()),
            enforce_client_hash: env::var("NK_ENFORCE_CLIENT_HASH").unwrap_or_default(),
            bind_addr: env::var("NK_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8088".to_string()),
            cookie_secure: env::var("NK_COOKIE_SECURE")
                .map(|v| v != "0" && v.to_lowercase() != "false")
                .unwrap_or(true),
            trust_proxy: env::var("NK_TRUST_PROXY")
                .map(|v| v == "1" || v.to_lowercase() == "true")
                .unwrap_or(false),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<Connection>>,
    pub http: reqwest::Client,
    pub cfg: Config,
}

pub fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn tier_rank(tier: &str) -> i32 {
    match tier {
        "Enterprise" => 4,
        "Ultimate" => 3,
        "Pro" => 2,
        _ => 1,
    }
}

pub fn is_admin_user(username: &str, _tier: &str) -> bool {
    username == "mmovn1" || username == "hoducminh"
}

pub fn init_db(db_path: &str) -> rusqlite::Result<Connection> {
    if let Some(parent) = Path::new(db_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA mmap_size = 67108864;
         PRAGMA foreign_keys = ON;

         CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            license_key TEXT NOT NULL UNIQUE,
            tier TEXT NOT NULL DEFAULT 'Standard',
            hwid TEXT DEFAULT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            client_hash TEXT DEFAULT NULL,
            last_login INTEGER DEFAULT NULL,
            created_at INTEGER NOT NULL,
            display_name TEXT DEFAULT NULL,
            email TEXT DEFAULT NULL,
            discord TEXT DEFAULT NULL,
            token_version INTEGER NOT NULL DEFAULT 1
         );

         CREATE TABLE IF NOT EXISTS nonces (
            nonce TEXT PRIMARY KEY,
            ip TEXT NOT NULL,
            expires_at INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS payloads (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            version TEXT NOT NULL,
            min_tier TEXT NOT NULL DEFAULT 'Standard',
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

         CREATE TABLE IF NOT EXISTS rate_limits (
            ip TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL DEFAULT 0,
            window_start INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS plan_orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            requested_tier TEXT NOT NULL,
            payment_method TEXT NOT NULL,
            note TEXT DEFAULT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            email TEXT NOT NULL,
            otp_hash TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            expires_at INTEGER NOT NULL,
            used_at INTEGER DEFAULT NULL,
            created_at INTEGER NOT NULL
         );",
    )?;

    // Ensure extended columns exist on legacy DBs
    let mut cols = std::collections::HashSet::new();
    {
        let mut stmt = conn.prepare("PRAGMA table_info(users)")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            cols.insert(name);
        }
    }
    if !cols.contains("display_name") {
        let _ = conn.execute("ALTER TABLE users ADD COLUMN display_name TEXT DEFAULT NULL", []);
    }
    if !cols.contains("email") {
        let _ = conn.execute("ALTER TABLE users ADD COLUMN email TEXT DEFAULT NULL", []);
    }
    if !cols.contains("discord") {
        let _ = conn.execute("ALTER TABLE users ADD COLUMN discord TEXT DEFAULT NULL", []);
    }
    if !cols.contains("token_version") {
        let _ = conn.execute("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1", []);
    }

    // Seed admin accounts if not present
    let now = now_ts();
    let adm_hash = crate::crypto::hash_password("Minh@minh123");
    let _ = conn.execute(
        "INSERT OR IGNORE INTO users (username, password_hash, license_key, tier, status, created_at) VALUES (?1, ?2, ?3, 'Enterprise', 'active', ?4)",
        params!["hoducminh", adm_hash, "NK-HODUCMINH-2026-ADMIN", now],
    );
    let _ = conn.execute(
        "INSERT OR IGNORE INTO users (username, password_hash, license_key, tier, status, created_at) VALUES (?1, ?2, ?3, 'Enterprise', 'active', ?4)",
        params!["mmovn1", adm_hash, "NK-MMOVN1-2026-KING", now],
    );

    // Seed default payload if table is empty
    let cnt: i64 = conn.query_row("SELECT COUNT(*) FROM payloads", [], |r| r.get(0))?;
    if cnt == 0 {
        let _ = conn.execute(
            "INSERT INTO payloads (id, title, version, min_tier, content, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                "core_runtime",
                "NexusKing Core Runtime",
                "1.0.0",
                "Standard",
                "-- NexusKing Core Runtime v1.0.0\nprint('[NexusKing] Core runtime initialized')\n",
                now
            ],
        );
    }

    Ok(conn)
}
