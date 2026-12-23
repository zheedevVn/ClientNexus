use crate::config::now_ts;
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Clone, Debug)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub license_key: String,
    pub tier: String,
    pub hwid: Option<String>,
    pub status: String,
    pub client_hash: Option<String>,
    pub last_login: Option<i64>,
    pub created_at: i64,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub discord: Option<String>,
    pub token_version: i64,
}

#[derive(Clone, Debug)]
pub struct PayloadRow {
    pub id: String,
    pub title: String,
    pub version: String,
    pub min_tier: String,
    pub content: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct OrderRow {
    pub id: i64,
    pub user_id: i64,
    pub username: String,
    pub requested_tier: String,
    pub payment_method: String,
    pub note: Option<String>,
    pub status: String,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct AuditRow {
    pub username: Option<String>,
    pub action: String,
    pub detail: Option<String>,
    pub ip: Option<String>,
    pub created_at: i64,
}

pub fn check_rate_limit(conn: &Connection, key: &str, max_req: i64, window: i64) -> bool {
    let now = now_ts();
    let _ = conn.execute(
        "DELETE FROM rate_limits WHERE window_start < ?1",
        params![now - 3600],
    );
    let k: String = key.chars().take(64).collect();
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT attempts, window_start FROM rate_limits WHERE ip = ?1",
            params![k],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap_or(None);

    match row {
        None => {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO rate_limits (ip, attempts, window_start) VALUES (?1, 1, ?2)",
                params![k, now],
            );
            true
        }
        Some((_, ws)) if now - ws >= window => {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO rate_limits (ip, attempts, window_start) VALUES (?1, 1, ?2)",
                params![k, now],
            );
            true
        }
        Some((attempts, _)) if attempts >= max_req => false,
        Some(_) => {
            let _ = conn.execute(
                "UPDATE rate_limits SET attempts = attempts + 1 WHERE ip = ?1",
                params![k],
            );
            true
        }
    }
}

pub fn write_audit(conn: &Connection, user: Option<&str>, ip: &str, action: &str, detail: &str) {
    let _ = conn.execute(
        "INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![user, ip, action, detail, now_ts()],
    );
}

pub fn get_user_by_id(conn: &Connection, uid: i64) -> Option<UserRow> {
    conn.query_row(
        "SELECT id, username, password_hash, license_key, tier, hwid, status, client_hash, last_login, created_at, display_name, email, discord, COALESCE(token_version, 1) FROM users WHERE id = ?1 LIMIT 1",
        params![uid],
        |r| {
            Ok(UserRow {
                id: r.get(0)?,
                username: r.get(1)?,
                password_hash: r.get(2)?,
                license_key: r.get(3)?,
                tier: r.get(4)?,
                hwid: r.get(5)?,
                status: r.get(6)?,
                client_hash: r.get(7)?,
                last_login: r.get(8)?,
                created_at: r.get(9)?,
                display_name: r.get(10)?,
                email: r.get(11)?,
                discord: r.get(12)?,
                token_version: r.get(13)?,
            })
        },
    )
    .optional()
    .unwrap_or(None)
}
