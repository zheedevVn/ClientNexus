use crate::config::{
    now_ts, tier_rank, AppState, NK_CLIENT_VERSION, NK_MAX_TIMESTAMP_SKEW, NK_NONCE_TTL_SEC,
    NK_TOKEN_TTL_SEC,
};
use crate::crypto::{
    constant_time_eq, hmac_sha256_hex, random_hex, sha256_hex, sign_api_token, verify_api_token,
    verify_password, ApiClaims,
};
use crate::models::{check_rate_limit, write_audit};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

#[derive(Deserialize, Default)]
pub struct ApiQuery {
    pub action: Option<String>,
}

fn json_out(code: StatusCode, payload: Value) -> Response {
    (code, Json(payload)).into_response()
}

pub fn extract_ip(headers: &HeaderMap, addr: Option<SocketAddr>, trust_proxy: bool) -> String {
    let peer = addr.map(|a| a.ip());
    let is_loopback = peer.map(|ip| ip.is_loopback()).unwrap_or(false);
    if trust_proxy || is_loopback {
        if let Some(v) = headers.get("cf-connecting-ip").and_then(|h| h.to_str().ok()) {
            if let Ok(parsed) = v.trim().parse::<std::net::IpAddr>() {
                return parsed.to_string();
            }
        }
        if let Some(v) = headers
            .get("x-forwarded-for")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.split(',').next())
        {
            if let Ok(parsed) = v.trim().parse::<std::net::IpAddr>() {
                return parsed.to_string();
            }
        }
    }
    peer.map(|ip| ip.to_string())
        .unwrap_or_else(|| "0.0.0.0".to_string())
}

fn get_bearer(headers: &HeaderMap) -> String {
    let raw = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .trim();
    if let Some(rest) = raw.strip_prefix("Bearer ") {
        let tok = rest.trim();
        if !tok.is_empty()
            && tok
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return tok.to_string();
        }
    }
    String::new()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

fn is_nonce_hex(s: &str) -> bool {
    (32..=64).contains(&s.len()) && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

pub async fn api_action_path(
    State(st): State<AppState>,
    Path(action): Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    let act = match action.as_str() {
        "sync-trace" => "sync_trace".to_string(),
        other => other.to_string(),
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    handle_api(st, act, ip, headers, body_bytes).await
}

pub async fn api_action_query(
    State(st): State<AppState>,
    Query(q): Query<ApiQuery>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    let act = q.action.unwrap_or_default();
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    handle_api(st, act, ip, headers, body_bytes).await
}

async fn handle_api(
    st: AppState,
    action: String,
    ip: String,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    let body: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));
    let db = st.db.lock().unwrap();

    if !check_rate_limit(&db, &ip, 40, 60) {
        return json_out(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"ok": false, "error": "Rate limit exceeded. Try again shortly."}),
        );
    }

    if action == "challenge" {
        let nonce = random_hex(16);
        let now = now_ts();
        let _ = db.execute("DELETE FROM nonces WHERE expires_at < ?1", params![now]);
        let _ = db.execute(
            "INSERT INTO nonces (nonce, ip, expires_at) VALUES (?1, ?2, ?3)",
            params![nonce, ip, now + NK_NONCE_TTL_SEC],
        );
        return json_out(
            StatusCode::OK,
            json!({
                "ok": true,
                "nonce": nonce,
                "ts": now,
                "server_version": NK_CLIENT_VERSION,
            }),
        );
    }

    if action == "login" {
        let username = body["username"].as_str().unwrap_or("").trim().to_string();
        let password = body["password"].as_str().unwrap_or("").to_string();
        let license_key = body["license_key"].as_str().unwrap_or("").trim().to_string();
        let hwid = body["hwid"].as_str().unwrap_or("").trim().to_lowercase();
        let client_hash = body["client_hash"].as_str().unwrap_or("").trim().to_lowercase();
        let nonce = body["nonce"].as_str().unwrap_or("").trim().to_lowercase();
        let ts = body["ts"].as_i64().unwrap_or(0);
        let hmac = body["hmac"].as_str().unwrap_or("").trim().to_lowercase();

        let id_part = if !username.is_empty() {
            username.clone()
        } else {
            license_key.clone()
        };

        if (now_ts() - ts).abs() > NK_MAX_TIMESTAMP_SKEW {
            write_audit(&db, Some(&id_part), &ip, "login_fail", "timestamp_skew");
            return json_out(
                StatusCode::UNAUTHORIZED,
                json!({"ok": false, "error": "Clock skew or expired request."}),
            );
        }

        if !is_hex64(&hwid) || !is_hex64(&client_hash) {
            write_audit(&db, Some(&id_part), &ip, "login_fail", "invalid_hwid_or_hash");
            return json_out(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "Invalid client fingerprint."}),
            );
        }

        let msg = format!("login|{id_part}|{hwid}|{client_hash}|{nonce}|{ts}");
        let expected_hmac = hmac_sha256_hex(&st.cfg.api_hmac_secret, &msg);
        if !constant_time_eq(&expected_hmac, &hmac) {
            write_audit(&db, Some(&id_part), &ip, "login_fail", "hmac_mismatch");
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Client signature verification failed."}),
            );
        }

        if !consume_nonce(&db, &nonce) {
            write_audit(&db, Some(&id_part), &ip, "login_fail", "bad_nonce");
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Invalid or replayed nonce."}),
            );
        }

        if !st.cfg.enforce_client_hash.is_empty()
            && !constant_time_eq(&st.cfg.enforce_client_hash.to_lowercase(), &client_hash)
        {
            write_audit(
                &db,
                Some(&id_part),
                &ip,
                "login_fail",
                &format!("tampered_binary:{client_hash}"),
            );
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Client integrity check failed."}),
            );
        }

        let user: Option<(i64, String, String, String, Option<String>, String)> =
            if !username.is_empty() && !password.is_empty() {
                let row: Option<(i64, String, String, String, Option<String>, String)> = db
                    .query_row(
                        "SELECT id, username, password_hash, tier, hwid, status FROM users WHERE username = ?1 LIMIT 1",
                        params![username],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                    )
                    .optional()
                    .unwrap_or(None);
                row.filter(|r| verify_password(&password, &r.2))
            } else if !license_key.is_empty() {
                db.query_row(
                    "SELECT id, username, password_hash, tier, hwid, status FROM users WHERE license_key = ?1 LIMIT 1",
                    params![license_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()
                .unwrap_or(None)
            } else {
                None
            };

        let Some((uid, uname, _ph, tier, stored_hwid, status)) = user else {
            write_audit(&db, Some(&id_part), &ip, "login_fail", "invalid_credentials");
            return json_out(
                StatusCode::UNAUTHORIZED,
                json!({"ok": false, "error": "Invalid account credentials or license key."}),
            );
        };

        if status != "active" {
            write_audit(
                &db,
                Some(&uname),
                &ip,
                "login_fail",
                &format!("account_{status}"),
            );
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Account suspended or inactive."}),
            );
        }

        if let Some(ref sh) = stored_hwid {
            if !sh.is_empty() && !constant_time_eq(sh, &hwid) {
                write_audit(&db, Some(&uname), &ip, "login_fail", "hwid_mismatch");
                return json_out(
                    StatusCode::FORBIDDEN,
                    json!({"ok": false, "error": "HWID mismatch. Reset HWID via web portal."}),
                );
            }
        }

        let now = now_ts();
        let _ = db.execute(
            "UPDATE users SET hwid = COALESCE(hwid, ?1), client_hash = ?2, last_login = ?3 WHERE id = ?4",
            params![hwid, client_hash, now, uid],
        );

        let exp = now + NK_TOKEN_TTL_SEC;
        let claims = ApiClaims {
            uid,
            usr: uname.clone(),
            tier: tier.clone(),
            hwid: hwid.clone(),
            jti: random_hex(16),
            iat: now,
            exp,
        };
        let token = sign_api_token(&claims, &st.cfg.server_secret);
        let server_sig = hmac_sha256_hex(
            &st.cfg.api_hmac_secret,
            &format!("srv_login|{uname}|{tier}|{exp}|{nonce}"),
        );
        write_audit(&db, Some(&uname), &ip, "login_ok", &format!("tier={tier}"));

        return json_out(
            StatusCode::OK,
            json!({
                "ok": true,
                "username": uname,
                "tier": tier,
                "token": token,
                "expires_at": exp,
                "server_sig": server_sig,
            }),
        );
    }

    if action == "verify" {
        let token = get_bearer(&headers);
        let Some(claims) = verify_api_token(&token, &st.cfg.server_secret, now_ts()) else {
            return json_out(
                StatusCode::UNAUTHORIZED,
                json!({"ok": false, "error": "Invalid or expired session token."}),
            );
        };
        let hwid = body["hwid"].as_str().unwrap_or("").trim().to_lowercase();
        if hwid.is_empty() || !constant_time_eq(&claims.hwid, &hwid) {
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Session HWID mismatch."}),
            );
        }
        let row: Option<(String, String, Option<String>)> = db
            .query_row(
                "SELECT status, tier, hwid FROM users WHERE id = ?1 LIMIT 1",
                params![claims.uid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .unwrap_or(None);

        let Some((status, tier, stored_hwid)) = row else {
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Account no longer authorized."}),
            );
        };
        if status != "active"
            || stored_hwid
                .as_deref()
                .map(|sh| !sh.is_empty() && !constant_time_eq(sh, &hwid))
                .unwrap_or(false)
        {
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Account no longer authorized."}),
            );
        }
        return json_out(
            StatusCode::OK,
            json!({
                "ok": true,
                "username": claims.usr,
                "tier": tier,
                "exp": claims.exp,
            }),
        );
    }

    if action == "download" {
        let token = get_bearer(&headers);
        let Some(claims) = verify_api_token(&token, &st.cfg.server_secret, now_ts()) else {
            write_audit(&db, None, &ip, "download_denied", "missing_or_invalid_token");
            return json_out(
                StatusCode::UNAUTHORIZED,
                json!({"ok": false, "error": "Server authentication required before downloading data."}),
            );
        };

        let hwid = body["hwid"].as_str().unwrap_or("").trim().to_lowercase();
        let payload_id = body["payload_id"]
            .as_str()
            .unwrap_or("core_runtime")
            .trim()
            .to_string();
        let nonce = body["nonce"].as_str().unwrap_or("").trim().to_lowercase();
        let ts = body["ts"].as_i64().unwrap_or(0);
        let hmac = body["hmac"].as_str().unwrap_or("").trim().to_lowercase();

        if (now_ts() - ts).abs() > NK_MAX_TIMESTAMP_SKEW || !constant_time_eq(&claims.hwid, &hwid) {
            write_audit(&db, Some(&claims.usr), &ip, "download_denied", "skew_or_hwid");
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Session integrity verification failed."}),
            );
        }

        let msg = format!("download|{payload_id}|{hwid}|{nonce}|{ts}");
        let expected_hmac = hmac_sha256_hex(&st.cfg.api_hmac_secret, &msg);
        if !constant_time_eq(&expected_hmac, &hmac) {
            write_audit(&db, Some(&claims.usr), &ip, "download_denied", "hmac_mismatch");
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Request signature mismatch."}),
            );
        }

        if !consume_nonce(&db, &nonce) {
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Invalid or replayed nonce."}),
            );
        }

        let row: Option<(String, Option<String>, String)> = db
            .query_row(
                "SELECT status, hwid, tier FROM users WHERE id = ?1 LIMIT 1",
                params![claims.uid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .unwrap_or(None);

        let Some((status, stored_hwid, tier)) = row else {
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Account authorization revoked."}),
            );
        };
        if status != "active"
            || stored_hwid
                .as_deref()
                .map(|sh| !sh.is_empty() && !constant_time_eq(sh, &hwid))
                .unwrap_or(false)
        {
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Account authorization revoked."}),
            );
        }

        if payload_id == "list" {
            let mut stmt = db
                .prepare("SELECT id, title, version, min_tier, updated_at FROM payloads ORDER BY id")
                .unwrap();
            let list: Vec<Value> = stmt
                .query_map([], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "title": r.get::<_, String>(1)?,
                        "version": r.get::<_, String>(2)?,
                        "min_tier": r.get::<_, String>(3)?,
                        "updated_at": r.get::<_, i64>(4)?,
                    }))
                })
                .unwrap()
                .filter_map(|x| x.ok())
                .collect();
            return json_out(StatusCode::OK, json!({"ok": true, "payloads": list}));
        }

        let pl: Option<(String, String, String, String, String)> = db
            .query_row(
                "SELECT id, title, version, min_tier, content FROM payloads WHERE id = ?1 LIMIT 1",
                params![payload_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .unwrap_or(None);

        let Some((pid, title, version, min_tier, content)) = pl else {
            return json_out(
                StatusCode::NOT_FOUND,
                json!({"ok": false, "error": "Payload not found."}),
            );
        };

        if tier_rank(&tier) < tier_rank(&min_tier) {
            write_audit(
                &db,
                Some(&claims.usr),
                &ip,
                "download_denied",
                &format!("tier_insufficient:{pid}"),
            );
            return json_out(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "Your account tier does not include this payload."}),
            );
        }

        let sha256 = sha256_hex(&content);
        let content_b64 = B64_STD.encode(content.as_bytes());
        let server_sig = hmac_sha256_hex(
            &st.cfg.api_hmac_secret,
            &format!("srv_dl|{pid}|{sha256}|{nonce}"),
        );
        write_audit(
            &db,
            Some(&claims.usr),
            &ip,
            "download_ok",
            &format!("payload={pid}"),
        );

        return json_out(
            StatusCode::OK,
            json!({
                "ok": true,
                "id": pid,
                "title": title,
                "version": version,
                "sha256": sha256,
                "content_b64": content_b64,
                "server_sig": server_sig,
            }),
        );
    }

    if action == "sync_trace" {
        let token = get_bearer(&headers);
        let Some(claims) = verify_api_token(&token, &st.cfg.server_secret, now_ts()) else {
            return json_out(
                StatusCode::UNAUTHORIZED,
                json!({"ok": false, "error": "Authentication required."}),
            );
        };
        let summary: String = body["summary"]
            .as_str()
            .unwrap_or("")
            .trim()
            .chars()
            .take(512)
            .collect();
        write_audit(&db, Some(&claims.usr), &ip, "trace_sync", &summary);
        return json_out(StatusCode::OK, json!({"ok": true}));
    }

    json_out(
        StatusCode::BAD_REQUEST,
        json!({"ok": false, "error": "Unknown API action."}),
    )
}

fn consume_nonce(conn: &rusqlite::Connection, nonce: &str) -> bool {
    if !is_nonce_hex(nonce) {
        return false;
    }
    let now = now_ts();
    let _ = conn.execute("DELETE FROM nonces WHERE expires_at < ?1", params![now]);
    let exp: Option<i64> = conn
        .query_row(
            "SELECT expires_at FROM nonces WHERE nonce = ?1",
            params![nonce],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    if exp.map(|e| e < now).unwrap_or(true) {
        return false;
    }
    conn.execute("DELETE FROM nonces WHERE nonce = ?1", params![nonce])
        .map(|n| n == 1)
        .unwrap_or(false)
}
