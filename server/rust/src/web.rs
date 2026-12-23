use crate::api::extract_ip;
use crate::config::{is_admin_user, now_ts, tier_rank, AppState};
use crate::crypto::{
    constant_time_eq, hash_password, hmac_sha256_hex, random_hex, sign_web_session,
    verify_password, verify_web_session, WebSession,
};
use crate::models::{
    check_rate_limit, get_user_by_id, write_audit, AuditRow, OrderRow, PayloadRow, UserRow,
};
use crate::ui;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use chrono::{Duration, Utc};
use rand::Rng;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use std::net::SocketAddr;

const SESSION_COOKIE: &str = "nk_session";

fn parse_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

fn build_session_cookie(sess: &WebSession, st: &AppState, clear: bool) -> HeaderValue {
    let val = if clear {
        String::new()
    } else {
        sign_web_session(sess, &st.cfg.server_secret)
    };
    let max_age = if clear { 0 } else { 86400 };
    let sec = if st.cfg.cookie_secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={val}; Path=/; HttpOnly{sec}; SameSite=Strict; Max-Age={max_age}"
    ))
    .unwrap()
}

fn load_session(headers: &HeaderMap, st: &AppState) -> (WebSession, bool) {
    let now = now_ts();
    if let Some(raw) = parse_cookie(headers, SESSION_COOKIE) {
        if let Some(s) = verify_web_session(raw, &st.cfg.server_secret, now) {
            return (s, false);
        }
    }
    (
        WebSession {
            uid: None,
            csrf: random_hex(32),
            exp: now + 86400,
            tv: 1,
        },
        true,
    )
}

fn html_with_session(status: StatusCode, body: String, sess: &WebSession, st: &AppState) -> Response {
    let mut resp = (status, Html(body)).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie(sess, st, false));
    resp
}

fn redirect_with_session(to: &str, sess: &WebSession, st: &AppState) -> Response {
    let mut resp = Redirect::to(to).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie(sess, st, false));
    resp
}

fn current_active_user(st: &AppState, sess: &WebSession) -> Option<UserRow> {
    let uid = sess.uid?;
    let db = st.db.lock().unwrap();
    get_user_by_id(&db, uid).filter(|u| u.status == "active" && u.token_version == sess.tv)
}

fn gen_license_key() -> String {
    format!(
        "NK-{}-{}-{}",
        random_hex(2).to_uppercase(),
        random_hex(2).to_uppercase(),
        random_hex(2).to_uppercase()
    )
}

fn is_valid_email(s: &str) -> bool {
    if s.is_empty() || s.len() > 100 || s.contains(' ') {
        return false;
    }
    let Some((local, dom)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty() && dom.contains('.') && !dom.starts_with('.') && !dom.ends_with('.')
}

fn is_valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub async fn landing_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let user = current_active_user(&st, &sess);
    html_with_session(StatusCode::OK, ui::render_landing(user.as_ref()), &sess, &st)
}

pub async fn login_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    if let Some(u) = current_active_user(&st, &sess) {
        let dest = if is_admin_user(&u.username, &u.tier) {
            "/client/admin/overview"
        } else {
            "/client/user/dashboard"
        };
        return Redirect::to(dest).into_response();
    }
    html_with_session(StatusCode::OK, ui::render_login("", &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub csrf: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

pub async fn login_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let (mut sess, _) = load_session(&headers, &st);
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        return html_with_session(
            StatusCode::FORBIDDEN,
            ui::render_login("Invalid security token. Please refresh and try again.", &sess.csrf),
            &sess,
            &st,
        );
    }
    let user_in = form.username.unwrap_or_default().trim().to_string();
    let pass_in = form.password.unwrap_or_default();

    let res = {
        let db = st.db.lock().unwrap();
        if !check_rate_limit(&db, &format!("web_login:{ip}"), 10, 300) {
            Err((StatusCode::TOO_MANY_REQUESTS, "Too many login attempts. Please wait 5 minutes and try again."))
        } else {
            let row: Option<(i64, String, String, String, String, i64)> = db
                .query_row(
                    "SELECT id, username, password_hash, tier, status, COALESCE(token_version, 1) FROM users WHERE username = ?1 OR (email IS NOT NULL AND email != '' AND LOWER(email) = LOWER(?1)) LIMIT 1",
                    params![user_in],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()
                .unwrap_or(None);

            match row {
                Some((uid, uname, phash, tier, status, tv))
                    if !pass_in.is_empty() && verify_password(&pass_in, &phash) =>
                {
                    if status != "active" {
                        Err((StatusCode::FORBIDDEN, "Account is currently suspended. Contact support."))
                    } else {
                        write_audit(&db, Some(&uname), &ip, "web_login", "portal_auth");
                        Ok((uid, uname, tier, tv))
                    }
                }
                _ => Err((StatusCode::UNAUTHORIZED, "Invalid username, email, or password.")),
            }
        }
    };

    match res {
        Ok((uid, uname, tier, tv)) => {
            sess.uid = Some(uid);
            sess.csrf = random_hex(32);
            sess.exp = now_ts() + 86400;
            sess.tv = tv;
            let dest = if is_admin_user(&uname, &tier) {
                "/client/admin/overview"
            } else {
                "/client/user/dashboard"
            };
            redirect_with_session(dest, &sess, &st)
        }
        Err((code, msg)) => html_with_session(code, ui::render_login(msg, &sess.csrf), &sess, &st),
    }
}

pub async fn register_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    if current_active_user(&st, &sess).is_some() {
        return Redirect::to("/client/user/dashboard").into_response();
    }
    html_with_session(StatusCode::OK, ui::render_register("", &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct RegisterForm {
    pub csrf: Option<String>,
    pub reg_username: Option<String>,
    pub reg_email: Option<String>,
    pub reg_password: Option<String>,
    pub reg_password_confirm: Option<String>,
}

pub async fn register_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<RegisterForm>,
) -> Response {
    let (mut sess, _) = load_session(&headers, &st);
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        return html_with_session(
            StatusCode::FORBIDDEN,
            ui::render_register("Invalid security token. Please refresh and try again.", &sess.csrf),
            &sess,
            &st,
        );
    }

    let u_new = form.reg_username.unwrap_or_default().trim().to_string();
    let e_new = form.reg_email.unwrap_or_default().trim().to_string();
    let p_new = form.reg_password.unwrap_or_default();
    let p_cnf = form.reg_password_confirm.unwrap_or_default();

    let valid_u = (3..=24).contains(&u_new.len())
        && u_new.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');

    let res = {
        let db = st.db.lock().unwrap();
        if !check_rate_limit(&db, &format!("web_reg:{ip}"), 5, 600) {
            Err((StatusCode::TOO_MANY_REQUESTS, "Too many registration attempts. Please try again later."))
        } else if !valid_u || p_new.len() < 8 {
            Err((StatusCode::BAD_REQUEST, "Username must be 3-24 alphanumeric/_ characters and password at least 8 characters."))
        } else if !e_new.is_empty() && !is_valid_email(&e_new) {
            Err((StatusCode::BAD_REQUEST, "Please enter a valid recovery email address."))
        } else if p_new != p_cnf {
            Err((StatusCode::BAD_REQUEST, "Passwords do not match."))
        } else {
            let exists: Option<i64> = db
                .query_row("SELECT id FROM users WHERE username = ?1", params![u_new], |r| r.get(0))
                .optional()
                .unwrap_or(None);
            if exists.is_some() {
                Err((StatusCode::CONFLICT, "Username is already registered."))
            } else {
                let key = gen_license_key();
                let em_opt = if e_new.is_empty() { None } else { Some(e_new.as_str()) };
                let _ = db.execute(
                    "INSERT INTO users (username, email, password_hash, license_key, tier, status, created_at) VALUES (?1, ?2, ?3, ?4, 'Standard', 'active', ?5)",
                    params![u_new, em_opt, hash_password(&p_new), key, now_ts()],
                );
                let new_uid = db.last_insert_rowid();
                write_audit(&db, Some(&u_new), &ip, "web_register", "portal_auto_login");
                Ok(new_uid)
            }
        }
    };

    match res {
        Ok(new_uid) => {
            sess.uid = Some(new_uid);
            sess.csrf = random_hex(32);
            sess.exp = now_ts() + 86400;
            redirect_with_session("/client/user/dashboard", &sess, &st)
        }
        Err((code, msg)) => html_with_session(code, ui::render_register(msg, &sess.csrf), &sess, &st),
    }
}

pub async fn forgot_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    if current_active_user(&st, &sess).is_some() {
        return Redirect::to("/client/user/dashboard").into_response();
    }
    html_with_session(StatusCode::OK, ui::render_forgot("request", "", "", "", false, &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct ForgotReqForm {
    pub csrf: Option<String>,
    pub account: Option<String>,
}

pub async fn forgot_request_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<ForgotReqForm>,
) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let account = form.account.unwrap_or_default().trim().to_string();

    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        return html_with_session(
            StatusCode::FORBIDDEN,
            ui::render_forgot("request", &account, "Invalid security token. Please refresh and try again.", "", false, &sess.csrf),
            &sess,
            &st,
        );
    }

    let rate_ok = {
        let db = st.db.lock().unwrap();
        check_rate_limit(&db, &format!("web_forgot_req:{ip}"), 5, 300)
    };
    if !rate_ok {
        return html_with_session(
            StatusCode::TOO_MANY_REQUESTS,
            ui::render_forgot("request", &account, "Too many recovery requests. Please wait 5 minutes and try again.", "", false, &sess.csrf),
            &sess,
            &st,
        );
    }
    if account.is_empty() {
        return html_with_session(
            StatusCode::BAD_REQUEST,
            ui::render_forgot("request", "", "Please enter your username or recovery email address.", "", false, &sess.csrf),
            &sess,
            &st,
        );
    }

    let target: Option<(i64, String, String, String)> = {
        let db = st.db.lock().unwrap();
        let row: Option<(i64, String, Option<String>, String)> = db
            .query_row(
                "SELECT id, username, email, status FROM users WHERE username = ?1 OR LOWER(email) = LOWER(?1) LIMIT 1",
                params![account],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None);

        if let Some((uid, uname, Some(em), status)) = row {
            if status == "active" && is_valid_email(&em) {
                let otp: u32 = rand::thread_rng().gen_range(0..1_000_000);
                let otp_str = format!("{otp:06}");
                let now = now_ts();
                let _ = db.execute(
                    "UPDATE password_resets SET used_at = ?1 WHERE user_id = ?2 AND used_at IS NULL",
                    params![now, uid],
                );
                let otp_hash = hmac_sha256_hex(&st.cfg.server_secret, &otp_str);
                let _ = db.execute(
                    "INSERT INTO password_resets (user_id, email, otp_hash, attempts, expires_at, created_at) VALUES (?1, ?2, ?3, 0, ?4, ?5)",
                    params![uid, em, otp_hash, now + 300, now],
                );
                Some((uid, uname, em, otp_str))
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some((_uid, uname, em, otp_str)) = target {
        let url = format!(
            "{}?={}/otp/{}/khoiphuc",
            st.cfg.mail_api_url,
            urlencoding::encode(&em),
            otp_str
        );
        let resp = st
            .http
            .get(&url)
            .header("x-api-key", &st.cfg.mail_api_key)
            .header("Authorization", format!("Bearer {}", st.cfg.mail_api_key))
            .send()
            .await;

        let ok = match resp {
            Ok(r) => r
                .json::<serde_json::Value>()
                .await
                .map(|v| v["trang_thai"].as_str() == Some("thanh_cong") || v["ok"].as_bool() == Some(true))
                .unwrap_or(false),
            Err(_) => false,
        };

        let db = st.db.lock().unwrap();
        if ok {
            write_audit(&db, Some(&uname), &ip, "password_reset_requested", "otp_sent_5m");
        } else {
            write_audit(&db, Some(&uname), &ip, "password_reset_mail_err", "mail_dispatch_failed");
        }
    }

    // Always return identical success message to prevent account/email enumeration
    html_with_session(
        StatusCode::OK,
        ui::render_forgot(
            "verify",
            &account,
            "",
            "A 6-digit verification code has been sent to the associated recovery email (valid for 5 minutes).",
            false,
            &sess.csrf,
        ),
        &sess,
        &st,
    )
}

#[derive(Deserialize)]
pub struct ForgotVerifyForm {
    pub csrf: Option<String>,
    pub account: Option<String>,
    pub otp_code: Option<String>,
    pub new_password: Option<String>,
    pub confirm_password: Option<String>,
}

pub async fn forgot_verify_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<ForgotVerifyForm>,
) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let account = form.account.unwrap_or_default().trim().to_string();
    let otp_in: String = form
        .otp_code
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let new_pass = form.new_password.unwrap_or_default();
    let cnf_pass = form.confirm_password.unwrap_or_default();

    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        return html_with_session(
            StatusCode::FORBIDDEN,
            ui::render_forgot("verify", &account, "Invalid security token. Please refresh and try again.", "", false, &sess.csrf),
            &sess,
            &st,
        );
    }

    let valid_otp = otp_in.len() == 6 && otp_in.chars().all(|c| c.is_ascii_digit());
    let (err, done) = {
        let db = st.db.lock().unwrap();
        if !check_rate_limit(&db, &format!("web_forgot_ver:{ip}"), 10, 300) {
            ("Too many verification attempts. Please wait 5 minutes and try again.", false)
        } else if account.is_empty() || !valid_otp {
            ("Enter your account identifier and the 6-digit numeric OTP code.", false)
        } else if new_pass.len() < 8 {
            ("New password must be at least 8 characters.", false)
        } else if new_pass != cnf_pass {
            ("Passwords do not match.", false)
        } else {
            let u: Option<(i64, String, String)> = db
                .query_row(
                    "SELECT id, username, status FROM users WHERE username = ?1 OR LOWER(email) = LOWER(?1) LIMIT 1",
                    params![account],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .unwrap_or(None);

            match u {
                Some((uid, uname, status)) if status == "active" => {
                    let now = now_ts();
                    let pr: Option<(i64, String, i64, i64)> = db
                        .query_row(
                            "SELECT id, otp_hash, attempts, expires_at FROM password_resets WHERE user_id = ?1 AND used_at IS NULL ORDER BY id DESC LIMIT 1",
                            params![uid],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .optional()
                        .unwrap_or(None);

                    match pr {
                        Some((pr_id, otp_hash, attempts, exp)) if exp >= now => {
                            if attempts >= 5 {
                                let _ = db.execute("UPDATE password_resets SET used_at = ?1 WHERE id = ?2", params![now, pr_id]);
                                ("Invalid or expired verification code.", false)
                            } else {
                                let _ = db.execute("UPDATE password_resets SET attempts = attempts + 1 WHERE id = ?1", params![pr_id]);
                                let expected = hmac_sha256_hex(&st.cfg.server_secret, &otp_in);
                                if !constant_time_eq(&otp_hash, &expected) {
                                    ("Invalid or expired verification code.", false)
                                } else {
                                    let _ = db.execute(
                                        "UPDATE users SET password_hash = ?1, token_version = COALESCE(token_version, 1) + 1 WHERE id = ?2",
                                        params![hash_password(&new_pass), uid],
                                    );
                                    let _ = db.execute(
                                        "UPDATE password_resets SET used_at = ?1 WHERE id = ?2",
                                        params![now, pr_id],
                                    );
                                    write_audit(&db, Some(&uname), &ip, "password_reset_success", "otp_verified");
                                    ("", true)
                                }
                            }
                        }
                        _ => ("Invalid or expired verification code.", false),
                    }
                }
                _ => ("Invalid or expired verification code.", false),
            }
        }
    };

    let msg = if done {
        "Your password has been updated successfully. You can now sign in with your new password."
    } else {
        ""
    };
    html_with_session(
        StatusCode::OK,
        ui::render_forgot("verify", &account, err, msg, done, &sess.csrf),
        &sess,
        &st,
    )
}

#[derive(Deserialize)]
pub struct CsrfForm {
    pub csrf: Option<String>,
}

pub async fn logout_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let mut resp = Redirect::to("/client/auth/login").into_response();
    if constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        resp.headers_mut()
            .insert(header::SET_COOKIE, build_session_cookie(&sess, &st, true));
    }
    resp
}

fn load_dashboard_data(st: &AppState, user: &UserRow) -> (i64, Vec<String>, Vec<i64>) {
    let db = st.db.lock().unwrap();
    let payload_count: i64 = db
        .query_row("SELECT COUNT(*) FROM payloads", [], |r| r.get(0))
        .unwrap_or(0);
    let today = Utc::now().date_naive();
    let mut labels = Vec::with_capacity(7);
    let mut counts = Vec::with_capacity(7);
    for i in (0..7).rev() {
        let d = today - Duration::days(i);
        labels.push(d.format("%m-%d").to_string());
        let start = d.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp();
        let end = start + 86400;
        let c: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM audit_logs WHERE username = ?1 AND created_at >= ?2 AND created_at < ?3",
                params![user.username, start, end],
                |r| r.get(0),
            )
            .unwrap_or(0);
        counts.push(c);
    }
    (payload_count, labels, counts)
}

pub async fn dashboard_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let (pc, labels, counts) = load_dashboard_data(&st, &user);
    html_with_session(
        StatusCode::OK,
        ui::render_dashboard(&user, pc, &labels, &counts, "", "", &sess.csrf),
        &sess,
        &st,
    )
}

pub async fn dashboard_hwid_reset_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(mut user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let (err, msg) = if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        ("Invalid security token.", "")
    } else {
        let db = st.db.lock().unwrap();
        let _ = db.execute("UPDATE users SET hwid = NULL WHERE id = ?1", params![user.id]);
        write_audit(&db, Some(&user.username), &ip, "hwid_reset", "portal_self_service");
        user.hwid = None;
        ("", "HWID binding cleared. Your next desktop client login will bind your new device.")
    };
    let (pc, labels, counts) = load_dashboard_data(&st, &user);
    html_with_session(
        StatusCode::OK,
        ui::render_dashboard(&user, pc, &labels, &counts, err, msg, &sess.csrf),
        &sess,
        &st,
    )
}

fn load_payloads(st: &AppState) -> Vec<PayloadRow> {
    let db = st.db.lock().unwrap();
    let mut stmt = db
        .prepare("SELECT id, title, version, min_tier, content, updated_at FROM payloads ORDER BY id")
        .unwrap();
    stmt.query_map([], |r| {
        Ok(PayloadRow {
            id: r.get(0)?,
            title: r.get(1)?,
            version: r.get(2)?,
            min_tier: r.get(3)?,
            content: r.get(4)?,
            updated_at: r.get(5)?,
        })
    })
    .unwrap()
    .filter_map(|x| x.ok())
    .collect()
}

pub async fn payloads_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let payloads = load_payloads(&st);
    html_with_session(StatusCode::OK, ui::render_payloads(&user, &payloads, &sess.csrf), &sess, &st)
}

pub async fn payloads_download_get(
    State(st): State<AppState>,
    Path(pid): Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    if !is_valid_slug(&pid) {
        return (StatusCode::BAD_REQUEST, "Invalid payload identifier.").into_response();
    }
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let db = st.db.lock().unwrap();
    let pl: Option<(String, String, String)> = db
        .query_row(
            "SELECT id, min_tier, content FROM payloads WHERE id = ?1 LIMIT 1",
            params![pid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap_or(None);

    let Some((id, min_tier, content)) = pl else {
        return (StatusCode::NOT_FOUND, "Payload not found.").into_response();
    };
    if tier_rank(&user.tier) < tier_rank(&min_tier) {
        return (StatusCode::FORBIDDEN, "Insufficient tier for this payload.").into_response();
    }
    write_audit(&db, Some(&user.username), &ip, "web_download", &format!("payload={id}"));
    let mut resp = (StatusCode::OK, content).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{id}.lua\"")).unwrap(),
    );
    resp
}

fn load_user_orders(st: &AppState, uid: i64) -> (i64, Vec<OrderRow>) {
    let db = st.db.lock().unwrap();
    let pc: i64 = db.query_row("SELECT COUNT(*) FROM payloads", [], |r| r.get(0)).unwrap_or(0);
    let mut stmt = db
        .prepare("SELECT id, user_id, username, requested_tier, payment_method, note, status, created_at FROM plan_orders WHERE user_id = ?1 ORDER BY id DESC LIMIT 10")
        .unwrap();
    let orders = stmt
        .query_map(params![uid], |r| {
            Ok(OrderRow {
                id: r.get(0)?,
                user_id: r.get(1)?,
                username: r.get(2)?,
                requested_tier: r.get(3)?,
                payment_method: r.get(4)?,
                note: r.get(5)?,
                status: r.get(6)?,
                created_at: r.get(7)?,
            })
        })
        .unwrap()
        .filter_map(|x| x.ok())
        .collect();
    (pc, orders)
}

pub async fn plans_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let (pc, orders) = load_user_orders(&st, user.id);
    html_with_session(StatusCode::OK, ui::render_plans(&user, pc, &orders, "", "", &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct PlanOrderForm {
    pub csrf: Option<String>,
    pub requested_tier: Option<String>,
    pub payment_method: Option<String>,
    pub order_note: Option<String>,
}

pub async fn plans_order_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<PlanOrderForm>,
) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let req_tier = form.requested_tier.unwrap_or_default();
    let method = form.payment_method.unwrap_or_else(|| "Bank Transfer".to_string());
    let note: String = form.order_note.unwrap_or_default().trim().chars().take(160).collect();

    let (err, msg) = if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        ("Invalid security token.", "")
    } else if req_tier != "Pro" && req_tier != "Ultimate" {
        ("Please select a valid upgrade plan.", "")
    } else {
        let db = st.db.lock().unwrap();
        let _ = db.execute(
            "INSERT INTO plan_orders (user_id, username, requested_tier, payment_method, note, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)",
            params![user.id, user.username, req_tier, method, note, now_ts()],
        );
        write_audit(&db, Some(&user.username), &ip, "plan_order", &format!("tier={req_tier}"));
        ("", "Upgrade order submitted. An administrator will verify and activate your tier shortly.")
    };
    let (pc, orders) = load_user_orders(&st, user.id);
    html_with_session(StatusCode::OK, ui::render_plans(&user, pc, &orders, err, msg, &sess.csrf), &sess, &st)
}

pub async fn security_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let (pc, audits) = {
        let db = st.db.lock().unwrap();
        let pc: i64 = db.query_row("SELECT COUNT(*) FROM payloads", [], |r| r.get(0)).unwrap_or(0);
        let mut stmt = db
            .prepare("SELECT username, action, detail, ip, created_at FROM audit_logs WHERE username = ?1 ORDER BY id DESC LIMIT 25")
            .unwrap();
        let rows = stmt
            .query_map(params![user.username], |r| {
                Ok(AuditRow {
                    username: r.get(0)?,
                    action: r.get(1)?,
                    detail: r.get(2)?,
                    ip: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })
            .unwrap()
            .filter_map(|x| x.ok())
            .collect::<Vec<_>>();
        (pc, rows)
    };
    html_with_session(StatusCode::OK, ui::render_security(&user, pc, &audits, &sess.csrf), &sess, &st)
}

pub async fn settings_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let pc: i64 = st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM payloads", [], |r| r.get(0)).unwrap_or(0);
    html_with_session(StatusCode::OK, ui::render_settings(&user, pc, "", "", &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct ProfileForm {
    pub csrf: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub discord: Option<String>,
}

pub async fn settings_profile_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<ProfileForm>,
) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(mut user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let dn: String = form.display_name.unwrap_or_default().trim().chars().take(40).collect();
    let em: String = form.email.unwrap_or_default().trim().chars().take(100).collect();
    let dc: String = form.discord.unwrap_or_default().trim().chars().take(48).collect();

    let (err, msg) = if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        ("Invalid security token.", "")
    } else if !em.is_empty() && !is_valid_email(&em) {
        ("Please enter a valid email address.", "")
    } else {
        let db = st.db.lock().unwrap();
        let _ = db.execute(
            "UPDATE users SET display_name = ?1, email = ?2, discord = ?3 WHERE id = ?4",
            params![dn, em, dc, user.id],
        );
        write_audit(&db, Some(&user.username), &ip, "profile_update", "settings_saved");
        user.display_name = Some(dn);
        user.email = Some(em);
        user.discord = Some(dc);
        ("", "Profile and contact information saved.")
    };
    let pc: i64 = st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM payloads", [], |r| r.get(0)).unwrap_or(0);
    html_with_session(StatusCode::OK, ui::render_settings(&user, pc, err, msg, &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct PasswordForm {
    pub csrf: Option<String>,
    pub cur_password: Option<String>,
    pub new_password: Option<String>,
}

pub async fn settings_password_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Response {
    let (mut sess, _) = load_session(&headers, &st);
    let Some(user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let cur = form.cur_password.unwrap_or_default();
    let newp = form.new_password.unwrap_or_default();

    let (err, msg) = if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        ("Invalid security token.", "")
    } else if !verify_password(&cur, &user.password_hash) {
        ("Current password is incorrect.", "")
    } else if newp.len() < 8 {
        ("New password must be at least 8 characters.", "")
    } else {
        let db = st.db.lock().unwrap();
        let _ = db.execute(
            "UPDATE users SET password_hash = ?1, token_version = COALESCE(token_version, 1) + 1 WHERE id = ?2",
            params![hash_password(&newp), user.id],
        );
        sess.tv = user.token_version + 1;
        write_audit(&db, Some(&user.username), &ip, "password_change", "portal");
        ("", "Password updated successfully.")
    };
    let pc: i64 = st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM payloads", [], |r| r.get(0)).unwrap_or(0);
    html_with_session(StatusCode::OK, ui::render_settings(&user, pc, err, msg, &sess.csrf), &sess, &st)
}

pub async fn settings_hwid_reset_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let Some(mut user) = current_active_user(&st, &sess) else {
        return Redirect::to("/client/auth/login").into_response();
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let (err, msg) = if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        ("Invalid security token.", "")
    } else {
        let db = st.db.lock().unwrap();
        let _ = db.execute("UPDATE users SET hwid = NULL WHERE id = ?1", params![user.id]);
        write_audit(&db, Some(&user.username), &ip, "hwid_reset", "portal_self_service");
        user.hwid = None;
        ("", "HWID binding cleared.")
    };
    let pc: i64 = st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM payloads", [], |r| r.get(0)).unwrap_or(0);
    html_with_session(StatusCode::OK, ui::render_settings(&user, pc, err, msg, &sess.csrf), &sess, &st)
}

fn load_admin_data(st: &AppState) -> (Vec<UserRow>, Vec<OrderRow>, Vec<PayloadRow>, Vec<AuditRow>) {
    let db = st.db.lock().unwrap();
    let users = db
        .prepare("SELECT id, username, password_hash, license_key, tier, hwid, status, client_hash, last_login, created_at, display_name, email, discord, COALESCE(token_version, 1) FROM users ORDER BY id DESC")
        .unwrap()
        .query_map([], |r| {
            Ok(UserRow {
                id: r.get(0)?, username: r.get(1)?, password_hash: r.get(2)?, license_key: r.get(3)?,
                tier: r.get(4)?, hwid: r.get(5)?, status: r.get(6)?, client_hash: r.get(7)?,
                last_login: r.get(8)?, created_at: r.get(9)?, display_name: r.get(10)?,
                email: r.get(11)?, discord: r.get(12)?, token_version: r.get(13)?,
            })
        })
        .unwrap()
        .filter_map(|x| x.ok())
        .collect();
    let orders = db
        .prepare("SELECT id, user_id, username, requested_tier, payment_method, note, status, created_at FROM plan_orders ORDER BY id DESC LIMIT 40")
        .unwrap()
        .query_map([], |r| {
            Ok(OrderRow {
                id: r.get(0)?, user_id: r.get(1)?, username: r.get(2)?, requested_tier: r.get(3)?,
                payment_method: r.get(4)?, note: r.get(5)?, status: r.get(6)?, created_at: r.get(7)?,
            })
        })
        .unwrap()
        .filter_map(|x| x.ok())
        .collect();
    let payloads = db
        .prepare("SELECT id, title, version, min_tier, content, updated_at FROM payloads ORDER BY updated_at DESC")
        .unwrap()
        .query_map([], |r| {
            Ok(PayloadRow {
                id: r.get(0)?, title: r.get(1)?, version: r.get(2)?, min_tier: r.get(3)?,
                content: r.get(4)?, updated_at: r.get(5)?,
            })
        })
        .unwrap()
        .filter_map(|x| x.ok())
        .collect();
    let audits = db
        .prepare("SELECT username, action, detail, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT 80")
        .unwrap()
        .query_map([], |r| {
            Ok(AuditRow {
                username: r.get(0)?, action: r.get(1)?, detail: r.get(2)?,
                ip: r.get(3)?, created_at: r.get(4)?,
            })
        })
        .unwrap()
        .filter_map(|x| x.ok())
        .collect();
    (users, orders, payloads, audits)
}

fn require_admin_or_redirect(st: &AppState, headers: &HeaderMap) -> Result<(WebSession, UserRow), Response> {
    let (sess, _) = load_session(headers, st);
    let Some(u) = current_active_user(st, &sess) else {
        return Err(Redirect::to("/client/auth/login").into_response());
    };
    if !is_admin_user(&u.username, &u.tier) {
        return Err(Redirect::to("/client/user/dashboard").into_response());
    }
    Ok((sess, u))
}

pub async fn admin_root_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    admin_render_tab(st, headers, "overview".to_string()).await
}

pub async fn admin_tab_get(
    State(st): State<AppState>,
    Path(tab): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !matches!(tab.as_str(), "overview" | "users" | "payloads" | "audit") {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    admin_render_tab(st, headers, tab).await
}

async fn admin_render_tab(st: AppState, headers: HeaderMap, tab: String) -> Response {
    let (sess, user) = match require_admin_or_redirect(&st, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (users, orders, payloads, audits) = load_admin_data(&st);
    html_with_session(
        StatusCode::OK,
        ui::render_admin(&user, &tab, &users, &orders, &payloads, &audits, "", "", &sess.csrf),
        &sess,
        &st,
    )
}

#[derive(Deserialize)]
pub struct AdminCreateUserForm {
    pub csrf: Option<String>,
    pub a_username: Option<String>,
    pub a_password: Option<String>,
    pub a_tier: Option<String>,
}

pub async fn admin_users_create_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<AdminCreateUserForm>,
) -> Response {
    let (sess, user) = match require_admin_or_redirect(&st, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let u = form.a_username.unwrap_or_default().trim().to_string();
    let p = form.a_password.unwrap_or_default();
    let tr = form.a_tier.unwrap_or_else(|| "Standard".to_string());
    let valid_u = (3..=24).contains(&u.len()) && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let mut err = String::new();
    let mut msg = String::new();

    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        err = "Invalid security token.".to_string();
    } else if !valid_u || p.len() < 6 {
        err = "Username must be 3-24 chars and password at least 6 chars.".to_string();
    } else {
        let db = st.db.lock().unwrap();
        let tier = if matches!(tr.as_str(), "Standard" | "Pro" | "Enterprise") { tr } else { "Standard".to_string() };
        let key = gen_license_key();
        match db.execute(
            "INSERT INTO users (username, password_hash, license_key, tier, status, created_at) VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
            params![u, hash_password(&p), key, tier, now_ts()],
        ) {
            Ok(_) => {
                write_audit(&db, Some(&user.username), &ip, "admin_create_user", &format!("user={u}"));
                msg = format!("Created user {u} with key {key}");
            }
            Err(_) => err = "Username already exists.".to_string(),
        }
    }
    let (users, orders, payloads, audits) = load_admin_data(&st);
    html_with_session(StatusCode::OK, ui::render_admin(&user, "users", &users, &orders, &payloads, &audits, &err, &msg, &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct AdminUserActionForm {
    pub csrf: Option<String>,
    pub target_uid: Option<i64>,
    pub op: Option<String>,
    pub new_tier: Option<String>,
}

pub async fn admin_users_update_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<AdminUserActionForm>,
) -> Response {
    let (sess, user) = match require_admin_or_redirect(&st, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let tuid = form.target_uid.unwrap_or(0);
    let op = form.op.unwrap_or_default();
    let (mut err, mut msg) = (String::new(), String::new());

    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        err = "Invalid security token.".to_string();
    } else {
        let db = st.db.lock().unwrap();
        match op.as_str() {
            "reset_hwid" => {
                let _ = db.execute("UPDATE users SET hwid = NULL WHERE id = ?1", params![tuid]);
                write_audit(&db, Some(&user.username), &ip, "admin_reset_hwid", &format!("uid={tuid}"));
                msg = "User HWID reset.".to_string();
            }
            "ban" if tuid != user.id => {
                let _ = db.execute("UPDATE users SET status = 'banned', token_version = COALESCE(token_version, 1) + 1 WHERE id = ?1", params![tuid]);
                write_audit(&db, Some(&user.username), &ip, "admin_ban", &format!("uid={tuid}"));
                msg = "User suspended.".to_string();
            }
            "unban" => {
                let _ = db.execute("UPDATE users SET status = 'active' WHERE id = ?1", params![tuid]);
                write_audit(&db, Some(&user.username), &ip, "admin_unban", &format!("uid={tuid}"));
                msg = "User reactivated.".to_string();
            }
            "regen_key" => {
                let nk = gen_license_key();
                let _ = db.execute("UPDATE users SET license_key = ?1 WHERE id = ?2", params![nk, tuid]);
                write_audit(&db, Some(&user.username), &ip, "admin_regen_key", &format!("uid={tuid}"));
                msg = format!("New license key generated: {nk}");
            }
            "set_tier" => {
                let nt = form.new_tier.unwrap_or_default();
                if matches!(nt.as_str(), "Standard" | "Pro" | "Enterprise") {
                    let _ = db.execute("UPDATE users SET tier = ?1 WHERE id = ?2", params![nt, tuid]);
                    write_audit(&db, Some(&user.username), &ip, "admin_set_tier", &format!("uid={tuid},tier={nt}"));
                    msg = format!("Updated tier to {nt}.");
                }
            }
            _ => {}
        }
    }
    let (users, orders, payloads, audits) = load_admin_data(&st);
    html_with_session(StatusCode::OK, ui::render_admin(&user, "users", &users, &orders, &payloads, &audits, &err, &msg, &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct AdminOrderActionForm {
    pub csrf: Option<String>,
    pub order_id: Option<i64>,
    pub op: Option<String>,
}

pub async fn admin_orders_update_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<AdminOrderActionForm>,
) -> Response {
    let (sess, user) = match require_admin_or_redirect(&st, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let oid = form.order_id.unwrap_or(0);
    let op = form.op.unwrap_or_default();
    let (mut err, mut msg) = (String::new(), String::new());

    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        err = "Invalid security token.".to_string();
    } else {
        let db = st.db.lock().unwrap();
        let ord: Option<(i64, String, String, String)> = db
            .query_row(
                "SELECT user_id, username, requested_tier, status FROM plan_orders WHERE id = ?1",
                params![oid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None);
        if let Some((uid, uname, req_tier, st_cur)) = ord {
            if st_cur == "pending" {
                if op == "approve" {
                    let _ = db.execute("UPDATE users SET tier = ?1 WHERE id = ?2", params![req_tier, uid]);
                    let _ = db.execute("UPDATE plan_orders SET status = 'approved' WHERE id = ?1", params![oid]);
                    write_audit(&db, Some(&user.username), &ip, "admin_approve_order", &format!("oid={oid}"));
                    msg = format!("Order #{oid} approved. {uname} upgraded to {req_tier}.");
                } else if op == "reject" {
                    let _ = db.execute("UPDATE plan_orders SET status = 'rejected' WHERE id = ?1", params![oid]);
                    write_audit(&db, Some(&user.username), &ip, "admin_reject_order", &format!("oid={oid}"));
                    msg = format!("Order #{oid} rejected.");
                }
            }
        }
    }
    let (users, orders, payloads, audits) = load_admin_data(&st);
    html_with_session(StatusCode::OK, ui::render_admin(&user, "users", &users, &orders, &payloads, &audits, &err, &msg, &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct AdminSavePayloadForm {
    pub csrf: Option<String>,
    pub p_id: Option<String>,
    pub p_title: Option<String>,
    pub p_version: Option<String>,
    pub p_tier: Option<String>,
    pub p_content: Option<String>,
}

pub async fn admin_payloads_save_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<AdminSavePayloadForm>,
) -> Response {
    let (sess, user) = match require_admin_or_redirect(&st, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let pid = form.p_id.unwrap_or_default().trim().to_string();
    let title = form.p_title.unwrap_or_default().trim().to_string();
    let ver = form.p_version.unwrap_or_else(|| "1.0.0".to_string()).trim().to_string();
    let tier = form.p_tier.unwrap_or_else(|| "Standard".to_string());
    let content = form.p_content.unwrap_or_default();
    let (mut err, mut msg) = (String::new(), String::new());

    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        err = "Invalid security token.".to_string();
    } else if !is_valid_slug(&pid) || title.is_empty() || content.is_empty() {
        err = "Valid payload ID, title, and content are required.".to_string();
    } else {
        let min_t = if matches!(tier.as_str(), "Standard" | "Pro" | "Enterprise") { tier } else { "Standard".to_string() };
        let db = st.db.lock().unwrap();
        let _ = db.execute(
            "INSERT OR REPLACE INTO payloads (id, title, version, min_tier, content, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![pid, title, ver, min_t, content, now_ts()],
        );
        write_audit(&db, Some(&user.username), &ip, "admin_save_payload", &format!("id={pid}"));
        msg = format!("Payload '{pid}' saved and synchronized.");
    }
    let (users, orders, payloads, audits) = load_admin_data(&st);
    html_with_session(StatusCode::OK, ui::render_admin(&user, "payloads", &users, &orders, &payloads, &audits, &err, &msg, &sess.csrf), &sess, &st)
}

#[derive(Deserialize)]
pub struct AdminDeletePayloadForm {
    pub csrf: Option<String>,
    pub p_id: Option<String>,
}

pub async fn admin_payloads_delete_post(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<AdminDeletePayloadForm>,
) -> Response {
    let (sess, user) = match require_admin_or_redirect(&st, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ip = extract_ip(&headers, Some(addr), st.cfg.trust_proxy);
    let pid = form.p_id.unwrap_or_default().trim().to_string();
    let (mut err, mut msg) = (String::new(), String::new());

    if !constant_time_eq(&sess.csrf, form.csrf.as_deref().unwrap_or("")) {
        err = "Invalid security token.".to_string();
    } else if is_valid_slug(&pid) {
        let db = st.db.lock().unwrap();
        let _ = db.execute("DELETE FROM payloads WHERE id = ?1", params![pid]);
        write_audit(&db, Some(&user.username), &ip, "admin_delete_payload", &format!("id={pid}"));
        msg = format!("Payload '{pid}' removed.");
    }
    let (users, orders, payloads, audits) = load_admin_data(&st);
    html_with_session(StatusCode::OK, ui::render_admin(&user, "payloads", &users, &orders, &payloads, &audits, &err, &msg, &sess.csrf), &sess, &st)
}

pub async fn not_found_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (sess, _) = load_session(&headers, &st);
    let user = current_active_user(&st, &sess);
    html_with_session(StatusCode::NOT_FOUND, ui::render_404(user.as_ref()), &sess, &st)
}

