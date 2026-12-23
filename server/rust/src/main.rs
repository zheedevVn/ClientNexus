mod api;
mod config;
mod crypto;
mod models;
mod ui;
mod web;

use crate::config::{init_db, AppState, Config};
use axum::http::{header, HeaderValue, Request};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tower_http::compression::CompressionLayer;

async fn security_headers(req: Request<axum::body::Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, max-age=0"),
    );
    h.insert(
        header::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://img.vietqr.io; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),
    );
    h.insert(
        header::HeaderName::from_static("x-permitted-cross-domain-policies"),
        HeaderValue::from_static("none"),
    );
    resp
}

#[tokio::main]
async fn main() {
    let cfg = Config::from_env();
    let conn = init_db(&cfg.db_path).expect("failed to initialize SQLite vault");
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .expect("reqwest client");

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        http,
        cfg: cfg.clone(),
    };

    let app = Router::new()
        .route("/", get(web::landing_get))
        // Auth routes
        .route("/client/auth/login", get(web::login_get))
        .route("/client/auth/login/submit", post(web::login_post))
        .route("/client/auth/register", get(web::register_get))
        .route("/client/auth/register/submit", post(web::register_post))
        .route("/client/auth/forgot-password", get(web::forgot_get))
        .route("/client/auth/forgot-password/request", post(web::forgot_request_post))
        .route("/client/auth/forgot-password/verify", post(web::forgot_verify_post))
        .route("/client/auth/logout", post(web::logout_post))
        // User routes
        .route("/client/user/dashboard", get(web::dashboard_get))
        .route("/client/user/dashboard/hwid-reset", post(web::dashboard_hwid_reset_post))
        .route("/client/user/payloads", get(web::payloads_get))
        .route("/client/user/payloads/download/:id", get(web::payloads_download_get))
        .route("/client/user/plans", get(web::plans_get))
        .route("/client/user/plans/order", post(web::plans_order_post))
        .route("/client/user/security", get(web::security_get))
        .route("/client/user/settings", get(web::settings_get))
        .route("/client/user/settings/profile", post(web::settings_profile_post))
        .route("/client/user/settings/password", post(web::settings_password_post))
        .route("/client/user/settings/hwid-reset", post(web::settings_hwid_reset_post))
        // Admin routes
        .route("/client/admin", get(web::admin_root_get))
        .route("/client/admin/:tab", get(web::admin_tab_get))
        .route("/client/admin/users/create", post(web::admin_users_create_post))
        .route("/client/admin/users/update", post(web::admin_users_update_post))
        .route("/client/admin/orders/update", post(web::admin_orders_update_post))
        .route("/client/admin/payloads/save", post(web::admin_payloads_save_post))
        .route("/client/admin/payloads/delete", post(web::admin_payloads_delete_post))
        // API routes
        .route("/api", get(api::api_action_query).post(api::api_action_query))
        .route("/api/:action", get(api::api_action_path).post(api::api_action_path))
        .fallback(web::not_found_get)
        .layer(middleware::from_fn(security_headers))
        .layer(CompressionLayer::new())
        .with_state(state);

    let addr: SocketAddr = cfg.bind_addr.parse().expect("invalid NK_BIND_ADDR");
    println!("nexusking-rs listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind failed");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("server error");
}
