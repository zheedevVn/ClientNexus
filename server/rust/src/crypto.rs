use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256_hex(secret: &str, msg: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC key valid");
    mac.update(msg.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn sha256_hex(data: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode(data: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(data).ok()
}

pub fn hash_password(plain: &str) -> String {
    bcrypt::hash(plain, 11).unwrap_or_default()
}

pub fn verify_password(plain: &str, hash: &str) -> bool {
    // PHP password_hash uses $2y$ while Rust bcrypt expects $2b$ / $2a$
    let normalized = if let Some(rest) = hash.strip_prefix("$2y$") {
        format!("$2b${rest}")
    } else {
        hash.to_string()
    };
    bcrypt::verify(plain, &normalized).unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiClaims {
    pub uid: i64,
    pub usr: String,
    pub tier: String,
    pub hwid: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

pub fn sign_api_token(claims: &ApiClaims, secret: &str) -> String {
    let json = serde_json::to_string(claims).unwrap_or_default();
    let b64 = b64url_encode(json.as_bytes());
    let sig = hmac_sha256_hex(secret, &b64);
    format!("{b64}.{sig}")
}

pub fn verify_api_token(token: &str, secret: &str, now: i64) -> Option<ApiClaims> {
    let (b64, sig) = token.split_once('.')?;
    let expected = hmac_sha256_hex(secret, b64);
    if !constant_time_eq(&expected, sig) {
        return None;
    }
    let raw = b64url_decode(b64)?;
    let claims: ApiClaims = serde_json::from_slice(&raw).ok()?;
    if claims.exp < now {
        return None;
    }
    Some(claims)
}

fn default_tv() -> i64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSession {
    pub uid: Option<i64>,
    pub csrf: String,
    pub exp: i64,
    #[serde(default = "default_tv")]
    pub tv: i64,
}

pub fn sign_web_session(sess: &WebSession, secret: &str) -> String {
    let json = serde_json::to_string(sess).unwrap_or_default();
    let b64 = b64url_encode(json.as_bytes());
    let sig = hmac_sha256_hex(secret, &b64);
    format!("{b64}.{sig}")
}

pub fn verify_web_session(cookie_val: &str, secret: &str, now: i64) -> Option<WebSession> {
    let (b64, sig) = cookie_val.split_once('.')?;
    let expected = hmac_sha256_hex(secret, b64);
    if !constant_time_eq(&expected, sig) {
        return None;
    }
    let raw = b64url_decode(b64)?;
    let sess: WebSession = serde_json::from_slice(&raw).ok()?;
    if sess.exp < now {
        return None;
    }
    Some(sess)
}
