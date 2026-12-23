# ClientNexus (NexusKing Desktop & Cloud Licensing)

A unified **Win32/x64 C11 desktop client** (`NexusKing.exe`) paired with a **hardened Cloud Licensing & Telemetry Server** (`PHP 8` + `Rust/Axum` + `SQLite WAL`), featuring license-key-only desktop authentication, HWID device binding, HMAC-SHA256 challenge-response anti-tamper protection, and a multiverse-themed web portal.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Desktop["Windows x64 Client (NexusKing.exe)"]
        UI["Win32 GDI UI<br/>(src/nk_ui.c)"]
        AUTH["BCrypt HMAC + HWID<br/>(src/nk_auth.c)"]
        ED["Multi-Tab Lua Editor<br/>(src/nk_editor.c)"]
        UI --> AUTH
        UI --> ED
    end

    subgraph Cloud["Cloud Portal & API (client.mmovn.space)"]
        API["/api/* Gateway<br/>(Challenge / Login / Download)"]
        WEB["/client/* Web Portal<br/>(Auth / Dashboard / Plans / Admin)"]
        MAIL["OTP Recovery Mailer<br/>(6-Digit 5m TTL)"]
    end

    subgraph Storage["Out-of-Webroot Vault (nk_private/)"]
        DB[("SQLite WAL<br/>nk_vault.sqlite")]
        SEC["Secrets & HMAC Keys<br/>(Env / secrets.php)"]
    end

    AUTH -- "TLS 1.3 + HMAC-SHA256<br/>License Key Only (NK-...)" --> API
    WEB --> DB
    API --> DB
    API --> SEC
    WEB --> MAIL
```

---

## License Verification Flow (Desktop App)

> The desktop client authenticates **strictly via License Key (`NK-XXXX-XXXX-XXXX`)**. Username/password account login is disabled in the desktop binary and reserved exclusively for the web portal.

```mermaid
sequenceDiagram
    autonumber
    participant App as NexusKing.exe (Win32)
    participant API as /api/* (Server)
    participant DB as SQLite Vault

    App->>API: GET /api/challenge
    API->>DB: Store 90s single-use nonce
    API-->>App: { nonce, ts, server_version }

    Note over App: Compute HWID + SHA-256 self-hash<br/>Sign "login|NK-...|hwid|hash|nonce|ts" with HMAC-SHA256
    App->>API: POST /api/login (license_key + hwid + hmac)
    API->>DB: Verify HMAC, consume nonce, check license_key & HWID
    API-->>App: { ok: true, token, tier, server_sig }

    App->>API: POST /api/download (Bearer token + payload_id + hmac)
    API-->>App: { id, version, sha256, content_b64, server_sig }
```

---

## Repository Structure

```text
ClientNexus/
├── .github/workflows/
│   └── build.yml          # Automated Windows x64 MSVC build -> NexusKing.exe artifact
├── assets/                # Brand SVGs, icons (.png/.bmp), Lua file assets
├── include/               # C11 headers (nk_auth.h, nk_ui.h, nk_session.h, ...)
├── src/                   # Win32 C11 desktop client sources
│   ├── main.c             # Application entry point & DPI/window setup
│   ├── nk_auth.c          # WinHTTP TLS, BCrypt HMAC-SHA256, HWID & license-only auth
│   ├── nk_ui.c            # Custom dark UI shell, license gate & multi-tab control
│   ├── nk_editor.c        # Lua script editor & clipboard protection
│   ├── nk_session.c       # Multi-instance session management
│   ├── nk_trace.c         # Execution telemetry & log streaming
│   └── nk_draw.c          # GDI custom drawing primitives
├── server/
│   ├── php/               # Production Apache + PHP-FPM portal & /api/* gateway
│   └── rust/              # High-performance Rust (Axum 0.7 + rusqlite) server port
└── build.bat              # Local Windows build script (MSVC cl.exe or MinGW gcc)
```

---

## Building `NexusKing.exe`

### Option 1: GitHub Actions (Automatic)
Every push to `main` triggers `.github/workflows/build.yml` on `windows-latest` (`MSVC x64`) and publishes `ClientNexus-win64` (`build/NexusKing.exe`) as a downloadable workflow artifact.

### Option 2: Local Windows Build
Open **x64 Native Tools Command Prompt for VS** (or MinGW-w64 shell) and run:
```bat
build.bat
```
Output binary: `build\NexusKing.exe`.

---

## Running the Server

### PHP (cPanel / Apache)
1. Deploy files from `server/php/` to your webroot.
2. Configure environment variables (`NK_SERVER_SECRET`, `NK_API_HMAC_SECRET`, `NK_MAIL_API_KEY`) or place `secrets.php` outside webroot in `../nk_private/`.
3. `.htaccess` enforces HTTPS, `/client/*` multi-segment routes, `/api/*` endpoints, and blocks direct access to config/database files.

### Rust (`server/rust/`)
```bash
cd server/rust
cargo build --release
NK_DB_PATH=./nk_vault.sqlite NK_BIND_ADDR=127.0.0.1:8088 ./target/release/nexusking-rs
```

---

## Security Highlights
- **License-Only Desktop Auth**: No user/password handling inside `NexusKing.exe`.
- **Anti-Tamper & Replay Protection**: 90-second single-use nonces, ±120s timestamp skew check, and bidirectional HMAC-SHA256 signatures.
- **Web Portal Hardening**: Prepared statements (`PDO::ATTR_EMULATE_PREPARES => false` / `rusqlite`), strict slug whitelisting against LFI, CSRF tokens, `HttpOnly; Secure; SameSite=Strict` cookies, `Content-Security-Policy`, and anti-enumeration password recovery.
