// NexusKing/include/nk_auth.h
// C11 | Win32 | x64 — Server-synchronized authentication, anti-tamper guard, and gated download

#ifndef NK_AUTH_H
#define NK_AUTH_H

#include <windows.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#define NK_AUTH_HOST L"client.mmovn.space"

typedef struct nk_auth_state {
    bool     authenticated;
    uint64_t guard_tag;
    int64_t  expires_at;
    char     token[1024];
    char     hwid_hex[65];
    char     client_hash_hex[65];
    wchar_t  username[64];
    wchar_t  tier[32];
    wchar_t  last_error[192];
} nk_auth_state_t;

// Initializes auth state, computes deterministic HWID and binary SHA-256 hash.
void nk_auth_init(nk_auth_state_t *auth);

// Clears session token and resets authentication state.
void nk_auth_logout(nk_auth_state_t *auth);

// Verifies authenticated state, runtime anti-tamper guard tag, debugger check, and expiry.
bool nk_auth_is_valid(const nk_auth_state_t *auth);

// Authenticates against https://client.mmovn.space/api.php using challenge-response + HMAC-SHA256.
// Input `credential` must be a valid license key (NK-...). Account login is disabled.
bool nk_auth_login(nk_auth_state_t *auth, const wchar_t *credential);

// Downloads a server-gated payload ONLY after server authentication & integrity verification.
// Caller must free *out_utf8 with HeapFree(GetProcessHeap(), 0, *out_utf8).
bool nk_auth_download_payload(
    nk_auth_state_t *auth,
    const char *payload_id,
    char **out_utf8,
    DWORD *out_len
);

// Sends an authenticated execution/trace summary event to the server audit log.
void nk_auth_sync_trace(const nk_auth_state_t *auth, const char *summary);

#endif // NK_AUTH_H
