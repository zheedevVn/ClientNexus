// NexusKing/src/nk_auth.c
// C11 | Win32 | x64 — WinHTTP TLS auth, BCrypt HMAC-SHA256, HWID/self-hash, and gated download

#include "nk_auth.h"
#include <winhttp.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

// Split-reconstructed HMAC secret (matches NK_API_HMAC_SECRET on client.mmovn.space)
static void nk_auth_get_hmac_key(char out[33]) {
    static const char p1[9] = { '4','e','7','b','9','1','c','3', 0 };
    static const char p2[9] = { 'a','5','0','8','2','d','6','f', 0 };
    static const char p3[9] = { '1','b','4','e','8','c','0','a', 0 };
    static const char p4[9] = { '3','d','7','f','9','2','5','1', 0 };
    memcpy(out + 0,  p1, 8);
    memcpy(out + 8,  p2, 8);
    memcpy(out + 16, p3, 8);
    memcpy(out + 24, p4, 8);
    out[32] = '\0';
}

static void nk_bytes_to_hex(const BYTE *in, DWORD len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (DWORD i = 0; i < len; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[in[i] & 0xF];
    }
    out[len * 2] = '\0';
}

static bool nk_sha256_bytes(const BYTE *data, DWORD len, char out_hex[65]) {
    BCRYPT_ALG_HANDLE h_alg = NULL;
    BCRYPT_HASH_HANDLE h_hash = NULL;
    BYTE digest[32];
    if (BCryptOpenAlgorithmProvider(&h_alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) return false;
    if (BCryptCreateHash(h_alg, &h_hash, NULL, 0, NULL, 0, 0) < 0) {
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return false;
    }
    NTSTATUS st = BCryptHashData(h_hash, (PUCHAR)data, len, 0);
    if (st >= 0) st = BCryptFinishHash(h_hash, digest, sizeof(digest), 0);
    BCryptDestroyHash(h_hash);
    BCryptCloseAlgorithmProvider(h_alg, 0);
    if (st < 0) return false;
    nk_bytes_to_hex(digest, 32, out_hex);
    return true;
}

static bool nk_hmac_sha256_hex(const char *key, const char *msg, char out_hex[65]) {
    BCRYPT_ALG_HANDLE h_alg = NULL;
    BCRYPT_HASH_HANDLE h_hash = NULL;
    BYTE digest[32];
    if (BCryptOpenAlgorithmProvider(&h_alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0) {
        return false;
    }
    if (BCryptCreateHash(h_alg, &h_hash, NULL, 0, (PUCHAR)key, (ULONG)strlen(key), 0) < 0) {
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return false;
    }
    NTSTATUS st = BCryptHashData(h_hash, (PUCHAR)msg, (ULONG)strlen(msg), 0);
    if (st >= 0) st = BCryptFinishHash(h_hash, digest, sizeof(digest), 0);
    BCryptDestroyHash(h_hash);
    BCryptCloseAlgorithmProvider(h_alg, 0);
    if (st < 0) return false;
    nk_bytes_to_hex(digest, 32, out_hex);
    return true;
}

static uint64_t nk_auth_compute_guard(const nk_auth_state_t *auth) {
    uint64_t acc = 0x9E3779B97F4A7C15ULL ^ (uint64_t)auth->expires_at;
    for (size_t i = 0; auth->token[i] && i < sizeof(auth->token); i++) {
        acc = (acc * 1315423911ULL) ^ (uint8_t)auth->token[i];
    }
    for (size_t i = 0; auth->hwid_hex[i] && i < 64; i++) {
        acc = (acc ^ (uint8_t)auth->hwid_hex[i]) * 0x100000001B3ULL;
    }
    return acc;
}

static void nk_auth_compute_hwid(char out_hex[65]) {
    char raw[512] = { 0 };
    HKEY hkey = NULL;
    char guid[128] = "NO-GUID";
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &hkey) == ERROR_SUCCESS) {
        DWORD sz = sizeof(guid);
        DWORD type = 0;
        if (RegQueryValueExA(hkey, "MachineGuid", NULL, &type, (LPBYTE)guid, &sz) != ERROR_SUCCESS) {
            strcpy_s(guid, sizeof(guid), "NO-GUID");
        }
        RegCloseKey(hkey);
    }
    DWORD vol_serial = 0;
    GetVolumeInformationA("C:\\", NULL, 0, &vol_serial, NULL, NULL, NULL, 0);
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    _snprintf_s(raw, sizeof(raw), _TRUNCATE, "NK|%s|%08lX|%lu|%u",
        guid, vol_serial, si.dwNumberOfProcessors, si.wProcessorArchitecture);
    if (!nk_sha256_bytes((const BYTE *)raw, (DWORD)strlen(raw), out_hex)) {
        memset(out_hex, '0', 64);
        out_hex[64] = '\0';
    }
}

static void nk_auth_compute_self_hash(char out_hex[65]) {
    wchar_t exe_path[MAX_PATH] = { 0 };
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0) {
        HANDLE hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD sz = GetFileSize(hf, NULL);
            if (sz > 0 && sz <= (32 * 1024 * 1024)) {
                BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz);
                DWORD rd = 0;
                if (buf && ReadFile(hf, buf, sz, &rd, NULL) && rd == sz) {
                    if (nk_sha256_bytes(buf, rd, out_hex)) {
                        HeapFree(GetProcessHeap(), 0, buf);
                        CloseHandle(hf);
                        return;
                    }
                }
                if (buf) HeapFree(GetProcessHeap(), 0, buf);
            }
            CloseHandle(hf);
        }
    }
    memset(out_hex, '0', 64);
    out_hex[64] = '\0';
}

static bool nk_http_request(
    const wchar_t *method,
    const wchar_t *path,
    const wchar_t *bearer_hdr,
    const char *json_body,
    char **out_resp,
    DWORD *out_len
) {
    *out_resp = NULL;
    *out_len = 0;

    HINTERNET h_sess = WinHttpOpen(L"NexusKing-Client/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!h_sess) return false;

    HINTERNET h_conn = WinHttpConnect(h_sess, NK_AUTH_HOST, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!h_conn) {
        WinHttpCloseHandle(h_sess);
        return false;
    }

    HINTERNET h_req = WinHttpOpenRequest(h_conn, method, path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!h_req) {
        WinHttpCloseHandle(h_conn);
        WinHttpCloseHandle(h_sess);
        return false;
    }

    DWORD timeout = 12000;
    WinHttpSetTimeouts(h_req, timeout, timeout, timeout, timeout);

    wchar_t headers[1400];
    if (bearer_hdr && bearer_hdr[0]) {
        swprintf(headers, 1400, L"Content-Type: application/json\r\nAuthorization: Bearer %s\r\n", bearer_hdr);
    } else {
        wcscpy_s(headers, 1400, L"Content-Type: application/json\r\n");
    }

    DWORD body_len = json_body ? (DWORD)strlen(json_body) : 0;
    BOOL ok = WinHttpSendRequest(
        h_req,
        headers,
        (DWORD)wcslen(headers),
        (LPVOID)json_body,
        body_len,
        body_len,
        0
    );
    if (ok) ok = WinHttpReceiveResponse(h_req, NULL);

    if (!ok) {
        WinHttpCloseHandle(h_req);
        WinHttpCloseHandle(h_conn);
        WinHttpCloseHandle(h_sess);
        return false;
    }

    DWORD cap = 4096;
    DWORD total = 0;
    char *buf = (char *)HeapAlloc(GetProcessHeap(), 0, cap);
    if (!buf) {
        WinHttpCloseHandle(h_req);
        WinHttpCloseHandle(h_conn);
        WinHttpCloseHandle(h_sess);
        return false;
    }

    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(h_req, &avail) && avail > 0) {
        if (total + avail + 1 > cap) {
            DWORD new_cap = (total + avail + 1) * 2;
            char *nb = (char *)HeapReAlloc(GetProcessHeap(), 0, buf, new_cap);
            if (!nb) {
                HeapFree(GetProcessHeap(), 0, buf);
                WinHttpCloseHandle(h_req);
                WinHttpCloseHandle(h_conn);
                WinHttpCloseHandle(h_sess);
                return false;
            }
            buf = nb;
            cap = new_cap;
        }
        DWORD read_n = 0;
        if (!WinHttpReadData(h_req, buf + total, avail, &read_n)) break;
        total += read_n;
    }
    buf[total] = '\0';

    WinHttpCloseHandle(h_req);
    WinHttpCloseHandle(h_conn);
    WinHttpCloseHandle(h_sess);

    *out_resp = buf;
    *out_len = total;
    return total > 0;
}

static bool nk_json_get_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[96];
    _snprintf_s(pat, sizeof(pat), _TRUNCATE, "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && *(p + 1)) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

static bool nk_json_get_int64(const char *json, const char *key, int64_t *out) {
    char pat[96];
    _snprintf_s(pat, sizeof(pat), _TRUNCATE, "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ') p++;
    *out = _strtoi64(p, NULL, 10);
    return true;
}

static bool nk_json_is_ok(const char *json) {
    return strstr(json, "\"ok\":true") != NULL;
}

static int nk_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static bool nk_b64_decode(const char *in, char **out, DWORD *out_len) {
    size_t len = strlen(in);
    char *buf = (char *)HeapAlloc(GetProcessHeap(), 0, len + 4);
    if (!buf) return false;
    DWORD d = 0;
    int val = 0, valb = -8;
    for (size_t i = 0; i < len; i++) {
        int c = nk_b64_val((unsigned char)in[i]);
        if (c == -1) continue;
        val = (val << 6) + c;
        valb += 6;
        if (valb >= 0) {
            buf[d++] = (char)((val >> valb) & 0xFF);
            valb -= 8;
        }
    }
    buf[d] = '\0';
    *out = buf;
    *out_len = d;
    return true;
}

static bool nk_fetch_challenge(char nonce_out[65], int64_t *ts_out) {
    char *resp = NULL;
    DWORD rlen = 0;
    if (!nk_http_request(L"GET", L"/api.php?action=challenge", NULL, NULL, &resp, &rlen)) {
        return false;
    }
    bool ok = nk_json_is_ok(resp)
        && nk_json_get_str(resp, "nonce", nonce_out, 65)
        && nk_json_get_int64(resp, "ts", ts_out);
    HeapFree(GetProcessHeap(), 0, resp);
    return ok;
}

void nk_auth_init(nk_auth_state_t *auth) {
    if (!auth) return;
    ZeroMemory(auth, sizeof(*auth));
    nk_auth_compute_hwid(auth->hwid_hex);
    nk_auth_compute_self_hash(auth->client_hash_hex);
}

void nk_auth_logout(nk_auth_state_t *auth) {
    if (!auth) return;
    SecureZeroMemory(auth->token, sizeof(auth->token));
    auth->authenticated = false;
    auth->guard_tag = 0;
    auth->expires_at = 0;
    auth->username[0] = L'\0';
    auth->tier[0] = L'\0';
    auth->last_error[0] = L'\0';
}

bool nk_auth_is_valid(const nk_auth_state_t *auth) {
    if (!auth) return false;
    if (!auth->authenticated || auth->token[0] == '\0' || auth->hwid_hex[0] == '\0') return false;
    if (IsDebuggerPresent()) return false;
    if (auth->guard_tag != nk_auth_compute_guard(auth)) return false;
    if ((int64_t)time(NULL) >= auth->expires_at) return false;
    return true;
}

bool nk_auth_login(nk_auth_state_t *auth, const wchar_t *credential) {
    if (!auth || !credential || wcslen(credential) < 4) {
        if (auth) wcscpy_s(auth->last_error, 192, L"Enter license key or user:pass.");
        return false;
    }

    if (IsDebuggerPresent()) {
        wcscpy_s(auth->last_error, 192, L"Debugger detected; auth aborted.");
        return false;
    }

    char cred_u8[256] = { 0 };
    WideCharToMultiByte(CP_UTF8, 0, credential, -1, cred_u8, sizeof(cred_u8), NULL, NULL);

    char user[128] = { 0 };
    char pass[128] = { 0 };
    char lkey[128] = { 0 };
    const char *colon = strchr(cred_u8, ':');
    if (colon) {
        size_t ulen = (size_t)(colon - cred_u8);
        if (ulen >= sizeof(user)) ulen = sizeof(user) - 1;
        memcpy(user, cred_u8, ulen);
        user[ulen] = '\0';
        strcpy_s(pass, sizeof(pass), colon + 1);
    } else {
        strcpy_s(lkey, sizeof(lkey), cred_u8);
    }

    char nonce[65] = { 0 };
    int64_t ts = 0;
    if (!nk_fetch_challenge(nonce, &ts)) {
        wcscpy_s(auth->last_error, 192, L"Failed to reach client.mmovn.space.");
        return false;
    }

    const char *id_part = (user[0] != '\0') ? user : lkey;
    char sign_msg[512];
    _snprintf_s(sign_msg, sizeof(sign_msg), _TRUNCATE, "login|%s|%s|%s|%s|%lld",
        id_part, auth->hwid_hex, auth->client_hash_hex, nonce, (long long)ts);

    char hmac_key[33];
    nk_auth_get_hmac_key(hmac_key);
    char hmac_hex[65] = { 0 };
    bool h_ok = nk_hmac_sha256_hex(hmac_key, sign_msg, hmac_hex);
    SecureZeroMemory(hmac_key, sizeof(hmac_key));
    if (!h_ok) {
        wcscpy_s(auth->last_error, 192, L"Local HMAC signing failed.");
        return false;
    }

    char body[1024];
    _snprintf_s(body, sizeof(body), _TRUNCATE,
        "{\"username\":\"%s\",\"password\":\"%s\",\"license_key\":\"%s\","
        "\"hwid\":\"%s\",\"client_hash\":\"%s\",\"nonce\":\"%s\",\"ts\":%lld,\"hmac\":\"%s\"}",
        user, pass, lkey, auth->hwid_hex, auth->client_hash_hex, nonce, (long long)ts, hmac_hex);

    char *resp = NULL;
    DWORD rlen = 0;
    bool req_ok = nk_http_request(L"POST", L"/api.php?action=login", NULL, body, &resp, &rlen);
    SecureZeroMemory(body, sizeof(body));
    SecureZeroMemory(pass, sizeof(pass));

    if (!req_ok || !resp) {
        wcscpy_s(auth->last_error, 192, L"Server connection failed.");
        return false;
    }

    if (!nk_json_is_ok(resp)) {
        char err_u8[180] = "Authentication rejected.";
        nk_json_get_str(resp, "error", err_u8, sizeof(err_u8));
        MultiByteToWideChar(CP_UTF8, 0, err_u8, -1, auth->last_error, 192);
        HeapFree(GetProcessHeap(), 0, resp);
        return false;
    }

    char usr_u8[64] = { 0 }, tier_u8[32] = { 0 }, srv_sig[65] = { 0 };
    nk_json_get_str(resp, "token", auth->token, sizeof(auth->token));
    nk_json_get_str(resp, "username", usr_u8, sizeof(usr_u8));
    nk_json_get_str(resp, "tier", tier_u8, sizeof(tier_u8));
    nk_json_get_int64(resp, "expires_at", &auth->expires_at);
    nk_json_get_str(resp, "server_sig", srv_sig, sizeof(srv_sig));
    HeapFree(GetProcessHeap(), 0, resp);

    char srv_msg[256], srv_key[33], expected_sig[65] = { 0 };
    _snprintf_s(srv_msg, sizeof(srv_msg), _TRUNCATE, "srv_login|%s|%s|%lld|%s",
        usr_u8, tier_u8, (long long)auth->expires_at, nonce);
    nk_auth_get_hmac_key(srv_key);
    bool sig_ok = nk_hmac_sha256_hex(srv_key, srv_msg, expected_sig);
    SecureZeroMemory(srv_key, sizeof(srv_key));
    if (!sig_ok || _stricmp(srv_sig, expected_sig) != 0) {
        nk_auth_logout(auth);
        wcscpy_s(auth->last_error, 192, L"Server signature verification failed.");
        return false;
    }

    MultiByteToWideChar(CP_UTF8, 0, usr_u8, -1, auth->username, 64);
    MultiByteToWideChar(CP_UTF8, 0, tier_u8, -1, auth->tier, 32);

    auth->authenticated = true;
    auth->guard_tag = nk_auth_compute_guard(auth);
    auth->last_error[0] = L'\0';
    return true;
}

bool nk_auth_download_payload(
    nk_auth_state_t *auth,
    const char *payload_id,
    char **out_utf8,
    DWORD *out_len
) {
    if (!out_utf8 || !out_len) return false;
    *out_utf8 = NULL;
    *out_len = 0;

    if (!nk_auth_is_valid(auth)) {
        if (auth) wcscpy_s(auth->last_error, 192, L"Server authentication required.");
        return false;
    }

    char nonce[65] = { 0 };
    int64_t ts = 0;
    if (!nk_fetch_challenge(nonce, &ts)) {
        wcscpy_s(auth->last_error, 192, L"Challenge request failed.");
        return false;
    }

    char sign_msg[512];
    _snprintf_s(sign_msg, sizeof(sign_msg), _TRUNCATE, "download|%s|%s|%s|%lld",
        payload_id, auth->hwid_hex, nonce, (long long)ts);

    char hmac_key[33];
    nk_auth_get_hmac_key(hmac_key);
    char hmac_hex[65] = { 0 };
    bool h_ok = nk_hmac_sha256_hex(hmac_key, sign_msg, hmac_hex);
    SecureZeroMemory(hmac_key, sizeof(hmac_key));
    if (!h_ok) return false;

    char body[640];
    _snprintf_s(body, sizeof(body), _TRUNCATE,
        "{\"payload_id\":\"%s\",\"hwid\":\"%s\",\"nonce\":\"%s\",\"ts\":%lld,\"hmac\":\"%s\"}",
        payload_id, auth->hwid_hex, nonce, (long long)ts, hmac_hex);

    wchar_t bearer_w[1024] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, auth->token, -1, bearer_w, 1024);

    char *resp = NULL;
    DWORD rlen = 0;
    if (!nk_http_request(L"POST", L"/api.php?action=download", bearer_w, body, &resp, &rlen) || !resp) {
        wcscpy_s(auth->last_error, 192, L"Download request failed.");
        return false;
    }

    if (!nk_json_is_ok(resp)) {
        char err_u8[180] = "Server denied download.";
        nk_json_get_str(resp, "error", err_u8, sizeof(err_u8));
        MultiByteToWideChar(CP_UTF8, 0, err_u8, -1, auth->last_error, 192);
        HeapFree(GetProcessHeap(), 0, resp);
        return false;
    }

    char expected_sha[65] = { 0 }, srv_sig[65] = { 0 };
    nk_json_get_str(resp, "sha256", expected_sha, sizeof(expected_sha));
    nk_json_get_str(resp, "server_sig", srv_sig, sizeof(srv_sig));

    char srv_msg[256], srv_key[33], expected_sig[65] = { 0 };
    _snprintf_s(srv_msg, sizeof(srv_msg), _TRUNCATE, "srv_dl|%s|%s|%s",
        payload_id, expected_sha, nonce);
    nk_auth_get_hmac_key(srv_key);
    bool sig_ok = nk_hmac_sha256_hex(srv_key, srv_msg, expected_sig);
    SecureZeroMemory(srv_key, sizeof(srv_key));
    if (!sig_ok || _stricmp(srv_sig, expected_sig) != 0) {
        HeapFree(GetProcessHeap(), 0, resp);
        wcscpy_s(auth->last_error, 192, L"Server download signature invalid.");
        return false;
    }

    const char *b64_key = "\"content_b64\":\"";
    const char *p = strstr(resp, b64_key);
    if (!p) {
        HeapFree(GetProcessHeap(), 0, resp);
        return false;
    }
    p += strlen(b64_key);
    const char *end = strchr(p, '"');
    if (!end) {
        HeapFree(GetProcessHeap(), 0, resp);
        return false;
    }

    size_t b64_len = (size_t)(end - p);
    char *b64_buf = (char *)HeapAlloc(GetProcessHeap(), 0, b64_len + 1);
    if (!b64_buf) {
        HeapFree(GetProcessHeap(), 0, resp);
        return false;
    }
    memcpy(b64_buf, p, b64_len);
    b64_buf[b64_len] = '\0';
    HeapFree(GetProcessHeap(), 0, resp);

    char *decoded = NULL;
    DWORD dec_len = 0;
    bool dec_ok = nk_b64_decode(b64_buf, &decoded, &dec_len);
    HeapFree(GetProcessHeap(), 0, b64_buf);
    if (!dec_ok || !decoded) return false;

    char actual_sha[65] = { 0 };
    if (!nk_sha256_bytes((const BYTE *)decoded, dec_len, actual_sha) || _stricmp(actual_sha, expected_sha) != 0) {
        HeapFree(GetProcessHeap(), 0, decoded);
        wcscpy_s(auth->last_error, 192, L"Payload SHA-256 verification failed.");
        return false;
    }

    *out_utf8 = decoded;
    *out_len = dec_len;
    return true;
}

void nk_auth_sync_trace(const nk_auth_state_t *auth, const char *summary) {
    if (!nk_auth_is_valid(auth) || !summary) return;
    wchar_t bearer_w[1024] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, auth->token, -1, bearer_w, 1024);

    char body[640];
    _snprintf_s(body, sizeof(body), _TRUNCATE, "{\"summary\":\"%s\"}", summary);
    char *resp = NULL;
    DWORD rlen = 0;
    if (nk_http_request(L"POST", L"/api.php?action=sync_trace", bearer_w, body, &resp, &rlen) && resp) {
        HeapFree(GetProcessHeap(), 0, resp);
    }
}
