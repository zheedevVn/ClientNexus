// NexusKing/include/nk_session.h
// C11 | Win32 | x64 — Target session discovery, handle management, and payload encryption

#ifndef NK_SESSION_H
#define NK_SESSION_H

#include <windows.h>
#include <stdbool.h>
#include <stddef.h>

#define NK_MAX_INSTANCES 8

typedef struct nk_rbx_instance {
    DWORD   pid;
    wchar_t label[32];
    bool    is_x64;
} nk_rbx_instance_t;

typedef struct nk_session {
    HANDLE h_process;
    DWORD  pid;
    bool   attached;
    bool   is_x64;
    wchar_t last_error[256];
} nk_session_t;

// Scans running processes for RobloxPlayerBeta.exe, verifies x64 bitness, and opens handle.
bool nk_session_attach(nk_session_t *sess);

// Attaches to a specific RobloxPlayerBeta.exe PID (for multi-tab switching).
bool nk_session_attach_pid(nk_session_t *sess, DWORD pid);

// Enumerates all running RobloxPlayerBeta.exe instances (up to max_count).
int nk_session_enum_instances(nk_rbx_instance_t *out, int max_count);

// Enables or disables the multi-instance singleton guard so multiple Roblox tabs can open.
bool nk_session_set_multi_instance(bool enable, wchar_t *err_buf, size_t err_cap);

// Terminates a specific RobloxPlayerBeta.exe PID and detaches if currently attached.
bool nk_session_close_pid(nk_session_t *sess, DWORD pid);

// Terminates all running RobloxPlayerBeta.exe instances and detaches.
int nk_session_close_all(nk_session_t *sess);

// Launches a new RobloxPlayerBeta.exe tab from %LocalAppData%\Roblox\Versions.
bool nk_session_launch_instance(wchar_t *err_buf, size_t err_cap);

// Closes the active process handle and resets session state.
void nk_session_detach(nk_session_t *sess);

// Encrypts a UTF-8 Lua payload with AES-256-GCM (BCrypt) using a session key.
// Caller must free *out_buf with HeapFree(GetProcessHeap(), 0, *out_buf).
bool nk_session_encrypt_payload(
    const BYTE *plain,
    DWORD plain_len,
    BYTE **out_buf,
    DWORD *out_len,
    wchar_t *err_buf,
    size_t err_cap
);

#endif // NK_SESSION_H
