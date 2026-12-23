// NexusKing/src/nk_session.c
// C11 | Win32 | x64 — Process attach (Toolhelp32), bitness check, and BCrypt AES-256-GCM

#include "nk_session.h"
#include "nk_branding.h"
#include <tlhelp32.h>
#include <bcrypt.h>
#include <stdio.h>

static HANDLE g_multi_mutex = NULL;

static DWORD nk_find_process_id(const wchar_t *exe_name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    DWORD found_pid = 0;

    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exe_name) == 0) {
                found_pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return found_pid;
}

bool nk_session_attach_pid(nk_session_t *sess, DWORD pid) {
    if (!sess) return false;
    nk_session_detach(sess);
    if (pid == 0) {
        swprintf(sess->last_error, 256, L"Process %s not found.", NK_TARGET_PROCESS);
        return false;
    }

    HANDLE h_proc = OpenProcess(
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
        FALSE,
        pid
    );
    if (!h_proc) {
        swprintf(sess->last_error, 256, L"OpenProcess failed (PID %lu, err=%lu).", pid, GetLastError());
        return false;
    }

    BOOL is_wow64 = FALSE;
    if (!IsWow64Process(h_proc, &is_wow64)) {
        swprintf(sess->last_error, 256, L"IsWow64Process failed (err=%lu).", GetLastError());
        CloseHandle(h_proc);
        return false;
    }
    if (is_wow64) {
        swprintf(sess->last_error, 256, L"Target PID %lu is 32-bit; x64 required.", pid);
        CloseHandle(h_proc);
        return false;
    }

    sess->h_process = h_proc;
    sess->pid       = pid;
    sess->is_x64    = true;
    sess->attached  = true;
    sess->last_error[0] = L'\0';
    return true;
}

bool nk_session_attach(nk_session_t *sess) {
    if (!sess) return false;
    DWORD pid = nk_find_process_id(NK_TARGET_PROCESS);
    return nk_session_attach_pid(sess, pid);
}

int nk_session_enum_instances(nk_rbx_instance_t *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    int count = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, NK_TARGET_PROCESS) == 0) {
                out[count].pid = pe.th32ProcessID;
                out[count].is_x64 = true;
                swprintf(out[count].label, 32, L"Roblox Tab #%d", count + 1);
                count++;
                if (count >= max_count) break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return count;
}

bool nk_session_set_multi_instance(bool enable, wchar_t *err_buf, size_t err_cap) {
    if (enable) {
        if (!g_multi_mutex) {
            g_multi_mutex = CreateMutexW(NULL, TRUE, L"ROBLOX_singletonEvent");
            if (!g_multi_mutex && err_buf && err_cap > 0) {
                swprintf(err_buf, err_cap, L"Multi-instance mutex failed (err=%lu).", GetLastError());
                return false;
            }
        }
    } else {
        if (g_multi_mutex) {
            ReleaseMutex(g_multi_mutex);
            CloseHandle(g_multi_mutex);
            g_multi_mutex = NULL;
        }
    }
    return true;
}

bool nk_session_close_pid(nk_session_t *sess, DWORD pid) {
    if (pid == 0) return false;
    if (sess && sess->attached && sess->pid == pid) {
        nk_session_detach(sess);
    }
    HANDLE h_proc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!h_proc) return false;
    BOOL ok = TerminateProcess(h_proc, 0);
    CloseHandle(h_proc);
    return ok != FALSE;
}

int nk_session_close_all(nk_session_t *sess) {
    nk_rbx_instance_t list[NK_MAX_INSTANCES];
    int count = nk_session_enum_instances(list, NK_MAX_INSTANCES);
    int closed = 0;
    for (int i = 0; i < count; i++) {
        if (nk_session_close_pid(sess, list[i].pid)) closed++;
    }
    return closed;
}

bool nk_session_launch_instance(wchar_t *err_buf, size_t err_cap) {
    wchar_t local_app[MAX_PATH] = { 0 };
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH) == 0) {
        if (err_buf && err_cap > 0) wcscpy_s(err_buf, err_cap, L"LOCALAPPDATA not found.");
        return false;
    }

    wchar_t search_pat[MAX_PATH];
    swprintf(search_pat, MAX_PATH, L"%s\\Roblox\\Versions\\version-*", local_app);

    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(search_pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) {
        if (err_buf && err_cap > 0) wcscpy_s(err_buf, err_cap, L"Roblox installation not found.");
        return false;
    }

    wchar_t exe_path[MAX_PATH] = { 0 };
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            wchar_t cand[MAX_PATH];
            swprintf(cand, MAX_PATH, L"%s\\Roblox\\Versions\\%s\\%s", local_app, fd.cFileName, NK_TARGET_PROCESS);
            if (GetFileAttributesW(cand) != INVALID_FILE_ATTRIBUTES) {
                wcscpy_s(exe_path, MAX_PATH, cand);
                break;
            }
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);

    if (exe_path[0] == L'\0') {
        if (err_buf && err_cap > 0) wcscpy_s(err_buf, err_cap, L"RobloxPlayerBeta.exe not found.");
        return false;
    }

    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessW(exe_path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        if (err_buf && err_cap > 0) swprintf(err_buf, err_cap, L"Launch failed (err=%lu).", GetLastError());
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

void nk_session_detach(nk_session_t *sess) {
    if (!sess) return;
    if (sess->h_process) {
        CloseHandle(sess->h_process);
        sess->h_process = NULL;
    }
    sess->pid      = 0;
    sess->attached = false;
    sess->is_x64   = false;
}

bool nk_session_encrypt_payload(
    const BYTE *plain,
    DWORD plain_len,
    BYTE **out_buf,
    DWORD *out_len,
    wchar_t *err_buf,
    size_t err_cap
) {
    if (!plain || plain_len == 0 || !out_buf || !out_len) return false;
    *out_buf = NULL;
    *out_len = 0;

    BCRYPT_ALG_HANDLE h_alg = NULL;
    BCRYPT_KEY_HANDLE h_key = NULL;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&h_alg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (status < 0) {
        if (err_buf) swprintf(err_buf, err_cap, L"BCryptOpenAlgorithmProvider failed: 0x%08lX", (ULONG)status);
        return false;
    }

    status = BCryptSetProperty(
        h_alg,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        sizeof(BCRYPT_CHAIN_MODE_GCM),
        0
    );
    if (status < 0) {
        if (err_buf) swprintf(err_buf, err_cap, L"BCryptSetProperty(GCM) failed: 0x%08lX", (ULONG)status);
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return false;
    }

    BYTE key_bytes[32];
    BYTE iv[12];
    BCryptGenRandom(NULL, key_bytes, sizeof(key_bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    BCryptGenRandom(NULL, iv, sizeof(iv), BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    status = BCryptGenerateSymmetricKey(h_alg, &h_key, NULL, 0, key_bytes, sizeof(key_bytes), 0);
    if (status < 0) {
        if (err_buf) swprintf(err_buf, err_cap, L"BCryptGenerateSymmetricKey failed: 0x%08lX", (ULONG)status);
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return false;
    }

    BYTE tag[16];
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
    BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
    auth_info.pbNonce = iv;
    auth_info.cbNonce = sizeof(iv);
    auth_info.pbTag   = tag;
    auth_info.cbTag   = sizeof(tag);

    DWORD cipher_len = 0;
    status = BCryptEncrypt(h_key, (PUCHAR)plain, plain_len, &auth_info, NULL, 0, NULL, 0, &cipher_len, 0);
    if (status < 0) {
        if (err_buf) swprintf(err_buf, err_cap, L"BCryptEncrypt(size) failed: 0x%08lX", (ULONG)status);
        BCryptDestroyKey(h_key);
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return false;
    }

    // Output layout: [12-byte IV][16-byte GCM Tag][Ciphertext]
    DWORD total_len = sizeof(iv) + sizeof(tag) + cipher_len;
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, total_len);
    if (!buf) {
        BCryptDestroyKey(h_key);
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return false;
    }

    CopyMemory(buf, iv, sizeof(iv));
    DWORD written = 0;
    status = BCryptEncrypt(
        h_key, (PUCHAR)plain, plain_len, &auth_info,
        NULL, 0, buf + sizeof(iv) + sizeof(tag), cipher_len, &written, 0
    );
    CopyMemory(buf + sizeof(iv), tag, sizeof(tag));

    SecureZeroMemory(key_bytes, sizeof(key_bytes));
    BCryptDestroyKey(h_key);
    BCryptCloseAlgorithmProvider(h_alg, 0);

    if (status < 0) {
        HeapFree(GetProcessHeap(), 0, buf);
        if (err_buf) swprintf(err_buf, err_cap, L"BCryptEncrypt failed: 0x%08lX", (ULONG)status);
        return false;
    }

    *out_buf = buf;
    *out_len = sizeof(iv) + sizeof(tag) + written;
    return true;
}
