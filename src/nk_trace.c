// NexusKing/src/nk_trace.c
// C11 | Win32 | x64 — Attach-triggered process snapshot, persistent execution logger,
// named-pipe runtime receiver, and static/dynamic code reconstruction tracer

#include "nk_trace.h"
#include <tlhelp32.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define NK_ARR_LEN(a) (sizeof(a) / sizeof((a)[0]))

static void nk_trace_write_handle(HANDLE hf, const char *buf, DWORD len) {
    if (hf == INVALID_HANDLE_VALUE || !buf || len == 0) return;
    DWORD written = 0;
    WriteFile(hf, buf, len, &written, NULL);
}

static void nk_trace_write_fmt(HANDLE hf, const char *fmt, ...) {
    if (hf == INVALID_HANDLE_VALUE || !fmt) return;
    char stack_buf[2048];
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(stack_buf, sizeof(stack_buf), fmt, args);
    va_end(args);
    if (n > 0) {
        DWORD len = (n < (int)sizeof(stack_buf)) ? (DWORD)n : (DWORD)(sizeof(stack_buf) - 1);
        nk_trace_write_handle(hf, stack_buf, len);
    }
}

static void nk_trace_lock(nk_trace_t *tr) {
    if (tr && tr->cs_init) EnterCriticalSection(&tr->cs);
}

static void nk_trace_unlock(nk_trace_t *tr) {
    if (tr && tr->cs_init) LeaveCriticalSection(&tr->cs);
}

static bool nk_trace_sha256_hex(const BYTE *data, DWORD len, char out_hex[65]) {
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

    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = hex[(digest[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = hex[digest[i] & 0xF];
    }
    out_hex[64] = '\0';
    return true;
}

static void nk_trace_snapshot_process(nk_trace_t *tr, HANDLE h_process, DWORD pid) {
    if (!tr || tr->h_file == INVALID_HANDLE_VALUE) return;

    nk_trace_write_fmt(tr->h_file, "  [PROCESS SNAPSHOT PID=%lu]\r\n", pid);

    // 1. Module enumeration
    HANDLE snap_mod = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap_mod != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me;
        me.dwSize = sizeof(me);
        DWORD mod_count = 0;
        if (Module32FirstW(snap_mod, &me)) {
            do {
                mod_count++;
                if (mod_count <= 48) {
                    char u8_name[128] = { 0 };
                    char u8_path[MAX_PATH] = { 0 };
                    WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1, u8_name, sizeof(u8_name), NULL, NULL);
                    WideCharToMultiByte(CP_UTF8, 0, me.szExePath, -1, u8_path, sizeof(u8_path), NULL, NULL);
                    nk_trace_write_fmt(
                        tr->h_file,
                        "    [MOD %02lu] base=0x%p size=0x%08lX name=%s path=%s\r\n",
                        mod_count, (void *)me.modBaseAddr, me.modBaseSize, u8_name, u8_path
                    );
                }
            } while (Module32NextW(snap_mod, &me));
        }
        CloseHandle(snap_mod);
        nk_trace_write_fmt(tr->h_file, "    [MOD_TOTAL] %lu\r\n", mod_count);
    } else {
        nk_trace_write_fmt(tr->h_file, "    [MOD_ERR] CreateToolhelp32Snapshot failed (err=%lu)\r\n", GetLastError());
    }

    // 2. Thread enumeration
    HANDLE snap_thr = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap_thr != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te;
        te.dwSize = sizeof(te);
        DWORD thr_count = 0;
        if (Thread32First(snap_thr, &te)) {
            do {
                if (te.th32OwnerProcessID == pid) {
                    thr_count++;
                    if (thr_count <= 32) {
                        nk_trace_write_fmt(
                            tr->h_file,
                            "    [THREAD %02lu] tid=%lu prio=%ld\r\n",
                            thr_count, te.th32ThreadID, te.tpBasePri
                        );
                    }
                }
            } while (Thread32Next(snap_thr, &te));
        }
        CloseHandle(snap_thr);
        nk_trace_write_fmt(tr->h_file, "    [THREAD_TOTAL] %lu\r\n", thr_count);
    }

    // 3. Virtual memory region summary
    if (h_process) {
        MEMORY_BASIC_INFORMATION mbi;
        BYTE *addr = NULL;
        DWORD commit_regions = 0;
        DWORD exec_regions = 0;
        SIZE_T total_commit = 0;

        while (VirtualQueryEx(h_process, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            if (mbi.State == MEM_COMMIT) {
                commit_regions++;
                total_commit += mbi.RegionSize;
                if (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) {
                    exec_regions++;
                }
            }
            BYTE *next = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
            if (next <= addr) break;
            addr = next;
        }
        nk_trace_write_fmt(
            tr->h_file,
            "    [MEM_SUMMARY] committed_regions=%lu exec_regions=%lu total_committed=%llu KB\r\n",
            commit_regions, exec_regions, (unsigned long long)(total_commit / 1024)
        );
    }
}

static void nk_trace_scan_loader_callsites(nk_trace_t *tr, const char *src, DWORD len) {
    static const char *const k_patterns[] = {
        "loadstring(", "load(", "getfenv(", "setfenv(", "dofile(",
        "string.char(", "table.concat(", "bit32.", "HttpGet"
    };
    DWORD line = 1;
    DWORD hits = 0;

    for (DWORD i = 0; i < len; i++) {
        if (src[i] == '\n') {
            line++;
            continue;
        }
        for (size_t p = 0; p < NK_ARR_LEN(k_patterns); p++) {
            size_t plen = strlen(k_patterns[p]);
            if (i + plen <= len && memcmp(src + i, k_patterns[p], plen) == 0) {
                nk_trace_write_fmt(tr->h_file, "  [CALLSITE] line=%lu symbol=%s\r\n", line, k_patterns[p]);
                hits++;
                break;
            }
        }
    }
    if (hits == 0) {
        nk_trace_write_handle(tr->h_file, "  [CALLSITE] none detected\r\n", 29);
    }
}

static void nk_trace_decode_string_char(nk_trace_t *tr, const char *src, DWORD len, DWORD exec_id) {
    const char *needle = "string.char(";
    size_t nlen = strlen(needle);
    DWORD count = 0;

    for (DWORD i = 0; i + nlen < len; i++) {
        if (memcmp(src + i, needle, nlen) != 0) continue;

        DWORD j = i + (DWORD)nlen;
        char decoded[512];
        DWORD dpos = 0;
        bool valid = true;

        while (j < len && src[j] != ')' && dpos < sizeof(decoded) - 1) {
            while (j < len && (src[j] == ' ' || src[j] == '\t' || src[j] == ',' || src[j] == '\r' || src[j] == '\n')) {
                j++;
            }
            if (j >= len || src[j] == ')') break;

            char *endptr = NULL;
            long val = strtol(src + j, &endptr, 0);
            if (endptr == src + j || val < 0 || val > 255) {
                valid = false;
                break;
            }
            char ch = (char)val;
            decoded[dpos++] = (ch >= 32 && ch < 127) ? ch : '.';
            j = (DWORD)(endptr - src);
        }

        if (valid && dpos > 0 && j < len && src[j] == ')') {
            decoded[dpos] = '\0';
            nk_trace_write_fmt(tr->h_file, "  [DECODED_STRING_CHAR] offset=%lu -> \"%s\"\r\n", i, decoded);
            if (tr->h_recon_file != INVALID_HANDLE_VALUE && dpos >= 4) {
                nk_trace_write_fmt(
                    tr->h_recon_file,
                    "-- [STATIC string.char EXEC #%lu offset=%lu]\r\n-- \"%s\"\r\n",
                    exec_id, i, decoded
                );
            }
            count++;
        }
    }
    if (count == 0) {
        nk_trace_write_handle(tr->h_file, "  [DECODED_STRING_CHAR] none\r\n", 30);
    }
}

static void nk_trace_decode_byte_arrays(nk_trace_t *tr, const char *src, DWORD len, DWORD exec_id) {
    DWORD count = 0;
    for (DWORD i = 0; i < len; i++) {
        if (src[i] != '{') continue;
        DWORD j = i + 1;
        char decoded[1024];
        DWORD dpos = 0;
        DWORD items = 0;
        bool valid = true;

        while (j < len && src[j] != '}' && dpos < sizeof(decoded) - 1) {
            while (j < len && (src[j] == ' ' || src[j] == '\t' || src[j] == ',' || src[j] == '\r' || src[j] == '\n')) {
                j++;
            }
            if (j >= len || src[j] == '}') break;

            char *endptr = NULL;
            long val = strtol(src + j, &endptr, 0);
            if (endptr == src + j || val < 0 || val > 255) {
                valid = false;
                break;
            }
            char ch = (char)val;
            decoded[dpos++] = ((ch >= 32 && ch < 127) || ch == '\n' || ch == '\r' || ch == '\t') ? ch : '.';
            items++;
            j = (DWORD)(endptr - src);
        }

        if (valid && items >= 6 && j < len && src[j] == '}') {
            decoded[dpos] = '\0';
            nk_trace_write_fmt(tr->h_file, "  [DECODED_BYTE_ARRAY] offset=%lu bytes=%lu -> \"%s\"\r\n", i, items, decoded);
            if (tr->h_recon_file != INVALID_HANDLE_VALUE) {
                nk_trace_write_fmt(
                    tr->h_recon_file,
                    "-- [STATIC byte-array EXEC #%lu offset=%lu len=%lu]\r\n%s\r\n",
                    exec_id, i, items, decoded
                );
            }
            count++;
            i = j;
        }
    }
    if (count == 0) {
        nk_trace_write_handle(tr->h_file, "  [DECODED_BYTE_ARRAY] none\r\n", 29);
    }
}

static void nk_trace_decode_escapes(nk_trace_t *tr, const char *src, DWORD len) {
    char decoded[512];
    DWORD dpos = 0;
    DWORD seq_count = 0;

    for (DWORD i = 0; i < len && dpos < sizeof(decoded) - 1; i++) {
        if (src[i] == '\\' && i + 1 < len) {
            if (src[i + 1] == 'x' && i + 3 < len) {
                char hex[3] = { src[i + 2], src[i + 3], '\0' };
                char *endptr = NULL;
                long v = strtol(hex, &endptr, 16);
                if (endptr == hex + 2) {
                    decoded[dpos++] = (v >= 32 && v < 127) ? (char)v : '.';
                    seq_count++;
                    i += 3;
                    continue;
                }
            } else if (src[i + 1] >= '0' && src[i + 1] <= '9') {
                int v = 0, digits = 0;
                while (digits < 3 && i + 1 + digits < len &&
                       src[i + 1 + digits] >= '0' && src[i + 1 + digits] <= '9') {
                    v = v * 10 + (src[i + 1 + digits] - '0');
                    digits++;
                }
                if (digits > 0 && v <= 255) {
                    decoded[dpos++] = (v >= 32 && v < 127) ? (char)v : '.';
                    seq_count++;
                    i += (DWORD)digits;
                    continue;
                }
            }
        }
    }

    if (seq_count > 0) {
        decoded[dpos] = '\0';
        nk_trace_write_fmt(tr->h_file, "  [DECODED_ESCAPES] count=%lu preview=\"%s\"\r\n", seq_count, decoded);
    } else {
        nk_trace_write_handle(tr->h_file, "  [DECODED_ESCAPES] none\r\n", 26);
    }
}

static DWORD WINAPI nk_trace_pipe_thread(LPVOID param) {
    nk_trace_t *tr = (nk_trace_t *)param;
    if (!tr) return 0;

    HANDLE h_conn_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!h_conn_evt) return 0;

    while (WaitForSingleObject(tr->h_pipe_stop, 0) == WAIT_TIMEOUT) {
        HANDLE h_pipe = CreateNamedPipeW(
            tr->pipe_name,
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, 0, 16384, 0, NULL
        );
        if (h_pipe == INVALID_HANDLE_VALUE) {
            WaitForSingleObject(tr->h_pipe_stop, 250);
            continue;
        }

        OVERLAPPED ov;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = h_conn_evt;
        ResetEvent(h_conn_evt);

        BOOL connected = ConnectNamedPipe(h_pipe, &ov);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = { tr->h_pipe_stop, h_conn_evt };
                DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (wr != WAIT_OBJECT_0 + 1) {
                    CancelIo(h_pipe);
                    CloseHandle(h_pipe);
                    break;
                }
            } else if (err != ERROR_PIPE_CONNECTED) {
                CloseHandle(h_pipe);
                continue;
            }
        }

        char buf[4096];
        DWORD read_bytes = 0;
        while (WaitForSingleObject(tr->h_pipe_stop, 0) == WAIT_TIMEOUT) {
            OVERLAPPED rov;
            ZeroMemory(&rov, sizeof(rov));
            rov.hEvent = h_conn_evt;
            ResetEvent(h_conn_evt);

            BOOL ok = ReadFile(h_pipe, buf, sizeof(buf) - 1, &read_bytes, &rov);
            if (!ok) {
                DWORD rerr = GetLastError();
                if (rerr == ERROR_IO_PENDING) {
                    HANDLE waits[2] = { tr->h_pipe_stop, h_conn_evt };
                    DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                    if (wr != WAIT_OBJECT_0 + 1) {
                        CancelIo(h_pipe);
                        break;
                    }
                    if (!GetOverlappedResult(h_pipe, &rov, &read_bytes, FALSE)) break;
                } else {
                    break;
                }
            }
            if (read_bytes == 0) break;
            buf[read_bytes] = '\0';

            nk_trace_lock(tr);
            if (tr->enabled && tr->h_file != INVALID_HANDLE_VALUE) {
                nk_trace_write_fmt(tr->h_file, "  [RUNTIME_PIPE] %s\r\n", buf);
                FlushFileBuffers(tr->h_file);
                tr->event_count++;
            }
            if (tr->enabled && tr->h_recon_file != INVALID_HANDLE_VALUE) {
                nk_trace_write_handle(tr->h_recon_file, buf, read_bytes);
                nk_trace_write_handle(tr->h_recon_file, "\r\n", 2);
                FlushFileBuffers(tr->h_recon_file);
                tr->recon_count++;
            }
            nk_trace_unlock(tr);
        }

        DisconnectNamedPipe(h_pipe);
        CloseHandle(h_pipe);
    }

    CloseHandle(h_conn_evt);
    return 0;
}

static void nk_trace_stop_pipe(nk_trace_t *tr) {
    if (!tr) return;
    if (tr->h_pipe_stop) SetEvent(tr->h_pipe_stop);
    if (tr->h_pipe_thread) {
        WaitForSingleObject(tr->h_pipe_thread, 2000);
        CloseHandle(tr->h_pipe_thread);
        tr->h_pipe_thread = NULL;
    }
    if (tr->h_pipe_stop) {
        CloseHandle(tr->h_pipe_stop);
        tr->h_pipe_stop = NULL;
    }
}

bool nk_trace_init(nk_trace_t *tr) {
    if (!tr) return false;
    ZeroMemory(tr, sizeof(*tr));
    tr->h_file       = INVALID_HANDLE_VALUE;
    tr->h_recon_file = INVALID_HANDLE_VALUE;
    InitializeCriticalSection(&tr->cs);
    tr->cs_init = true;
    tr->enabled = true;

    CreateDirectoryW(L"logs", NULL);

    SYSTEMTIME st;
    GetLocalTime(&st);
    swprintf(
        tr->log_path, NK_ARR_LEN(tr->log_path),
        L"logs\\nk_trace_%04u%02u%02u_%02u%02u%02u.log",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    );

    tr->h_file = CreateFileW(
        tr->log_path,
        GENERIC_WRITE,
        FILE_SHARE_READ,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (tr->h_file == INVALID_HANDLE_VALUE) {
        tr->enabled = false;
        return false;
    }

    nk_trace_write_fmt(
        tr->h_file,
        "============================================================\r\n"
        "NEXUSKING EXECUTION & RECONSTRUCTION TRACE\r\n"
        "Started: %04u-%02u-%02u %02u:%02u:%02u.%03u\r\n"
        "============================================================\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
    );
    FlushFileBuffers(tr->h_file);
    return true;
}

bool nk_trace_on_attach(nk_trace_t *tr, HANDLE h_process, DWORD pid, bool is_x64) {
    if (!tr) return false;

    nk_trace_on_detach(tr);

    nk_trace_lock(tr);
    CreateDirectoryW(L"logs", NULL);

    SYSTEMTIME st;
    GetLocalTime(&st);

    if (tr->h_file != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(tr->h_file);
        CloseHandle(tr->h_file);
        tr->h_file = INVALID_HANDLE_VALUE;
    }

    swprintf(
        tr->log_path, NK_ARR_LEN(tr->log_path),
        L"logs\\nk_attach_%lu_%04u%02u%02u_%02u%02u%02u.log",
        pid, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    );
    swprintf(
        tr->recon_path, NK_ARR_LEN(tr->recon_path),
        L"logs\\nk_recon_%lu_%04u%02u%02u_%02u%02u%02u.lua",
        pid, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    );
    swprintf(
        tr->pipe_name, NK_ARR_LEN(tr->pipe_name),
        L"\\\\.\\pipe\\NexusKingTrace_%lu",
        pid
    );

    tr->h_file = CreateFileW(
        tr->log_path, GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
    );
    tr->h_recon_file = CreateFileW(
        tr->recon_path, GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
    );

    tr->attached_pid  = pid;
    tr->attach_active = (tr->h_file != INVALID_HANDLE_VALUE);

    if (tr->h_file != INVALID_HANDLE_VALUE) {
        nk_trace_write_fmt(
            tr->h_file,
            "============================================================\r\n"
            "NEXUSKING ATTACH-SESSION EXECUTION & RECONSTRUCTION TRACE\r\n"
            "Started    : %04u-%02u-%02u %02u:%02u:%02u.%03u\r\n"
            "Target PID : %lu (%s)\r\n"
            "Pipe URI   : \\\\.\\pipe\\NexusKingTrace_%lu\r\n"
            "============================================================\r\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            pid, is_x64 ? "x64" : "x86", pid
        );
        nk_trace_snapshot_process(tr, h_process, pid);
        FlushFileBuffers(tr->h_file);
    }

    if (tr->h_recon_file != INVALID_HANDLE_VALUE) {
        nk_trace_write_fmt(
            tr->h_recon_file,
            "-- NexusKing Reconstructed Code Stream\r\n"
            "-- Target PID: %lu (%s) | Started: %04u-%02u-%02u %02u:%02u:%02u\r\n\r\n",
            pid, is_x64 ? "x64" : "x86",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        );
        FlushFileBuffers(tr->h_recon_file);
    }

    tr->h_pipe_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (tr->h_pipe_stop) {
        tr->h_pipe_thread = CreateThread(NULL, 0, nk_trace_pipe_thread, tr, 0, NULL);
    }

    nk_trace_unlock(tr);
    return tr->attach_active;
}

void nk_trace_on_detach(nk_trace_t *tr) {
    if (!tr) return;
    nk_trace_stop_pipe(tr);

    nk_trace_lock(tr);
    if (tr->attach_active && tr->h_file != INVALID_HANDLE_VALUE) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        nk_trace_write_fmt(
            tr->h_file,
            "============================================================\r\n"
            "Detached PID %lu at %04u-%02u-%02u %02u:%02u:%02u.%03u | Events=%lu | Execs=%lu | Recon=%lu\r\n"
            "============================================================\r\n",
            tr->attached_pid,
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            tr->event_count, tr->exec_count, tr->recon_count
        );
        FlushFileBuffers(tr->h_file);
    }
    if (tr->h_recon_file != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(tr->h_recon_file);
        CloseHandle(tr->h_recon_file);
        tr->h_recon_file = INVALID_HANDLE_VALUE;
    }
    tr->attach_active = false;
    tr->attached_pid  = 0;
    nk_trace_unlock(tr);
}

void nk_trace_close(nk_trace_t *tr) {
    if (!tr) return;
    nk_trace_on_detach(tr);

    nk_trace_lock(tr);
    if (tr->h_file != INVALID_HANDLE_VALUE) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        nk_trace_write_fmt(
            tr->h_file,
            "============================================================\r\n"
            "Session Closed: %04u-%02u-%02u %02u:%02u:%02u.%03u | Events=%lu | Execs=%lu | Recon=%lu\r\n"
            "============================================================\r\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            tr->event_count, tr->exec_count, tr->recon_count
        );
        FlushFileBuffers(tr->h_file);
        CloseHandle(tr->h_file);
        tr->h_file = INVALID_HANDLE_VALUE;
    }
    nk_trace_unlock(tr);

    if (tr->cs_init) {
        DeleteCriticalSection(&tr->cs);
        tr->cs_init = false;
    }
}

void nk_trace_log_line(nk_trace_t *tr, const wchar_t *level, const wchar_t *msg) {
    if (!tr || !tr->enabled || !msg) return;

    SYSTEMTIME st;
    GetLocalTime(&st);
    DWORD tid = GetCurrentThreadId();

    char u8_lvl[32] = "INFO";
    if (level) WideCharToMultiByte(CP_UTF8, 0, level, -1, u8_lvl, sizeof(u8_lvl), NULL, NULL);

    int mlen = WideCharToMultiByte(CP_UTF8, 0, msg, -1, NULL, 0, NULL, NULL);
    char *u8_msg = (char *)HeapAlloc(GetProcessHeap(), 0, mlen > 0 ? mlen : 1);
    if (!u8_msg) return;
    WideCharToMultiByte(CP_UTF8, 0, msg, -1, u8_msg, mlen, NULL, NULL);

    nk_trace_lock(tr);
    if (tr->h_file != INVALID_HANDLE_VALUE) {
        nk_trace_write_fmt(
            tr->h_file,
            "[%04u-%02u-%02u %02u:%02u:%02u.%03u] [TID:%lu] [%s] %s\r\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            tid, u8_lvl, u8_msg
        );
        tr->event_count++;
        FlushFileBuffers(tr->h_file);
    }
    nk_trace_unlock(tr);

    HeapFree(GetProcessHeap(), 0, u8_msg);
}

void nk_trace_append_reconstructed(nk_trace_t *tr, const char *tag, DWORD exec_id, const char *code, DWORD len) {
    if (!tr || !tr->enabled || !code || len == 0) return;

    nk_trace_lock(tr);
    if (tr->h_recon_file != INVALID_HANDLE_VALUE) {
        nk_trace_write_fmt(
            tr->h_recon_file,
            "-- [RECONSTRUCTED #%lu | %s | %lu B]\r\n",
            exec_id, tag ? tag : "CHUNK", len
        );
        nk_trace_write_handle(tr->h_recon_file, code, len);
        nk_trace_write_handle(tr->h_recon_file, "\r\n\r\n", 4);
        FlushFileBuffers(tr->h_recon_file);
        tr->recon_count++;
    }
    nk_trace_unlock(tr);
}

void nk_trace_record_execution(
    nk_trace_t *tr,
    DWORD target_pid,
    bool is_x64,
    const wchar_t *tab_name,
    const char *utf8_src,
    DWORD src_len,
    bool encrypted,
    DWORD enc_len
) {
    if (!tr || !tr->enabled || !utf8_src) return;

    char u8_tab[128] = "unknown.lua";
    if (tab_name) WideCharToMultiByte(CP_UTF8, 0, tab_name, -1, u8_tab, sizeof(u8_tab), NULL, NULL);

    char sha256[65] = "unavailable";
    nk_trace_sha256_hex((const BYTE *)utf8_src, src_len, sha256);

    SYSTEMTIME st;
    GetLocalTime(&st);

    nk_trace_lock(tr);
    if (tr->h_file != INVALID_HANDLE_VALUE) {
        tr->exec_count++;
        DWORD eid = tr->exec_count;

        nk_trace_write_fmt(
            tr->h_file,
            "\r\n--- [EXECUTION #%lu] %04u-%02u-%02u %02u:%02u:%02u.%03u ---\r\n"
            "  Target PID   : %lu (%s)\r\n"
            "  Source Tab   : %s\r\n"
            "  Raw Bytes    : %lu\r\n"
            "  SHA-256      : %s\r\n"
            "  Encryption   : %s (wire=%lu B)\r\n"
            "  [STATIC RECONSTRUCTION PASS]\r\n",
            eid,
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            target_pid, is_x64 ? "x64" : "x86",
            u8_tab, src_len, sha256,
            encrypted ? "AES-256-GCM" : "Plaintext", enc_len
        );

        nk_trace_scan_loader_callsites(tr, utf8_src, src_len);
        nk_trace_decode_string_char(tr, utf8_src, src_len, eid);
        nk_trace_decode_byte_arrays(tr, utf8_src, src_len, eid);
        nk_trace_decode_escapes(tr, utf8_src, src_len);

        nk_trace_write_handle(tr->h_file, "  [BEGIN RAW SOURCE]\r\n", 22);
        nk_trace_write_handle(tr->h_file, utf8_src, src_len);
        nk_trace_write_handle(tr->h_file, "\r\n  [END RAW SOURCE]\r\n", 22);

        tr->event_count++;
        FlushFileBuffers(tr->h_file);
        if (tr->h_recon_file != INVALID_HANDLE_VALUE) {
            FlushFileBuffers(tr->h_recon_file);
        }
    }
    nk_trace_unlock(tr);
}

bool nk_trace_build_instrumented_lua(
    const char *utf8_src,
    DWORD src_len,
    DWORD exec_id,
    DWORD target_pid,
    char **out_buf,
    DWORD *out_len
) {
    if (!utf8_src || src_len == 0 || !out_buf || !out_len) return false;
    *out_buf = NULL;
    *out_len = 0;

    char prologue[2560];
    int plen = snprintf(
        prologue, sizeof(prologue),
        "-- [NexusKing Runtime Reconstruction Tracer #%lu | PID %lu]\n"
        "local __nk_seq = 0\n"
        "local __nk_pipe = '\\\\\\\\.\\\\pipe\\\\NexusKingTrace_%lu'\n"
        "local __nk_orig_loadstring = loadstring\n"
        "local __nk_orig_load = load\n"
        "local __nk_orig_char = string.char\n"
        "local __nk_orig_concat = table.concat\n"
        "local __nk_orig_pcall = pcall\n"
        "local function __nk_emit(tag, val)\n"
        "    __nk_seq = __nk_seq + 1\n"
        "    local s = tostring(val)\n"
        "    local line = string.format('-- [EXEC #%lu SEQ %%d | %%s]\\n%%s\\n', __nk_seq, tag, s)\n"
        "    if appendfile then pcall(appendfile, 'nk_runtime_recon.lua', line) end\n"
        "    if rconsoleprint then rconsoleprint('[NK_TRACE] ' .. tag .. ': ' .. s .. '\\n') end\n"
        "    if io and io.open then\n"
        "        local ok, fh = pcall(io.open, __nk_pipe, 'wb')\n"
        "        if ok and fh then fh:write(line); fh:close() end\n"
        "    end\n"
        "end\n"
        "if __nk_orig_loadstring then\n"
        "    loadstring = function(chunk, chunkname)\n"
        "        __nk_emit('LOADSTRING', chunk)\n"
        "        return __nk_orig_loadstring(chunk, chunkname)\n"
        "    end\n"
        "end\n"
        "if __nk_orig_load then\n"
        "    load = function(chunk, chunkname, mode, env)\n"
        "        if type(chunk) == 'string' then __nk_emit('LOAD', chunk) end\n"
        "        return __nk_orig_load(chunk, chunkname, mode, env)\n"
        "    end\n"
        "end\n"
        "string.char = function(...)\n"
        "    local r = __nk_orig_char(...)\n"
        "    if #r >= 4 then __nk_emit('STR_CHAR', r) end\n"
        "    return r\n"
        "end\n"
        "table.concat = function(t, sep, i, j)\n"
        "    local r = __nk_orig_concat(t, sep, i, j)\n"
        "    if type(r) == 'string' and #r >= 16 then __nk_emit('CONCAT', r) end\n"
        "    return r\n"
        "end\n"
        "pcall = function(fn, ...)\n"
        "    local ok, a, b, c, d = __nk_orig_pcall(fn, ...)\n"
        "    if not ok and type(a) == 'string' then __nk_emit('PCALL_ERR', a) end\n"
        "    return ok, a, b, c, d\n"
        "end\n\n",
        exec_id, target_pid, target_pid, exec_id
    );
    if (plen <= 0 || plen >= (int)sizeof(prologue)) return false;

    DWORD total = (DWORD)plen + src_len;
    char *buf = (char *)HeapAlloc(GetProcessHeap(), 0, total + 1);
    if (!buf) return false;

    CopyMemory(buf, prologue, (DWORD)plen);
    CopyMemory(buf + plen, utf8_src, src_len);
    buf[total] = '\0';

    *out_buf = buf;
    *out_len = total;
    return true;
}

void nk_trace_open_log_viewer(const nk_trace_t *tr) {
    if (!tr || tr->log_path[0] == L'\0') return;
    wchar_t cmd[MAX_PATH + 32];
    swprintf(cmd, NK_ARR_LEN(cmd), L"notepad.exe \"%s\"", tr->log_path);

    STARTUPINFOW si = { 0 };
    PROCESS_INFORMATION pi = { 0 };
    si.cb = sizeof(si);
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}
