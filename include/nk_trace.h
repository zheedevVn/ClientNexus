// NexusKing/include/nk_trace.h
// C11 | Win32 | x64 — Full execution process recorder, attach-triggered logger, and code reconstruction tracer

#ifndef NK_TRACE_H
#define NK_TRACE_H

#include <windows.h>
#include <stdbool.h>
#include <stddef.h>

typedef struct nk_trace {
    HANDLE           h_file;
    HANDLE           h_recon_file;
    HANDLE           h_pipe_thread;
    HANDLE           h_pipe_stop;
    CRITICAL_SECTION cs;
    bool             cs_init;
    bool             enabled;
    bool             attach_active;
    DWORD            attached_pid;
    DWORD            event_count;
    DWORD            exec_count;
    DWORD            recon_count;
    wchar_t          log_path[MAX_PATH];
    wchar_t          recon_path[MAX_PATH];
    wchar_t          pipe_name[128];
} nk_trace_t;

// Initializes the persistent trace log file under logs\nk_trace_*.log.
bool nk_trace_init(nk_trace_t *tr);

// Flushes and closes all active trace/reconstruction files and stops the pipe listener.
void nk_trace_close(nk_trace_t *tr);

// Triggered automatically on Attach: rotates/creates attach-session log & reconstruction files,
// snapshots target process modules/threads/memory regions, and starts the runtime pipe listener.
bool nk_trace_on_attach(nk_trace_t *tr, HANDLE h_process, DWORD pid, bool is_x64);

// Triggered on Detach: stops the runtime pipe listener, writes detach summary, closes recon file.
void nk_trace_on_detach(nk_trace_t *tr);

// Appends a timestamped UTF-8 log line to the active trace file (thread-safe).
void nk_trace_log_line(nk_trace_t *tr, const wchar_t *level, const wchar_t *msg);

// Appends a reconstructed code block to the companion nk_recon_*.lua file (thread-safe).
void nk_trace_append_reconstructed(nk_trace_t *tr, const char *tag, DWORD exec_id, const char *code, DWORD len);

// Records a complete execution process snapshot: session metadata, SHA-256 digest,
// static deobfuscation pass (callsites, string.char, byte arrays, escapes), and raw source.
void nk_trace_record_execution(
    nk_trace_t *tr,
    DWORD target_pid,
    bool is_x64,
    const wchar_t *tab_name,
    const char *utf8_src,
    DWORD src_len,
    bool encrypted,
    DWORD enc_len
);

// Builds an instrumented Lua wrapper around utf8_src that hooks dynamic loaders
// and string builders (load, loadstring, string.char, string.byte, table.concat, pcall)
// to capture runtime-reconstructed code. Caller must free *out_buf with HeapFree.
bool nk_trace_build_instrumented_lua(
    const char *utf8_src,
    DWORD src_len,
    DWORD exec_id,
    DWORD target_pid,
    char **out_buf,
    DWORD *out_len
);

// Opens the active trace log file in Notepad for inspection.
void nk_trace_open_log_viewer(const nk_trace_t *tr);

#endif // NK_TRACE_H
