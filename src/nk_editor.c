// NexusKing/src/nk_editor.c
// C11 | Win32 | x64 — Lua syntax highlighter, tab buffer manager, and file/exec actions

#include "nk_editor.h"
#include "nk_branding.h"
#include <richedit.h>
#include <commdlg.h>
#include <wctype.h>

static WNDPROC g_orig_edit_proc = NULL;
static WNDPROC g_orig_lic_proc  = NULL;

static const wchar_t *k_default_snippets[NK_DOC_TAB_COUNT] = {
    L"-- NexusKing Execution Environment\r\n"
    L"-- Target: RobloxPlayerBeta.exe (x64)\r\n\r\n"
    L"local Players = game:GetService(\"Players\")\r\n"
    L"local LocalPlayer = Players.LocalPlayer\r\n\r\n"
    L"if LocalPlayer then\r\n"
    L"    print(\"[NexusKing] Session active:\", LocalPlayer.Name)\r\n"
    L"end\r\n",

    L"-- Session Initialization\r\n"
    L"local RunService = game:GetService(\"RunService\")\r\n"
    L"print(\"[NexusKing] Heartbeat bound:\", RunService:IsClient())\r\n",

    L"-- Utility Hooks\r\n"
    L"local Workspace = game:GetService(\"Workspace\")\r\n"
    L"print(\"[NexusKing] Workspace children:\", #Workspace:GetChildren())\r\n"
};

static LRESULT CALLBACK nk_nocopy_edit_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_COPY || msg == WM_CUT || msg == WM_CONTEXTMENU) {
        return 0;
    }
    if (msg == WM_KEYDOWN && (GetKeyState(VK_CONTROL) & 0x8000)) {
        if (wparam == 'C' || wparam == 'X' || wparam == VK_INSERT) return 0;
    }
    WNDPROC orig = (GetDlgCtrlID(hwnd) == 102) ? g_orig_lic_proc : g_orig_edit_proc;
    if (msg == WM_PAINT && GetDlgCtrlID(hwnd) == 102 && GetWindowTextLengthW(hwnd) == 0) {
        LRESULT r = CallWindowProcW(orig, hwnd, msg, wparam, lparam);
        HDC hdc = GetDC(hwnd);
        if (hdc) {
            RECT rc;
            GetClientRect(hwnd, &rc);
            HFONT hf = (HFONT)SendMessageW(hwnd, WM_GETFONT, 0, 0);
            HFONT old = hf ? (HFONT)SelectObject(hdc, hf) : NULL;
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, NK_COL_TEXT_MUTED);
            DrawTextW(hdc, L"NK-XXXX-XXXX-XXXX", -1, &rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            if (old) SelectObject(hdc, old);
            ReleaseDC(hwnd, hdc);
        }
        return r;
    }
    return CallWindowProcW(orig, hwnd, msg, wparam, lparam);
}

void nk_editor_attach_nocopy(HWND hwnd, bool is_license_edit) {
    if (!hwnd) return;
    WNDPROC prev = (WNDPROC)SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)nk_nocopy_edit_proc);
    if (is_license_edit) g_orig_lic_proc = prev;
    else g_orig_edit_proc = prev;
}

static wchar_t *nk_wcsdup_heap(const wchar_t *src) {
    size_t len = wcslen(src);
    wchar_t *dst = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(wchar_t));
    if (dst) CopyMemory(dst, src, (len + 1) * sizeof(wchar_t));
    return dst;
}

void nk_editor_init_tabs(nk_ui_state_t *ui) {
    for (int i = 0; i < NK_DOC_TAB_COUNT; i++) {
        ui->tab_buffers[i] = nk_wcsdup_heap(k_default_snippets[i]);
    }
}

void nk_editor_free_tabs(nk_ui_state_t *ui) {
    for (int i = 0; i < NK_DOC_TAB_COUNT; i++) {
        if (ui->tab_buffers[i]) {
            HeapFree(GetProcessHeap(), 0, ui->tab_buffers[i]);
            ui->tab_buffers[i] = NULL;
        }
    }
}

void nk_editor_save_active_tab(nk_ui_state_t *ui) {
    if (!ui->h_editor) return;
    int idx = ui->active_doc_tab;
    int len = GetWindowTextLengthW(ui->h_editor);
    wchar_t *buf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(wchar_t));
    if (!buf) return;
    GetWindowTextW(ui->h_editor, buf, len + 1);
    if (ui->tab_buffers[idx]) HeapFree(GetProcessHeap(), 0, ui->tab_buffers[idx]);
    ui->tab_buffers[idx] = buf;
}

void nk_editor_switch_tab(nk_ui_state_t *ui, int new_idx) {
    if (new_idx < 0 || new_idx >= NK_DOC_TAB_COUNT || new_idx == ui->active_doc_tab) return;
    nk_editor_save_active_tab(ui);
    ui->active_doc_tab = new_idx;
    if (ui->h_editor && ui->tab_buffers[new_idx]) {
        SetWindowTextW(ui->h_editor, ui->tab_buffers[new_idx]);
        nk_ui_highlight_lua(ui);
    }
    InvalidateRect(ui->hwnd, NULL, FALSE);
}

void nk_editor_open_file(nk_ui_state_t *ui) {
    wchar_t path[MAX_PATH] = { 0 };
    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ui->hwnd;
    ofn.lpstrFilter = L"Lua Scripts (*.lua)\0*.lua\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile   = path;
    ofn.nMaxFile    = MAX_PATH;
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) return;

    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[ERR] Failed to open file (err=%lu).", GetLastError());
        return;
    }

    DWORD sz = GetFileSize(hf, NULL);
    if (sz > 0 && sz <= (16 * 1024 * 1024)) {
        char *utf8 = (char *)HeapAlloc(GetProcessHeap(), 0, sz + 1);
        DWORD read_bytes = 0;
        if (utf8 && ReadFile(hf, utf8, sz, &read_bytes, NULL)) {
            utf8[read_bytes] = '\0';
            int wlen = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
            wchar_t *wbuf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, wlen * sizeof(wchar_t));
            if (wbuf) {
                MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wbuf, wlen);
                SetWindowTextW(ui->h_editor, wbuf);
                nk_editor_save_active_tab(ui);
                nk_ui_highlight_lua(ui);
                nk_ui_log(ui, NK_COL_TEXT_SECONDARY, L"[INFO] Loaded %s (%lu bytes).", path, read_bytes);
                HeapFree(GetProcessHeap(), 0, wbuf);
            }
        }
        if (utf8) HeapFree(GetProcessHeap(), 0, utf8);
    }
    CloseHandle(hf);
}

void nk_editor_save_file(nk_ui_state_t *ui) {
    wchar_t path[MAX_PATH] = L"script.lua";
    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ui->hwnd;
    ofn.lpstrFilter = L"Lua Scripts (*.lua)\0*.lua\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile   = path;
    ofn.nMaxFile    = MAX_PATH;
    ofn.lpstrDefExt = L"lua";
    ofn.Flags       = OFN_OVERWRITEPROMPT;
    if (!GetSaveFileNameW(&ofn)) return;

    nk_editor_save_active_tab(ui);
    const wchar_t *wtxt = ui->tab_buffers[ui->active_doc_tab];
    if (!wtxt) return;

    int utf8_len = WideCharToMultiByte(CP_UTF8, 0, wtxt, -1, NULL, 0, NULL, NULL);
    char *utf8 = (char *)HeapAlloc(GetProcessHeap(), 0, utf8_len);
    if (!utf8) return;
    WideCharToMultiByte(CP_UTF8, 0, wtxt, -1, utf8, utf8_len, NULL, NULL);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hf, utf8, (DWORD)(utf8_len > 0 ? utf8_len - 1 : 0), &written, NULL);
        CloseHandle(hf);
        nk_ui_log(ui, NK_COL_STATUS_READY, L"[INFO] Saved %s (%lu bytes).", path, written);
    } else {
        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[ERR] Save failed (err=%lu).", GetLastError());
    }
    HeapFree(GetProcessHeap(), 0, utf8);
}

void nk_editor_package_bundle(nk_ui_state_t *ui) {
    wchar_t path[MAX_PATH] = L"nexusking_bundle.nkpkg";
    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ui->hwnd;
    ofn.lpstrFilter = L"NexusKing Package (*.nkpkg)\0*.nkpkg\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile   = path;
    ofn.nMaxFile    = MAX_PATH;
    ofn.lpstrDefExt = L"nkpkg";
    ofn.Flags       = OFN_OVERWRITEPROMPT;
    if (!GetSaveFileNameW(&ofn)) return;

    nk_editor_save_active_tab(ui);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[ERR] Package failed (err=%lu).", GetLastError());
        return;
    }

    static const char *k_names[NK_DOC_TAB_COUNT] = {
        "main.lua", "session_init.lua", "utility_hooks.lua"
    };
    const char magic[6] = { 'N', 'K', 'P', 'K', 'G', '1' };
    DWORD count = NK_DOC_TAB_COUNT, written = 0, total_bytes = 0;
    WriteFile(hf, magic, 6, &written, NULL);
    WriteFile(hf, &count, sizeof(count), &written, NULL);

    for (int i = 0; i < NK_DOC_TAB_COUNT; i++) {
        const wchar_t *wtxt = ui->tab_buffers[i] ? ui->tab_buffers[i] : L"";
        int utf8_len = WideCharToMultiByte(CP_UTF8, 0, wtxt, -1, NULL, 0, NULL, NULL);
        char *utf8 = (char *)HeapAlloc(GetProcessHeap(), 0, utf8_len > 0 ? utf8_len : 1);
        if (!utf8) continue;
        WideCharToMultiByte(CP_UTF8, 0, wtxt, -1, utf8, utf8_len, NULL, NULL);
        DWORD plain_len = (DWORD)(utf8_len > 0 ? utf8_len - 1 : 0);

        BYTE *enc = NULL;
        DWORD enc_len = 0;
        wchar_t err[256] = { 0 };
        if (plain_len > 0 && nk_session_encrypt_payload((const BYTE *)utf8, plain_len, &enc, &enc_len, err, 256)) {
            DWORD nlen = (DWORD)strlen(k_names[i]);
            WriteFile(hf, &nlen, sizeof(nlen), &written, NULL);
            WriteFile(hf, k_names[i], nlen, &written, NULL);
            WriteFile(hf, &enc_len, sizeof(enc_len), &written, NULL);
            WriteFile(hf, enc, enc_len, &written, NULL);
            total_bytes += enc_len;
            HeapFree(GetProcessHeap(), 0, enc);
        }
        HeapFree(GetProcessHeap(), 0, utf8);
    }

    CloseHandle(hf);
    nk_ui_log(ui, NK_COL_ACCENT_GOLD, L"[PKG] Bundled %lu modules (%lu B) -> %s.", count, total_bytes, path);
}

void nk_editor_execute(nk_ui_state_t *ui) {
    if (!nk_auth_is_valid(&ui->auth)) {
        ui->license_verified = false;
        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[AUTH] Server authentication required.");
        return;
    }
    if (!ui->session.attached) {
        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[WARN] Not attached.");
        return;
    }

    nk_editor_save_active_tab(ui);
    const wchar_t *wtxt = ui->tab_buffers[ui->active_doc_tab];
    if (!wtxt || wtxt[0] == L'\0') {
        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[WARN] Empty buffer.");
        return;
    }

    int utf8_len = WideCharToMultiByte(CP_UTF8, 0, wtxt, -1, NULL, 0, NULL, NULL);
    char *utf8 = (char *)HeapAlloc(GetProcessHeap(), 0, utf8_len);
    if (!utf8) return;
    WideCharToMultiByte(CP_UTF8, 0, wtxt, -1, utf8, utf8_len, NULL, NULL);
    DWORD payload_len = (DWORD)(utf8_len > 0 ? utf8_len - 1 : 0);

    static const wchar_t *k_tab_names[NK_DOC_TAB_COUNT] = {
        L"main.lua", L"session_init.lua", L"utility_hooks.lua"
    };
    const wchar_t *tab_name = (ui->active_doc_tab >= 0 && ui->active_doc_tab < NK_DOC_TAB_COUNT)
        ? k_tab_names[ui->active_doc_tab] : L"buffer.lua";

    const char *exec_buf = utf8;
    DWORD exec_len = payload_len;
    char *inst_buf = NULL;
    DWORD inst_len = 0;

    if (ui->cfg_full_trace &&
        nk_trace_build_instrumented_lua(utf8, payload_len, ui->trace.exec_count + 1, ui->session.pid, &inst_buf, &inst_len)) {
        exec_buf = inst_buf;
        exec_len = inst_len;
    }

    if (ui->cfg_encrypt_payload) {
        BYTE *enc = NULL;
        DWORD enc_len = 0;
        wchar_t err[256] = { 0 };
        if (nk_session_encrypt_payload((const BYTE *)exec_buf, exec_len, &enc, &enc_len, err, 256)) {
            nk_trace_record_execution(
                &ui->trace, ui->session.pid, ui->session.is_x64,
                tab_name, utf8, payload_len, true, enc_len
            );
            nk_ui_log(ui, NK_COL_ACCENT_GOLD,
                L"[EXEC #%lu] %lu -> %lu B (PID %lu%s).",
                ui->trace.exec_count, exec_len, enc_len, ui->session.pid,
                inst_buf ? L", traced" : L"");
            HeapFree(GetProcessHeap(), 0, enc);
        } else {
            nk_ui_log(ui, NK_COL_STATUS_WARN, L"[ERR] %s", err);
        }
    } else {
        nk_trace_record_execution(
            &ui->trace, ui->session.pid, ui->session.is_x64,
            tab_name, utf8, payload_len, false, exec_len
        );
        nk_ui_log(ui, NK_COL_ACCENT_GOLD,
            L"[EXEC #%lu] %lu B (PID %lu%s).",
            ui->trace.exec_count, exec_len, ui->session.pid,
            inst_buf ? L", traced" : L"");
    }

    if (inst_buf) HeapFree(GetProcessHeap(), 0, inst_buf);
    HeapFree(GetProcessHeap(), 0, utf8);
}

static bool nk_is_lua_keyword(const wchar_t *tok, int len) {
    static const wchar_t *const k_kw[] = {
        L"and", L"break", L"do", L"else", L"elseif", L"end", L"false", L"for",
        L"function", L"if", L"in", L"local", L"nil", L"not", L"or", L"repeat",
        L"return", L"then", L"true", L"until", L"while"
    };
    for (int i = 0; i < (int)(sizeof(k_kw) / sizeof(k_kw[0])); i++) {
        if ((int)wcslen(k_kw[i]) == len && wcsncmp(tok, k_kw[i], len) == 0) return true;
    }
    return false;
}

static void nk_set_range_color(HWND h_ed, LONG start, LONG end, COLORREF col) {
    CHARFORMAT2W cf;
    ZeroMemory(&cf, sizeof(cf));
    cf.cbSize = sizeof(cf);
    cf.dwMask = CFM_COLOR;
    cf.crTextColor = col;
    SendMessageW(h_ed, EM_SETSEL, (WPARAM)start, (LPARAM)end);
    SendMessageW(h_ed, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
}

void nk_ui_highlight_lua(nk_ui_state_t *ui) {
    if (!ui->h_editor || ui->is_highlighting) return;
    ui->is_highlighting = true;

    int len = GetWindowTextLengthW(ui->h_editor);
    if (len <= 0) {
        ui->is_highlighting = false;
        return;
    }

    wchar_t *buf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(wchar_t));
    if (!buf) {
        ui->is_highlighting = false;
        return;
    }
    GetWindowTextW(ui->h_editor, buf, len + 1);

    CHARRANGE saved_sel;
    SendMessageW(ui->h_editor, EM_EXGETSEL, 0, (LPARAM)&saved_sel);
    SendMessageW(ui->h_editor, WM_SETREDRAW, FALSE, 0);

    nk_set_range_color(ui->h_editor, 0, len, NK_SYN_DEFAULT);

    // Fast-path guard for large/obfuscated files (> 64 KB) to prevent UI stall
    if (len > 65536) {
        SendMessageW(ui->h_editor, EM_EXSETSEL, 0, (LPARAM)&saved_sel);
        SendMessageW(ui->h_editor, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(ui->h_editor, NULL, FALSE);
        HeapFree(GetProcessHeap(), 0, buf);
        ui->is_highlighting = false;
        return;
    }

    int i = 0;
    while (i < len) {
        if (buf[i] == L'-' && i + 1 < len && buf[i + 1] == L'-') {
            int start = i;
            while (i < len && buf[i] != L'\r' && buf[i] != L'\n') i++;
            nk_set_range_color(ui->h_editor, start, i, NK_SYN_COMMENT);
        } else if (buf[i] == L'"' || buf[i] == L'\'') {
            wchar_t q = buf[i];
            int start = i++;
            while (i < len && buf[i] != q && buf[i] != L'\r' && buf[i] != L'\n') {
                if (buf[i] == L'\\' && i + 1 < len) i++;
                i++;
            }
            if (i < len && buf[i] == q) i++;
            nk_set_range_color(ui->h_editor, start, i, NK_SYN_STRING);
        } else if (iswdigit(buf[i])) {
            int start = i;
            while (i < len && (iswalnum(buf[i]) || buf[i] == L'.')) i++;
            nk_set_range_color(ui->h_editor, start, i, NK_SYN_NUMBER);
        } else if (iswalpha(buf[i]) || buf[i] == L'_') {
            int start = i;
            while (i < len && (iswalnum(buf[i]) || buf[i] == L'_')) i++;
            int tlen = i - start;
            if (nk_is_lua_keyword(&buf[start], tlen)) {
                nk_set_range_color(ui->h_editor, start, i, NK_SYN_KEYWORD);
            } else if (i < len && buf[i] == L'(') {
                nk_set_range_color(ui->h_editor, start, i, NK_SYN_FUNCTION);
            }
        } else {
            i++;
        }
    }

    SendMessageW(ui->h_editor, EM_EXSETSEL, 0, (LPARAM)&saved_sel);
    SendMessageW(ui->h_editor, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(ui->h_editor, NULL, FALSE);

    HeapFree(GetProcessHeap(), 0, buf);
    ui->is_highlighting = false;
}
