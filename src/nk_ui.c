// NexusKing/src/nk_ui.c
// C11 | Win32 | x64 — NexusKing UI frame orchestration and view rendering

#include "nk_ui.h"
#include "nk_branding.h"
#include "nk_draw.h"
#include "nk_editor.h"
#include <dwmapi.h>
#include <richedit.h>
#include <stdarg.h>
#include <stdio.h>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_SYSTEMBACKDROP_TYPE
#define DWMWA_SYSTEMBACKDROP_TYPE 38
#endif
#ifndef DWMSBT_TRANSIENTWINDOW
#define DWMSBT_TRANSIENTWINDOW 3
#endif

static const wchar_t *k_doc_tabs[NK_DOC_TAB_COUNT] = {
    L"main.lua", L"session_init.lua", L"utility_hooks.lua"
};

static const wchar_t *k_explorer_files[5] = {
    L"main.lua", L"session_init.lua", L"utility_hooks.lua", L"telemetry_guard.lua", L"config.json"
};

static void nk_push_hit(nk_ui_state_t *ui, nk_hit_id_t id, RECT rc) {
    if (ui->hit_count < (int)(sizeof(ui->hit_rects) / sizeof(ui->hit_rects[0]))) {
        ui->hit_rects[ui->hit_count].id = id;
        ui->hit_rects[ui->hit_count].rc = rc;
        ui->hit_count++;
    }
}

void nk_ui_log(nk_ui_state_t *ui, COLORREF col, const wchar_t *fmt, ...) {
    if (!ui || !fmt) return;
    if (ui->log_count >= NK_LOG_MAX) {
        MoveMemory(&ui->logs[0], &ui->logs[1], (NK_LOG_MAX - 1) * sizeof(ui->logs[0]));
        ui->log_count = NK_LOG_MAX - 1;
    }
    nk_log_entry_t *entry = &ui->logs[ui->log_count++];
    entry->color = col;

    va_list args;
    va_start(args, fmt);
    _vsnwprintf_s(entry->text, _countof(entry->text), _TRUNCATE, fmt, args);
    va_end(args);

    nk_trace_log_line(&ui->trace, L"LOG", entry->text);
    if (ui->hwnd) InvalidateRect(ui->hwnd, NULL, FALSE);
}

static void nk_draw_titlebar(nk_ui_state_t *ui, HDC hdc, int w) {
    RECT rc_bar = { 0, 0, w, NK_TITLEBAR_H };
    nk_fill_rect(hdc, rc_bar, NK_COL_BG_SURFACE);
    nk_draw_hline(hdc, 1, w - 1, 1, NK_COL_GLASS_SPECULAR);
    nk_draw_hline(hdc, 0, w, NK_TITLEBAR_H - 1, NK_COL_BORDER);

    if (ui->bmp_logo) {
        HDC logo_dc = CreateCompatibleDC(hdc);
        HBITMAP old_logo = (HBITMAP)SelectObject(logo_dc, ui->bmp_logo);
        BitBlt(hdc, 12, 8, 22, 22, logo_dc, 0, 0, SRCCOPY);
        SelectObject(logo_dc, old_logo);
        DeleteDC(logo_dc);
    }

    RECT rc_brand = { 42, 0, 142, NK_TITLEBAR_H };
    nk_draw_text(hdc, L"NEXUSKING", rc_brand, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT rc_ver = { 146, 10, 200, 28 };
    nk_draw_border_rect(hdc, rc_ver, NK_COL_BG_PRIMARY, NK_COL_ACCENT_GOLD_DIM);
    nk_draw_text(hdc, NK_BRAND_VERSION, rc_ver, NK_COL_ACCENT_GOLD, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    RECT rc_status = { w - 330, 8, w - 132, 30 };
    COLORREF dot_col = NK_COL_STATUS_IDLE;
    wchar_t status_buf[64] = L"Detached";
    if (ui->attach_state == NK_STATE_ATTACHED) {
        dot_col = NK_COL_STATUS_READY;
        swprintf(status_buf, 64, L"Attached (PID %lu)", ui->session.pid);
    }
    nk_draw_border_rect(hdc, rc_status, NK_COL_BG_PRIMARY, NK_COL_BORDER);

    HBRUSH dot_br = CreateSolidBrush(dot_col);
    HPEN dot_pen = CreatePen(PS_SOLID, 1, dot_col);
    HBRUSH old_br = (HBRUSH)SelectObject(hdc, dot_br);
    HPEN old_pen = (HPEN)SelectObject(hdc, dot_pen);
    Ellipse(hdc, rc_status.left + 10, rc_status.top + 7, rc_status.left + 18, rc_status.top + 15);
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(dot_br);
    DeleteObject(dot_pen);

    RECT rc_st_txt = { rc_status.left + 24, rc_status.top, rc_status.right - 6, rc_status.bottom };
    nk_draw_text(hdc, status_buf, rc_st_txt, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    const int btn_w = 40;
    RECT rc_min   = { w - btn_w * 3, 0, w - btn_w * 2, NK_TITLEBAR_H - 1 };
    RECT rc_max   = { w - btn_w * 2, 0, w - btn_w,     NK_TITLEBAR_H - 1 };
    RECT rc_close = { w - btn_w,     0, w,             NK_TITLEBAR_H - 1 };

    nk_push_hit(ui, NK_HIT_BTN_MIN, rc_min);
    nk_push_hit(ui, NK_HIT_BTN_MAX, rc_max);
    nk_push_hit(ui, NK_HIT_BTN_CLOSE, rc_close);

    if (ui->hovered_id == NK_HIT_BTN_MIN)   nk_fill_rect(hdc, rc_min, NK_COL_BG_HOVER);
    if (ui->hovered_id == NK_HIT_BTN_MAX)   nk_fill_rect(hdc, rc_max, NK_COL_BG_HOVER);
    if (ui->hovered_id == NK_HIT_BTN_CLOSE) nk_fill_rect(hdc, rc_close, NK_COL_STATUS_WARN);

    nk_draw_text(hdc, L"\xE921", rc_min, NK_COL_TEXT_SECONDARY, ui->font_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    nk_draw_text(hdc, L"\xE922", rc_max, NK_COL_TEXT_SECONDARY, ui->font_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    nk_draw_text(hdc, L"\xE8BB", rc_close, NK_COL_TEXT_PRIMARY, ui->font_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

static void nk_draw_nav_rail(nk_ui_state_t *ui, HDC hdc, int h) {
    RECT rc_rail = { 0, NK_TITLEBAR_H, NK_NAV_RAIL_W, h };
    nk_fill_rect(hdc, rc_rail, NK_COL_BG_SURFACE);
    nk_draw_vline(hdc, NK_NAV_RAIL_W - 1, NK_TITLEBAR_H, h, NK_COL_BORDER);

    const wchar_t *icons[NK_TAB_COUNT] = { L"\xE943", L"\xE8F1", L"\xE737", L"\xE756", L"\xE713", L"\xE77B", L"\xE946" };
    const nk_hit_id_t ids[NK_TAB_COUNT] = {
        NK_HIT_NAV_EDITOR, NK_HIT_NAV_SCRIPTS, NK_HIT_NAV_INSTANCES, NK_HIT_NAV_CONSOLE, NK_HIT_NAV_SETTINGS, NK_HIT_NAV_ACCOUNT, NK_HIT_NAV_ABOUT
    };

    for (int i = 0; i < NK_TAB_COUNT; i++) {
        int top = NK_TITLEBAR_H + 12 + i * 48;
        RECT rc_item = { 6, top, NK_NAV_RAIL_W - 7, top + 40 };
        nk_push_hit(ui, ids[i], rc_item);

        bool active = ((int)ui->active_nav == i);
        if (active) {
            nk_fill_rect(hdc, rc_item, NK_COL_BG_ACTIVE);
            RECT rc_bar = { 0, top + 6, 3, top + 34 };
            nk_fill_rect(hdc, rc_bar, NK_COL_ACCENT_GOLD);
        } else if (ui->hovered_id == ids[i]) {
            nk_fill_rect(hdc, rc_item, NK_COL_BG_HOVER);
        }

        nk_draw_text(hdc, icons[i], rc_item,
            active ? NK_COL_ACCENT_GOLD : NK_COL_TEXT_SECONDARY,
            ui->font_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

static void nk_draw_explorer(nk_ui_state_t *ui, HDC hdc, int h) {
    int left = NK_NAV_RAIL_W;
    int bottom = h - NK_ACTIONBAR_H;
    RECT rc_exp = { left, NK_TITLEBAR_H, left + NK_EXPLORER_W, bottom };
    nk_fill_rect(hdc, rc_exp, NK_COL_BG_PRIMARY);
    nk_draw_vline(hdc, left + NK_EXPLORER_W - 1, NK_TITLEBAR_H, bottom, NK_COL_BORDER);

    RECT rc_hdr = { left + 12, NK_TITLEBAR_H + 8, left + 110, NK_TITLEBAR_H + 28 };
    nk_draw_text(hdc, L"EXPLORER", rc_hdr, NK_COL_TEXT_SECONDARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT rc_sync = { left + 110, NK_TITLEBAR_H + 8, left + NK_EXPLORER_W - 12, NK_TITLEBAR_H + 28 };
    nk_draw_text(hdc, L"SYNCED", rc_sync, NK_COL_ACCENT_GOLD, ui->font_ui_sm, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    nk_draw_hline(hdc, left, left + NK_EXPLORER_W - 1, NK_TITLEBAR_H + 31, NK_COL_BORDER_SUBTLE);

    RECT rc_chev = { left + 10, NK_TITLEBAR_H + 36, left + 24, NK_TITLEBAR_H + 56 };
    RECT rc_fld  = { left + 24, NK_TITLEBAR_H + 36, left + 40, NK_TITLEBAR_H + 56 };
    RECT rc_proj = { left + 44, NK_TITLEBAR_H + 36, left + NK_EXPLORER_W - 8, NK_TITLEBAR_H + 56 };
    nk_draw_text(hdc, L"\xE70D", rc_chev, NK_COL_TEXT_SECONDARY, ui->font_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    nk_draw_text(hdc, L"\xE8B7", rc_fld,  NK_COL_ACCENT_GOLD,    ui->font_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    nk_draw_text(hdc, L"NEXUSKING", rc_proj, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    for (int i = 0; i < 5; i++) {
        int y = NK_TITLEBAR_H + 60 + i * 24;
        RECT rc_file = { left + 6, y, left + NK_EXPLORER_W - 7, y + 22 };
        nk_hit_id_t hid = (nk_hit_id_t)(NK_HIT_EXP_FILE_0 + i);
        nk_push_hit(ui, hid, rc_file);

        bool active = (i == ui->active_doc_tab);
        if (active) {
            nk_fill_rect(hdc, rc_file, NK_COL_BG_ACTIVE);
            RECT rc_bar = { rc_file.left, rc_file.top + 3, rc_file.left + 2, rc_file.bottom - 3 };
            nk_fill_rect(hdc, rc_bar, NK_COL_ACCENT_GOLD);
        } else if (ui->hovered_id == hid) {
            nk_fill_rect(hdc, rc_file, NK_COL_BG_HOVER);
        }

        RECT rc_ico = { rc_file.left + 16, rc_file.top, rc_file.left + 32, rc_file.bottom };
        nk_draw_text(hdc, (i == 4) ? L"\xE713" : L"\xE7C3", rc_ico,
            (i == 4) ? NK_SYN_KEYWORD : (active ? NK_COL_ACCENT_GOLD : NK_COL_TEXT_SECONDARY),
            ui->font_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        RECT rc_txt = { rc_file.left + 36, rc_file.top, rc_file.right - 8, rc_file.bottom };
        nk_draw_text(hdc, k_explorer_files[i], rc_txt,
            active ? NK_COL_TEXT_PRIMARY : NK_COL_TEXT_SECONDARY,
            ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
}

static void nk_draw_editor_chrome(nk_ui_state_t *ui, HDC hdc, int w, int h) {
    int left = NK_NAV_RAIL_W + (ui->explorer_visible ? NK_EXPLORER_W : 0);
    int bottom = h - NK_ACTIONBAR_H - (ui->console_visible ? NK_CONSOLE_H : 0);

    RECT rc_tabs = { left, NK_TITLEBAR_H, w, NK_TITLEBAR_H + NK_TABBAR_H };
    nk_fill_rect(hdc, rc_tabs, NK_COL_BG_SURFACE);
    nk_draw_hline(hdc, left, w, NK_TITLEBAR_H + NK_TABBAR_H - 1, NK_COL_BORDER);

    int tx = left;
    const int tab_widths[NK_DOC_TAB_COUNT] = { 136, 168, 174 };
    for (int i = 0; i < NK_DOC_TAB_COUNT; i++) {
        int tw = tab_widths[i];
        RECT rc_t = { tx, NK_TITLEBAR_H, tx + tw, NK_TITLEBAR_H + NK_TABBAR_H - 1 };
        nk_hit_id_t tid = (nk_hit_id_t)(NK_HIT_DOC_TAB_0 + i);
        nk_push_hit(ui, tid, rc_t);

        bool active = (i == ui->active_doc_tab);
        nk_fill_rect(hdc, rc_t, active ? NK_COL_BG_EDITOR : (ui->hovered_id == tid ? NK_COL_BG_HOVER : NK_COL_BG_SURFACE));
        nk_draw_vline(hdc, rc_t.right, rc_t.top, rc_t.bottom, NK_COL_BORDER);
        if (active) {
            RECT rc_top_accent = { rc_t.left, rc_t.top, rc_t.right, rc_t.top + 2 };
            nk_fill_rect(hdc, rc_top_accent, NK_COL_ACCENT_GOLD);
            nk_draw_hline(hdc, rc_t.left, rc_t.right, NK_TITLEBAR_H + NK_TABBAR_H - 1, NK_COL_BG_EDITOR);
        }

        RECT rc_badge = { rc_t.left + 10, rc_t.top + 7, rc_t.left + 38, rc_t.bottom - 7 };
        nk_draw_border_rect(hdc, rc_badge, NK_COL_BG_PRIMARY, NK_SYN_KEYWORD);
        nk_draw_text(hdc, L"LUA", rc_badge, NK_SYN_KEYWORD, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        RECT rc_lbl = { rc_t.left + 44, rc_t.top, rc_t.right - 22, rc_t.bottom };
        nk_draw_text(hdc, k_doc_tabs[i], rc_lbl,
            active ? NK_COL_TEXT_PRIMARY : NK_COL_TEXT_SECONDARY,
            ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rc_x = { rc_t.right - 20, rc_t.top, rc_t.right - 4, rc_t.bottom };
        nk_draw_text(hdc, L"\x00D7", rc_x, active ? NK_COL_TEXT_SECONDARY : NK_COL_TEXT_MUTED, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        tx += tw;
    }

    // Quick Explorer & Console switches on the right of the tab bar
    if (w - tx > 210) {
        RECT rc_exp_sw = { w - 196, NK_TITLEBAR_H + 5, w - 106, NK_TITLEBAR_H + NK_TABBAR_H - 6 };
        RECT rc_con_sw = { w - 98,  NK_TITLEBAR_H + 5, w - 10,  NK_TITLEBAR_H + NK_TABBAR_H - 6 };
        nk_push_hit(ui, NK_HIT_TAB_EXP_TOGGLE, rc_exp_sw);
        nk_push_hit(ui, NK_HIT_SET_CONSOLE, rc_con_sw);

        RECT rc_elbl = { rc_exp_sw.left, rc_exp_sw.top, rc_exp_sw.right - 34, rc_exp_sw.bottom };
        RECT rc_etrk = { rc_exp_sw.right - 30, rc_exp_sw.top + 3, rc_exp_sw.right, rc_exp_sw.bottom - 3 };
        nk_draw_text(hdc, L"Explorer", rc_elbl, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        nk_draw_border_rect(hdc, rc_etrk, ui->explorer_visible ? NK_COL_ACCENT_GOLD : NK_COL_BG_PRIMARY, ui->explorer_visible ? NK_COL_ACCENT_GOLD : NK_COL_BORDER);
        RECT rc_eknb = ui->explorer_visible
            ? (RECT){ rc_etrk.right - 13, rc_etrk.top + 2, rc_etrk.right - 2, rc_etrk.bottom - 2 }
            : (RECT){ rc_etrk.left + 2, rc_etrk.top + 2, rc_etrk.left + 13, rc_etrk.bottom - 2 };
        nk_fill_rect(hdc, rc_eknb, ui->explorer_visible ? NK_COL_BG_PRIMARY : NK_COL_TEXT_SECONDARY);

        RECT rc_clbl = { rc_con_sw.left, rc_con_sw.top, rc_con_sw.right - 34, rc_con_sw.bottom };
        RECT rc_ctrk = { rc_con_sw.right - 30, rc_con_sw.top + 3, rc_con_sw.right, rc_con_sw.bottom - 3 };
        nk_draw_text(hdc, L"Console", rc_clbl, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        nk_draw_border_rect(hdc, rc_ctrk, ui->console_visible ? NK_COL_ACCENT_GOLD : NK_COL_BG_PRIMARY, ui->console_visible ? NK_COL_ACCENT_GOLD : NK_COL_BORDER);
        RECT rc_cknb = ui->console_visible
            ? (RECT){ rc_ctrk.right - 13, rc_ctrk.top + 2, rc_ctrk.right - 2, rc_ctrk.bottom - 2 }
            : (RECT){ rc_ctrk.left + 2, rc_ctrk.top + 2, rc_ctrk.left + 13, rc_ctrk.bottom - 2 };
        nk_fill_rect(hdc, rc_cknb, ui->console_visible ? NK_COL_BG_PRIMARY : NK_COL_TEXT_SECONDARY);
    }

    int ed_top = NK_TITLEBAR_H + NK_TABBAR_H;
    RECT rc_gutter = { left, ed_top, left + NK_GUTTER_W, bottom };
    nk_fill_rect(hdc, rc_gutter, NK_COL_BG_EDITOR);
    nk_draw_vline(hdc, left + NK_GUTTER_W - 1, ed_top, bottom, NK_COL_BORDER_SUBTLE);

    wchar_t num_buf[8];
    int line_h = 19;
    int max_lines = (bottom - ed_top - 12) / line_h;
    for (int ln = 1; ln <= max_lines && ln <= 40; ln++) {
        swprintf(num_buf, 8, L"%2d", ln);
        RECT rc_ln = { left, ed_top + 8 + (ln - 1) * line_h, left + NK_GUTTER_W - 10, ed_top + 8 + ln * line_h };
        nk_draw_text(hdc, num_buf, rc_ln, NK_COL_TEXT_MUTED, ui->font_mono, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    }

    int sb_x = w - 9, sb_top = ed_top + 6, sb_bot = bottom - 6;
    if (sb_bot > sb_top + 20 && ui->h_editor) {
        int total_lines = (int)SendMessageW(ui->h_editor, EM_GETLINECOUNT, 0, 0);
        int first_line  = (int)SendMessageW(ui->h_editor, EM_GETFIRSTVISIBLELINE, 0, 0);
        int vis_lines   = max_lines > 0 ? max_lines : 1;
        int track_h     = sb_bot - sb_top;
        int thumb_h     = (total_lines > vis_lines) ? (track_h * vis_lines) / total_lines : track_h;
        if (thumb_h < 28) thumb_h = 28;
        if (thumb_h > track_h) thumb_h = track_h;
        int max_scroll = (total_lines > vis_lines) ? (total_lines - vis_lines) : 1;
        int thumb_y = sb_top + ((track_h - thumb_h) * first_line) / max_scroll;
        if (thumb_y + thumb_h > sb_bot) thumb_y = sb_bot - thumb_h;
        RECT rc_thumb = { sb_x, thumb_y, sb_x + 5, thumb_y + thumb_h };
        nk_fill_rect(hdc, rc_thumb, NK_COL_GLASS_SPECULAR);
    }

    if (ui->console_visible) {
        int c_top = h - NK_ACTIONBAR_H - NK_CONSOLE_H;
        RECT rc_con = { left, c_top, w, h - NK_ACTIONBAR_H };
        nk_fill_rect(hdc, rc_con, NK_COL_BG_PRIMARY);
        nk_draw_hline(hdc, left, w, c_top, NK_COL_BORDER);

        RECT rc_chdr = { left + 14, c_top + 6, left + 180, c_top + 26 };
        nk_draw_text(hdc, L"OUTPUT CONSOLE", rc_chdr, NK_COL_TEXT_MUTED, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rc_clr = { w - 72, c_top + 5, w - 12, c_top + 25 };
        nk_push_hit(ui, NK_HIT_CONSOLE_CLEAR, rc_clr);
        nk_draw_border_rect(hdc, rc_clr,
            (ui->hovered_id == NK_HIT_CONSOLE_CLEAR) ? NK_COL_BG_HOVER : NK_COL_BG_SURFACE,
            NK_COL_BORDER);
        nk_draw_text(hdc, L"Clear", rc_clr, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        int start_idx = (ui->log_count > 5) ? (ui->log_count - 5) : 0;
        for (int idx = start_idx; idx < ui->log_count; idx++) {
            int row = idx - start_idx;
            RECT rc_log = { left + 14, c_top + 32 + row * 20, w - 14, c_top + 52 + row * 20 };
            nk_draw_text(hdc, ui->logs[idx].text, rc_log, ui->logs[idx].color, ui->font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }
}

static void nk_draw_license_gate(nk_ui_state_t *ui, HDC hdc, int w, int h) {
    RECT rc_bg = { 0, NK_TITLEBAR_H, w, h };
    nk_fill_rect(hdc, rc_bg, NK_COL_BG_PRIMARY);

    int card_w = 430, card_h = 248;
    int cx = (w - card_w) / 2;
    int cy = NK_TITLEBAR_H + ((h - NK_TITLEBAR_H - card_h) / 2);
    RECT rc_card = { cx, cy, cx + card_w, cy + card_h };
    nk_draw_border_rect(hdc, rc_card, NK_COL_BG_SURFACE, NK_COL_BORDER);
    RECT rc_top_gold = { cx, cy, cx + card_w, cy + 2 };
    nk_fill_rect(hdc, rc_top_gold, NK_COL_ACCENT_GOLD);

    if (ui->bmp_logo) {
        HDC logo_dc = CreateCompatibleDC(hdc);
        HBITMAP old_logo = (HBITMAP)SelectObject(logo_dc, ui->bmp_logo);
        BitBlt(hdc, cx + 28, cy + 26, 22, 22, logo_dc, 0, 0, SRCCOPY);
        SelectObject(logo_dc, old_logo);
        DeleteDC(logo_dc);
    }

    RECT rc_t = { cx + 58, cy + 22, cx + card_w - 96, cy + 44 };
    RECT rc_s = { cx + 58, cy + 44, cx + card_w - 96, cy + 62 };
    nk_draw_text(hdc, L"NEXUSKING", rc_t, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    nk_draw_text(hdc, NK_AUTH_HOST, rc_s, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT rc_on = { cx + card_w - 86, cy + 28, cx + card_w - 28, cy + 50 };
    nk_draw_border_rect(hdc, rc_on, NK_COL_BG_PRIMARY, NK_COL_STATUS_READY);
    nk_draw_text(hdc, L"Online", rc_on, NK_COL_STATUS_READY, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    nk_draw_hline(hdc, cx + 28, cx + card_w - 28, cy + 74, NK_COL_BORDER);

    RECT rc_key_lbl = { cx + 28, cy + 88, cx + card_w - 28, cy + 106 };
    nk_draw_text(hdc, L"LICENSE KEY OR USER:PASS", rc_key_lbl, NK_COL_TEXT_MUTED, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT rc_key_box = { cx + 28, cy + 110, cx + card_w - 28, cy + 144 };
    nk_draw_border_rect(hdc, rc_key_box, NK_COL_BG_EDITOR, NK_COL_BORDER);

    if (ui->license_error[0] != L'\0') {
        RECT rc_err = { cx + 28, cy + 150, cx + card_w - 28, cy + 168 };
        nk_draw_text(hdc, ui->license_error, rc_err, NK_COL_STATUS_WARN, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    RECT rc_act = { cx + 28, cy + 176, cx + card_w - 28, cy + 214 };
    nk_push_hit(ui, NK_HIT_BTN_ACTIVATE, rc_act);
    nk_fill_rect(hdc, rc_act, (ui->hovered_id == NK_HIT_BTN_ACTIVATE) ? NK_COL_ACCENT_GOLD_HOV : NK_COL_ACCENT_GOLD);
    nk_draw_text(hdc, L"Activate License", rc_act, NK_COL_BG_PRIMARY, ui->font_ui_bold, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

static void nk_draw_secondary_view(nk_ui_state_t *ui, HDC hdc, int w, int h) {
    int left = NK_NAV_RAIL_W, bottom = h - NK_ACTIONBAR_H;
    RECT rc_body = { left, NK_TITLEBAR_H, w, bottom };
    nk_fill_rect(hdc, rc_body, NK_COL_BG_EDITOR);

    if (ui->active_nav == NK_TAB_SCRIPTS) {
        RECT rc_t = { left + 28, NK_TITLEBAR_H + 24, w - 210, NK_TITLEBAR_H + 52 };
        nk_draw_text(hdc, L"SCRIPT LIBRARY", rc_t, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rc_sync_btn = { w - 196, NK_TITLEBAR_H + 22, w - 28, NK_TITLEBAR_H + 52 };
        nk_push_hit(ui, NK_HIT_BTN_SYNC_DATA, rc_sync_btn);
        nk_fill_rect(hdc, rc_sync_btn, (ui->hovered_id == NK_HIT_BTN_SYNC_DATA) ? NK_COL_ACCENT_GOLD_HOV : NK_COL_ACCENT_GOLD);
        nk_draw_text(hdc, L"Sync Server Scripts", rc_sync_btn, NK_COL_BG_PRIMARY, ui->font_ui_bold, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        int gap = 14;
        int card_w = (w - left - 56 - gap * 2) / 3;
        for (int i = 0; i < NK_DOC_TAB_COUNT; i++) {
            int x0 = left + 28 + i * (card_w + gap);
            int y0 = NK_TITLEBAR_H + 72;
            RECT rc_card = { x0, y0, x0 + card_w, y0 + 136 };
            nk_hit_id_t hid = (nk_hit_id_t)(NK_HIT_DOC_TAB_0 + i);
            nk_push_hit(ui, hid, rc_card);
            bool active = (ui->active_doc_tab == i);
            nk_draw_border_rect(hdc, rc_card,
                (ui->hovered_id == hid) ? NK_COL_BG_HOVER : NK_COL_BG_SURFACE,
                active ? NK_COL_ACCENT_GOLD : NK_COL_BORDER);
            if (active) {
                RECT rc_top = { rc_card.left, rc_card.top, rc_card.right, rc_card.top + 2 };
                nk_fill_rect(hdc, rc_top, NK_COL_ACCENT_GOLD);
            }

            RECT rc_badge = { rc_card.left + 14, rc_card.top + 14, rc_card.left + 44, rc_card.top + 32 };
            nk_draw_border_rect(hdc, rc_badge, NK_COL_BG_PRIMARY, NK_SYN_KEYWORD);
            nk_draw_text(hdc, L"LUA", rc_badge, NK_SYN_KEYWORD, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            RECT rc_st = { rc_card.right - 72, rc_card.top + 14, rc_card.right - 14, rc_card.top + 32 };
            nk_draw_text(hdc, active ? L"Active" : L"Ready", rc_st,
                active ? NK_COL_ACCENT_GOLD : NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

            RECT rc_name = { rc_card.left + 14, rc_card.top + 48, rc_card.right - 14, rc_card.top + 72 };
            nk_draw_text(hdc, k_doc_tabs[i], rc_name, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            RECT rc_btn = { rc_card.left + 14, rc_card.bottom - 42, rc_card.right - 14, rc_card.bottom - 14 };
            nk_draw_border_rect(hdc, rc_btn, NK_COL_BG_PRIMARY, active ? NK_COL_ACCENT_GOLD : NK_COL_BORDER);
            nk_draw_text(hdc, L"Open in Editor", rc_btn, active ? NK_COL_ACCENT_GOLD : NK_COL_TEXT_PRIMARY, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    } else if (ui->active_nav == NK_TAB_INSTANCES) {
        RECT rc_t = { left + 28, NK_TITLEBAR_H + 24, w - 28, NK_TITLEBAR_H + 52 };
        nk_draw_text(hdc, L"ROBLOX MULTI-TAB MANAGER", rc_t, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // Top control card: Multi-Instance switch + Launch New Tab + Refresh
        RECT rc_ctrl = { left + 28, NK_TITLEBAR_H + 60, w - 28, NK_TITLEBAR_H + 114 };
        nk_draw_border_rect(hdc, rc_ctrl, NK_COL_BG_SURFACE, NK_COL_BORDER);
        RECT rc_mlbl = { rc_ctrl.left + 16, rc_ctrl.top, rc_ctrl.left + 170, rc_ctrl.bottom };
        nk_draw_text(hdc, L"Multi-Instance Mode", rc_mlbl, NK_COL_TEXT_PRIMARY, ui->font_ui_md, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rc_mtrack = { rc_ctrl.left + 174, rc_ctrl.top + 17, rc_ctrl.left + 214, rc_ctrl.top + 37 };
        nk_push_hit(ui, NK_HIT_BTN_MULTI_TOGGLE, rc_mtrack);
        nk_draw_border_rect(hdc, rc_mtrack, ui->cfg_multi_instance ? NK_COL_ACCENT_GOLD : NK_COL_BG_PRIMARY,
            ui->cfg_multi_instance ? NK_COL_ACCENT_GOLD : NK_COL_BORDER);
        RECT rc_mknob = ui->cfg_multi_instance
            ? (RECT){ rc_mtrack.right - 17, rc_mtrack.top + 3, rc_mtrack.right - 3, rc_mtrack.bottom - 3 }
            : (RECT){ rc_mtrack.left + 3,   rc_mtrack.top + 3, rc_mtrack.left + 17,  rc_mtrack.bottom - 3 };
        nk_fill_rect(hdc, rc_mknob, ui->cfg_multi_instance ? NK_COL_BG_PRIMARY : NK_COL_TEXT_SECONDARY);

        RECT rc_cls = { rc_ctrl.right - 338, rc_ctrl.top + 11, rc_ctrl.right - 256, rc_ctrl.bottom - 11 };
        RECT rc_ref = { rc_ctrl.right - 246, rc_ctrl.top + 11, rc_ctrl.right - 156, rc_ctrl.bottom - 11 };
        RECT rc_new = { rc_ctrl.right - 146, rc_ctrl.top + 11, rc_ctrl.right - 14,  rc_ctrl.bottom - 11 };
        nk_push_hit(ui, NK_HIT_BTN_CLOSE_ALL_TABS, rc_cls);
        nk_push_hit(ui, NK_HIT_BTN_REFRESH_TABS, rc_ref);
        nk_push_hit(ui, NK_HIT_BTN_LAUNCH_TAB, rc_new);
        nk_draw_border_rect(hdc, rc_cls, (ui->hovered_id == NK_HIT_BTN_CLOSE_ALL_TABS) ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, NK_COL_STATUS_WARN);
        nk_draw_text(hdc, L"Close All", rc_cls, NK_COL_STATUS_WARN, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        nk_draw_border_rect(hdc, rc_ref, (ui->hovered_id == NK_HIT_BTN_REFRESH_TABS) ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, NK_COL_BORDER);
        nk_draw_text(hdc, L"Refresh", rc_ref, NK_COL_TEXT_PRIMARY, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        nk_fill_rect(hdc, rc_new, (ui->hovered_id == NK_HIT_BTN_LAUNCH_TAB) ? NK_COL_ACCENT_GOLD_HOV : NK_COL_ACCENT_GOLD);
        nk_draw_text(hdc, L"+ New Roblox Tab", rc_new, NK_COL_BG_PRIMARY, ui->font_ui_bold, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        if (ui->instance_count == 0) {
            RECT rc_empty = { left + 28, NK_TITLEBAR_H + 132, w - 28, NK_TITLEBAR_H + 184 };
            nk_draw_border_rect(hdc, rc_empty, NK_COL_BG_SURFACE, NK_COL_BORDER);
            nk_draw_text(hdc, L"No active Roblox tabs detected. Click Refresh or + New Roblox Tab.", rc_empty, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        } else {
            for (int i = 0; i < ui->instance_count && i < NK_MAX_INSTANCES; i++) {
                int top = NK_TITLEBAR_H + 130 + i * 50;
                RECT rc_row = { left + 28, top, w - 28, top + 42 };
                bool is_cur = (ui->session.attached && ui->session.pid == ui->instances[i].pid);
                nk_draw_border_rect(hdc, rc_row, NK_COL_BG_SURFACE, is_cur ? NK_COL_STATUS_READY : NK_COL_BORDER);

                wchar_t line[96];
                swprintf(line, _countof(line), L"%s  \x00B7  PID %lu (x64)", ui->instances[i].label, ui->instances[i].pid);
                RECT rc_lbl = { rc_row.left + 16, rc_row.top, rc_row.right - 204, rc_row.bottom };
                nk_draw_text(hdc, line, rc_lbl, NK_COL_TEXT_PRIMARY, ui->font_ui_md, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                RECT rc_act = { rc_row.right - 190, rc_row.top + 8, rc_row.right - 88, rc_row.bottom - 8 };
                nk_hit_id_t hid = (nk_hit_id_t)(NK_HIT_INST_0 + i);
                nk_push_hit(ui, hid, rc_act);
                nk_draw_border_rect(hdc, rc_act, (ui->hovered_id == hid) ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, is_cur ? NK_COL_STATUS_READY : NK_COL_ACCENT_GOLD);
                nk_draw_text(hdc, is_cur ? L"Attached" : L"Attach Tab", rc_act,
                    is_cur ? NK_COL_STATUS_READY : NK_COL_ACCENT_GOLD, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                RECT rc_del = { rc_row.right - 80, rc_row.top + 8, rc_row.right - 12, rc_row.bottom - 8 };
                nk_hit_id_t did = (nk_hit_id_t)(NK_HIT_INST_CLOSE_0 + i);
                nk_push_hit(ui, did, rc_del);
                nk_draw_border_rect(hdc, rc_del, (ui->hovered_id == did) ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, NK_COL_STATUS_WARN);
                nk_draw_text(hdc, L"Delete", rc_del, NK_COL_STATUS_WARN, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }
        }
    } else if (ui->active_nav == NK_TAB_CONSOLE) {
        RECT rc_t = { left + 28, NK_TITLEBAR_H + 24, w - 180, NK_TITLEBAR_H + 52 };
        nk_draw_text(hdc, L"EXECUTION LOGS", rc_t, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rc_open_log = { w - 160, NK_TITLEBAR_H + 22, w - 28, NK_TITLEBAR_H + 50 };
        nk_push_hit(ui, NK_HIT_CONSOLE_OPEN_LOG, rc_open_log);
        nk_draw_border_rect(hdc, rc_open_log,
            (ui->hovered_id == NK_HIT_CONSOLE_OPEN_LOG) ? NK_COL_BG_HOVER : NK_COL_BG_SURFACE,
            NK_COL_ACCENT_GOLD);
        nk_draw_text(hdc, L"Open Trace Log", rc_open_log, NK_COL_ACCENT_GOLD, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        wchar_t trace_meta[320];
        swprintf(trace_meta, _countof(trace_meta), L"Trace: %s  |  Events: %lu  |  Execs: %lu",
            ui->trace.enabled ? ui->trace.log_path : L"disabled",
            ui->trace.event_count, ui->trace.exec_count);
        RECT rc_meta = { left + 28, NK_TITLEBAR_H + 52, w - 28, NK_TITLEBAR_H + 72 };
        nk_draw_text(hdc, trace_meta, rc_meta, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        int start_idx = (ui->log_count > 16) ? (ui->log_count - 16) : 0;
        for (int i = start_idx; i < ui->log_count; i++) {
            int row = i - start_idx;
            RECT rc_l = { left + 28, NK_TITLEBAR_H + 80 + row * 22, w - 28, NK_TITLEBAR_H + 102 + row * 22 };
            nk_draw_text(hdc, ui->logs[i].text, rc_l, ui->logs[i].color, ui->font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    } else if (ui->active_nav == NK_TAB_SETTINGS) {
        RECT rc_t = { left + 28, NK_TITLEBAR_H + 24, w - 28, NK_TITLEBAR_H + 52 };
        nk_draw_text(hdc, L"CLIENT SETTINGS", rc_t, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        const wchar_t *labels[4] = {
            L"Payload Encryption",
            L"Always On Top",
            L"Output Console",
            L"Execution Trace"
        };
        const wchar_t *s_icons[4] = { L"\xE72E", L"\xE840", L"\xE756", L"\xE9D9" };
        bool vals[4] = { ui->cfg_encrypt_payload, ui->cfg_topmost, ui->console_visible, ui->cfg_full_trace };
        nk_hit_id_t hids[4] = { NK_HIT_SET_ENCRYPT, NK_HIT_SET_TOPMOST, NK_HIT_SET_CONSOLE, NK_HIT_SET_TRACE };

        for (int i = 0; i < 4; i++) {
            int top = NK_TITLEBAR_H + 68 + i * 58;
            RECT rc_row = { left + 28, top, w - 28, top + 48 };
            nk_push_hit(ui, hids[i], rc_row);
            nk_draw_border_rect(hdc, rc_row,
                (ui->hovered_id == hids[i]) ? NK_COL_BG_HOVER : NK_COL_BG_SURFACE, NK_COL_BORDER);

            RECT rc_ico = { rc_row.left + 14, rc_row.top, rc_row.left + 38, rc_row.bottom };
            RECT rc_lbl = { rc_row.left + 44, rc_row.top, rc_row.right - 80, rc_row.bottom };
            nk_draw_text(hdc, s_icons[i], rc_ico, vals[i] ? NK_COL_ACCENT_GOLD : NK_COL_TEXT_SECONDARY, ui->font_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            nk_draw_text(hdc, labels[i], rc_lbl, NK_COL_TEXT_PRIMARY, ui->font_ui_md, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            // Toggle switch track + knob
            RECT rc_track = { rc_row.right - 56, rc_row.top + 14, rc_row.right - 16, rc_row.top + 34 };
            nk_draw_border_rect(hdc, rc_track, vals[i] ? NK_COL_ACCENT_GOLD : NK_COL_BG_PRIMARY,
                vals[i] ? NK_COL_ACCENT_GOLD : NK_COL_BORDER);
            RECT rc_knob = vals[i]
                ? (RECT){ rc_track.right - 17, rc_track.top + 3, rc_track.right - 3, rc_track.bottom - 3 }
                : (RECT){ rc_track.left + 3,   rc_track.top + 3, rc_track.left + 17,  rc_track.bottom - 3 };
            nk_fill_rect(hdc, rc_knob, vals[i] ? NK_COL_BG_PRIMARY : NK_COL_TEXT_SECONDARY);
        }
    } else if (ui->active_nav == NK_TAB_ACCOUNT) {
        RECT rc_t = { left + 28, NK_TITLEBAR_H + 24, w - 28, NK_TITLEBAR_H + 52 };
        nk_draw_text(hdc, L"ACCOUNT & SERVER SYNC", rc_t, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        size_t klen = wcslen(ui->license_key);
        wchar_t masked_key[64] = L"NK-****-****";
        if (klen >= 4) {
            swprintf(masked_key, 64, L"NK-****-****-%s", &ui->license_key[klen - 4]);
        }

        wchar_t hwid_short[32] = L"Unbound";
        if (ui->auth.hwid_hex[0]) {
            swprintf(hwid_short, 32, L"%.8S-****-%.4S", ui->auth.hwid_hex, &ui->auth.hwid_hex[60]);
        }

        // Profile Banner Card
        RECT rc_prof = { left + 28, NK_TITLEBAR_H + 62, w - 28, NK_TITLEBAR_H + 132 };
        nk_draw_border_rect(hdc, rc_prof, NK_COL_BG_SURFACE, NK_COL_BORDER);
        RECT rc_ptop = { rc_prof.left, rc_prof.top, rc_prof.right, rc_prof.top + 2 };
        nk_fill_rect(hdc, rc_ptop, NK_COL_ACCENT_GOLD);

        RECT rc_uname = { rc_prof.left + 20, rc_prof.top + 14, rc_prof.right - 160, rc_prof.top + 38 };
        RECT rc_utier = { rc_prof.left + 20, rc_prof.top + 38, rc_prof.right - 160, rc_prof.top + 58 };
        nk_draw_text(hdc, ui->auth.username[0] ? ui->auth.username : L"Session", rc_uname, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        wchar_t sub_line[128];
        swprintf(sub_line, _countof(sub_line), L"%s  \x00B7  %s",
            ui->auth.tier[0] ? ui->auth.tier : L"Standard",
            nk_auth_is_valid(&ui->auth) ? L"Authenticated" : L"Invalid");
        nk_draw_text(hdc, sub_line, rc_utier, nk_auth_is_valid(&ui->auth) ? NK_COL_STATUS_READY : NK_COL_STATUS_WARN, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rc_out = { rc_prof.right - 118, rc_prof.top + 18, rc_prof.right - 16, rc_prof.top + 52 };
        nk_push_hit(ui, NK_HIT_BTN_LOGOUT, rc_out);
        nk_draw_border_rect(hdc, rc_out,
            (ui->hovered_id == NK_HIT_BTN_LOGOUT) ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, NK_COL_STATUS_WARN);
        nk_draw_text(hdc, L"Sign Out", rc_out, NK_COL_STATUS_WARN, ui->font_ui_bold, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        const wchar_t *k_lbls[8] = {
            L"Username",    L"Account Tier", L"License Key",   L"Server Host",
            L"HWID Binding", L"Session TTL", L"Server Sync",   L"Session Status"
        };
        const wchar_t *k_vals[8] = {
            ui->auth.username[0] ? ui->auth.username : L"Session",
            ui->auth.tier[0] ? ui->auth.tier : L"Standard",
            masked_key,
            NK_AUTH_HOST,
            hwid_short,
            L"60m",
            nk_auth_is_valid(&ui->auth) ? L"Authenticated" : L"Invalid",
            nk_auth_is_valid(&ui->auth) ? L"Active" : L"Expired"
        };

        int col_w = (w - left - 68) / 2;
        for (int i = 0; i < 8; i++) {
            int col = i % 2, row = i / 2;
            int x0 = left + 28 + col * (col_w + 12);
            int top = NK_TITLEBAR_H + 148 + row * 48;
            RECT rc_row = { x0, top, x0 + col_w, top + 40 };
            nk_draw_border_rect(hdc, rc_row, NK_COL_BG_SURFACE, NK_COL_BORDER);
            RECT rc_l = { rc_row.left + 12, rc_row.top, rc_row.left + 120, rc_row.bottom };
            RECT rc_v = { rc_row.left + 122, rc_row.top, rc_row.right - 12, rc_row.bottom };
            COLORREF vcol = (i == 1 || i == 3) ? NK_COL_ACCENT_GOLD : ((i == 6 || i == 7) ? NK_COL_STATUS_READY : NK_COL_TEXT_PRIMARY);
            nk_draw_text(hdc, k_lbls[i], rc_l, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            nk_draw_text(hdc, k_vals[i], rc_v, vcol, ui->font_mono, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        }

        RECT rc_sync = { left + 28, NK_TITLEBAR_H + 350, left + 228, NK_TITLEBAR_H + 386 };
        nk_push_hit(ui, NK_HIT_BTN_SYNC_DATA, rc_sync);
        nk_fill_rect(hdc, rc_sync, (ui->hovered_id == NK_HIT_BTN_SYNC_DATA) ? NK_COL_ACCENT_GOLD_HOV : NK_COL_ACCENT_GOLD);
        nk_draw_text(hdc, L"Download Server Data", rc_sync, NK_COL_BG_PRIMARY, ui->font_ui_bold, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else if (ui->active_nav == NK_TAB_ABOUT) {
        RECT rc_hero = { left + 28, NK_TITLEBAR_H + 24, w - 28, NK_TITLEBAR_H + 92 };
        nk_draw_border_rect(hdc, rc_hero, NK_COL_BG_SURFACE, NK_COL_BORDER);
        RECT rc_htop = { rc_hero.left, rc_hero.top, rc_hero.right, rc_hero.top + 2 };
        nk_fill_rect(hdc, rc_htop, NK_COL_ACCENT_GOLD);
        if (ui->bmp_logo) {
            HDC logo_dc = CreateCompatibleDC(hdc);
            HBITMAP old_logo = (HBITMAP)SelectObject(logo_dc, ui->bmp_logo);
            BitBlt(hdc, rc_hero.left + 18, rc_hero.top + 22, 22, 22, logo_dc, 0, 0, SRCCOPY);
            SelectObject(logo_dc, old_logo);
            DeleteDC(logo_dc);
        }
        RECT rc_ht = { rc_hero.left + 54, rc_hero.top + 14, rc_hero.right - 120, rc_hero.top + 38 };
        RECT rc_hs = { rc_hero.left + 54, rc_hero.top + 38, rc_hero.right - 120, rc_hero.top + 56 };
        nk_draw_text(hdc, L"NEXUSKING  v1.0.0", rc_ht, NK_COL_TEXT_PRIMARY, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        nk_draw_text(hdc, L"Desktop Client  \x00B7  Windows x64", rc_hs, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rc_vb = { rc_hero.right - 102, rc_hero.top + 21, rc_hero.right - 18, rc_hero.top + 47 };
        nk_draw_border_rect(hdc, rc_vb, NK_COL_BG_PRIMARY, NK_COL_STATUS_READY);
        nk_draw_text(hdc, L"Active", rc_vb, NK_COL_STATUS_READY, ui->font_ui_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        RECT rc_sec1 = { left + 28, NK_TITLEBAR_H + 104, w - 28, NK_TITLEBAR_H + 124 };
        nk_draw_text(hdc, L"APPLICATION", rc_sec1, NK_COL_ACCENT_GOLD, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        const wchar_t *a_lbls[6] = { L"Product", L"Version", L"Edition", L"Platform", L"Portal", L"Release Status" };
        const wchar_t *a_vals[6] = { L"NexusKing", L"v1.0.0 (2026.12)", L"Standard / Pro / Enterprise", L"Windows 10/11 x64", NK_AUTH_HOST, L"Active" };
        int col_w = (w - left - 68) / 2;
        for (int i = 0; i < 6; i++) {
            int col = i % 2, row = i / 2;
            int x0 = left + 28 + col * (col_w + 12);
            int top = NK_TITLEBAR_H + 128 + row * 46;
            RECT rc_row = { x0, top, x0 + col_w, top + 38 };
            nk_draw_border_rect(hdc, rc_row, NK_COL_BG_SURFACE, NK_COL_BORDER);
            RECT rc_l = { rc_row.left + 12, rc_row.top, rc_row.left + 115, rc_row.bottom };
            RECT rc_v = { rc_row.left + 117, rc_row.top, rc_row.right - 12, rc_row.bottom };
            COLORREF vcol = (i == 4) ? NK_COL_ACCENT_GOLD : ((i == 5) ? NK_COL_STATUS_READY : NK_COL_TEXT_PRIMARY);
            nk_draw_text(hdc, a_lbls[i], rc_l, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            nk_draw_text(hdc, a_vals[i], rc_v, vcol, ui->font_mono, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        }

        RECT rc_sec2 = { left + 28, NK_TITLEBAR_H + 274, w - 28, NK_TITLEBAR_H + 294 };
        nk_draw_text(hdc, L"AUTHOR", rc_sec2, NK_COL_ACCENT_GOLD, ui->font_ui_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        const wchar_t *au_lbls[4] = { L"Developer", L"Organization", L"Website", L"Copyright" };
        const wchar_t *au_vals[4] = { L"minhdev", L"MMOVN Space", L"https://client.mmovn.space", L"\x00A9 2026 minhdev" };
        for (int i = 0; i < 4; i++) {
            int col = i % 2, row = i / 2;
            int x0 = left + 28 + col * (col_w + 12);
            int top = NK_TITLEBAR_H + 298 + row * 46;
            RECT rc_row = { x0, top, x0 + col_w, top + 38 };
            nk_draw_border_rect(hdc, rc_row, NK_COL_BG_SURFACE, NK_COL_BORDER);
            RECT rc_l = { rc_row.left + 12, rc_row.top, rc_row.left + 115, rc_row.bottom };
            RECT rc_v = { rc_row.left + 117, rc_row.top, rc_row.right - 12, rc_row.bottom };
            COLORREF vcol = (i == 0 || i == 2) ? NK_COL_ACCENT_GOLD : NK_COL_TEXT_PRIMARY;
            nk_draw_text(hdc, au_lbls[i], rc_l, NK_COL_TEXT_SECONDARY, ui->font_ui_sm, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            nk_draw_text(hdc, au_vals[i], rc_v, vcol, ui->font_mono, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        }
    }
}

static void nk_draw_actionbar(nk_ui_state_t *ui, HDC hdc, int w, int h) {
    int left = NK_NAV_RAIL_W, top = h - NK_ACTIONBAR_H;
    RECT rc_bar = { left, top, w, h };
    nk_fill_rect(hdc, rc_bar, NK_COL_BG_SURFACE);
    nk_draw_hline(hdc, left, w, top, NK_COL_BORDER);

    RECT rc_attach = { left + 14, top + 9, left + 130, h - 9 };
    nk_push_hit(ui, NK_HIT_BTN_ATTACH, rc_attach);
    COLORREF att_border = (ui->attach_state == NK_STATE_ATTACHED) ? NK_COL_STATUS_READY : NK_COL_ACCENT_GOLD;
    COLORREF att_fill   = (ui->hovered_id == NK_HIT_BTN_ATTACH) ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY;
    COLORREF att_fg     = (ui->attach_state == NK_STATE_ATTACHED) ? NK_COL_STATUS_READY : NK_COL_ACCENT_GOLD;
    nk_draw_border_rect(hdc, rc_attach, att_fill, att_border);
    nk_draw_icon_label_btn(hdc, rc_attach, L"\xE71B",
        (ui->attach_state == NK_STATE_ATTACHED) ? L"Attached" : L"Attach",
        att_fg, ui->font_icon, ui->font_ui_bold);

    RECT rc_exec = { w - 126, top + 9, w - 14, h - 9 };
    RECT rc_clr  = { w - 210, top + 9, w - 134, h - 9 };
    RECT rc_open = { w - 294, top + 9, w - 218, h - 9 };
    RECT rc_save = { w - 378, top + 9, w - 302, h - 9 };
    RECT rc_pkg  = { w - 472, top + 9, w - 386, h - 9 };

    nk_push_hit(ui, NK_HIT_BTN_EXECUTE, rc_exec);
    nk_push_hit(ui, NK_HIT_BTN_CLEAR, rc_clr);
    nk_push_hit(ui, NK_HIT_BTN_OPEN, rc_open);
    nk_push_hit(ui, NK_HIT_BTN_SAVE, rc_save);
    nk_push_hit(ui, NK_HIT_BTN_PACKAGE, rc_pkg);

    nk_fill_rect(hdc, rc_exec, (ui->hovered_id == NK_HIT_BTN_EXECUTE) ? NK_COL_ACCENT_GOLD_HOV : NK_COL_ACCENT_GOLD);
    nk_draw_icon_label_btn(hdc, rc_exec, L"\xE768", L"Execute", NK_COL_BG_PRIMARY, ui->font_icon, ui->font_ui_bold);

    nk_draw_border_rect(hdc, rc_clr,  (ui->hovered_id == NK_HIT_BTN_CLEAR)   ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, NK_COL_BORDER);
    nk_draw_border_rect(hdc, rc_open, (ui->hovered_id == NK_HIT_BTN_OPEN)    ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, NK_COL_BORDER);
    nk_draw_border_rect(hdc, rc_save, (ui->hovered_id == NK_HIT_BTN_SAVE)    ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, NK_COL_BORDER);
    nk_draw_border_rect(hdc, rc_pkg,  (ui->hovered_id == NK_HIT_BTN_PACKAGE) ? NK_COL_BG_HOVER : NK_COL_BG_PRIMARY, NK_COL_BORDER);

    nk_draw_icon_label_btn(hdc, rc_clr,  L"\xE74D", L"Clear",   NK_COL_TEXT_SECONDARY, ui->font_icon, ui->font_ui_sm);
    nk_draw_icon_label_btn(hdc, rc_open, L"\xE8E5", L"Open",    NK_COL_TEXT_SECONDARY, ui->font_icon, ui->font_ui_sm);
    nk_draw_icon_label_btn(hdc, rc_save, L"\xE74E", L"Save",    NK_COL_TEXT_SECONDARY, ui->font_icon, ui->font_ui_sm);
    nk_draw_icon_label_btn(hdc, rc_pkg,  L"\xE7B8", L"Package", NK_COL_ACCENT_GOLD,    ui->font_icon, ui->font_ui_sm);
}

bool nk_ui_init(nk_ui_state_t *ui, HWND hwnd) {
    ZeroMemory(ui, sizeof(*ui));
    ui->hwnd = hwnd;
    ui->active_nav = NK_TAB_EDITOR;
    ui->attach_state = NK_STATE_DETACHED;
    ui->explorer_visible = true;
    ui->console_visible = true;
    ui->cfg_encrypt_payload = true;
    ui->cfg_full_trace = true;
    nk_trace_init(&ui->trace);
    nk_auth_init(&ui->auth);
    nk_editor_init_tabs(ui);

    BOOL dark_mode = TRUE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark_mode, sizeof(dark_mode));
    int backdrop = DWMSBT_TRANSIENTWINDOW;
    DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, &backdrop, sizeof(backdrop));

    ui->font_ui_sm   = CreateFontW(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, NK_FONT_UI);
    ui->font_ui_md   = CreateFontW(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, NK_FONT_UI);
    ui->font_ui_bold = CreateFontW(14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, NK_FONT_UI);
    ui->font_mono    = CreateFontW(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, FIXED_PITCH, NK_FONT_MONO);
    ui->font_icon    = CreateFontW(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, NK_FONT_ICON);
    ui->bmp_logo     = (HBITMAP)LoadImageW(NULL, NK_ASSET_ICON_BMP, IMAGE_BITMAP, 22, 22, LR_LOADFROMFILE);
    ui->bmp_lua_file = (HBITMAP)LoadImageW(NULL, NK_ASSET_LUA_FILE_BMP, IMAGE_BITMAP, 16, 16, LR_LOADFROMFILE);

    ui->br_bg_primary = CreateSolidBrush(NK_COL_BG_PRIMARY);
    ui->br_bg_surface = CreateSolidBrush(NK_COL_BG_SURFACE);
    ui->br_bg_editor  = CreateSolidBrush(NK_COL_BG_EDITOR);

    ui->h_license_edit = CreateWindowExW(
        0, L"EDIT", L"", WS_CHILD | ES_AUTOHSCROLL,
        0, 0, 100, 24, hwnd, (HMENU)102, GetModuleHandleW(NULL), NULL
    );
    if (ui->h_license_edit) {
        SendMessageW(ui->h_license_edit, WM_SETFONT, (WPARAM)ui->font_mono, TRUE);
        SendMessageW(ui->h_license_edit, EM_SETCUEBANNER, FALSE, (LPARAM)L"NK-XXXX-XXXX-XXXX or user:pass");
        nk_editor_attach_nocopy(ui->h_license_edit, true);
    }

    LoadLibraryW(L"msftedit.dll");
    ui->h_editor = CreateWindowExW(
        0, MSFTEDIT_CLASS, ui->tab_buffers[0],
        WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
        0, 0, 100, 100, hwnd, (HMENU)101, GetModuleHandleW(NULL), NULL
    );
    if (ui->h_editor) {
        nk_editor_attach_nocopy(ui->h_editor, false);
        SendMessageW(ui->h_editor, EM_EXLIMITTEXT, 0, 16 * 1024 * 1024);
        SendMessageW(ui->h_editor, WM_SETFONT, (WPARAM)ui->font_mono, TRUE);
        SendMessageW(ui->h_editor, EM_SETBKGNDCOLOR, 0, (LPARAM)NK_COL_BG_EDITOR);
        SendMessageW(ui->h_editor, EM_SETEVENTMASK, 0, ENM_CHANGE);
        nk_ui_highlight_lua(ui);
    }

    nk_ui_log(ui, NK_COL_TEXT_SECONDARY, L"[INFO] Ready (%s).", NK_TARGET_PROCESS);
    nk_ui_layout(ui);
    return (ui->h_editor != NULL);
}

void nk_ui_destroy(nk_ui_state_t *ui) {
    nk_trace_close(&ui->trace);
    nk_session_detach(&ui->session);
    nk_editor_free_tabs(ui);
    if (ui->font_ui_sm)   DeleteObject(ui->font_ui_sm);
    if (ui->font_ui_md)   DeleteObject(ui->font_ui_md);
    if (ui->font_ui_bold) DeleteObject(ui->font_ui_bold);
    if (ui->font_mono)    DeleteObject(ui->font_mono);
    if (ui->font_icon)    DeleteObject(ui->font_icon);
    if (ui->bmp_logo)     DeleteObject(ui->bmp_logo);
    if (ui->bmp_lua_file) DeleteObject(ui->bmp_lua_file);
    if (ui->br_bg_primary) DeleteObject(ui->br_bg_primary);
    if (ui->br_bg_surface) DeleteObject(ui->br_bg_surface);
    if (ui->br_bg_editor)  DeleteObject(ui->br_bg_editor);
}

void nk_ui_layout(nk_ui_state_t *ui) {
    if (!ui->h_editor) return;
    RECT rc;
    GetClientRect(ui->hwnd, &rc);
    int w = rc.right - rc.left, h = rc.bottom - rc.top;

    if (!ui->license_verified) {
        ShowWindow(ui->h_editor, SW_HIDE);
        if (ui->h_license_edit) {
            int cx = (w - 420) / 2, cy = NK_TITLEBAR_H + ((h - NK_TITLEBAR_H - 240) / 2);
            MoveWindow(ui->h_license_edit, cx + 38, cy + 118, 420 - 76, 20, TRUE);
            ShowWindow(ui->h_license_edit, SW_SHOW);
        }
        return;
    }

    if (ui->h_license_edit) ShowWindow(ui->h_license_edit, SW_HIDE);
    if (ui->active_nav == NK_TAB_EDITOR) {
        int left = NK_NAV_RAIL_W + (ui->explorer_visible ? NK_EXPLORER_W : 0) + NK_GUTTER_W;
        int top = NK_TITLEBAR_H + NK_TABBAR_H + 6;
        int bottom = h - NK_ACTIONBAR_H - (ui->console_visible ? NK_CONSOLE_H : 0) - 4;
        MoveWindow(ui->h_editor, left + 6, top, (w - left - 18) > 50 ? (w - left - 18) : 50,
                   (bottom - top) > 50 ? (bottom - top) : 50, TRUE);
        ShowWindow(ui->h_editor, SW_SHOW);
    } else {
        ShowWindow(ui->h_editor, SW_HIDE);
    }
}

void nk_ui_paint(nk_ui_state_t *ui, HDC hdc) {
    RECT rc;
    GetClientRect(ui->hwnd, &rc);
    int w = rc.right - rc.left, h = rc.bottom - rc.top;
    ui->hit_count = 0;

    HDC mem_dc = CreateCompatibleDC(hdc);
    HBITMAP mem_bmp = CreateCompatibleBitmap(hdc, w, h);
    HBITMAP old_bmp = (HBITMAP)SelectObject(mem_dc, mem_bmp);

    nk_fill_rect(mem_dc, rc, NK_COL_BG_EDITOR);
    nk_draw_titlebar(ui, mem_dc, w);

    if (!ui->license_verified) {
        nk_draw_license_gate(ui, mem_dc, w, h);
    } else {
        nk_draw_nav_rail(ui, mem_dc, h);
        if (ui->active_nav == NK_TAB_EDITOR) {
            if (ui->explorer_visible) nk_draw_explorer(ui, mem_dc, h);
            nk_draw_editor_chrome(ui, mem_dc, w, h);
        } else {
            nk_draw_secondary_view(ui, mem_dc, w, h);
        }
        nk_draw_actionbar(ui, mem_dc, w, h);
    }

    HPEN frame_pen = CreatePen(PS_SOLID, 1, NK_COL_BORDER);
    HPEN old_pen = (HPEN)SelectObject(mem_dc, frame_pen);
    HBRUSH old_br = (HBRUSH)SelectObject(mem_dc, GetStockObject(NULL_BRUSH));
    Rectangle(mem_dc, 0, 0, w, h);
    SelectObject(mem_dc, old_br);
    SelectObject(mem_dc, old_pen);
    DeleteObject(frame_pen);

    BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(mem_bmp);
    DeleteDC(mem_dc);
}

void nk_ui_on_mousemove(nk_ui_state_t *ui, int x, int y) {
    POINT pt = { x, y };
    nk_hit_id_t found = NK_HIT_NONE;
    for (int i = 0; i < ui->hit_count; i++) {
        if (PtInRect(&ui->hit_rects[i].rc, pt)) { found = ui->hit_rects[i].id; break; }
    }
    if (found != ui->hovered_id) {
        ui->hovered_id = found;
        InvalidateRect(ui->hwnd, NULL, FALSE);
    }
}

void nk_ui_on_lbuttondown(nk_ui_state_t *ui, int x, int y) {
    POINT pt = { x, y };
    for (int i = 0; i < ui->hit_count; i++) {
        if (!PtInRect(&ui->hit_rects[i].rc, pt)) continue;

        switch (ui->hit_rects[i].id) {
            case NK_HIT_BTN_MIN:   ShowWindow(ui->hwnd, SW_MINIMIZE); return;
            case NK_HIT_BTN_MAX:   ShowWindow(ui->hwnd, IsZoomed(ui->hwnd) ? SW_RESTORE : SW_MAXIMIZE); return;
            case NK_HIT_BTN_CLOSE: PostMessageW(ui->hwnd, WM_CLOSE, 0, 0); return;
            case NK_HIT_BTN_ACTIVATE:
                if (ui->h_license_edit) {
                    GetWindowTextW(ui->h_license_edit, ui->license_key, 128);
                    if (!nk_auth_login(&ui->auth, ui->license_key)) {
                        wcscpy_s(ui->license_error, 128, ui->auth.last_error);
                        ui->license_verified = false;
                        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[AUTH] %s", ui->auth.last_error);
                    } else {
                        ui->license_error[0] = L'\0';
                        ui->license_verified = nk_auth_is_valid(&ui->auth);
                        nk_ui_log(ui, NK_COL_STATUS_READY, L"[AUTH] Authenticated on %s (%s).", NK_AUTH_HOST, ui->auth.tier);
                        nk_ui_layout(ui);
                        SetFocus(ui->h_editor);
                    }
                    InvalidateRect(ui->hwnd, NULL, FALSE);
                }
                return;
            case NK_HIT_NAV_EDITOR:
            case NK_HIT_NAV_SCRIPTS:
            case NK_HIT_NAV_INSTANCES:
            case NK_HIT_NAV_CONSOLE:
            case NK_HIT_NAV_SETTINGS:
            case NK_HIT_NAV_ACCOUNT:
            case NK_HIT_NAV_ABOUT:
                ui->active_nav = (nk_nav_tab_t)(ui->hit_rects[i].id - NK_HIT_NAV_EDITOR);
                if (ui->active_nav == NK_TAB_INSTANCES) {
                    ui->instance_count = nk_session_enum_instances(ui->instances, NK_MAX_INSTANCES);
                }
                nk_ui_layout(ui);
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            case NK_HIT_BTN_MULTI_TOGGLE: {
                wchar_t merr[128] = { 0 };
                bool next = !ui->cfg_multi_instance;
                if (nk_session_set_multi_instance(next, merr, 128)) {
                    ui->cfg_multi_instance = next;
                    nk_ui_log(ui, NK_COL_ACCENT_GOLD, L"[MULTI] Multi-Instance Mode %s.", next ? L"ON" : L"OFF");
                } else {
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[MULTI] %s", merr);
                }
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            }
            case NK_HIT_BTN_REFRESH_TABS:
                ui->instance_count = nk_session_enum_instances(ui->instances, NK_MAX_INSTANCES);
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            case NK_HIT_BTN_CLOSE_ALL_TABS: {
                int closed = nk_session_close_all(&ui->session);
                ui->attach_state = ui->session.attached ? NK_STATE_ATTACHED : NK_STATE_DETACHED;
                ui->instance_count = nk_session_enum_instances(ui->instances, NK_MAX_INSTANCES);
                nk_ui_log(ui, NK_COL_TEXT_SECONDARY, L"[MULTI] Closed %d Roblox tab(s).", closed);
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            }
            case NK_HIT_BTN_LAUNCH_TAB: {
                if (!nk_auth_is_valid(&ui->auth)) {
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[AUTH] Server authentication required.");
                    return;
                }
                if (ui->instance_count >= NK_MAX_INSTANCES) {
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[MULTI] Tab limit (%d) reached.", NK_MAX_INSTANCES);
                    return;
                }
                wchar_t lerr[128] = { 0 };
                if (!ui->cfg_multi_instance) {
                    if (nk_session_set_multi_instance(true, lerr, 128)) ui->cfg_multi_instance = true;
                }
                if (nk_session_launch_instance(lerr, 128)) {
                    Sleep(400);
                    ui->instance_count = nk_session_enum_instances(ui->instances, NK_MAX_INSTANCES);
                    nk_ui_log(ui, NK_COL_STATUS_READY, L"[MULTI] Launched new Roblox tab.");
                } else {
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[MULTI] %s", lerr);
                }
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            }
            case NK_HIT_INST_0: case NK_HIT_INST_1: case NK_HIT_INST_2: case NK_HIT_INST_3:
            case NK_HIT_INST_4: case NK_HIT_INST_5: case NK_HIT_INST_6: case NK_HIT_INST_7: {
                if (!nk_auth_is_valid(&ui->auth)) {
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[AUTH] Server authentication required.");
                    return;
                }
                int idx = ui->hit_rects[i].id - NK_HIT_INST_0;
                if (idx >= 0 && idx < ui->instance_count) {
                    DWORD pid = ui->instances[idx].pid;
                    if (ui->session.attached && ui->session.pid == pid) {
                        nk_trace_on_detach(&ui->trace);
                        nk_session_detach(&ui->session);
                        ui->attach_state = NK_STATE_DETACHED;
                        nk_ui_log(ui, NK_COL_TEXT_SECONDARY, L"[INFO] Detached from PID %lu.", pid);
                    } else if (nk_session_attach_pid(&ui->session, pid)) {
                        ui->attach_state = NK_STATE_ATTACHED;
                        nk_ui_log(ui, NK_COL_STATUS_READY, L"[INFO] Attached to %s (PID %lu).", ui->instances[idx].label, pid);
                        if (nk_trace_on_attach(&ui->trace, ui->session.h_process, ui->session.pid, ui->session.is_x64)) {
                            nk_auth_sync_trace(&ui->auth, "multi_tab_attach");
                        }
                    } else {
                        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[ERR] %s", ui->session.last_error);
                    }
                    InvalidateRect(ui->hwnd, NULL, FALSE);
                }
                return;
            }
            case NK_HIT_INST_CLOSE_0: case NK_HIT_INST_CLOSE_1: case NK_HIT_INST_CLOSE_2: case NK_HIT_INST_CLOSE_3:
            case NK_HIT_INST_CLOSE_4: case NK_HIT_INST_CLOSE_5: case NK_HIT_INST_CLOSE_6: case NK_HIT_INST_CLOSE_7: {
                int idx = ui->hit_rects[i].id - NK_HIT_INST_CLOSE_0;
                if (idx >= 0 && idx < ui->instance_count) {
                    DWORD pid = ui->instances[idx].pid;
                    if (nk_session_close_pid(&ui->session, pid)) {
                        if (!ui->session.attached) ui->attach_state = NK_STATE_DETACHED;
                        ui->instance_count = nk_session_enum_instances(ui->instances, NK_MAX_INSTANCES);
                        nk_ui_log(ui, NK_COL_TEXT_SECONDARY, L"[MULTI] Closed PID %lu.", pid);
                    } else {
                        nk_ui_log(ui, NK_COL_STATUS_WARN, L"[MULTI] Failed to close PID %lu.", pid);
                    }
                    InvalidateRect(ui->hwnd, NULL, FALSE);
                }
                return;
            }
            case NK_HIT_BTN_LOGOUT:
                nk_auth_logout(&ui->auth);
                ui->license_verified = false;
                ui->license_key[0] = L'\0';
                if (ui->h_license_edit) SetWindowTextW(ui->h_license_edit, L"");
                nk_ui_layout(ui);
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            case NK_HIT_BTN_SYNC_DATA: {
                if (!nk_auth_is_valid(&ui->auth)) {
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[AUTH] Server authentication required.");
                    return;
                }
                char *dl_buf = NULL;
                DWORD dl_len = 0;
                if (nk_auth_download_payload(&ui->auth, "core_runtime", &dl_buf, &dl_len) && dl_buf) {
                    int wlen = MultiByteToWideChar(CP_UTF8, 0, dl_buf, (int)dl_len, NULL, 0);
                    wchar_t *wbuf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (wlen + 1) * sizeof(wchar_t));
                    if (wbuf) {
                        MultiByteToWideChar(CP_UTF8, 0, dl_buf, (int)dl_len, wbuf, wlen);
                        wbuf[wlen] = L'\0';
                        if (ui->h_editor) {
                            SetWindowTextW(ui->h_editor, wbuf);
                            nk_ui_highlight_lua(ui);
                        }
                        HeapFree(GetProcessHeap(), 0, wbuf);
                    }
                    HeapFree(GetProcessHeap(), 0, dl_buf);
                    ui->active_nav = NK_TAB_EDITOR;
                    nk_ui_layout(ui);
                    nk_ui_log(ui, NK_COL_STATUS_READY, L"[SYNC] Downloaded authenticated payload (%lu B).", dl_len);
                } else {
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[SYNC] %s", ui->auth.last_error);
                }
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            }
            case NK_HIT_DOC_TAB_0:
            case NK_HIT_DOC_TAB_1:
            case NK_HIT_DOC_TAB_2:
                ui->active_nav = NK_TAB_EDITOR;
                nk_editor_switch_tab(ui, ui->hit_rects[i].id - NK_HIT_DOC_TAB_0);
                nk_ui_layout(ui);
                return;
            case NK_HIT_EXP_FILE_0:
            case NK_HIT_EXP_FILE_1:
            case NK_HIT_EXP_FILE_2:
                nk_editor_switch_tab(ui, ui->hit_rects[i].id - NK_HIT_EXP_FILE_0);
                return;
            case NK_HIT_BTN_ATTACH:
                if (!nk_auth_is_valid(&ui->auth)) {
                    ui->license_verified = false;
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[AUTH] Session invalid or expired. Re-authenticate.");
                    nk_ui_layout(ui);
                    InvalidateRect(ui->hwnd, NULL, FALSE);
                    return;
                }
                if (ui->session.attached) {
                    nk_trace_on_detach(&ui->trace);
                    nk_session_detach(&ui->session);
                    ui->attach_state = NK_STATE_DETACHED;
                    nk_ui_log(ui, NK_COL_TEXT_SECONDARY, L"[INFO] Detached.");
                } else if (nk_session_attach(&ui->session)) {
                    ui->attach_state = NK_STATE_ATTACHED;
                    nk_ui_log(ui, NK_COL_STATUS_READY, L"[INFO] Attached (PID %lu).", ui->session.pid);
                    if (nk_trace_on_attach(&ui->trace, ui->session.h_process, ui->session.pid, ui->session.is_x64)) {
                        nk_ui_log(ui, NK_COL_ACCENT_GOLD, L"[TRACE] Auto-log -> %s", ui->trace.log_path);
                        nk_ui_log(ui, NK_COL_ACCENT_GOLD, L"[TRACE] Recon    -> %s", ui->trace.recon_path);
                        nk_auth_sync_trace(&ui->auth, "attach_trace_started");
                    }
                } else {
                    ui->attach_state = NK_STATE_DETACHED;
                    nk_ui_log(ui, NK_COL_STATUS_WARN, L"[ERR] %s", ui->session.last_error);
                }
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            case NK_HIT_BTN_EXECUTE: nk_editor_execute(ui); return;
            case NK_HIT_BTN_OPEN:    nk_editor_open_file(ui); return;
            case NK_HIT_BTN_SAVE:    nk_editor_save_file(ui); return;
            case NK_HIT_BTN_PACKAGE: nk_editor_package_bundle(ui); return;
            case NK_HIT_BTN_CLEAR:   if (ui->h_editor) SetWindowTextW(ui->h_editor, L""); return;
            case NK_HIT_CONSOLE_CLEAR: ui->log_count = 0; InvalidateRect(ui->hwnd, NULL, FALSE); return;
            case NK_HIT_CONSOLE_OPEN_LOG: nk_trace_open_log_viewer(&ui->trace); return;
            case NK_HIT_SET_ENCRYPT: ui->cfg_encrypt_payload = !ui->cfg_encrypt_payload; InvalidateRect(ui->hwnd, NULL, FALSE); return;
            case NK_HIT_SET_TOPMOST:
                ui->cfg_topmost = !ui->cfg_topmost;
                SetWindowPos(ui->hwnd, ui->cfg_topmost ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            case NK_HIT_SET_CONSOLE:
                ui->console_visible = !ui->console_visible;
                nk_ui_layout(ui);
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            case NK_HIT_TAB_EXP_TOGGLE:
                ui->explorer_visible = !ui->explorer_visible;
                nk_ui_layout(ui);
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            case NK_HIT_SET_TRACE:
                ui->cfg_full_trace = !ui->cfg_full_trace;
                ui->trace.enabled = ui->cfg_full_trace;
                nk_ui_log(ui, NK_COL_TEXT_SECONDARY, L"[TRACE] Full execution trace %s.", ui->cfg_full_trace ? L"enabled" : L"disabled");
                InvalidateRect(ui->hwnd, NULL, FALSE);
                return;
            default: return;
        }
    }
}

LRESULT nk_ui_nchittest(nk_ui_state_t *ui, int screen_x, int screen_y) {
    POINT pt = { screen_x, screen_y };
    ScreenToClient(ui->hwnd, &pt);

    RECT rc;
    GetClientRect(ui->hwnd, &rc);
    int w = rc.right - rc.left, h = rc.bottom - rc.top;

    const int grip = 6;
    if (pt.x < grip && pt.y < grip) return HTTOPLEFT;
    if (pt.x > w - grip && pt.y < grip) return HTTOPRIGHT;
    if (pt.x < grip && pt.y > h - grip) return HTBOTTOMLEFT;
    if (pt.x > w - grip && pt.y > h - grip) return HTBOTTOMRIGHT;
    if (pt.x < grip) return HTLEFT;
    if (pt.x > w - grip) return HTRIGHT;
    if (pt.y < grip) return HTTOP;
    if (pt.y > h - grip) return HTBOTTOM;

    if (pt.y < NK_TITLEBAR_H && pt.x < (w - 120)) return HTCAPTION;
    return HTCLIENT;
}
