// NexusKing/include/nk_ui.h
// C11 | Win32 | x64 — NexusKing UI state, layout regions, and public interface

#ifndef NK_UI_H
#define NK_UI_H

#include <windows.h>
#include <stdbool.h>
#include "nk_session.h"
#include "nk_trace.h"
#include "nk_auth.h"

#define NK_DOC_TAB_COUNT    3
#define NK_LOG_MAX          128

typedef enum nk_nav_tab {
    NK_TAB_EDITOR = 0,
    NK_TAB_SCRIPTS,
    NK_TAB_INSTANCES,
    NK_TAB_CONSOLE,
    NK_TAB_SETTINGS,
    NK_TAB_ACCOUNT,
    NK_TAB_ABOUT,
    NK_TAB_COUNT
} nk_nav_tab_t;

typedef enum nk_attach_state {
    NK_STATE_DETACHED = 0,
    NK_STATE_ATTACHING,
    NK_STATE_ATTACHED
} nk_attach_state_t;

typedef enum nk_hit_id {
    NK_HIT_NONE = 0,
    NK_HIT_BTN_MIN,
    NK_HIT_BTN_MAX,
    NK_HIT_BTN_CLOSE,
    NK_HIT_NAV_EDITOR,
    NK_HIT_NAV_SCRIPTS,
    NK_HIT_NAV_INSTANCES,
    NK_HIT_NAV_CONSOLE,
    NK_HIT_NAV_SETTINGS,
    NK_HIT_NAV_ACCOUNT,
    NK_HIT_NAV_ABOUT,
    NK_HIT_BTN_ATTACH,
    NK_HIT_BTN_EXECUTE,
    NK_HIT_BTN_CLEAR,
    NK_HIT_BTN_OPEN,
    NK_HIT_BTN_SAVE,
    NK_HIT_BTN_PACKAGE,
    NK_HIT_CONSOLE_CLEAR,
    NK_HIT_DOC_TAB_0,
    NK_HIT_DOC_TAB_1,
    NK_HIT_DOC_TAB_2,
    NK_HIT_EXP_FILE_0,
    NK_HIT_EXP_FILE_1,
    NK_HIT_EXP_FILE_2,
    NK_HIT_EXP_FILE_3,
    NK_HIT_EXP_FILE_4,
    NK_HIT_SET_ENCRYPT,
    NK_HIT_SET_TOPMOST,
    NK_HIT_SET_CONSOLE,
    NK_HIT_SET_TRACE,
    NK_HIT_CONSOLE_OPEN_LOG,
    NK_HIT_BTN_ACTIVATE,
    NK_HIT_BTN_SERVER,
    NK_HIT_BTN_LOGOUT,
    NK_HIT_BTN_SYNC_DATA,
    NK_HIT_TAB_EXP_TOGGLE,
    NK_HIT_BTN_MULTI_TOGGLE,
    NK_HIT_BTN_LAUNCH_TAB,
    NK_HIT_BTN_REFRESH_TABS,
    NK_HIT_BTN_CLOSE_ALL_TABS,
    NK_HIT_INST_0,
    NK_HIT_INST_1,
    NK_HIT_INST_2,
    NK_HIT_INST_3,
    NK_HIT_INST_4,
    NK_HIT_INST_5,
    NK_HIT_INST_6,
    NK_HIT_INST_7,
    NK_HIT_INST_CLOSE_0,
    NK_HIT_INST_CLOSE_1,
    NK_HIT_INST_CLOSE_2,
    NK_HIT_INST_CLOSE_3,
    NK_HIT_INST_CLOSE_4,
    NK_HIT_INST_CLOSE_5,
    NK_HIT_INST_CLOSE_6,
    NK_HIT_INST_CLOSE_7
} nk_hit_id_t;

typedef struct nk_hit_rect {
    nk_hit_id_t id;
    RECT        rc;
} nk_hit_rect_t;

typedef struct nk_log_entry {
    wchar_t  text[256];
    COLORREF color;
} nk_log_entry_t;

typedef struct nk_ui_state {
    HWND              hwnd;
    HWND              h_editor;
    HWND              h_license_edit;
    nk_session_t      session;
    nk_nav_tab_t      active_nav;
    nk_attach_state_t attach_state;
    DWORD             target_pid;

    bool              license_verified;
    int               selected_server;
    wchar_t           license_key[128];
    wchar_t           license_error[128];

    int               active_doc_tab;
    wchar_t          *tab_buffers[NK_DOC_TAB_COUNT];
    bool              explorer_visible;
    bool              console_visible;
    bool              is_highlighting;

    // Settings
    bool              cfg_encrypt_payload;
    bool              cfg_topmost;
    bool              cfg_full_trace;
    bool              cfg_multi_instance;

    // Multi-tab Roblox instances
    nk_rbx_instance_t instances[NK_MAX_INSTANCES];
    int               instance_count;

    // Execution & session trace recorder
    nk_trace_t        trace;

    // Server-synchronized auth & anti-tamper state
    nk_auth_state_t   auth;

    // Console logs
    nk_log_entry_t    logs[NK_LOG_MAX];
    int               log_count;

    nk_hit_id_t       hovered_id;
    nk_hit_rect_t     hit_rects[48];
    int               hit_count;

    // GDI resources
    HFONT             font_ui_sm;
    HFONT             font_ui_md;
    HFONT             font_ui_bold;
    HFONT             font_mono;
    HFONT             font_icon;
    HBITMAP           bmp_logo;
    HBITMAP           bmp_lua_file;
    HBRUSH            br_bg_primary;
    HBRUSH            br_bg_surface;
    HBRUSH            br_bg_editor;
} nk_ui_state_t;

bool nk_ui_init(nk_ui_state_t *ui, HWND hwnd);
void nk_ui_destroy(nk_ui_state_t *ui);
void nk_ui_layout(nk_ui_state_t *ui);
void nk_ui_paint(nk_ui_state_t *ui, HDC hdc);
void nk_ui_on_mousemove(nk_ui_state_t *ui, int x, int y);
void nk_ui_on_lbuttondown(nk_ui_state_t *ui, int x, int y);
LRESULT nk_ui_nchittest(nk_ui_state_t *ui, int screen_x, int screen_y);
void nk_ui_highlight_lua(nk_ui_state_t *ui);
void nk_ui_log(nk_ui_state_t *ui, COLORREF col, const wchar_t *fmt, ...);

#endif // NK_UI_H
