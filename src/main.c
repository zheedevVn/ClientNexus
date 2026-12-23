// NexusKing/src/main.c
// C11 | Win32 | x64 — NexusKing application entry point

#include "nk_ui.h"
#include "nk_branding.h"
#include "nk_draw.h"

static nk_ui_state_t g_ui;

static void nk_enable_dpi_awareness(void) {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        typedef BOOL (WINAPI *fn_set_dpi_ctx)(HANDLE);
        fn_set_dpi_ctx pSetCtx = (fn_set_dpi_ctx)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
        if (pSetCtx && pSetCtx((HANDLE)(INT_PTR)-4)) return; /* PER_MONITOR_AWARE_V2 */
    }
    SetProcessDPIAware();
}

static LRESULT CALLBACK nk_wnd_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
        case WM_CREATE:
            if (!nk_ui_init(&g_ui, hwnd)) return -1;
            SetWindowPos(hwnd, NULL, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER);
            return 0;

        case WM_NCCALCSIZE:
            if (wparam == TRUE) {
                if (IsZoomed(hwnd)) {
                    NCCALCSIZE_PARAMS *p = (NCCALCSIZE_PARAMS *)lparam;
                    HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                    MONITORINFO mi = { sizeof(mi) };
                    if (GetMonitorInfoW(mon, &mi)) {
                        p->rgrc[0] = mi.rcWork;
                    }
                }
                return 0;
            }
            return 0;

        case WM_SIZE:
            nk_ui_layout(&g_ui);
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;

        case WM_GETMINMAXINFO: {
            MINMAXINFO *mmi = (MINMAXINFO *)lparam;
            mmi->ptMinTrackSize.x = NK_WIN_MIN_W;
            mmi->ptMinTrackSize.y = NK_WIN_MIN_H;
            return 0;
        }

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            nk_ui_paint(&g_ui, hdc);
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_CTLCOLOREDIT: {
            HDC hdc_ed = (HDC)wparam;
            SetTextColor(hdc_ed, NK_COL_TEXT_PRIMARY);
            SetBkColor(hdc_ed, NK_COL_BG_EDITOR);
            return (LRESULT)g_ui.br_bg_editor;
        }

        case WM_MOUSEMOVE:
            nk_ui_on_mousemove(&g_ui, (short)LOWORD(lparam), (short)HIWORD(lparam));
            return 0;

        case WM_LBUTTONDOWN:
            nk_ui_on_lbuttondown(&g_ui, (short)LOWORD(lparam), (short)HIWORD(lparam));
            return 0;

        case WM_COMMAND:
            if (LOWORD(wparam) == 101 && HIWORD(wparam) == EN_CHANGE) {
                nk_ui_highlight_lua(&g_ui);
            }
            return 0;

        case WM_NCHITTEST:
            return nk_ui_nchittest(&g_ui, (short)LOWORD(lparam), (short)HIWORD(lparam));

        case WM_DESTROY:
            nk_ui_destroy(&g_ui);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE prev, LPWSTR cmd, int show) {
    (void)prev;
    (void)cmd;

    nk_enable_dpi_awareness();
    nk_draw_startup();

    WNDCLASSEXW wc = { 0 };
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = nk_wnd_proc;
    wc.hInstance     = hinst;
    wc.hCursor       = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"NexusKingWindowClass";
    RegisterClassExW(&wc);

    int sx = (GetSystemMetrics(SM_CXSCREEN) - NK_WIN_DEFAULT_W) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - NK_WIN_DEFAULT_H) / 2;

    HWND hwnd = CreateWindowExW(
        WS_EX_APPWINDOW,
        wc.lpszClassName,
        NK_BRAND_NAME,
        WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_CLIPCHILDREN,
        sx, sy, NK_WIN_DEFAULT_W, NK_WIN_DEFAULT_H,
        NULL, NULL, hinst, NULL
    );
    if (!hwnd) {
        nk_draw_shutdown();
        return 1;
    }

    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    nk_draw_shutdown();
    return (int)msg.wParam;
}
