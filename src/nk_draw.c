// NexusKing/src/nk_draw.c
// C11 | Win32 | x64 — GDI drawing helpers

#include "nk_draw.h"

/* Pure C GDI+ Flat API bindings (zero C++ header dependency across MSVC & MinGW) */
typedef struct nk_gp_startup_input {
    UINT32 GdiplusVersion;
    void  *DebugEventCallback;
    BOOL   SuppressBackgroundThread;
    BOOL   SuppressExternalCodecs;
} nk_gp_startup_input_t;

typedef struct nk_gp_pointf {
    float x;
    float y;
} nk_gp_pointf_t;

extern int __stdcall GdiplusStartup(ULONG_PTR *token, const nk_gp_startup_input_t *input, void *output);
extern void __stdcall GdiplusShutdown(ULONG_PTR token);
extern int __stdcall GdipCreateFromHDC(HDC hdc, void **graphics);
extern int __stdcall GdipDeleteGraphics(void *graphics);
extern int __stdcall GdipSetSmoothingMode(void *graphics, int smoothingMode);
extern int __stdcall GdipSetPixelOffsetMode(void *graphics, int pixelOffsetMode);
extern int __stdcall GdipCreatePath(int brushMode, void **path);
extern int __stdcall GdipDeletePath(void *path);
extern int __stdcall GdipAddPathArc(void *path, float x, float y, float width, float height, float startAngle, float sweepAngle);
extern int __stdcall GdipClosePathFigure(void *path);
extern int __stdcall GdipCreateSolidFill(DWORD color, void **brush);
extern int __stdcall GdipCreateLineBrush(const nk_gp_pointf_t *p1, const nk_gp_pointf_t *p2, DWORD c1, DWORD c2, int wrapMode, void **brush);
extern int __stdcall GdipDeleteBrush(void *brush);
extern int __stdcall GdipFillPath(void *graphics, void *brush, void *path);
extern int __stdcall GdipDrawPath(void *graphics, void *pen, void *path);
extern int __stdcall GdipCreatePen1(DWORD color, float width, int unit, void **pen);
extern int __stdcall GdipSetPenLineJoin(void *pen, int lineJoin);
extern int __stdcall GdipSetPenStartCap(void *pen, int startCap);
extern int __stdcall GdipSetPenEndCap(void *pen, int endCap);
extern int __stdcall GdipDeletePen(void *pen);
extern int __stdcall GdipFillEllipse(void *graphics, void *brush, float x, float y, float width, float height);
extern int __stdcall GdipFillPolygon2(void *graphics, void *brush, const nk_gp_pointf_t *points, int count);
extern int __stdcall GdipDrawPolygon(void *graphics, void *pen, const nk_gp_pointf_t *points, int count);
extern int __stdcall GdipDrawLines(void *graphics, void *pen, const nk_gp_pointf_t *points, int count);

static ULONG_PTR g_gdip_token = 0;

void nk_draw_startup(void) {
    if (!g_gdip_token) {
        nk_gp_startup_input_t in = { 1, NULL, FALSE, FALSE };
        GdiplusStartup(&g_gdip_token, &in, NULL);
    }
}

void nk_draw_shutdown(void) {
    if (g_gdip_token) {
        GdiplusShutdown(g_gdip_token);
        g_gdip_token = 0;
    }
}

static void *nk_gp_begin(HDC hdc) {
    void *g = NULL;
    if (GdipCreateFromHDC(hdc, &g) == 0 && g) {
        GdipSetSmoothingMode(g, 4);    /* SmoothingModeAntiAlias */
        GdipSetPixelOffsetMode(g, 2);  /* PixelOffsetModeHighQuality */
    }
    return g;
}

static void *nk_gp_round_path(RECT rc, float r) {
    float x = (float)rc.left;
    float y = (float)rc.top;
    float w = (float)(rc.right - rc.left);
    float h = (float)(rc.bottom - rc.top);
    if (w <= 0.0f || h <= 0.0f) return NULL;
    if (r * 2.0f > w) r = w * 0.5f;
    if (r * 2.0f > h) r = h * 0.5f;
    float d = r * 2.0f;

    void *path = NULL;
    if (GdipCreatePath(0, &path) != 0 || !path) return NULL;
    if (r <= 0.5f) {
        GdipAddPathArc(path, x, y, 1.0f, 1.0f, 180.0f, 90.0f);
    } else {
        GdipAddPathArc(path, x,         y,         d, d, 180.0f, 90.0f);
        GdipAddPathArc(path, x + w - d, y,         d, d, 270.0f, 90.0f);
        GdipAddPathArc(path, x + w - d, y + h - d, d, d,   0.0f, 90.0f);
        GdipAddPathArc(path, x,         y + h - d, d, d,  90.0f, 90.0f);
    }
    GdipClosePathFigure(path);
    return path;
}

void nk_fill_rect(HDC hdc, RECT rc, COLORREF col) {
    HBRUSH br = CreateSolidBrush(col);
    FillRect(hdc, &rc, br);
    DeleteObject(br);
}

void nk_fill_round_rect(HDC hdc, RECT rc, int radius, COLORREF col) {
    nk_draw_round_rect_argb(hdc, rc, radius, NK_ARGB(255, col), 0);
}

void nk_fill_round_grad_rect(HDC hdc, RECT rc, int radius, COLORREF top_col, COLORREF bot_col) {
    void *g = nk_gp_begin(hdc);
    if (!g) { nk_fill_rect(hdc, rc, top_col); return; }
    void *path = nk_gp_round_path(rc, (float)radius);
    if (path) {
        nk_gp_pointf_t p1 = { (float)rc.left, (float)rc.top };
        nk_gp_pointf_t p2 = { (float)rc.left, (float)rc.bottom };
        void *br = NULL;
        if (GdipCreateLineBrush(&p1, &p2, NK_ARGB(255, top_col), NK_ARGB(255, bot_col), 3 /* WrapModeTileFlipXY */, &br) == 0 && br) {
            GdipFillPath(g, br, path);
            GdipDeleteBrush(br);
        }
        GdipDeletePath(path);
    }
    GdipDeleteGraphics(g);
}

void nk_fill_circle(HDC hdc, int cx, int cy, int r, COLORREF col) {
    void *g = nk_gp_begin(hdc);
    if (!g) return;
    void *br = NULL;
    if (GdipCreateSolidFill(NK_ARGB(255, col), &br) == 0 && br) {
        GdipFillEllipse(g, br, (float)(cx - r), (float)(cy - r), (float)(r * 2), (float)(r * 2));
        GdipDeleteBrush(br);
    }
    GdipDeleteGraphics(g);
}

void nk_draw_hline(HDC hdc, int x1, int x2, int y, COLORREF col) {
    HPEN pen = CreatePen(PS_SOLID, 1, col);
    HPEN old = (HPEN)SelectObject(hdc, pen);
    MoveToEx(hdc, x1, y, NULL);
    LineTo(hdc, x2, y);
    SelectObject(hdc, old);
    DeleteObject(pen);
}

void nk_draw_vline(HDC hdc, int x, int y1, int y2, COLORREF col) {
    HPEN pen = CreatePen(PS_SOLID, 1, col);
    HPEN old = (HPEN)SelectObject(hdc, pen);
    MoveToEx(hdc, x, y1, NULL);
    LineTo(hdc, x, y2);
    SelectObject(hdc, old);
    DeleteObject(pen);
}

void nk_draw_border_rect(HDC hdc, RECT rc, COLORREF fill, COLORREF border) {
    nk_fill_rect(hdc, rc, fill);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HPEN old_pen = (HPEN)SelectObject(hdc, pen);
    HBRUSH old_br = (HBRUSH)SelectObject(hdc, GetStockObject(NULL_BRUSH));
    Rectangle(hdc, rc.left, rc.top, rc.right, rc.bottom);
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(pen);
}

void nk_draw_round_rect_argb(HDC hdc, RECT rc, int radius, DWORD fill_argb, DWORD border_argb) {
    void *g = nk_gp_begin(hdc);
    if (!g) return;
    RECT rc_draw = rc;
    if (border_argb != 0) {
        rc_draw.right -= 1;
        rc_draw.bottom -= 1;
    }
    void *path = nk_gp_round_path(rc_draw, (float)radius);
    if (path) {
        if ((fill_argb >> 24) != 0) {
            void *br = NULL;
            if (GdipCreateSolidFill(fill_argb, &br) == 0 && br) {
                GdipFillPath(g, br, path);
                GdipDeleteBrush(br);
            }
        }
        if ((border_argb >> 24) != 0) {
            void *pen = NULL;
            if (GdipCreatePen1(border_argb, 1.0f, 2 /* UnitPixel */, &pen) == 0 && pen) {
                GdipDrawPath(g, pen, path);
                GdipDeletePen(pen);
            }
        }
        GdipDeletePath(path);
    }
    GdipDeleteGraphics(g);
}

void nk_draw_round_rect(HDC hdc, RECT rc, int radius, COLORREF fill, COLORREF border) {
    nk_draw_round_rect_argb(hdc, rc, radius, NK_ARGB(255, fill), NK_ARGB(255, border));
}

void nk_draw_brand_emblem(HDC hdc, int x, int y, int size, COLORREF gold, COLORREF bg) {
    void *g = nk_gp_begin(hdc);
    if (!g) return;
    float fx = (float)x, fy = (float)y, fs = (float)size;
    float cx = fx + fs * 0.5f;
    float cy = fy + fs * 0.5f;
    float r  = fs * 0.5f;

    nk_gp_pointf_t hex[6] = {
        { cx,      fy },
        { fx + fs, cy - r * 0.5f },
        { fx + fs, cy + r * 0.5f },
        { cx,      fy + fs },
        { fx,      cy + r * 0.5f },
        { fx,      cy - r * 0.5f }
    };

    void *br = NULL;
    if (GdipCreateSolidFill(NK_ARGB(255, bg), &br) == 0 && br) {
        GdipFillPolygon2(g, br, hex, 6);
        GdipDeleteBrush(br);
    }

    void *pen = NULL;
    if (GdipCreatePen1(NK_ARGB(255, gold), 1.6f, 2, &pen) == 0 && pen) {
        GdipSetPenLineJoin(pen, 2); /* LineJoinRound */
        GdipSetPenStartCap(pen, 2); /* LineCapRound */
        GdipSetPenEndCap(pen, 2);
        GdipDrawPolygon(g, pen, hex, 6);

        nk_gp_pointf_t crown[5] = {
            { fx + fs * 0.27f, fy + fs * 0.65f },
            { fx + fs * 0.27f, fy + fs * 0.35f },
            { cx,              fy + fs * 0.55f },
            { fx + fs * 0.73f, fy + fs * 0.35f },
            { fx + fs * 0.73f, fy + fs * 0.65f }
        };
        GdipDrawLines(g, pen, crown, 5);
        GdipDeletePen(pen);
    }
    GdipDeleteGraphics(g);
}

void nk_draw_text(HDC hdc, const wchar_t *text, RECT rc, COLORREF col, HFONT font, UINT fmt) {
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, col);
    HFONT old = (HFONT)SelectObject(hdc, font);
    DrawTextW(hdc, text, -1, &rc, fmt);
    SelectObject(hdc, old);
}

void nk_draw_icon_label_btn(
    HDC hdc, RECT rc, const wchar_t *glyph, const wchar_t *label,
    COLORREF col, HFONT f_icon, HFONT f_text
) {
    RECT rc_i = { rc.left + 10, rc.top, rc.left + 26, rc.bottom };
    RECT rc_t = { rc.left + 26, rc.top, rc.right - 8, rc.bottom };
    nk_draw_text(hdc, glyph, rc_i, col, f_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    nk_draw_text(hdc, label, rc_t, col, f_text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}
