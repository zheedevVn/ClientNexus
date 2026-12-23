// NexusKing/include/nk_draw.h
// C11 | Win32 | x64 — Lightweight GDI drawing primitives

#ifndef NK_DRAW_H
#define NK_DRAW_H

#include <windows.h>

#define NK_ARGB(a, col) ( \
    (((DWORD)(a) & 0xFF) << 24) | \
    (((DWORD)GetRValue(col) & 0xFF) << 16) | \
    (((DWORD)GetGValue(col) & 0xFF) << 8) | \
    ((DWORD)GetBValue(col) & 0xFF) \
)

void nk_draw_startup(void);
void nk_draw_shutdown(void);

void nk_fill_rect(HDC hdc, RECT rc, COLORREF col);
void nk_fill_round_rect(HDC hdc, RECT rc, int radius, COLORREF col);
void nk_fill_round_grad_rect(HDC hdc, RECT rc, int radius, COLORREF top_col, COLORREF bot_col);
void nk_fill_circle(HDC hdc, int cx, int cy, int r, COLORREF col);
void nk_draw_hline(HDC hdc, int x1, int x2, int y, COLORREF col);
void nk_draw_vline(HDC hdc, int x, int y1, int y2, COLORREF col);
void nk_draw_border_rect(HDC hdc, RECT rc, COLORREF fill, COLORREF border);
void nk_draw_round_rect(HDC hdc, RECT rc, int radius, COLORREF fill, COLORREF border);
void nk_draw_round_rect_argb(HDC hdc, RECT rc, int radius, DWORD fill_argb, DWORD border_argb);
void nk_draw_brand_emblem(HDC hdc, int x, int y, int size, COLORREF gold, COLORREF bg);
void nk_draw_text(HDC hdc, const wchar_t *text, RECT rc, COLORREF col, HFONT font, UINT fmt);
void nk_draw_icon_label_btn(
    HDC hdc, RECT rc, const wchar_t *glyph, const wchar_t *label,
    COLORREF col, HFONT f_icon, HFONT f_text
);

#endif // NK_DRAW_H
