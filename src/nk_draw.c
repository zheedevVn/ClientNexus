// NexusKing/src/nk_draw.c
// C11 | Win32 | x64 — GDI drawing helpers

#include "nk_draw.h"

void nk_fill_rect(HDC hdc, RECT rc, COLORREF col) {
    HBRUSH br = CreateSolidBrush(col);
    FillRect(hdc, &rc, br);
    DeleteObject(br);
}

void nk_fill_round_rect(HDC hdc, RECT rc, int radius, COLORREF col) {
    HBRUSH br = CreateSolidBrush(col);
    HPEN pen = CreatePen(PS_SOLID, 1, col);
    HBRUSH old_br = (HBRUSH)SelectObject(hdc, br);
    HPEN old_pen = (HPEN)SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius * 2, radius * 2);
    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_br);
    DeleteObject(pen);
    DeleteObject(br);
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

void nk_draw_round_rect(HDC hdc, RECT rc, int radius, COLORREF fill, COLORREF border) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HBRUSH old_br = (HBRUSH)SelectObject(hdc, br);
    HPEN old_pen = (HPEN)SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius * 2, radius * 2);
    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_br);
    DeleteObject(pen);
    DeleteObject(br);
}

void nk_draw_brand_emblem(HDC hdc, int x, int y, int size, COLORREF gold, COLORREF bg) {
    int cx = x + size / 2;
    int cy = y + size / 2;
    int r = size / 2;
    POINT hex[6] = {
        { cx,         y },
        { x + size,   cy - r / 2 },
        { x + size,   cy + r / 2 },
        { cx,         y + size },
        { x,          cy + r / 2 },
        { x,          cy - r / 2 }
    };
    HBRUSH br_bg = CreateSolidBrush(bg);
    HPEN pen_gold = CreatePen(PS_SOLID, 2, gold);
    HBRUSH old_br = (HBRUSH)SelectObject(hdc, br_bg);
    HPEN old_pen = (HPEN)SelectObject(hdc, pen_gold);
    Polygon(hdc, hex, 6);

    // Inner crown / N-peak
    POINT crown[5] = {
        { x + size / 4,     y + (size * 2) / 3 },
        { x + size / 4,     y + size / 3 },
        { cx,               y + (size * 5) / 9 },
        { x + (size * 3)/4, y + size / 3 },
        { x + (size * 3)/4, y + (size * 2) / 3 }
    };
    Polyline(hdc, crown, 5);

    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_br);
    DeleteObject(pen_gold);
    DeleteObject(br_bg);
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
