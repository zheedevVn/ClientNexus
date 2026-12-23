// NexusKing/src/nk_draw.c
// C11 | Win32 | x64 — GDI drawing helpers

#include "nk_draw.h"

void nk_fill_rect(HDC hdc, RECT rc, COLORREF col) {
    HBRUSH br = CreateSolidBrush(col);
    FillRect(hdc, &rc, br);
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
    RECT rc_i = { rc.left + 10, rc.top, rc.left + 28, rc.bottom };
    RECT rc_t = { rc.left + 28, rc.top, rc.right - 8, rc.bottom };
    nk_draw_text(hdc, glyph, rc_i, col, f_icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    nk_draw_text(hdc, label, rc_t, col, f_text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}
