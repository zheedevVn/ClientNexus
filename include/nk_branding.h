// NexusKing/include/nk_branding.h
// C11 | Win32 | x64 — NexusKing visual identity, matte palette, and layout metrics

#ifndef NK_BRANDING_H
#define NK_BRANDING_H

#include <windows.h>

#define NK_BRAND_NAME           L"NexusKing"
#define NK_BRAND_TAGLINE        L"Execution Environment"
#ifndef NK_BRAND_VERSION
#define NK_BRAND_VERSION        L"v1.0.10"
#endif
#define NK_TARGET_PROCESS       L"RobloxPlayerBeta.exe"

// Cohesive Midnight Slate & Brushed Gold Palette (No pitch-black voids, no harsh gridlines)
#define NK_COL_BG_PRIMARY       RGB(0x13, 0x16, 0x20) // #131620 Deep Midnight Slate (Canvas)
#define NK_COL_BG_SURFACE       RGB(0x19, 0x1D, 0x29) // #191D29 Elevated Slate Panel
#define NK_COL_BG_EDITOR        RGB(0x15, 0x18, 0x22) // #151822 Seamless Editor Slate
#define NK_COL_BG_ELEVATED      RGB(0x20, 0x25, 0x34) // #202534 Pill / Button / Active Tab Surface
#define NK_COL_BG_HOVER         RGB(0x27, 0x2D, 0x3F) // #272D3F Soft Hover
#define NK_COL_BG_ACTIVE        RGB(0x2B, 0x32, 0x46) // #2B3246 Selected Item

#define NK_COL_BORDER           RGB(0x24, 0x2A, 0x3A) // #242A3A Soft Hairline Border
#define NK_COL_BORDER_SUBTLE    RGB(0x1E, 0x23, 0x31) // #1E2331 Subtle Divider
#define NK_COL_GLASS_SPECULAR   RGB(0x34, 0x3B, 0x50) // #343B50 Soft Scrollbar / Highlight

#define NK_COL_TEXT_PRIMARY     RGB(0xEE, 0xF1, 0xF7) // #EEF1F7 Crisp Alabaster
#define NK_COL_TEXT_SECONDARY   RGB(0x94, 0x9C, 0xB0) // #949CB0 Soft Steel
#define NK_COL_TEXT_MUTED       RGB(0x5E, 0x66, 0x7A) // #5E667A Muted Slate

#define NK_COL_ACCENT_GOLD      RGB(0xC8, 0xA4, 0x5D) // #C8A45D Brushed Champagne Gold
#define NK_COL_ACCENT_GOLD_HOV  RGB(0xD9, 0xB8, 0x76) // #D9B876 Gold Hover
#define NK_COL_ACCENT_GOLD_DIM  RGB(0x7A, 0x64, 0x38) // #7A6438 Muted Gold
#define NK_COL_BADGE_LUA_BG     RGB(0x1B, 0x27, 0x3D) // #1B273D Soft Blue Tint for LUA Badge

#define NK_COL_STATUS_READY     RGB(0x4F, 0xA8, 0x74) // #4FA874 Soft Sage Green
#define NK_COL_STATUS_IDLE      RGB(0x7E, 0x87, 0x9A) // #7E879A Neutral Slate
#define NK_COL_STATUS_WARN      RGB(0xD0, 0x63, 0x63) // #D06363 Soft Crimson

// Visual Studio Dark+ Lua Syntax Highlighting Palette
#define NK_SYN_DEFAULT          RGB(0xE2, 0xE6, 0xF0) // #E2E6F0 Default Text
#define NK_SYN_KEYWORD          RGB(0x63, 0xA8, 0xE2) // #63A8E2 Keyword Blue
#define NK_SYN_STRING           RGB(0xDE, 0xA3, 0x8A) // #DEA38A String Terracotta
#define NK_SYN_COMMENT          RGB(0x62, 0xB0, 0x58) // #62B058 Comment Green
#define NK_SYN_NUMBER           RGB(0xB9, 0xD3, 0xAC) // #B9D3AC Number Sage
#define NK_SYN_FUNCTION         RGB(0xE2, 0xE0, 0xAC) // #E2E0AC Function Yellow

// Typography & System Icon Font
#define NK_FONT_UI              L"Segoe UI"
#define NK_FONT_MONO            L"Consolas"
#define NK_FONT_ICON            L"Segoe MDL2 Assets"
#define NK_ASSET_ICON           L"assets\\nexusking_icon.png"
#define NK_ASSET_ICON_BMP       L"assets\\nexusking_icon.bmp"
#define NK_ASSET_LUA_FILE_BMP   L"assets\\nexusking_lua_file.bmp"

// Layout Metrics (Logical px at 96 DPI)
#define NK_WIN_DEFAULT_W        1080
#define NK_WIN_DEFAULT_H        680
#define NK_WIN_MIN_W            820
#define NK_WIN_MIN_H            520

#define NK_TITLEBAR_H           42
#define NK_NAV_RAIL_W           56
#define NK_EXPLORER_W           214
#define NK_TABBAR_H             38
#define NK_CONSOLE_H            152
#define NK_ACTIONBAR_H          54
#define NK_GUTTER_W             46
#define NK_PANEL_GAP            8

#endif // NK_BRANDING_H
