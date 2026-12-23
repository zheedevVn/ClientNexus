// NexusKing/include/nk_branding.h
// C11 | Win32 | x64 — NexusKing visual identity, matte palette, and layout metrics

#ifndef NK_BRANDING_H
#define NK_BRANDING_H

#include <windows.h>

#define NK_BRAND_NAME           L"NexusKing"
#define NK_BRAND_TAGLINE        L"Execution Environment"
#define NK_BRAND_VERSION        L"v1.0.0"
#define NK_TARGET_PROCESS       L"RobloxPlayerBeta.exe"

// Matte Obsidian & Brushed Gold Palette (Zero neon / zero glow)
#define NK_COL_BG_PRIMARY       RGB(0x0F, 0x11, 0x15) // #0F1115 Deep Obsidian Slate
#define NK_COL_BG_SURFACE       RGB(0x16, 0x19, 0x20) // #161920 Elevated Charcoal
#define NK_COL_BG_EDITOR        RGB(0x11, 0x13, 0x18) // #111318 Recessed Editor Slate
#define NK_COL_BG_HOVER         RGB(0x1E, 0x22, 0x2B) // #1E222B Subtle Hover
#define NK_COL_BG_ACTIVE        RGB(0x23, 0x28, 0x33) // #232833 Selected Item

#define NK_COL_BORDER           RGB(0x26, 0x2B, 0x36) // #262B36 1px Hairline Border
#define NK_COL_BORDER_SUBTLE    RGB(0x1D, 0x21, 0x2A) // #1D212A Inner Divider
#define NK_COL_GLASS_SPECULAR   RGB(0x36, 0x3D, 0x4C) // #363D4C Specular Glass Edge Highlight

#define NK_COL_TEXT_PRIMARY     RGB(0xEA, 0xEC, 0xEF) // #EAECEF Alabaster
#define NK_COL_TEXT_SECONDARY   RGB(0x8E, 0x95, 0xA5) // #8E95A5 Muted Steel
#define NK_COL_TEXT_MUTED       RGB(0x55, 0x5C, 0x6B) // #555C6B Slate Gray

#define NK_COL_ACCENT_GOLD      RGB(0xC8, 0xA4, 0x5D) // #C8A45D Brushed Champagne Gold
#define NK_COL_ACCENT_GOLD_HOV  RGB(0xD6, 0xB6, 0x76) // #D6B676 Gold Hover
#define NK_COL_ACCENT_GOLD_DIM  RGB(0x8C, 0x73, 0x41) // #8C7341 Muted Gold

#define NK_COL_STATUS_READY     RGB(0x4F, 0x9D, 0x69) // #4F9D69 Muted Sage Green
#define NK_COL_STATUS_IDLE      RGB(0x7A, 0x82, 0x91) // #7A8291 Neutral Slate
#define NK_COL_STATUS_WARN      RGB(0xC4, 0x5B, 0x5B) // #C45B5B Muted Crimson

// Visual Studio Dark+ Lua Syntax Highlighting Palette
#define NK_SYN_DEFAULT          RGB(0xDC, 0xDC, 0xDC) // #DCDCDC Default Text
#define NK_SYN_KEYWORD          RGB(0x56, 0x9C, 0xD6) // #569CD6 VS Keyword Blue
#define NK_SYN_STRING           RGB(0xD6, 0x9D, 0x85) // #D69D85 VS String Terracotta
#define NK_SYN_COMMENT          RGB(0x57, 0xA6, 0x4A) // #57A64A VS Comment Green
#define NK_SYN_NUMBER           RGB(0xB5, 0xCE, 0xA8) // #B5CEA8 VS Number Sage
#define NK_SYN_FUNCTION         RGB(0xDC, 0xDC, 0xAA) // #DCDCAA VS Function Yellow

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

#define NK_TITLEBAR_H           38
#define NK_NAV_RAIL_W           54
#define NK_EXPLORER_W           210
#define NK_TABBAR_H             34
#define NK_CONSOLE_H            148
#define NK_ACTIONBAR_H          48
#define NK_GUTTER_W             44

#endif // NK_BRANDING_H
