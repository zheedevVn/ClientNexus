// NexusKing/include/nk_editor.h
// C11 | Win32 | x64 — Lua editor, tab buffers, no-copy subclass, and file/exec actions

#ifndef NK_EDITOR_H
#define NK_EDITOR_H

#include "nk_ui.h"

void nk_editor_attach_nocopy(HWND hwnd, bool is_license_edit);
void nk_editor_init_tabs(nk_ui_state_t *ui);
void nk_editor_free_tabs(nk_ui_state_t *ui);
void nk_editor_save_active_tab(nk_ui_state_t *ui);
void nk_editor_switch_tab(nk_ui_state_t *ui, int new_idx);
void nk_editor_open_file(nk_ui_state_t *ui);
void nk_editor_save_file(nk_ui_state_t *ui);
void nk_editor_package_bundle(nk_ui_state_t *ui);
void nk_editor_execute(nk_ui_state_t *ui);

#endif // NK_EDITOR_H
