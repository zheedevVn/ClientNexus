@echo off
setlocal
if not exist build mkdir build

where cl >nul 2>&1
if %errorlevel%==0 (
    cl /nologo /W4 /O2 /Iinclude src\main.c src\nk_ui.c src\nk_draw.c src\nk_editor.c src\nk_session.c src\nk_trace.c src\nk_auth.c /Fe:build\NexusKing.exe user32.lib gdi32.lib gdiplus.lib dwmapi.lib comdlg32.lib bcrypt.lib winhttp.lib advapi32.lib
    goto :done
)

where gcc >nul 2>&1
if %errorlevel%==0 (
    gcc -std=c11 -Wall -Wextra -O2 -municode -mwindows -Iinclude src\main.c src\nk_ui.c src\nk_draw.c src\nk_editor.c src\nk_session.c src\nk_trace.c src\nk_auth.c -o build\NexusKing.exe -luser32 -lgdi32 -lgdiplus -ldwmapi -lcomdlg32 -lbcrypt -lwinhttp -ladvapi32
    goto :done
)

echo No MSVC (cl) or MinGW (gcc) compiler found on PATH.
exit /b 1

:done
if %errorlevel%==0 echo Built build\NexusKing.exe
