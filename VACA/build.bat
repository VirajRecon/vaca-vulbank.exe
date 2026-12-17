@echo off
echo Building VACA - Vulnerable Application Challenge Arena
echo.

where gcc >nul 2>nul
if %errorlevel% neq 0 (
    echo MinGW not found! Install from: https://www.mingw-w64.org/
    pause
    exit /b 1
)

gcc -o VACA-VulBank.exe main.c httpserver.c database.c auth.c api.c dll_hijack.c csv_export.c master_lock.c card_manager.c tls_server.c ui.c chitfund.c banking.c proxy.c http_client.c registry_vuln.c sqlite3.c -lws2_32 -lcrypt32 -lshlwapi -lcomctl32 -O0 -g -fno-stack-protector -D_CRT_SECURE_NO_WARNINGS -D_WIN32_WINNT=0x0601 -mwindows -DSQLITE_THREADSAFE=1

if %errorlevel% equ 0 (
    echo [SUCCESS] VACA-VulBank.exe created!
    echo File: %cd%\VACA-VulBank.exe
    echo.
    echo --- Quick Test ---
    echo 1. Run VACA-VulBank.exe
    echo 2. Login: admin / admin
    echo 3. API: curl http://127.0.0.1:47823/api/admin
) else (
    echo [FAILED] Build error.
)
pause
