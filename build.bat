@echo off
REM ============================================================
REM NetSentinel Desktop GUI Build Script
REM Compiles native Windows Desktop Application using MinGW GCC
REM ============================================================

echo.
echo ============================================================
echo   NetSentinel v1.0 - Windows Desktop GUI Build Script
echo ============================================================
echo.

REM Verify GCC
where gcc >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] GCC not found in PATH.
    echo Please install MinGW-w64 or WinLibs GCC.
    exit /b 1
)

echo [INFO] Using Compiler:
gcc --version 2>&1 | findstr /N "^" | findstr "^1:"
echo.

REM Create logs directory if missing
if not exist logs mkdir logs

REM Compile Windows Resource File
echo [INFO] Compiling Windows Resources (windres)...
windres src\resources.rc -O coff -o src\resources.o
if %ERRORLEVEL% NEQ 0 (
    echo [WARNING] windres failed. Continuing without custom resources...
    set RES_OBJ=
) else (
    set RES_OBJ=src\resources.o
)

REM Compile Native Windows GUI Executable
echo [INFO] Compiling Native Windows Desktop GUI Subsystem (-mwindows)...
gcc -std=c11 -O2 -Wall -Wextra -Wno-format-truncation -mwindows ^
    src\main.c ^
    src\app_state.c ^
    src\worker_thread.c ^
    src\charts.c ^
    src\dashboard.c ^
    src\gui.c ^
    src\network_monitor.c ^
    src\anomaly_detector.c ^
    src\service_monitor.c ^
    src\logger.c ^
    src\report.c ^
    %RES_OBJ% ^
    -o NetSentinel.exe ^
    -liphlpapi -lws2_32 -lgdi32 -luser32 -lkernel32 -lcomctl32 -lcomdlg32 -lshell32 -lm

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Compilation failed!
    exit /b 1
)

echo [OK] Compilation successful!
echo [OK] Native GUI Executable: NetSentinel.exe
echo.

REM Output file metadata
for %%F in (NetSentinel.exe) do echo [INFO] Executable Size: %%~zF bytes
echo.
echo Launch by running NetSentinel.exe or double-clicking it in File Explorer.
echo (Opens directly in its own desktop window without CMD or Terminal)
echo ============================================================
