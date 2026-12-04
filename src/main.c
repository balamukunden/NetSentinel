/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * main.c - Native Windows GUI Application Entry Point (WinMain)
 *
 * Implemented in pure C11 targeting Windows 10/11 Desktop Subsystem.
 * Launches directly as a native Windows GUI window without CMD or Terminal.
 */

#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include "app_state.h"
#include "gui.h"
#include <windows.h>

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow)
{
    (void)hPrevInstance;
    (void)lpCmdLine;

    /* 1. Initialize Windows Sockets 2.2 */
    if (!service_monitor_wsa_init()) {
        MessageBoxA(NULL, "Failed to initialize Windows Sockets (Winsock 2.2).",
                    "NetSentinel - Initialization Error", MB_OK | MB_ICONERROR);
        return 1;
    }

    /* 2. Initialize Telemetry Logs Directory and CSV Headers */
    if (!logger_init()) {
        MessageBoxA(NULL, "Failed to initialize telemetry logs directory.",
                    "NetSentinel - Warning", MB_OK | MB_ICONWARNING);
    }

    /* 3. Initialize Shared State & Backend Engines */
    AppState_Init(&g_app);

    /* 4. Run Desktop GUI Window & Message Loop */
    int exitCode = GUI_Run(hInstance, nCmdShow);

    /* 5. Finalize Telemetry & Subsystems */
    AppState_Cleanup(&g_app);
    logger_cleanup();
    service_monitor_wsa_cleanup();

    return exitCode;
}
