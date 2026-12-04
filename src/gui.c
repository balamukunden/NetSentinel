/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * gui.c - Native Win32 Desktop Window & Event Handling Implementation
 *
 * Professional Dark Cybersecurity Theme (Cyan, Blue, Green, Yellow, Red)
 */

#include "gui.h"
#include "worker_thread.h"
#include <commctrl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int s_hoveredSidebarItem = -1;

/* Sidebar menu items */
static const char *s_sidebarLabels[] = {
    "Dashboard",
    "Live Traffic",
    "Anomaly Detection",
    "Service Monitoring",
    "Downtime Analysis",
    "Reports",
    "Settings",
    "About"
};

static const char *s_sidebarIcons[] = {
    "[D]", "[T]", "[!]", "[S]", "[O]", "[R]", "[*]", "[?]"
};

/* Helper to test if a point is within a RECT */
static bool PtInRectHelper(const RECT *rc, int x, int y)
{
    return (x >= rc->left && x <= rc->right && y >= rc->top && y <= rc->bottom);
}

/* ==========================================================================
 * MODAL INPUT DIALOG ENGINE (NATIVE WIN32 CONTROLS)
 * ========================================================================== */

typedef struct {
    const char *title;
    const char *prompt;
    char buffer[256];
    bool confirmed;
} DialogData;

static LRESULT CALLBACK PromptDlgProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    DialogData *data = (DialogData *)GetWindowLongPtr(hwnd, GWLP_USERDATA);

    switch (uMsg) {
        case WM_CREATE: {
            CREATESTRUCT *cs = (CREATESTRUCT *)lParam;
            data = (DialogData *)cs->lpCreateParams;
            SetWindowLongPtr(hwnd, GWLP_USERDATA, (LONG_PTR)data);

            /* Label */
            CreateWindowExA(0, "STATIC", data->prompt,
                            WS_CHILD | WS_VISIBLE | SS_LEFT,
                            20, 16, 320, 24, hwnd, NULL, cs->hInstance, NULL);

            /* Edit Box */
            HWND hEdit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", data->buffer,
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                         20, 46, 320, 24, hwnd, (HMENU)101, cs->hInstance, NULL);
            SendMessage(hEdit, EM_SETSEL, 0, -1);
            SetFocus(hEdit);

            /* OK Button */
            CreateWindowExA(0, "BUTTON", "OK",
                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                            170, 84, 80, 26, hwnd, (HMENU)IDOK, cs->hInstance, NULL);

            /* Cancel Button */
            CreateWindowExA(0, "BUTTON", "Cancel",
                            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                            260, 84, 80, 26, hwnd, (HMENU)IDCANCEL, cs->hInstance, NULL);
            return 0;
        }

        case WM_COMMAND: {
            int wmId = LOWORD(wParam);
            if (wmId == IDOK) {
                HWND hEdit = GetDlgItem(hwnd, 101);
                if (hEdit && data) {
                    GetWindowTextA(hEdit, data->buffer, sizeof(data->buffer));
                    data->confirmed = true;
                }
                DestroyWindow(hwnd);
                return 0;
            } else if (wmId == IDCANCEL) {
                if (data) data->confirmed = false;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }

        case WM_CLOSE:
            if (data) data->confirmed = false;
            DestroyWindow(hwnd);
            return 0;

        default:
            break;
    }
    return DefWindowProcA(hwnd, uMsg, wParam, lParam);
}

static bool ShowPromptDialog(HWND hwndParent, const char *title, const char *prompt,
                             const char *initialVal, char *outBuffer, size_t outSize)
{
    static bool classRegistered = false;
    HINSTANCE hInst = GetModuleHandle(NULL);

    if (!classRegistered) {
        WNDCLASSEXA wc = {0};
        wc.cbSize = sizeof(WNDCLASSEXA);
        wc.lpfnWndProc = PromptDlgProc;
        wc.hInstance = hInst;
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = "NetSentinelPromptDlg";
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        RegisterClassExA(&wc);
        classRegistered = true;
    }

    DialogData data;
    data.title = title;
    data.prompt = prompt;
    data.confirmed = false;
    strncpy(data.buffer, initialVal ? initialVal : "", sizeof(data.buffer) - 1);
    data.buffer[sizeof(data.buffer) - 1] = '\0';

    RECT rcParent;
    GetWindowRect(hwndParent, &rcParent);
    int dlgW = 375;
    int dlgH = 160;
    int x = rcParent.left + (rcParent.right - rcParent.left - dlgW) / 2;
    int y = rcParent.top + (rcParent.bottom - rcParent.top - dlgH) / 2;

    HWND hwndDlg = CreateWindowExA(WS_EX_DLGMODALFRAME, "NetSentinelPromptDlg", title,
                                   WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                                   x, y, dlgW, dlgH, hwndParent, NULL, hInst, &data);

    if (!hwndDlg) return false;

    EnableWindow(hwndParent, FALSE);

    MSG msg;
    while (IsWindow(hwndDlg) && GetMessage(&msg, NULL, 0, 0)) {
        if (!IsDialogMessage(hwndDlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessage(&msg);
        }
    }

    EnableWindow(hwndParent, TRUE);
    SetForegroundWindow(hwndParent);

    if (data.confirmed && outBuffer && outSize > 0) {
        snprintf(outBuffer, outSize, "%s", data.buffer);
        return true;
    }
    return false;
}

bool GUI_PromptEditDouble(HWND hwndParent, const char *title, const char *prompt, double curVal, double *outVal)
{
    char initStr[64];
    snprintf(initStr, sizeof(initStr), "%.1f", curVal);
    char resStr[64] = {0};

    if (ShowPromptDialog(hwndParent, title, prompt, initStr, resStr, sizeof(resStr))) {
        double parsed = atof(resStr);
        if (parsed > 0.0) {
            *outVal = parsed;
            return true;
        }
    }
    return false;
}

bool GUI_PromptEditInt(HWND hwndParent, const char *title, const char *prompt, int curVal, int *outVal)
{
    char initStr[64];
    snprintf(initStr, sizeof(initStr), "%d", curVal);
    char resStr[64] = {0};

    if (ShowPromptDialog(hwndParent, title, prompt, initStr, resStr, sizeof(resStr))) {
        int parsed = atoi(resStr);
        if (parsed > 0) {
            *outVal = parsed;
            return true;
        }
    }
    return false;
}

bool GUI_PromptAddEndpoint(HWND hwndParent, AppState *state)
{
    if (!state || state->serviceCount >= MAX_SERVICES) {
        MessageBoxA(hwndParent, "Maximum number of service endpoints (16) reached.", "Limit Reached", MB_OK | MB_ICONWARNING);
        return false;
    }

    char hostStr[256] = {0};
    if (!ShowPromptDialog(hwndParent, "Add Endpoint - Step 1 of 3",
                          "Enter Hostname or IP Address (e.g. cloudflare.com, 1.1.1.1):",
                          "1.1.1.1", hostStr, sizeof(hostStr))) {
        return false;
    }

    char portStr[32] = {0};
    if (!ShowPromptDialog(hwndParent, "Add Endpoint - Step 2 of 3",
                          "Enter TCP Port Number (e.g. 443, 80, 53):",
                          "443", portStr, sizeof(portStr))) {
        return false;
    }

    int port = atoi(portStr);
    if (port <= 0 || port > 65535) {
        MessageBoxA(hwndParent, "Invalid TCP port specified. Port must be 1 - 65535.", "Input Error", MB_OK | MB_ICONERROR);
        return false;
    }

    char labelStr[64] = {0};
    ShowPromptDialog(hwndParent, "Add Endpoint - Step 3 of 3",
                     "Enter Friendly Label Name (e.g. Cloudflare DNS):",
                     hostStr, labelStr, sizeof(labelStr));

    AppState_Lock(state);
    service_endpoint_init(&state->services[state->serviceCount], hostStr, port, labelStr[0] ? labelStr : hostStr);
    state->serviceCount++;
    state->forceCheckRequested = true;
    AppState_Unlock(state);

    AppState_SetStatus(state, "[OK] New service endpoint added to monitoring matrix.");
    return true;
}

/* ==========================================================================
 * SIDEBAR NAVIGATION RENDERING
 * ========================================================================== */

static void RenderSidebar(HDC hdc, RECT rect, AppState *state)
{
    /* Background */
    HBRUSH hSidebarBrush = CreateSolidBrush(COLOR_SIDEBAR);
    FillRect(hdc, &rect, hSidebarBrush);
    DeleteObject(hSidebarBrush);

    /* Vertical dividing border */
    HPEN hBorderPen = CreatePen(PS_SOLID, 1, COLOR_CARD_BORDER);
    HGDIOBJ oldPen = SelectObject(hdc, hBorderPen);
    MoveToEx(hdc, rect.right - 1, rect.top, NULL);
    LineTo(hdc, rect.right - 1, rect.bottom);
    SelectObject(hdc, oldPen);
    DeleteObject(hBorderPen);

    SetBkMode(hdc, TRANSPARENT);

    /* 1. App Logo / Branding */
    RECT brandRect = rect;
    brandRect.top += 18;
    brandRect.bottom = brandRect.top + 28;
    brandRect.left += 16;
    brandRect.right -= 16;

    HFONT hBrandFont = CreateFontA(-18, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldFont = SelectObject(hdc, hBrandFont);
    SetTextColor(hdc, COLOR_BCYAN);
    DrawTextA(hdc, "NetSentinel", -1, &brandRect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    RECT tagRect = brandRect;
    tagRect.top += 24;
    tagRect.bottom = tagRect.top + 16;

    HFONT hTagFont = CreateFontA(-10, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hTagFont);
    SetTextColor(hdc, COLOR_TEXT_MUTED);
    DrawTextA(hdc, "SOC DESKTOP v1.0", -1, &tagRect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* 2. Menu Items */
    int menuStartY = brandRect.top + 54;
    int itemH = 42;

    HFONT hMenuFont = CreateFontA(-12, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                 DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                 CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hMenuFont);

    for (int i = 0; i < SCREEN_COUNT; i++) {
        RECT itemRect;
        itemRect.left = rect.left;
        itemRect.right = rect.right - 1;
        itemRect.top = menuStartY + (i * itemH);
        itemRect.bottom = itemRect.top + itemH;

        bool isSelected = ((int)state->currentScreen == i);
        bool isHovered = (s_hoveredSidebarItem == i && !isSelected);

        if (isSelected) {
            /* Active item background */
            HBRUSH hActiveBg = CreateSolidBrush(COLOR_CARD);
            FillRect(hdc, &itemRect, hActiveBg);
            DeleteObject(hActiveBg);

            /* Left active indicator pill */
            RECT pillRect = itemRect;
            pillRect.right = itemRect.left + 4;
            HBRUSH hPill = CreateSolidBrush(COLOR_BCYAN);
            FillRect(hdc, &pillRect, hPill);
            DeleteObject(hPill);

            SetTextColor(hdc, COLOR_TEXT_WHITE);
        } else if (isHovered) {
            HBRUSH hHoverBg = CreateSolidBrush(COLOR_SIDEBAR_HOVER);
            FillRect(hdc, &itemRect, hHoverBg);
            DeleteObject(hHoverBg);

            SetTextColor(hdc, COLOR_BCYAN);
        } else {
            SetTextColor(hdc, COLOR_TEXT_MUTED);
        }

        /* Icon badge */
        RECT iconRect = itemRect;
        iconRect.left += 16;
        iconRect.right = iconRect.left + 24;
        DrawTextA(hdc, s_sidebarIcons[i], -1, &iconRect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        /* Text label */
        RECT textRect = itemRect;
        textRect.left += 42;
        textRect.right -= 12;
        DrawTextA(hdc, s_sidebarLabels[i], -1, &textRect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    SelectObject(hdc, oldFont);
    DeleteObject(hBrandFont);
    DeleteObject(hTagFont);
    DeleteObject(hMenuFont);
}

/* ==========================================================================
 * MAIN WINDOW PROCEDURE
 * ========================================================================== */

LRESULT CALLBACK MainWindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    switch (uMsg) {
        case WM_CREATE: {
            g_app.hwndMain = hwnd;
            WorkerThread_Start(&g_app);
            SetTimer(hwnd, 1, 500, NULL);
            return 0;
        }

        case WM_GETMINMAXINFO: {
            MINMAXINFO *mmi = (MINMAXINFO *)lParam;
            mmi->ptMinTrackSize.x = WINDOW_MIN_WIDTH;
            mmi->ptMinTrackSize.y = WINDOW_MIN_HEIGHT;
            return 0;
        }

        case WM_TIMER: {
            if (wParam == 1) {
                AppState_Lock(&g_app);
                LARGE_INTEGER nowPerf;
                QueryPerformanceCounter(&nowPerf);
                g_app.elapsedSec = (double)(nowPerf.QuadPart - g_app.sessionStartTime.QuadPart)
                                   / (double)g_app.perfFreq.QuadPart;
                AppState_Unlock(&g_app);
                InvalidateRect(hwnd, NULL, FALSE);
            }
            return 0;
        }

        case WM_APP_TELEMETRY_UPDATE: {
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);

            RECT rcClient;
            GetClientRect(hwnd, &rcClient);

            /* Double buffering: Create memory DC & Bitmap */
            HDC memDC = CreateCompatibleDC(hdc);
            HBITMAP memBmp = CreateCompatibleBitmap(hdc, rcClient.right, rcClient.bottom);
            HGDIOBJ oldBmp = SelectObject(memDC, memBmp);

            /* Background fill */
            HBRUSH hBg = CreateSolidBrush(COLOR_BG);
            FillRect(memDC, &rcClient, hBg);
            DeleteObject(hBg);

            /* 1. Draw Sidebar Navigation (Width: SIDEBAR_WIDTH) */
            RECT rcSidebar = { 0, 0, SIDEBAR_WIDTH, rcClient.bottom };
            RenderSidebar(memDC, rcSidebar, &g_app);

            /* 2. Draw Active Content Area */
            RECT rcContent = { SIDEBAR_WIDTH, 0, rcClient.right, rcClient.bottom };

            AppState_Lock(&g_app);
            switch (g_app.currentScreen) {
                case SCREEN_DASHBOARD:
                    Dashboard_RenderMain(memDC, rcContent, &g_app);
                    break;
                case SCREEN_LIVE_TRAFFIC:
                    Dashboard_RenderLiveTraffic(memDC, rcContent, &g_app);
                    break;
                case SCREEN_ANOMALIES:
                    Dashboard_RenderAnomalies(memDC, rcContent, &g_app);
                    break;
                case SCREEN_SERVICES:
                    Dashboard_RenderServices(memDC, rcContent, &g_app);
                    break;
                case SCREEN_DOWNTIME:
                    Dashboard_RenderDowntime(memDC, rcContent, &g_app);
                    break;
                case SCREEN_REPORTS:
                    Dashboard_RenderReports(memDC, rcContent, &g_app);
                    break;
                case SCREEN_SETTINGS:
                    Dashboard_RenderSettings(memDC, rcContent, &g_app);
                    break;
                case SCREEN_ABOUT:
                    Dashboard_RenderAbout(memDC, rcContent, &g_app);
                    break;
                default:
                    Dashboard_RenderMain(memDC, rcContent, &g_app);
                    break;
            }
            AppState_Unlock(&g_app);

            /* BitBlt finished backbuffer to window DC */
            BitBlt(hdc, 0, 0, rcClient.right, rcClient.bottom, memDC, 0, 0, SRCCOPY);

            SelectObject(memDC, oldBmp);
            DeleteObject(memBmp);
            DeleteDC(memDC);

            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_MOUSEMOVE: {
            int x = LOWORD(lParam);
            int y = HIWORD(lParam);

            int newHover = -1;
            if (x < SIDEBAR_WIDTH) {
                int menuStartY = 18 + 54;
                int itemH = 42;
                if (y >= menuStartY && y < menuStartY + (SCREEN_COUNT * itemH)) {
                    newHover = (y - menuStartY) / itemH;
                }
            }

            if (newHover != s_hoveredSidebarItem) {
                s_hoveredSidebarItem = newHover;
                InvalidateRect(hwnd, NULL, FALSE);
            }
            return 0;
        }

        case WM_LBUTTONDOWN: {
            int x = LOWORD(lParam);
            int y = HIWORD(lParam);

            /* 1. Check Sidebar Clicks */
            if (x < SIDEBAR_WIDTH) {
                int menuStartY = 18 + 54;
                int itemH = 42;
                if (y >= menuStartY && y < menuStartY + (SCREEN_COUNT * itemH)) {
                    int clickedScreen = (y - menuStartY) / itemH;
                    if (clickedScreen >= 0 && clickedScreen < SCREEN_COUNT) {
                        g_app.currentScreen = (AppScreen)clickedScreen;
                        InvalidateRect(hwnd, NULL, FALSE);
                    }
                }
                return 0;
            }

            /* 2. Check Global Top Header Buttons */
            if (PtInRectHelper(&g_buttons.rcRefresh, x, y)) {
                g_app.forceCheckRequested = true;
                AppState_SetStatus(&g_app, "Refreshing telemetry and probing services now...");
                InvalidateRect(hwnd, NULL, FALSE);
                return 0;
            }

            /* 3. Check Screen-specific Buttons */
            if (g_app.currentScreen == SCREEN_SERVICES) {
                if (PtInRectHelper(&g_buttons.rcProbeServices, x, y)) {
                    g_app.forceCheckRequested = true;
                    AppState_SetStatus(&g_app, "Probing all target endpoints now...");
                    InvalidateRect(hwnd, NULL, FALSE);
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcAddService, x, y)) {
                    if (GUI_PromptAddEndpoint(hwnd, &g_app)) {
                        InvalidateRect(hwnd, NULL, FALSE);
                    }
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcDeleteService, x, y)) {
                    if (g_app.serviceCount > 1) {
                        AppState_Lock(&g_app);
                        g_app.serviceCount--;
                        AppState_Unlock(&g_app);
                        AppState_SetStatus(&g_app, "Endpoint removed.");
                        InvalidateRect(hwnd, NULL, FALSE);
                    } else {
                        MessageBoxA(hwnd, "At least 1 service endpoint must be maintained.", "Cannot Remove", MB_OK | MB_ICONINFORMATION);
                    }
                    return 0;
                }
            } else if (g_app.currentScreen == SCREEN_REPORTS) {
                if (PtInRectHelper(&g_buttons.rcViewTrafficLog, x, y)) {
                    ShellExecuteA(NULL, "open", "logs\\traffic_log.csv", NULL, NULL, SW_SHOWNORMAL);
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcViewAnomalyLog, x, y)) {
                    ShellExecuteA(NULL, "open", "logs\\anomaly_log.csv", NULL, NULL, SW_SHOWNORMAL);
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcViewServiceLog, x, y)) {
                    ShellExecuteA(NULL, "open", "logs\\service_log.csv", NULL, NULL, SW_SHOWNORMAL);
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcViewDowntimeLog, x, y)) {
                    ShellExecuteA(NULL, "open", "logs\\downtime_report.csv", NULL, NULL, SW_SHOWNORMAL);
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcGenerateReport, x, y)) {
                    AppState_Lock(&g_app);
                    get_timestamp_ms(g_app.summary.endTime, sizeof(g_app.summary.endTime));
                    g_app.summary.durationSec = g_app.elapsedSec;
                    g_app.summary.totalBytesIn = g_app.trafficStats.totalInBytes;
                    g_app.summary.totalBytesOut = g_app.trafficStats.totalOutBytes;
                    g_app.summary.peakInKBps = g_app.peakInRate;
                    g_app.summary.peakOutKBps = g_app.peakOutRate;
                    g_app.summary.trafficSamples = g_app.totalSamplesTaken;
                    g_app.summary.totalAnomalies = g_app.anomalyDetector.totalAnomalies;
                    g_app.summary.servicesMonitored = g_app.serviceCount;

                    report_generate(&g_app.summary, g_app.services, g_app.serviceCount, &g_app.anomalyDetector);
                    AppState_Unlock(&g_app);

                    MessageBoxA(hwnd, "Executive report successfully written to 'logs\\report.txt'.", "Report Generated", MB_OK | MB_ICONINFORMATION);
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcOpenLogsFolder, x, y)) {
                    ShellExecuteA(NULL, "open", "logs", NULL, NULL, SW_SHOWNORMAL);
                    return 0;
                }
            } else if (g_app.currentScreen == SCREEN_SETTINGS) {
                if (PtInRectHelper(&g_buttons.rcInputInterval, x, y)) {
                    int val = (int)g_app.sampleIntervalMs;
                    if (GUI_PromptEditInt(hwnd, "Configure Sampling Rate", "Enter Sample Interval in ms (500 - 10000):", val, &val)) {
                        if (val >= 500 && val <= 10000) {
                            g_app.sampleIntervalMs = (DWORD)val;
                            AppState_SetStatus(&g_app, "Sampling interval updated.");
                            InvalidateRect(hwnd, NULL, FALSE);
                        }
                    }
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcInputInThresh, x, y)) {
                    double val = g_app.anomalyDetector.config.inThresholdKBps;
                    if (GUI_PromptEditDouble(hwnd, "Incoming Traffic Threshold", "Enter Alert Threshold in KB/s (e.g. 50000 for 50 MB/s):", val, &val)) {
                        g_app.anomalyDetector.config.inThresholdKBps = val;
                        AppState_SetStatus(&g_app, "Incoming anomaly threshold updated.");
                        InvalidateRect(hwnd, NULL, FALSE);
                    }
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcInputOutThresh, x, y)) {
                    double val = g_app.anomalyDetector.config.outThresholdKBps;
                    if (GUI_PromptEditDouble(hwnd, "Outgoing Traffic Threshold", "Enter Alert Threshold in KB/s (e.g. 25000 for 25 MB/s):", val, &val)) {
                        g_app.anomalyDetector.config.outThresholdKBps = val;
                        AppState_SetStatus(&g_app, "Outgoing anomaly threshold updated.");
                        InvalidateRect(hwnd, NULL, FALSE);
                    }
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcInputSpikeMult, x, y)) {
                    double val = g_app.anomalyDetector.config.spikeMultiplier;
                    if (GUI_PromptEditDouble(hwnd, "Spike Ratio Multiplier", "Enter multiplier above rolling average (2.0 - 50.0):", val, &val)) {
                        g_app.anomalyDetector.config.spikeMultiplier = val;
                        AppState_SetStatus(&g_app, "Spike sensitivity multiplier updated.");
                        InvalidateRect(hwnd, NULL, FALSE);
                    }
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcInputStdDev, x, y)) {
                    double val = g_app.anomalyDetector.config.deviationFactor;
                    if (GUI_PromptEditDouble(hwnd, "Standard Deviation Sigma", "Enter Z-score deviation factor (1.5 - 10.0):", val, &val)) {
                        g_app.anomalyDetector.config.deviationFactor = val;
                        AppState_SetStatus(&g_app, "Standard deviation sensitivity updated.");
                        InvalidateRect(hwnd, NULL, FALSE);
                    }
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcInputTimeout, x, y)) {
                    int val = g_app.serviceTimeoutMs;
                    if (GUI_PromptEditInt(hwnd, "Socket Connection Timeout", "Enter timeout in milliseconds (200 - 10000):", val, &val)) {
                        g_app.serviceTimeoutMs = val;
                        AppState_SetStatus(&g_app, "Socket connect timeout updated.");
                        InvalidateRect(hwnd, NULL, FALSE);
                    }
                    return 0;
                } else if (PtInRectHelper(&g_buttons.rcRestoreDefaults, x, y)) {
                    g_app.anomalyDetector.config = anomaly_default_config();
                    g_app.sampleIntervalMs = 2000;
                    g_app.serviceCheckInterval = 2;
                    g_app.serviceTimeoutMs = 2000;
                    AppState_SetStatus(&g_app, "Production configuration restored.");
                    InvalidateRect(hwnd, NULL, FALSE);
                    return 0;
                }
            }
            return 0;
        }

        case WM_CLOSE: {
            int res = MessageBoxA(hwnd, "Are you sure you want to stop monitoring and exit NetSentinel?",
                                  "Confirm Exit - NetSentinel", MB_YESNO | MB_ICONQUESTION);
            if (res == IDYES) {
                DestroyWindow(hwnd);
            }
            return 0;
        }

        case WM_DESTROY: {
            KillTimer(hwnd, 1);
            WorkerThread_Stop(&g_app);
            PostQuitMessage(0);
            return 0;
        }

        default:
            break;
    }
    return DefWindowProcA(hwnd, uMsg, wParam, lParam);
}

int GUI_Run(HINSTANCE hInstance, int nCmdShow)
{
    /* Initialize Common Controls */
    INITCOMMONCONTROLSEX icex;
    icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icex.dwICC = ICC_WIN95_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icex);

    /* Register Window Class */
    WNDCLASSEXA wc = {0};
    wc.cbSize = sizeof(WNDCLASSEXA);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWindowProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = NULL; /* Double-buffered painting handles background */
    wc.lpszClassName = "NetSentinelMainWindowClass";
    wc.hIconSm = LoadIcon(NULL, IDI_APPLICATION);

    if (!RegisterClassExA(&wc)) {
        MessageBoxA(NULL, "Failed to register NetSentinel window class.", "Fatal Error", MB_OK | MB_ICONERROR);
        return 1;
    }

    /* Calculate centered initial window position */
    int screenW = GetSystemMetrics(SM_CXSCREEN);
    int screenH = GetSystemMetrics(SM_CYSCREEN);
    int initW = 1180;
    int initH = 760;
    int initX = (screenW - initW) / 2;
    int initY = (screenH - initH) / 2;
    if (initX < 10) initX = 10;
    if (initY < 10) initY = 10;

    HWND hwnd = CreateWindowExA(
        WS_EX_APPWINDOW,
        "NetSentinelMainWindowClass",
        "NetSentinel v1.0 | Network Security Monitoring",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        initX, initY, initW, initH,
        NULL, NULL, hInstance, NULL
    );

    if (!hwnd) {
        MessageBoxA(NULL, "Failed to create NetSentinel desktop window.", "Fatal Error", MB_OK | MB_ICONERROR);
        return 1;
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    /* Main Message Loop */
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
