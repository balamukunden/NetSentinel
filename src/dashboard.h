/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * dashboard.h - GUI Screen Rendering Engine
 *
 * Professional Dark Cybersecurity Theme (Cyan, Blue, Green, Yellow, Red)
 */

#ifndef DASHBOARD_H
#define DASHBOARD_H

#include "app_state.h"
#include "charts.h"

/* Interactive Button Rectangles (cached during rendering for click handling) */
typedef struct {
    RECT rcRefresh;

    /* Services Screen Buttons */
    RECT rcProbeServices;
    RECT rcAddService;
    RECT rcDeleteService;

    /* Reports Screen Buttons */
    RECT rcViewTrafficLog;
    RECT rcViewAnomalyLog;
    RECT rcViewServiceLog;
    RECT rcViewDowntimeLog;
    RECT rcGenerateReport;
    RECT rcOpenLogsFolder;

    /* Settings Screen Buttons */
    RECT rcSaveSettings;
    RECT rcRestoreDefaults;
    RECT rcInputInterval;
    RECT rcInputInThresh;
    RECT rcInputOutThresh;
    RECT rcInputSpikeMult;
    RECT rcInputStdDev;
    RECT rcInputTimeout;
} ButtonHitBoxes;

extern ButtonHitBoxes g_buttons;

/* Screen Rendering Functions */
void Dashboard_RenderHeader(HDC hdc, RECT rect, AppState *state);
void Dashboard_RenderMain(HDC hdc, RECT rect, AppState *state);
void Dashboard_RenderLiveTraffic(HDC hdc, RECT rect, AppState *state);
void Dashboard_RenderAnomalies(HDC hdc, RECT rect, AppState *state);
void Dashboard_RenderServices(HDC hdc, RECT rect, AppState *state);
void Dashboard_RenderDowntime(HDC hdc, RECT rect, AppState *state);
void Dashboard_RenderReports(HDC hdc, RECT rect, AppState *state);
void Dashboard_RenderSettings(HDC hdc, RECT rect, AppState *state);
void Dashboard_RenderAbout(HDC hdc, RECT rect, AppState *state);

/* Helper to draw button with hover state */
void Dashboard_DrawButton(HDC hdc, RECT rect, const char *label, COLORREF bgColor,
                          COLORREF textColor, COLORREF borderColor, bool isHovered);

#endif /* DASHBOARD_H */
