/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * app_state.h - Central Application State and Synchronization
 *
 * Native Windows Win32 Desktop Application
 */

#ifndef APP_STATE_H
#define APP_STATE_H

#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <windows.h>
#include <stdbool.h>
#include <stdint.h>

#include "network_monitor.h"
#include "anomaly_detector.h"
#include "service_monitor.h"
#include "logger.h"
#include "report.h"

/* Custom Windows Message for Worker Thread -> GUI Communication */
#define WM_APP_TELEMETRY_UPDATE (WM_APP + 101)
#define WM_APP_STATUS_MESSAGE   (WM_APP + 102)

/* Rolling history samples for GDI charts (120 points = 2 to 4 minutes) */
#define CHART_HISTORY_MAX 120

/* Screen enumeration for sidebar navigation */
typedef enum {
    SCREEN_DASHBOARD = 0,
    SCREEN_LIVE_TRAFFIC,
    SCREEN_ANOMALIES,
    SCREEN_SERVICES,
    SCREEN_DOWNTIME,
    SCREEN_REPORTS,
    SCREEN_SETTINGS,
    SCREEN_ABOUT,
    SCREEN_COUNT
} AppScreen;

/* Central synchronized application state */
typedef struct {
    HWND hwndMain;
    CRITICAL_SECTION cs;
    HANDLE hWorkerThread;
    volatile bool workerRunning;
    volatile bool monitoringPaused;
    volatile bool forceCheckRequested;

    /* Current active view */
    AppScreen currentScreen;

    /* Rolling traffic history for real-time GDI graphs */
    double inHistory[CHART_HISTORY_MAX];
    double outHistory[CHART_HISTORY_MAX];
    int historyCount;
    double peakInRate;
    double peakOutRate;

    /* Runtime configuration */
    DWORD sampleIntervalMs;
    int serviceCheckInterval; /* Check TCP services every N samples */
    int serviceTimeoutMs;

    /* Network telemetry */
    TrafficStats trafficStats;
    AnomalyDetector anomalyDetector;
    ServiceEndpoint services[MAX_SERVICES];
    int serviceCount;
    MonitoringSummary summary;

    /* Primary network interface information */
    char primaryAdapterDesc[128];
    int activeAdapterCount;

    /* Timing */
    LARGE_INTEGER sessionStartTime;
    LARGE_INTEGER perfFreq;
    double elapsedSec;
    int totalSamplesTaken;

    /* Status banner / notification message */
    char statusNotification[128];
    DWORD statusNotificationTick;
} AppState;

/* Global state pointer */
extern AppState g_app;

/* Functions for state management */
void AppState_Init(AppState *state);
void AppState_Cleanup(AppState *state);
void AppState_Lock(AppState *state);
void AppState_Unlock(AppState *state);
void AppState_SetStatus(AppState *state, const char *msg);
void AppState_AddTrafficSample(AppState *state, double inKBps, double outKBps);

#endif /* APP_STATE_H */
