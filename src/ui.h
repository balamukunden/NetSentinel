/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * ui.h - Professional Terminal UI for SOC Network Monitoring Dashboard
 *
 * Implemented in pure C using Windows Console API and ANSI VT processing.
 */

#ifndef UI_H
#define UI_H

#include "network_monitor.h"
#include "anomaly_detector.h"
#include "service_monitor.h"
#include "logger.h"
#include "report.h"
#include <stdbool.h>

#define UI_WIDTH 78
#define UI_GRAPH_HISTORY 50

/* Color definitions for Windows Console & ANSI */
#define CLR_RESET   "\033[0m"
#define CLR_BOLD    "\033[1m"
#define CLR_DIM     "\033[2m"

/* Colors */
#define CLR_BLACK   "\033[30m"
#define CLR_RED     "\033[31m"
#define CLR_GREEN   "\033[32m"
#define CLR_YELLOW  "\033[33m"
#define CLR_BLUE    "\033[34m"
#define CLR_MAGENTA "\033[35m"
#define CLR_CYAN    "\033[36m"
#define CLR_WHITE   "\033[37m"
#define CLR_GRAY    "\033[90m"

/* High-intensity colors */
#define CLR_BRED    "\033[1;31m"
#define CLR_BGREEN  "\033[1;32m"
#define CLR_BYELLOW "\033[1;33m"
#define CLR_BBLUE   "\033[1;34m"
#define CLR_BMAGENTA "\033[1;35m"
#define CLR_BCYAN   "\033[1;36m"
#define CLR_BWHITE  "\033[1;37m"

/* Background colors */
#define BG_BLUE     "\033[44m"
#define BG_RED      "\033[41m"
#define BG_GREEN    "\033[42m"
#define BG_DARK     "\033[40m"
#define BG_CYAN     "\033[46m"

/* Active Screens */
typedef enum {
    SCREEN_DASHBOARD = 1,  /* Main SOC Overview Dashboard */
    SCREEN_TRAFFIC   = 2,  /* Live Traffic Dual Moving Graphs */
    SCREEN_ANOMALIES = 3,  /* Anomaly Detection Log & Engine Status */
    SCREEN_SERVICES  = 4,  /* Service Reachability & Endpoint Manager */
    SCREEN_DOWNTIME  = 5,  /* Downtime Analysis & Outage History */
    SCREEN_REPORTS   = 6,  /* Report & Telemetry Log Viewer / Generator */
    SCREEN_SETTINGS  = 7,  /* System & Threshold Configuration */
    SCREEN_DEMO      = 8   /* Interactive Simulation Mode */
} UIScreen;

/* Shared UI Context holding entire application runtime state */
typedef struct {
    UIScreen currentScreen;
    bool isRunning;
    bool isPaused;
    bool showExitPrompt;
    
    /* Configurable intervals */
    DWORD sampleIntervalMs;
    int serviceCheckInterval; /* Perform TCP check every N samples */
    int serviceTimeoutMs;
    int sampleCounter;
    
    /* Rolling traffic history for live ASCII graphs */
    double inHistory[UI_GRAPH_HISTORY];
    double outHistory[UI_GRAPH_HISTORY];
    int historyCount;
    double peakInRate;
    double peakOutRate;
    
    /* Session timing */
    LARGE_INTEGER sessionStartTime;
    LARGE_INTEGER perfFreq;
    double elapsedSessionSec;
    int totalSamplesTaken;
    
    /* Active interface info */
    char primaryIfaceName[128];
    char primaryIfaceDesc[128];
    int activeIfaceCount;
    
    /* Status banner / notification message */
    char statusMsg[128];
    DWORD statusMsgTime;
    
    /* Backend state */
    TrafficStats stats;
    AnomalyDetector detector;
    ServiceEndpoint services[MAX_SERVICES];
    int serviceCount;
    MonitoringSummary summary;
    
    /* Simulation state if in demo mode */
    bool inSimulation;
    int demoScenarioIndex;
    bool demoAutoPlay;
    DWORD lastDemoStepTime;
} UIContext;

/* UI Lifecycle */
bool ui_init(UIContext *ctx);
void ui_cleanup(void);

/* Visual presentations */
void ui_show_splash(void);
void ui_show_shutdown(const UIContext *ctx);

/* Screen Rendering */
void ui_render(UIContext *ctx);
void ui_render_dashboard(UIContext *ctx);
void ui_render_traffic_monitor(UIContext *ctx);
void ui_render_anomalies(UIContext *ctx);
void ui_render_services(UIContext *ctx);
void ui_render_downtime(UIContext *ctx);
void ui_render_reports(UIContext *ctx);
void ui_render_settings(UIContext *ctx);
void ui_render_demo(UIContext *ctx);

/* Input Handling */
void ui_handle_input(UIContext *ctx);

/* Formatting & Utilities */
void ui_set_status_msg(UIContext *ctx, const char *msg);
void ui_add_traffic_sample(UIContext *ctx, double inKBps, double outKBps);
void ui_format_bytes(uint64_t bytes, char *buf, size_t sz);
void ui_format_time(double seconds, char *buf, size_t sz);
void ui_format_rate(double kbps, char *buf, size_t sz);
void ui_draw_sparkline(const double *data, int count, int width, char *outBuf, size_t outSz);

#endif /* UI_H */
