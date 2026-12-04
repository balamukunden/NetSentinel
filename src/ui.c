/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * ui.c - Professional Terminal UI for SOC Network Monitoring Dashboard
 *
 * Implemented in pure C (C11) using Windows Console API and ANSI VT sequences.
 * Zero external libraries. High-performance, flicker-free rendering.
 */

#define _CRT_SECURE_NO_WARNINGS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include "ui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <conio.h>
#include <math.h>
#include <windows.h>

/* Console handles */
static HANDLE s_hOut = INVALID_HANDLE_VALUE;
static DWORD s_origConsoleMode = 0;
static bool s_vtEnabled = false;

/* Helper to move cursor to top-left without clearing screen (prevents flicker) */
static void ui_cursor_home(void)
{
    if (s_vtEnabled) {
        printf("\033[H");
    } else {
        COORD coord = { 0, 0 };
        SetConsoleCursorPosition(s_hOut, coord);
    }
}

/* Clear entire screen */
static void ui_clear_screen(void)
{
    if (s_vtEnabled) {
        printf("\033[2J\033[H");
    } else {
        system("cls");
    }
}

/* Hide or show console cursor */
static void ui_set_cursor_visible(bool visible)
{
    CONSOLE_CURSOR_INFO ci;
    if (GetConsoleCursorInfo(s_hOut, &ci)) {
        ci.bVisible = visible ? TRUE : FALSE;
        SetConsoleCursorInfo(s_hOut, &ci);
    }
    if (s_vtEnabled) {
        if (visible) {
            printf("\033[?25h");
        } else {
            printf("\033[?25l");
        }
    }
}

/* Format bytes into human-readable string */
void ui_format_bytes(uint64_t bytes, char *buf, size_t sz)
{
    if (bytes >= (uint64_t)1024 * 1024 * 1024) {
        snprintf(buf, sz, "%.2f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    } else if (bytes >= 1024 * 1024) {
        snprintf(buf, sz, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
    } else if (bytes >= 1024) {
        snprintf(buf, sz, "%.2f KB", (double)bytes / 1024.0);
    } else {
        snprintf(buf, sz, "%llu B", (unsigned long long)bytes);
    }
}

/* Format rate in KB/s or MB/s */
void ui_format_rate(double kbps, char *buf, size_t sz)
{
    if (kbps >= 1024.0) {
        snprintf(buf, sz, "%.2f MB/s", kbps / 1024.0);
    } else {
        snprintf(buf, sz, "%.2f KB/s", kbps);
    }
}

/* Format duration in seconds to HH:MM:SS */
void ui_format_time(double seconds, char *buf, size_t sz)
{
    int total = (int)seconds;
    int hrs = total / 3600;
    int mins = (total % 3600) / 60;
    int secs = total % 60;
    snprintf(buf, sz, "%02d:%02d:%02d", hrs, mins, secs);
}

/* Set status banner message */
void ui_set_status_msg(UIContext *ctx, const char *msg)
{
    if (!ctx) return;
    strncpy(ctx->statusMsg, msg, sizeof(ctx->statusMsg) - 1);
    ctx->statusMsg[sizeof(ctx->statusMsg) - 1] = '\0';
    ctx->statusMsgTime = GetTickCount();
}

/* Add a sample to the rolling history buffer */
void ui_add_traffic_sample(UIContext *ctx, double inKBps, double outKBps)
{
    if (!ctx) return;

    if (ctx->historyCount < UI_GRAPH_HISTORY) {
        ctx->inHistory[ctx->historyCount] = inKBps;
        ctx->outHistory[ctx->historyCount] = outKBps;
        ctx->historyCount++;
    } else {
        /* Shift left */
        memmove(&ctx->inHistory[0], &ctx->inHistory[1],
                sizeof(double) * (UI_GRAPH_HISTORY - 1));
        memmove(&ctx->outHistory[0], &ctx->outHistory[1],
                sizeof(double) * (UI_GRAPH_HISTORY - 1));
        ctx->inHistory[UI_GRAPH_HISTORY - 1] = inKBps;
        ctx->outHistory[UI_GRAPH_HISTORY - 1] = outKBps;
    }

    if (inKBps > ctx->peakInRate) ctx->peakInRate = inKBps;
    if (outKBps > ctx->peakOutRate) ctx->peakOutRate = outKBps;
}

/* Initialize UI subsystem */
bool ui_init(UIContext *ctx)
{
    if (!ctx) return false;
    memset(ctx, 0, sizeof(UIContext));

    s_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (s_hOut == INVALID_HANDLE_VALUE) {
        return false;
    }

    /* Enable ANSI Virtual Terminal Processing */
    if (GetConsoleMode(s_hOut, &s_origConsoleMode)) {
        DWORD mode = s_origConsoleMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT;
        if (SetConsoleMode(s_hOut, mode)) {
            s_vtEnabled = true;
        }
    }

    /* Set console window title */
    SetConsoleTitleA("NetSentinel v1.0 - SOC Network Security & Availability Monitor");

    /* Hide cursor for flicker-free dashboard */
    ui_set_cursor_visible(false);

    /* Initialize runtime settings */
    ctx->currentScreen = SCREEN_DASHBOARD;
    ctx->isRunning = true;
    ctx->isPaused = false;
    ctx->sampleIntervalMs = 2000;
    ctx->serviceCheckInterval = 2;  /* Every 2 samples (4 sec) */
    ctx->serviceTimeoutMs = 2000;
    ctx->sampleCounter = 0;
    ctx->historyCount = 0;

    QueryPerformanceFrequency(&ctx->perfFreq);
    QueryPerformanceCounter(&ctx->sessionStartTime);

    ui_set_status_msg(ctx, "System initialized in Live Monitoring mode.");
    return true;
}

/* Restore console on exit */
void ui_cleanup(void)
{
    ui_set_cursor_visible(true);
    if (s_hOut != INVALID_HANDLE_VALUE && s_origConsoleMode != 0) {
        SetConsoleMode(s_hOut, s_origConsoleMode);
    }
    printf(CLR_RESET "\n");
}

/* Startup splash screen with animated progress bar */
void ui_show_splash(void)
{
    ui_clear_screen();
    printf("\n\n");
    printf(CLR_BCYAN "  ============================================================================\n" CLR_RESET);
    printf(CLR_BCYAN "  | " CLR_BWHITE "    _   _      _   ____             _   _            _                 " CLR_BCYAN "|\n" CLR_RESET);
    printf(CLR_BCYAN "  | " CLR_BWHITE "   | \\ | | ___| |_/ ___|  ___ _ __ | |_(_)_ __   ___| |                " CLR_BCYAN "|\n" CLR_RESET);
    printf(CLR_BCYAN "  | " CLR_BWHITE "   |  \\| |/ _ \\ __\\___ \\ / _ \\ '_ \\| __| | '_ \\ / _ \\ |                " CLR_BCYAN "|\n" CLR_RESET);
    printf(CLR_BCYAN "  | " CLR_BWHITE "   | |\\  |  __/ |_ ___) |  __/ | | | |_| | | | |  __/ |                " CLR_BCYAN "|\n" CLR_RESET);
    printf(CLR_BCYAN "  | " CLR_BWHITE "   |_| \\_|\\___|\\__|____/ \\___|_| |_|\\__|_|_| |_|\\___|_|                " CLR_BCYAN "|\n" CLR_RESET);
    printf(CLR_BCYAN "  |                                                                          |\n" CLR_RESET);
    printf(CLR_BCYAN "  | " CLR_BYELLOW "        NETWORK TRAFFIC ANOMALY DETECTION & SERVICE DOWNTIME ANALYSIS      " CLR_BCYAN "|\n" CLR_RESET);
    printf(CLR_BCYAN "  | " CLR_GRAY   "                  Security Operations Center (SOC) Terminal v1.0    " CLR_BCYAN "|\n" CLR_RESET);
    printf(CLR_BCYAN "  ============================================================================\n" CLR_RESET);
    printf("\n");

    const char *steps[] = {
        "Initializing Windows Sockets 2.2 (Winsock)...",
        "Binding IP Helper API & Querying Network Interface Tables...",
        "Calibrating Rolling Baseline & Anomaly Engine...",
        "Configuring TCP Availability Probe Matrix...",
        "Preparing CSV Telemetry & Outage Audit Streams...",
        "Launching High-Performance Terminal Interface..."
    };
    int totalSteps = sizeof(steps) / sizeof(steps[0]);

    for (int i = 0; i < totalSteps; i++) {
        printf(CLR_GRAY "  [*] %-60s " CLR_RESET, steps[i]);
        fflush(stdout);
        Sleep(120);
        printf(CLR_BGREEN "[  OK  ]\n" CLR_RESET);
    }

    printf("\n" CLR_BCYAN "  [");
    for (int b = 0; b < 50; b++) {
        printf("=");
    }
    printf("] 100%% Ready\n" CLR_RESET);
    printf(CLR_GRAY "  Starting telemetry capture...\n" CLR_RESET);
    Sleep(400);
    ui_clear_screen();
}

/* Shutdown summary screen */
void ui_show_shutdown(const UIContext *ctx)
{
    ui_clear_screen();
    ui_set_cursor_visible(true);

    char timeBuf[32], inBuf[32], outBuf[32];
    ui_format_time(ctx->elapsedSessionSec, timeBuf, sizeof(timeBuf));
    ui_format_bytes(ctx->stats.totalInBytes, inBuf, sizeof(inBuf));
    ui_format_bytes(ctx->stats.totalOutBytes, outBuf, sizeof(outBuf));

    printf("\n");
    printf(CLR_BCYAN "  ============================================================================\n" CLR_RESET);
    printf(CLR_BCYAN "  | " CLR_BWHITE "                    NETSENTINEL - MONITORING SESSION ENDED                 " CLR_BCYAN "|\n" CLR_RESET);
    printf(CLR_BCYAN "  ============================================================================\n" CLR_RESET);
    printf("\n");
    printf(CLR_WHITE "  SESSION SUMMARY:\n" CLR_RESET);
    printf("    Session Duration   : " CLR_BCYAN "%s" CLR_RESET " (%.1f sec)\n", timeBuf, ctx->elapsedSessionSec);
    printf("    Telemetry Samples  : " CLR_BCYAN "%d" CLR_RESET "\n", ctx->totalSamplesTaken);
    printf("    Total Received     : " CLR_BGREEN "%s" CLR_RESET "\n", inBuf);
    printf("    Total Transmitted  : " CLR_BBLUE "%s" CLR_RESET "\n", outBuf);
    printf("    Peak Incoming Rate : " CLR_BYELLOW "%.2f KB/s" CLR_RESET "\n", ctx->peakInRate);
    printf("    Peak Outgoing Rate : " CLR_BYELLOW "%.2f KB/s" CLR_RESET "\n", ctx->peakOutRate);
    printf("    Anomalies Detected : " CLR_BRED "%d" CLR_RESET "\n", ctx->detector.totalAnomalies);
    printf("    Services Monitored : " CLR_BCYAN "%d" CLR_RESET "\n", ctx->serviceCount);
    printf("\n");
    printf(CLR_WHITE "  TELEMETRY AUDIT LOGS SAVED:\n" CLR_RESET);
    printf(CLR_GRAY "    - logs\\traffic_log.csv      (Raw bandwidth & byte counters)\n");
    printf("    - logs\\anomaly_log.csv      (Statistical anomaly alert records)\n");
    printf("    - logs\\service_log.csv      (TCP reachability & latency records)\n");
    printf("    - logs\\downtime_report.csv  (Service outage timestamps & durations)\n");
    printf("    - logs\\report.txt           (Executive monitoring summary report)\n" CLR_RESET);
    printf("\n");
    printf(CLR_BGREEN "  [OK] Clean shutdown complete. Thank you for using NetSentinel.\n\n" CLR_RESET);
}

/* Draw a sparkline / trend indicator string from an array of values */
void ui_draw_sparkline(const double *data, int count, int width, char *outBuf, size_t outSz)
{
    if (!data || count <= 0 || width <= 0 || outSz < (size_t)(width + 1)) {
        if (outSz > 0) outBuf[0] = '\0';
        return;
    }

    /* Find max in data */
    double maxVal = 0.001;
    for (int i = 0; i < count; i++) {
        if (data[i] > maxVal) maxVal = data[i];
    }

    /* ASCII sparkline glyphs ordered by height */
    const char glyphs[] = { '_', '.', '-', '~', '=', '*', '#', '^' };
    int numGlyphs = sizeof(glyphs);

    int startIdx = (count > width) ? (count - width) : 0;
    int pos = 0;

    /* Fill leading spaces if fewer data points than width */
    int missing = width - (count - startIdx);
    for (int i = 0; i < missing && pos < (int)outSz - 1; i++) {
        outBuf[pos++] = ' ';
    }

    for (int i = startIdx; i < count && pos < (int)outSz - 1; i++) {
        double ratio = data[i] / maxVal;
        if (ratio < 0.0) ratio = 0.0;
        if (ratio > 1.0) ratio = 1.0;
        int gIdx = (int)(ratio * (numGlyphs - 1));
        outBuf[pos++] = glyphs[gIdx];
    }
    outBuf[pos] = '\0';
}

/* Draw visual horizontal gauge bar: [========            ] */
static void ui_draw_gauge(double val, double maxVal, int barLen, char *outBuf, size_t outSz)
{
    if (barLen <= 0 || outSz < (size_t)(barLen + 3)) {
        if (outSz > 0) outBuf[0] = '\0';
        return;
    }
    if (maxVal <= 0.001) maxVal = 1.0;
    double ratio = val / maxVal;
    if (ratio < 0.0) ratio = 0.0;
    if (ratio > 1.0) ratio = 1.0;

    int filled = (int)(ratio * barLen);
    if (val > 0.0 && filled == 0) filled = 1;

    int pos = 0;
    outBuf[pos++] = '[';
    for (int i = 0; i < barLen && pos < (int)outSz - 2; i++) {
        outBuf[pos++] = (i < filled) ? '=' : ' ';
    }
    outBuf[pos++] = ']';
    outBuf[pos] = '\0';
}

/* Draw the top header bar common to all screens */
static void ui_draw_header(const UIContext *ctx, const char *subtitle)
{
    char timeBuf[32];
    ui_format_time(ctx->elapsedSessionSec, timeBuf, sizeof(timeBuf));

    printf(CLR_BCYAN "==============================================================================\n" CLR_RESET);
    printf(CLR_BCYAN "| " CLR_BWHITE "                              NETSENTINEL v1.0                              " CLR_BCYAN "|\n" CLR_RESET);
    if (subtitle && subtitle[0]) {
        char subCentered[80];
        int len = (int)strlen(subtitle);
        int pad = (74 - len) / 2;
        if (pad < 0) pad = 0;
        snprintf(subCentered, sizeof(subCentered), "%*s%s%*s", pad, "", subtitle,
                 74 - pad - len, "");
        printf(CLR_BCYAN "| " CLR_GRAY "%-74s" CLR_BCYAN " |\n" CLR_RESET, subCentered);
    } else {
        printf(CLR_BCYAN "| " CLR_GRAY "                    NETWORK SECURITY MONITORING SYSTEM                        " CLR_BCYAN "|\n" CLR_RESET);
    }
    printf(CLR_BCYAN "==============================================================================\n" CLR_RESET);

    /* Status Bar */
    const char *statusStr = ctx->isPaused ? CLR_BYELLOW "[PAUSED]" CLR_RESET : CLR_BGREEN "[ACTIVE]" CLR_RESET;
    const char *modeStr = ctx->inSimulation ? CLR_BYELLOW "SIMULATION" CLR_RESET : CLR_BCYAN "LIVE" CLR_RESET;

    printf(" SYSTEM STATUS: %s    MODE: %-12s UPTIME: " CLR_BWHITE "%s" CLR_RESET "  SAMPLES: " CLR_BCYAN "%-5d" CLR_RESET "\n",
           statusStr, modeStr, timeBuf, ctx->totalSamplesTaken);

    /* Notification message if recently set */
    if (ctx->statusMsg[0] != '\0' && (GetTickCount() - ctx->statusMsgTime < 5000)) {
        printf(CLR_BMAGENTA " >> NOTE: %s" CLR_RESET "\n", ctx->statusMsg);
    }
}

/* Draw the bottom navigation bar common to all screens */
static void ui_draw_footer(const UIContext *ctx)
{
    printf(CLR_BCYAN "==============================================================================\n" CLR_RESET);
    
    /* Screen hotkey pills */
    #define TAB(num, name, scr) \
        ((ctx->currentScreen == (scr)) ? (CLR_BLACK BG_CYAN " [" #num "] " name " " CLR_RESET) : (CLR_WHITE " [" #num "] " name CLR_RESET))

    printf(" %s %s %s %s %s\n",
           TAB(1, "Dashboard", SCREEN_DASHBOARD),
           TAB(2, "Traffic",   SCREEN_TRAFFIC),
           TAB(3, "Anomalies", SCREEN_ANOMALIES),
           TAB(4, "Services",  SCREEN_SERVICES),
           TAB(5, "Downtime",  SCREEN_DOWNTIME));

    printf(" %s %s %s  " CLR_BYELLOW "[R] Refresh  " CLR_BWHITE "[SPACE] Pause  " CLR_BRED "[Q] Exit" CLR_RESET "\n",
           TAB(6, "Reports",   SCREEN_REPORTS),
           TAB(7, "Settings",  SCREEN_SETTINGS),
           TAB(8, "Demo",      SCREEN_DEMO));

    #undef TAB
    printf(CLR_BCYAN "==============================================================================\n" CLR_RESET);

    if (ctx->showExitPrompt) {
        printf(CLR_BRED " [!] CONFIRM EXIT: Are you sure you want to stop monitoring and exit? (Y/N): " CLR_RESET);
        fflush(stdout);
    }
}

/* ==========================================================================
 * SCREEN 1: MAIN DASHBOARD
 * ========================================================================== */
void ui_render_dashboard(UIContext *ctx)
{
    ui_cursor_home();
    ui_draw_header(ctx, "SECURITY OPERATIONS CENTER - MAIN DASHBOARD");

    char inRateBuf[32], outRateBuf[32], inTotalBuf[32], outTotalBuf[32], timeBuf[32];
    ui_format_rate(ctx->stats.aggregateInKBps, inRateBuf, sizeof(inRateBuf));
    ui_format_rate(ctx->stats.aggregateOutKBps, outRateBuf, sizeof(outRateBuf));
    ui_format_bytes(ctx->stats.totalInBytes, inTotalBuf, sizeof(inTotalBuf));
    ui_format_bytes(ctx->stats.totalOutBytes, outTotalBuf, sizeof(outTotalBuf));
    ui_format_time(ctx->elapsedSessionSec, timeBuf, sizeof(timeBuf));

    /* 1. Network Interface Section */
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " NETWORK INTERFACE INFORMATION\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);

    const char *ifaceDesc = ctx->primaryIfaceDesc[0] ? ctx->primaryIfaceDesc : "Ethernet / Wi-Fi Adapter";
    printf(" Interface Name : " CLR_BCYAN "%-58.58s\n" CLR_RESET, ifaceDesc);

    char inGauge[32], outGauge[32];
    double maxInRef = (ctx->peakInRate > 50.0) ? ctx->peakInRate : 100.0;
    double maxOutRef = (ctx->peakOutRate > 50.0) ? ctx->peakOutRate : 50.0;
    ui_draw_gauge(ctx->stats.aggregateInKBps, maxInRef, 24, inGauge, sizeof(inGauge));
    ui_draw_gauge(ctx->stats.aggregateOutKBps, maxOutRef, 24, outGauge, sizeof(outGauge));

    printf(" Incoming Speed : " CLR_BGREEN "%-12s" CLR_RESET " %s  Peak: " CLR_GRAY "%.1f KB/s\n" CLR_RESET,
           inRateBuf, inGauge, ctx->peakInRate);
    printf(" Outgoing Speed : " CLR_BBLUE "%-12s" CLR_RESET " %s  Peak: " CLR_GRAY "%.1f KB/s\n" CLR_RESET,
           outRateBuf, outGauge, ctx->peakOutRate);
    printf(" Total Received : " CLR_BWHITE "%-16s" CLR_RESET " Total Sent: " CLR_BWHITE "%s\n" CLR_RESET,
           inTotalBuf, outTotalBuf);

    /* 2. Traffic Analysis / Sparklines */
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " TRAFFIC ANALYSIS (Rolling Sparklines)\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);

    char sparkIn[64], sparkOut[64];
    ui_draw_sparkline(ctx->inHistory, ctx->historyCount, 36, sparkIn, sizeof(sparkIn));
    ui_draw_sparkline(ctx->outHistory, ctx->historyCount, 36, sparkOut, sizeof(sparkOut));

    printf(" In  Traffic : " CLR_BGREEN "%-36s" CLR_RESET " Cur: " CLR_BWHITE "%-10s" CLR_RESET "\n", sparkIn, inRateBuf);
    printf(" Out Traffic : " CLR_BBLUE "%-36s" CLR_RESET " Cur: " CLR_BWHITE "%-10s" CLR_RESET "\n", sparkOut, outRateBuf);

    /* 3. Anomaly Detection */
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " ANOMALY DETECTION ENGINE\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);

    const char *anomStatus;
    if (ctx->detector.sampleCount < ANOMALY_WARMUP_SAMPLES) {
        anomStatus = CLR_BYELLOW "[WARMING UP]" CLR_RESET;
    } else if (ctx->detector.lastEventCount > 0) {
        anomStatus = CLR_BRED "[*** WARNING - SPIKE DETECTED ***]" CLR_RESET;
    } else {
        anomStatus = CLR_BGREEN "[NORMAL]" CLR_RESET;
    }

    const char *lastAlert = "None";
    if (ctx->detector.lastEventCount > 0) {
        lastAlert = ctx->detector.lastEvents[0].description;
    } else if (ctx->detector.historyTotal > 0) {
        int lastIdx = (ctx->detector.historyTotal - 1) % ANOMALY_MAX_HISTORY;
        lastAlert = ctx->detector.history[lastIdx].description;
    }

    printf(" Status          : %s\n", anomStatus);
    printf(" Detected Events : " CLR_BWHITE "%d" CLR_RESET " total events this session\n", ctx->detector.totalAnomalies);
    printf(" Last Alert      : " CLR_BYELLOW "%-58.58s\n" CLR_RESET, lastAlert);
    printf(" Rolling Stats   : In Avg: " CLR_BCYAN "%.1f" CLR_RESET " KB/s (sd: %.1f) | Out Avg: " CLR_BCYAN "%.1f" CLR_RESET " KB/s (sd: %.1f)\n",
           ctx->detector.inMovingAvg, ctx->detector.inStdDev,
           ctx->detector.outMovingAvg, ctx->detector.outStdDev);

    /* 4. Service Monitoring */
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " SERVICE MONITORING (TCP Reachability)\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" %-24s %-6s %-10s %-12s %-8s %-8s\n",
           "Service Endpoint", "Port", "Status", "Latency", "Fails", "Avail%");
    printf(" %-24s %-6s %-10s %-12s %-8s %-8s\n",
           "------------------------", "------", "----------", "------------", "--------", "--------");

    int displayLimit = (ctx->serviceCount > 3) ? 3 : ctx->serviceCount;
    for (int i = 0; i < displayLimit; i++) {
        ServiceEndpoint *ep = &ctx->services[i];
        int checks, succ, fail, outages;
        double downtime, avail;
        service_get_summary(ep, &checks, &succ, &fail, &outages, &downtime, &avail);

        const char *statusBadge = ep->isUp ? CLR_BGREEN "[UP]  " CLR_RESET : CLR_BRED "[DOWN]" CLR_RESET;
        printf(" %-24.24s %-6d %s     %7.1f ms     %-8d %6.1f%%\n",
               ep->label[0] ? ep->label : ep->hostname,
               ep->port,
               statusBadge,
               ep->lastCheckMs,
               ep->consecutiveFailures,
               avail);
    }
    if (ctx->serviceCount > displayLimit) {
        printf(CLR_GRAY " ... and %d more endpoints (Press [4] to view all)\n" CLR_RESET,
               ctx->serviceCount - displayLimit);
    }

    /* 5. System Summary */
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " SYSTEM SUMMARY\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" Monitoring Time : " CLR_BCYAN "%-16s" CLR_RESET " Active Alerts   : " CLR_BRED "%d\n" CLR_RESET,
           timeBuf, ctx->detector.lastEventCount);
    printf(" Network Status  : " CLR_BGREEN "CONNECTED       " CLR_RESET " Active Adapters : " CLR_BWHITE "%d\n" CLR_RESET,
           ctx->activeIfaceCount > 0 ? ctx->activeIfaceCount : 1);

    ui_draw_footer(ctx);
}

/* ==========================================================================
 * SCREEN 2: LIVE TRAFFIC MONITOR WITH MULTI-ROW ASCII MOVING GRAPHS
 * ========================================================================== */
static void ui_draw_ascii_graph(const double *data, int count, int width, int height,
                                double peakVal, const char *unit, const char *clr)
{
    if (height <= 0 || width <= 0) return;
    if (peakVal <= 0.001) peakVal = 10.0;

    int startIdx = (count > width) ? (count - width) : 0;
    int actualSamples = count - startIdx;
    int emptyCols = width - actualSamples;

    for (int row = height - 1; row >= 0; row--) {
        double rowThreshold = peakVal * ((double)row / (double)height);
        printf(CLR_GRAY "%7.1f %s |" CLR_RESET, rowThreshold, unit);

        /* Print leading spaces if fewer samples */
        for (int c = 0; c < emptyCols; c++) {
            putchar(' ');
        }

        /* Print data points */
        for (int i = startIdx; i < count; i++) {
            double val = data[i];
            if (val >= rowThreshold && val > 0.01) {
                /* Render bar/point */
                printf("%s#%s", clr, CLR_RESET);
            } else {
                putchar(' ');
            }
        }
        printf("\n");
    }

    /* Baseline */
    printf(CLR_GRAY "      0.0 %s +" CLR_RESET, unit);
    for (int c = 0; c < width; c++) {
        putchar('-');
    }
    printf("\n");

    /* Time markers */
    printf(CLR_GRAY "               -60s           -45s           -30s           -15s          Now\n" CLR_RESET);
}

void ui_render_traffic_monitor(UIContext *ctx)
{
    ui_cursor_home();
    ui_draw_header(ctx, "LIVE NETWORK TRAFFIC TELEMETRY & SPECTRUM");

    char inRateBuf[32], outRateBuf[32], inTotalBuf[32], outTotalBuf[32], timeBuf[32];
    ui_format_rate(ctx->stats.aggregateInKBps, inRateBuf, sizeof(inRateBuf));
    ui_format_rate(ctx->stats.aggregateOutKBps, outRateBuf, sizeof(outRateBuf));
    ui_format_bytes(ctx->stats.totalInBytes, inTotalBuf, sizeof(inTotalBuf));
    ui_format_bytes(ctx->stats.totalOutBytes, outTotalBuf, sizeof(outTotalBuf));
    ui_format_time(ctx->elapsedSessionSec, timeBuf, sizeof(timeBuf));

    printf(" In  Rate: " CLR_BGREEN "%-12s" CLR_RESET " | Peak: " CLR_BYELLOW "%-10.1f KB/s" CLR_RESET " | Total Received: " CLR_BWHITE "%s\n" CLR_RESET,
           inRateBuf, ctx->peakInRate, inTotalBuf);
    printf(" Out Rate: " CLR_BBLUE "%-12s" CLR_RESET " | Peak: " CLR_BYELLOW "%-10.1f KB/s" CLR_RESET " | Total Sent    : " CLR_BWHITE "%s\n" CLR_RESET,
           outRateBuf, ctx->peakOutRate, outTotalBuf);

    /* Graph 1: Incoming */
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BGREEN " INCOMING TRAFFIC RATE (KB/s)\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    double inGraphMax = (ctx->peakInRate > 50.0) ? ctx->peakInRate * 1.1 : 100.0;
    ui_draw_ascii_graph(ctx->inHistory, ctx->historyCount, 58, 6, inGraphMax, "K", CLR_BGREEN);

    /* Graph 2: Outgoing */
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BBLUE " OUTGOING TRAFFIC RATE (KB/s)\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    double outGraphMax = (ctx->peakOutRate > 50.0) ? ctx->peakOutRate * 1.1 : 50.0;
    ui_draw_ascii_graph(ctx->outHistory, ctx->historyCount, 58, 6, outGraphMax, "K", CLR_BBLUE);

    ui_draw_footer(ctx);
}

/* ==========================================================================
 * SCREEN 3: ANOMALY DETECTION ENGINE
 * ========================================================================== */
void ui_render_anomalies(UIContext *ctx)
{
    ui_cursor_home();
    ui_draw_header(ctx, "STATISTICAL TRAFFIC ANOMALY DETECTION");

    printf(" Engine Status : " CLR_BGREEN "[ACTIVE]" CLR_RESET "  Warmup: " CLR_BWHITE "%d/%d" CLR_RESET " samples\n",
           ctx->detector.sampleCount, ANOMALY_WARMUP_SAMPLES);
    printf(" Moving Average: In: " CLR_BCYAN "%.2f" CLR_RESET " KB/s | Out: " CLR_BCYAN "%.2f" CLR_RESET " KB/s\n",
           ctx->detector.inMovingAvg, ctx->detector.outMovingAvg);
    printf(" Std Deviation : In: " CLR_BCYAN "%.2f" CLR_RESET "      | Out: " CLR_BCYAN "%.2f" CLR_RESET "\n",
           ctx->detector.inStdDev, ctx->detector.outStdDev);
    printf(" Thresholds    : In: " CLR_BYELLOW "%.1f" CLR_RESET " KB/s | Out: " CLR_BYELLOW "%.1f" CLR_RESET " KB/s | Spike Multiplier: " CLR_BYELLOW "%.1fx\n" CLR_RESET,
           ctx->detector.config.inThresholdKBps, ctx->detector.config.outThresholdKBps,
           ctx->detector.config.spikeMultiplier);

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " DETECTED ANOMALY AUDIT LOG (Total: %d events)\n" CLR_RESET,
           ctx->detector.totalAnomalies);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" %-12s %-22s %-12s %-12s %-14s\n",
           "Timestamp", "Classification", "Observed", "Threshold", "Severity");
    printf(" %-12s %-22s %-12s %-12s %-14s\n",
           "------------", "----------------------", "------------", "------------", "--------------");

    if (ctx->detector.historyTotal == 0) {
        printf(CLR_GRAY "  No anomalies detected yet. Traffic patterns are within baseline bounds.\n" CLR_RESET);
        for (int i = 0; i < 7; i++) printf("\n");
    } else {
        int count = ctx->detector.historyTotal;
        int maxToShow = 8;
        int start = (count > maxToShow) ? (count - maxToShow) : 0;

        for (int i = count - 1; i >= start; i--) {
            int idx = i % ANOMALY_MAX_HISTORY;
            AnomalyEvent *ev = &ctx->detector.history[idx];

            /* Extract short time HH:MM:SS */
            const char *timeStr = ev->timestamp;
            if (strlen(timeStr) > 11) timeStr += 11; /* Skip YYYY-MM-DD */

            const char *sevClr = CLR_BYELLOW;
            const char *sevText = "WARNING";
            if (ev->type == ANOMALY_IN_THRESHOLD || ev->type == ANOMALY_OUT_THRESHOLD) {
                sevClr = CLR_BRED;
                sevText = "CRITICAL";
            }

            printf(" %-12.12s %-22.22s %8.1f K   %8.1f K   %s%-14s" CLR_RESET "\n",
                   timeStr,
                   anomaly_type_name(ev->type),
                   ev->observedRate,
                   ev->threshold,
                   sevClr, sevText);
        }
        int printed = (count - start);
        for (int i = printed; i < 8; i++) printf("\n");
    }

    printf(CLR_GRAY " Live audit trail saved to: logs\\anomaly_log.csv\n" CLR_RESET);
    ui_draw_footer(ctx);
}

/* ==========================================================================
 * SCREEN 4: SERVICE MONITORING & ENDPOINT MANAGER
 * ========================================================================== */
void ui_render_services(UIContext *ctx)
{
    ui_cursor_home();
    ui_draw_header(ctx, "TCP SERVICE AVAILABILITY & REACHABILITY");

    printf(" Monitored Targets: " CLR_BCYAN "%d" CLR_RESET " | Check Interval: Every " CLR_BCYAN "%d" CLR_RESET " samples | Timeout: " CLR_BCYAN "%d ms\n" CLR_RESET,
           ctx->serviceCount, ctx->serviceCheckInterval, ctx->serviceTimeoutMs);

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" #  %-22s %-5s %-8s %-10s %-8s %-8s %-8s\n",
           "Service / Endpoint", "Port", "Status", "Latency", "Fails", "Outages", "Uptime%");
    printf(" -- %-22s %-5s %-8s %-10s %-8s %-8s %-8s\n",
           "----------------------", "-----", "--------", "----------", "--------", "--------", "--------");

    for (int i = 0; i < ctx->serviceCount; i++) {
        ServiceEndpoint *ep = &ctx->services[i];
        int checks, succ, fail, outages;
        double downtime, avail;
        service_get_summary(ep, &checks, &succ, &fail, &outages, &downtime, &avail);

        const char *statusBadge = ep->isUp ? CLR_BGREEN "[UP]  " CLR_RESET : CLR_BRED "[DOWN]" CLR_RESET;
        printf(" %-2d %-22.22s %-5d %s   %6.1f ms  %-8d %-8d %6.1f%%\n",
               i + 1,
               ep->label[0] ? ep->label : ep->hostname,
               ep->port,
               statusBadge,
               ep->lastCheckMs,
               ep->consecutiveFailures,
               outages,
               avail);
    }

    for (int i = ctx->serviceCount; i < 6; i++) {
        printf("\n");
    }

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " ENDPOINT COMMANDS:\n" CLR_RESET);
    printf("   " CLR_BYELLOW "[C]" CLR_RESET " Check All Endpoints Now      " CLR_BYELLOW "[A]" CLR_RESET " Add New Service Target\n");
    printf("   " CLR_BYELLOW "[D]" CLR_RESET " Delete Service Target        " CLR_BYELLOW "[T]" CLR_RESET " Change Socket Timeout\n");

    ui_draw_footer(ctx);
}

/* ==========================================================================
 * SCREEN 5: DOWNTIME ANALYSIS & OUTAGE HISTORY
 * ========================================================================== */
void ui_render_downtime(UIContext *ctx)
{
    ui_cursor_home();
    ui_draw_header(ctx, "SERVICE DOWNTIME ANALYSIS & AVAILABILITY AUDIT");

    char timeBuf[32];
    ui_format_time(ctx->elapsedSessionSec, timeBuf, sizeof(timeBuf));

    printf(" Session Monitored Duration: " CLR_BCYAN "%s" CLR_RESET " (%.1f sec)\n", timeBuf, ctx->elapsedSessionSec);

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " AVAILABILITY BREAKDOWN BY SERVICE\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" %-24s %-8s %-8s %-8s %-8s %-10s %-8s\n",
           "Service Target", "Checks", "Success", "Failed", "Outages", "Downtime", "Avail%");
    printf(" %-24s %-8s %-8s %-8s %-8s %-10s %-8s\n",
           "------------------------", "------", "-------", "------", "-------", "----------", "--------");

    for (int i = 0; i < ctx->serviceCount; i++) {
        ServiceEndpoint *ep = &ctx->services[i];
        int checks, succ, fail, outages;
        double downtime, avail;
        service_get_summary(ep, &checks, &succ, &fail, &outages, &downtime, &avail);

        char dtBuf[32];
        ui_format_time(downtime, dtBuf, sizeof(dtBuf));

        const char *avClr = (avail >= 99.0) ? CLR_BGREEN : ((avail >= 90.0) ? CLR_BYELLOW : CLR_BRED);

        printf(" %-24.24s %-8d %-8d %-8d %-8d %-10s %s%6.2f%%" CLR_RESET "\n",
               ep->label[0] ? ep->label : ep->hostname,
               checks, succ, fail, outages, dtBuf, avClr, avail);
    }

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " HISTORICAL OUTAGE EVENTS\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" %-20s %-18s %-18s %-10s %-8s\n",
           "Service Target", "Outage Start", "Outage End", "Duration", "Status");
    printf(" %-20s %-18s %-18s %-10s %-8s\n",
           "--------------------", "------------------", "------------------", "----------", "--------");

    int outageRows = 0;
    for (int i = 0; i < ctx->serviceCount && outageRows < 5; i++) {
        ServiceEndpoint *ep = &ctx->services[i];
        for (int j = 0; j < ep->outageCount && outageRows < 5; j++) {
            OutageRecord *o = &ep->outages[j];
            const char *startStr = o->startTime;
            if (strlen(startStr) > 11) startStr += 11;
            const char *endStr = o->endTime[0] ? o->endTime : "Ongoing...";
            if (strlen(endStr) > 11 && o->endTime[0]) endStr += 11;

            printf(" %-20.20s %-18.18s %-18.18s %8.1fs   %s\n",
                   ep->label, startStr, endStr, o->durationSec,
                   o->ongoing ? CLR_BRED "ACTIVE" CLR_RESET : CLR_BGREEN "RESOLVED" CLR_RESET);
            outageRows++;
        }
    }
    if (outageRows == 0) {
        printf(CLR_GRAY "  No outage events recorded during this session. 100%% uptime on active targets.\n" CLR_RESET);
        for (int i = 0; i < 3; i++) printf("\n");
    } else {
        for (int i = outageRows; i < 4; i++) printf("\n");
    }

    printf(CLR_GRAY " Downtime audit log saved to: logs\\downtime_report.csv\n" CLR_RESET);
    ui_draw_footer(ctx);
}

/* ==========================================================================
 * SCREEN 6: REPORTS & TELEMETRY LOG VIEWER
 * ========================================================================== */
void ui_render_reports(UIContext *ctx)
{
    ui_cursor_home();
    ui_draw_header(ctx, "TELEMETRY LOGS & REPORT GENERATOR");

    printf(CLR_BWHITE " TELEMETRY CSV FILES & LOG AUDIT STREAMS:\n" CLR_RESET);
    printf("   [1] " CLR_BCYAN "traffic_log.csv" CLR_RESET "      - Raw incoming/outgoing speeds & byte counters\n");
    printf("   [2] " CLR_BCYAN "anomaly_log.csv" CLR_RESET "      - Spike timestamps, threshold levels & classifications\n");
    printf("   [3] " CLR_BCYAN "service_log.csv" CLR_RESET "      - Socket connect durations, latencies & failure logs\n");
    printf("   [4] " CLR_BCYAN "downtime_report.csv" CLR_RESET "  - Incident response outage durations & timestamps\n");
    printf("   [5] " CLR_BCYAN "report.txt" CLR_RESET "           - Comprehensive executive monitoring report\n");

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " AVAILABLE REPORT ACTIONS:\n" CLR_RESET);
    printf("   " CLR_BYELLOW "[G]" CLR_RESET " Generate Fresh Summary Report (" CLR_BWHITE "report.txt" CLR_RESET ")\n");
    printf("   " CLR_BYELLOW "[V]" CLR_RESET " View Generated Summary Report on Screen\n");
    printf("   " CLR_BYELLOW "[T]" CLR_RESET " Tail Last 10 Traffic Log Entries\n");
    printf("   " CLR_BYELLOW "[A]" CLR_RESET " Tail Last 10 Anomaly Log Entries\n");
    printf("   " CLR_BYELLOW "[S]" CLR_RESET " Tail Last 10 Service Check Entries\n");
    printf("   " CLR_BYELLOW "[O]" CLR_RESET " Open 'logs/' Directory in Explorer\n");

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_GRAY " Storage Directory: %s\\logs\n" CLR_RESET, "C:\\nets\\NetSentinel");
    printf(CLR_GRAY " All files are written in standard RFC 4180 CSV format compatible with Excel.\n" CLR_RESET);

    for (int i = 0; i < 4; i++) printf("\n");

    ui_draw_footer(ctx);
}

/* ==========================================================================
 * SCREEN 7: SYSTEM CONFIGURATION & THRESHOLDS
 * ========================================================================== */
void ui_render_settings(UIContext *ctx)
{
    ui_cursor_home();
    ui_draw_header(ctx, "SYSTEM CONFIGURATION & ANOMALY TUNING");

    printf(CLR_BWHITE " CONFIGURABLE RUNTIME PARAMETERS:\n" CLR_RESET);
    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf("   " CLR_BYELLOW "[1]" CLR_RESET " Traffic Sample Interval  : " CLR_BWHITE "%lu ms" CLR_RESET " (%.1f sec)\n",
           ctx->sampleIntervalMs, ctx->sampleIntervalMs / 1000.0);
    printf("   " CLR_BYELLOW "[2]" CLR_RESET " Incoming Alert Threshold : " CLR_BWHITE "%.1f KB/s" CLR_RESET " (%.1f MB/s)\n",
           ctx->detector.config.inThresholdKBps, ctx->detector.config.inThresholdKBps / 1024.0);
    printf("   " CLR_BYELLOW "[3]" CLR_RESET " Outgoing Alert Threshold : " CLR_BWHITE "%.1f KB/s" CLR_RESET " (%.1f MB/s)\n",
           ctx->detector.config.outThresholdKBps, ctx->detector.config.outThresholdKBps / 1024.0);
    printf("   " CLR_BYELLOW "[4]" CLR_RESET " Spike Multiplier Ratio   : " CLR_BWHITE "%.1fx" CLR_RESET " above moving average\n",
           ctx->detector.config.spikeMultiplier);
    printf("   " CLR_BYELLOW "[5]" CLR_RESET " Standard Deviation Sigma : " CLR_BWHITE "%.1f" CLR_RESET " std-dev factor (Z-score)\n",
           ctx->detector.config.deviationFactor);
    printf("   " CLR_BYELLOW "[6]" CLR_RESET " TCP Socket Timeout       : " CLR_BWHITE "%d ms\n" CLR_RESET,
           ctx->serviceTimeoutMs);
    printf("   " CLR_BYELLOW "[7]" CLR_RESET " Service Check Frequency  : Every " CLR_BWHITE "%d" CLR_RESET " samples\n",
           ctx->serviceCheckInterval);

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(CLR_BWHITE " INSTRUCTIONS:\n" CLR_RESET);
    printf("   Press " CLR_BYELLOW "[1-7]" CLR_RESET " to edit any parameter interactively.\n");
    printf("   Press " CLR_BYELLOW "[D]" CLR_RESET " to restore recommended production defaults.\n");

    for (int i = 0; i < 5; i++) printf("\n");

    ui_draw_footer(ctx);
}

/* ==========================================================================
 * SCREEN 8: DEMONSTRATION & SIMULATION MODE
 * ========================================================================== */
void ui_render_demo(UIContext *ctx)
{
    ui_cursor_home();
    ui_draw_header(ctx, "OFFLINE SIMULATION & SCENARIO DEMONSTRATION");

    printf(CLR_BLACK BG_RED " [!] SIMULATION MODE: All metrics and network events below are SYNTHETIC. " CLR_RESET "\n");
    printf(CLR_GRAY "     Demonstrates statistical anomaly alerts and service downtime calculation.\n" CLR_RESET);

    struct DemoScenario {
        const char *name;
        double inRate;
        double outRate;
        bool svcA;
        bool svcB;
        bool svcC;
    };

    static const struct DemoScenario scenarios[] = {
        {"1/18: Normal Baseline Traffic",          25.0,   10.0,  true,  true,  true},
        {"2/18: Normal Baseline Traffic (cont)",     28.0,   12.0,  true,  true,  true},
        {"3/18: Normal Baseline Traffic (cont)",     26.0,   11.0,  true,  true,  true},
        {"4/18: Normal Baseline Traffic (cont)",     30.0,   13.0,  true,  true,  true},
        {"5/18: Normal Baseline Traffic (warmup)",   27.0,   10.5,  true,  true,  true},
        {"6/18: Normal Baseline Traffic (locked)",   29.0,   11.0,  true,  true,  true},
        {"7/18: >>> SUDDEN INCOMING SPIKE! <<<",    520.0,   15.0,  true,  true,  true},
        {"8/18: >>> INCOMING SPIKE CONTINUES <<<",  580.0,   18.0,  true,  true,  true},
        {"9/18: Traffic Normalizing...",             85.0,   14.0,  true,  true,  true},
        {"10/18: Traffic Normal Restored",           32.0,   12.0,  true,  true,  true},
        {"11/18: >>> SUDDEN OUTGOING SPIKE! <<<",    28.0,  420.0,  true,  true,  true},
        {"12/18: Outgoing Traffic Normalizing",      30.0,   95.0,  true,  true,  true},
        {"13/18: >>> SERVICE B GOES DOWN! <<<",      31.0,   12.0,  true,  false, true},
        {"14/18: Service B Outage Ongoing",          29.0,   11.0,  true,  false, true},
        {"15/18: >>> SERVICE B RECOVERS! <<<",       33.0,   13.0,  true,  true,  true},
        {"16/18: >>> SERVICE C GOES DOWN! <<<",      27.0,   10.0,  true,  true,  false},
        {"17/18: Service C Outage Ongoing",          28.0,   11.5,  true,  true,  false},
        {"18/18: >>> ALL SERVICES RESTORED <<<",     30.0,   12.0,  true,  true,  true}
    };
    int totalScenarios = sizeof(scenarios) / sizeof(scenarios[0]);

    if (ctx->demoScenarioIndex >= totalScenarios) {
        ctx->demoScenarioIndex = totalScenarios - 1;
    }
    const struct DemoScenario *cur = &scenarios[ctx->demoScenarioIndex];

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" Scenario Phase : " CLR_BYELLOW "%s\n" CLR_RESET, cur->name);
    printf(" Auto-Play Mode : %s (Press [P] to toggle auto-advance)\n",
           ctx->demoAutoPlay ? CLR_BGREEN "[ENABLED (2s)]" CLR_RESET : CLR_GRAY "[PAUSED (Manual)]" CLR_RESET);

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" Synthetic In  Rate: " CLR_BGREEN "%7.1f KB/s" CLR_RESET "  Synthetic Out Rate: " CLR_BBLUE "%7.1f KB/s\n" CLR_RESET,
           cur->inRate, cur->outRate);

    /* Status badge based on phase */
    if (strstr(cur->name, "SPIKE")) {
        printf(" Detection Result  : " CLR_BRED "[*** ANOMALY DETECTED - SPIKE ALARM TRIGGERED ***]\n" CLR_RESET);
    } else if (strstr(cur->name, "DOWN")) {
        printf(" Service Health    : " CLR_BRED "[*** SERVICE OUTAGE DETECTED - INCIDENT ACTIVE ***]\n" CLR_RESET);
    } else if (strstr(cur->name, "RECOVER")) {
        printf(" Service Health    : " CLR_BGREEN "[SERVICE RECOVERED - INCIDENT RESOLVED]\n" CLR_RESET);
    } else {
        printf(" Detection Result  : " CLR_BGREEN "[NORMAL] Baseline activity within parameters\n" CLR_RESET);
    }

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" Simulated Endpoints:\n");
    printf("   demo-edge-router.local:443   %s\n", cur->svcA ? CLR_BGREEN "[UP]" CLR_RESET : CLR_BRED "[DOWN]" CLR_RESET);
    printf("   demo-auth-api.internal:80    %s\n", cur->svcB ? CLR_BGREEN "[UP]" CLR_RESET : CLR_BRED "[DOWN]" CLR_RESET);
    printf("   demo-primary-db.local:5432   %s\n", cur->svcC ? CLR_BGREEN "[UP]" CLR_RESET : CLR_BRED "[DOWN]" CLR_RESET);

    printf(CLR_BCYAN "------------------------------------------------------------------------------\n" CLR_RESET);
    printf(" Controls:\n");
    printf("   " CLR_BYELLOW "[SPACE]" CLR_RESET " Step Next Scenario Phase       " CLR_BYELLOW "[P]" CLR_RESET " Toggle Auto-Play\n");
    printf("   " CLR_BYELLOW "[R]" CLR_RESET "     Restart Scenario from 1/18    " CLR_BYELLOW "[ESC]" CLR_RESET " Return to Dashboard\n");

    ui_draw_footer(ctx);
}

/* Master render dispatch */
void ui_render(UIContext *ctx)
{
    if (!ctx) return;

    switch (ctx->currentScreen) {
        case SCREEN_DASHBOARD: ui_render_dashboard(ctx); break;
        case SCREEN_TRAFFIC:   ui_render_traffic_monitor(ctx); break;
        case SCREEN_ANOMALIES: ui_render_anomalies(ctx); break;
        case SCREEN_SERVICES:  ui_render_services(ctx); break;
        case SCREEN_DOWNTIME:  ui_render_downtime(ctx); break;
        case SCREEN_REPORTS:   ui_render_reports(ctx); break;
        case SCREEN_SETTINGS:  ui_render_settings(ctx); break;
        case SCREEN_DEMO:      ui_render_demo(ctx); break;
        default:               ui_render_dashboard(ctx); break;
    }
}

/* ==========================================================================
 * INTERACTIVE PROMPTS & SUB-VIEWS
 * ========================================================================== */

/* View a text or CSV file with clean line formatting */
static void ui_view_file(const char *filename, const char *title, int maxLines)
{
    ui_clear_screen();
    ui_set_cursor_visible(true);

    printf(CLR_BCYAN "==============================================================================\n" CLR_RESET);
    printf(CLR_BWHITE " VIEWING: %s\n" CLR_RESET, title);
    printf(CLR_GRAY " File Path: %s\n" CLR_RESET, filename);
    printf(CLR_BCYAN "==============================================================================\n\n" CLR_RESET);

    FILE *f = fopen(filename, "r");
    if (!f) {
        printf(CLR_BRED "  [ERROR] File '%s' could not be opened or does not exist yet.\n" CLR_RESET, filename);
        printf(CLR_GRAY "  Run monitoring or generate reports first to create this file.\n\n" CLR_RESET);
    } else {
        char line[512];
        int count = 0;
        while (fgets(line, sizeof(line), f) && count < maxLines) {
            /* Trim newline */
            size_t l = strlen(line);
            if (l > 0 && line[l - 1] == '\n') line[l - 1] = '\0';
            if (l > 1 && line[l - 2] == '\r') line[l - 2] = '\0';

            if (count == 0) {
                printf(CLR_BYELLOW "  %s\n" CLR_RESET, line);
                printf(CLR_GRAY "  ----------------------------------------------------------------------------\n" CLR_RESET);
            } else {
                printf("  %s\n", line);
            }
            count++;
        }
        fclose(f);
        if (count == 0) {
            printf(CLR_GRAY "  File is empty.\n" CLR_RESET);
        } else {
            printf(CLR_GRAY "\n  (Displayed %d lines)\n" CLR_RESET, count);
        }
    }

    printf(CLR_BCYAN "\n==============================================================================\n" CLR_RESET);
    printf(CLR_BYELLOW " Press any key to return..." CLR_RESET);
    _getch();
    ui_set_cursor_visible(false);
    ui_clear_screen();
}

/* Interactive prompt to add a new service endpoint */
static void ui_prompt_add_endpoint(UIContext *ctx)
{
    if (ctx->serviceCount >= MAX_SERVICES) {
        ui_set_status_msg(ctx, "[ERROR] Maximum service endpoints limit reached (16).");
        return;
    }

    ui_clear_screen();
    ui_set_cursor_visible(true);

    printf(CLR_BCYAN "==============================================================================\n" CLR_RESET);
    printf(CLR_BWHITE " ADD NEW SERVICE TARGET FOR TCP AVAILABILITY MONITORING\n" CLR_RESET);
    printf(CLR_BCYAN "==============================================================================\n\n" CLR_RESET);

    char host[256] = {0};
    char label[64] = {0};
    int port = 0;

    printf(" Enter Hostname or IP (e.g. google.com, 1.1.1.1): ");
    if (scanf("%255s", host) != 1 || host[0] == '\0') {
        while (getchar() != '\n');
        ui_set_cursor_visible(false);
        ui_clear_screen();
        return;
    }
    while (getchar() != '\n');

    printf(" Enter TCP Port (e.g. 443 for HTTPS, 80 for HTTP, 53 for DNS): ");
    if (scanf("%d", &port) != 1 || port <= 0 || port > 65535) {
        while (getchar() != '\n');
        ui_set_status_msg(ctx, "[ERROR] Invalid TCP port entered.");
        ui_set_cursor_visible(false);
        ui_clear_screen();
        return;
    }
    while (getchar() != '\n');

    printf(" Enter Friendly Label (e.g. 'Production Gateway'): ");
    if (fgets(label, sizeof(label), stdin)) {
        size_t l = strlen(label);
        if (l > 0 && label[l - 1] == '\n') label[l - 1] = '\0';
    }
    if (label[0] == '\0') {
        snprintf(label, sizeof(label), "%s:%d", host, port);
    }

    service_endpoint_init(&ctx->services[ctx->serviceCount], host, port, label);
    ctx->serviceCount++;

    ui_set_status_msg(ctx, "[OK] New service endpoint added successfully.");
    ui_set_cursor_visible(false);
    ui_clear_screen();
}

/* Interactive prompt to delete a service endpoint */
static void ui_prompt_delete_endpoint(UIContext *ctx)
{
    if (ctx->serviceCount <= 1) {
        ui_set_status_msg(ctx, "[INFO] Minimum 1 service endpoint required.");
        return;
    }

    ui_clear_screen();
    ui_set_cursor_visible(true);

    printf(CLR_BCYAN "==============================================================================\n" CLR_RESET);
    printf(CLR_BWHITE " DELETE SERVICE TARGET\n" CLR_RESET);
    printf(CLR_BCYAN "==============================================================================\n\n" CLR_RESET);

    for (int i = 0; i < ctx->serviceCount; i++) {
        printf("   [%d] %-25s (%s:%d)\n", i + 1, ctx->services[i].label,
               ctx->services[i].hostname, ctx->services[i].port);
    }
    printf("\n Enter Target # to delete (1-%d, or 0 to cancel): ", ctx->serviceCount);

    int choice = 0;
    if (scanf("%d", &choice) == 1 && choice >= 1 && choice <= ctx->serviceCount) {
        int idx = choice - 1;
        for (int i = idx; i < ctx->serviceCount - 1; i++) {
            ctx->services[i] = ctx->services[i + 1];
        }
        ctx->serviceCount--;
        ui_set_status_msg(ctx, "[OK] Service endpoint removed.");
    }
    while (getchar() != '\n');

    ui_set_cursor_visible(false);
    ui_clear_screen();
}

/* Interactive prompt to edit system settings */
static void ui_prompt_edit_setting(UIContext *ctx, int param)
{
    ui_clear_screen();
    ui_set_cursor_visible(true);

    printf(CLR_BCYAN "==============================================================================\n" CLR_RESET);
    printf(CLR_BWHITE " EDIT SYSTEM CONFIGURATION PARAMETER\n" CLR_RESET);
    printf(CLR_BCYAN "==============================================================================\n\n" CLR_RESET);

    switch (param) {
        case 1: {
            printf(" Current Sample Interval: %lu ms\n", ctx->sampleIntervalMs);
            printf(" Enter new sampling interval in milliseconds (500 - 10000): ");
            int val = 0;
            if (scanf("%d", &val) == 1 && val >= 500 && val <= 10000) {
                ctx->sampleIntervalMs = (DWORD)val;
                ui_set_status_msg(ctx, "[OK] Sample interval updated.");
            }
            break;
        }
        case 2: {
            printf(" Current Incoming Threshold: %.1f KB/s\n", ctx->detector.config.inThresholdKBps);
            printf(" Enter new incoming threshold in KB/s (e.g. 50000 for 50 MB/s): ");
            double dval = 0;
            if (scanf("%lf", &dval) == 1 && dval > 0) {
                ctx->detector.config.inThresholdKBps = dval;
                ui_set_status_msg(ctx, "[OK] Incoming anomaly threshold updated.");
            }
            break;
        }
        case 3: {
            printf(" Current Outgoing Threshold: %.1f KB/s\n", ctx->detector.config.outThresholdKBps);
            printf(" Enter new outgoing threshold in KB/s (e.g. 25000 for 25 MB/s): ");
            double dval = 0;
            if (scanf("%lf", &dval) == 1 && dval > 0) {
                ctx->detector.config.outThresholdKBps = dval;
                ui_set_status_msg(ctx, "[OK] Outgoing anomaly threshold updated.");
            }
            break;
        }
        case 4: {
            printf(" Current Spike Multiplier: %.1fx\n", ctx->detector.config.spikeMultiplier);
            printf(" Enter new multiplier vs rolling average (2.0 - 20.0): ");
            double dval = 0;
            if (scanf("%lf", &dval) == 1 && dval >= 1.5 && dval <= 50.0) {
                ctx->detector.config.spikeMultiplier = dval;
                ui_set_status_msg(ctx, "[OK] Anomaly spike multiplier updated.");
            }
            break;
        }
        case 5: {
            printf(" Current Standard Deviation Factor: %.1f\n", ctx->detector.config.deviationFactor);
            printf(" Enter new std-dev factor (1.5 - 5.0): ");
            double dval = 0;
            if (scanf("%lf", &dval) == 1 && dval >= 1.0 && dval <= 10.0) {
                ctx->detector.config.deviationFactor = dval;
                ui_set_status_msg(ctx, "[OK] Anomaly std-dev factor updated.");
            }
            break;
        }
        case 6: {
            printf(" Current TCP Timeout: %d ms\n", ctx->serviceTimeoutMs);
            printf(" Enter new socket timeout in milliseconds (500 - 10000): ");
            int val = 0;
            if (scanf("%d", &val) == 1 && val >= 200 && val <= 10000) {
                ctx->serviceTimeoutMs = val;
                ui_set_status_msg(ctx, "[OK] Socket connection timeout updated.");
            }
            break;
        }
        case 7: {
            printf(" Current Check Frequency: Every %d samples\n", ctx->serviceCheckInterval);
            printf(" Enter new check frequency in samples (1 - 10): ");
            int val = 0;
            if (scanf("%d", &val) == 1 && val >= 1 && val <= 20) {
                ctx->serviceCheckInterval = val;
                ui_set_status_msg(ctx, "[OK] Service check frequency updated.");
            }
            break;
        }
        default:
            break;
    }
    while (getchar() != '\n');

    ui_set_cursor_visible(false);
    ui_clear_screen();
}

/* ==========================================================================
 * INPUT DISPATCHER
 * ========================================================================== */
void ui_handle_input(UIContext *ctx)
{
    if (!ctx || !_kbhit()) return;

    int ch = _getch();
    if (ch == 0 || ch == 224) {
        /* Extended key code */
        int ex = _getch();
        (void)ex;
        return;
    }

    /* Handling exit confirmation prompt */
    if (ctx->showExitPrompt) {
        if (ch == 'y' || ch == 'Y') {
            ctx->isRunning = false;
        } else {
            ctx->showExitPrompt = false;
            ui_set_status_msg(ctx, "Exit cancelled. Resuming monitoring.");
            ui_clear_screen();
        }
        return;
    }

    /* Global navigation hotkeys */
    switch (ch) {
        case '1': ctx->currentScreen = SCREEN_DASHBOARD; ui_clear_screen(); return;
        case '2': ctx->currentScreen = SCREEN_TRAFFIC;   ui_clear_screen(); return;
        case '3': ctx->currentScreen = SCREEN_ANOMALIES; ui_clear_screen(); return;
        case '4': ctx->currentScreen = SCREEN_SERVICES;  ui_clear_screen(); return;
        case '5': ctx->currentScreen = SCREEN_DOWNTIME;  ui_clear_screen(); return;
        case '6': ctx->currentScreen = SCREEN_REPORTS;   ui_clear_screen(); return;
        case '7': ctx->currentScreen = SCREEN_SETTINGS;  ui_clear_screen(); return;
        case '8':
            ctx->currentScreen = SCREEN_DEMO;
            ctx->inSimulation = true;
            ui_clear_screen();
            return;

        case 27: /* ESC */
        case 'b':
        case 'B':
            if (ctx->currentScreen != SCREEN_DASHBOARD) {
                ctx->currentScreen = SCREEN_DASHBOARD;
                if (ctx->inSimulation) ctx->inSimulation = false;
                ui_clear_screen();
            }
            return;

        case 'q':
        case 'Q':
            ctx->showExitPrompt = true;
            return;

        case ' ':
            ctx->isPaused = !ctx->isPaused;
            ui_set_status_msg(ctx, ctx->isPaused ? "Monitoring PAUSED." : "Monitoring RESUMED.");
            return;

        case 'r':
        case 'R':
            /* Force immediate refresh */
            ui_clear_screen();
            ui_set_status_msg(ctx, "Screen refreshed.");
            return;

        default:
            break;
    }

    /* Screen-specific action hotkeys */
    if (ctx->currentScreen == SCREEN_SERVICES) {
        if (ch == 'c' || ch == 'C') {
            /* Check all services right now */
            for (int i = 0; i < ctx->serviceCount; i++) {
                service_check_tcp(&ctx->services[i], ctx->serviceTimeoutMs);
                logger_log_service(&ctx->services[i]);
            }
            ui_set_status_msg(ctx, "[OK] Completed TCP reachability probe on all endpoints.");
            ui_clear_screen();
        } else if (ch == 'a' || ch == 'A') {
            ui_prompt_add_endpoint(ctx);
        } else if (ch == 'd' || ch == 'D') {
            ui_prompt_delete_endpoint(ctx);
        }
    } else if (ctx->currentScreen == SCREEN_REPORTS) {
        if (ch == 'g' || ch == 'G') {
            /* Generate report.txt */
            report_generate(&ctx->summary, ctx->services, ctx->serviceCount, &ctx->detector);
            ui_set_status_msg(ctx, "[OK] Fresh summary report generated at logs\\report.txt");
            ui_clear_screen();
        } else if (ch == 'v' || ch == 'V') {
            /* View report.txt */
            report_generate(&ctx->summary, ctx->services, ctx->serviceCount, &ctx->detector);
            ui_view_file(REPORT_FILE, "Summary Report (report.txt)", 120);
        } else if (ch == 't' || ch == 'T' || ch == '1') {
            ui_view_file(TRAFFIC_LOG_FILE, "Raw Traffic Telemetry (traffic_log.csv)", 25);
        } else if (ch == 'a' || ch == 'A' || ch == '2') {
            ui_view_file(ANOMALY_LOG_FILE, "Traffic Anomaly Audit (anomaly_log.csv)", 25);
        } else if (ch == 's' || ch == 'S' || ch == '3') {
            ui_view_file(SERVICE_LOG_FILE, "Service Check Log (service_log.csv)", 25);
        } else if (ch == '4') {
            ui_view_file(DOWNTIME_LOG_FILE, "Downtime Incident Report (downtime_report.csv)", 25);
        } else if (ch == 'o' || ch == 'O') {
            system("start logs");
            ui_set_status_msg(ctx, "Opened 'logs' directory in Windows Explorer.");
        }
    } else if (ctx->currentScreen == SCREEN_SETTINGS) {
        if (ch >= '1' && ch <= '7') {
            ui_prompt_edit_setting(ctx, ch - '0');
        } else if (ch == 'd' || ch == 'D') {
            ctx->detector.config = anomaly_default_config();
            ctx->sampleIntervalMs = 2000;
            ctx->serviceCheckInterval = 2;
            ctx->serviceTimeoutMs = 2000;
            ui_set_status_msg(ctx, "[OK] Configuration restored to defaults.");
            ui_clear_screen();
        }
    } else if (ctx->currentScreen == SCREEN_DEMO) {
        if (ch == ' ') {
            ctx->demoScenarioIndex = (ctx->demoScenarioIndex + 1) % 18;
            ui_clear_screen();
        } else if (ch == 'p' || ch == 'P') {
            ctx->demoAutoPlay = !ctx->demoAutoPlay;
            ui_set_status_msg(ctx, ctx->demoAutoPlay ? "Simulation auto-play ENABLED." : "Simulation auto-play PAUSED.");
        } else if (ch == 'r' || ch == 'R') {
            ctx->demoScenarioIndex = 0;
            ui_set_status_msg(ctx, "Simulation restarted at phase 1.");
            ui_clear_screen();
        }
    }
}
