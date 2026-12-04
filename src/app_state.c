/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * app_state.c - Central Application State Implementation
 *
 * Native Windows Win32 Desktop Application
 */

#include "app_state.h"
#include <stdio.h>
#include <string.h>

/* Global instance */
AppState g_app;

void AppState_Init(AppState *state)
{
    if (!state) return;
    memset(state, 0, sizeof(AppState));

    InitializeCriticalSection(&state->cs);

    state->sampleIntervalMs = 2000;
    state->serviceCheckInterval = 2;
    state->serviceTimeoutMs = 2000;
    state->currentScreen = SCREEN_DASHBOARD;
    state->workerRunning = false;
    state->monitoringPaused = false;
    state->forceCheckRequested = false;

    /* Setup initial target service endpoints */
    state->serviceCount = 0;
    service_endpoint_init(&state->services[state->serviceCount++],
                          "google.com", 443, "Google HTTPS");
    service_endpoint_init(&state->services[state->serviceCount++],
                          "cloudflare-dns.com", 443, "Cloudflare DNS-HTTPS");
    service_endpoint_init(&state->services[state->serviceCount++],
                          "1.1.1.1", 53, "Cloudflare DNS");

    /* Initialize backend detectors and monitors */
    AnomalyConfig defaultCfg = anomaly_default_config();
    anomaly_detector_init(&state->anomalyDetector, &defaultCfg);
    network_monitor_init(&state->trafficStats, state->sampleIntervalMs);

    /* Session timing initialization */
    QueryPerformanceFrequency(&state->perfFreq);
    QueryPerformanceCounter(&state->sessionStartTime);
    get_timestamp_ms(state->summary.startTime, sizeof(state->summary.startTime));

    AppState_SetStatus(state, "NetSentinel Desktop Engine initialized. Ready.");
}

void AppState_Cleanup(AppState *state)
{
    if (!state) return;

    /* Finalize services and flush downtime records */
    for (int i = 0; i < state->serviceCount; i++) {
        service_finalize(&state->services[i]);
        logger_write_all_downtimes(&state->services[i]);
    }

    /* Finalize summary report */
    get_timestamp_ms(state->summary.endTime, sizeof(state->summary.endTime));
    state->summary.durationSec = state->elapsedSec;
    state->summary.totalBytesIn = state->trafficStats.totalInBytes;
    state->summary.totalBytesOut = state->trafficStats.totalOutBytes;
    state->summary.peakInKBps = state->peakInRate;
    state->summary.peakOutKBps = state->peakOutRate;
    state->summary.trafficSamples = state->totalSamplesTaken;
    state->summary.totalAnomalies = state->anomalyDetector.totalAnomalies;
    state->summary.servicesMonitored = state->serviceCount;

    report_generate(&state->summary, state->services, state->serviceCount, &state->anomalyDetector);

    DeleteCriticalSection(&state->cs);
}

void AppState_Lock(AppState *state)
{
    if (state) {
        EnterCriticalSection(&state->cs);
    }
}

void AppState_Unlock(AppState *state)
{
    if (state) {
        LeaveCriticalSection(&state->cs);
    }
}

void AppState_SetStatus(AppState *state, const char *msg)
{
    if (!state || !msg) return;

    AppState_Lock(state);
    strncpy(state->statusNotification, msg, sizeof(state->statusNotification) - 1);
    state->statusNotification[sizeof(state->statusNotification) - 1] = '\0';
    state->statusNotificationTick = GetTickCount();
    AppState_Unlock(state);
}

void AppState_AddTrafficSample(AppState *state, double inKBps, double outKBps)
{
    if (!state) return;

    if (state->historyCount < CHART_HISTORY_MAX) {
        state->inHistory[state->historyCount] = inKBps;
        state->outHistory[state->historyCount] = outKBps;
        state->historyCount++;
    } else {
        memmove(&state->inHistory[0], &state->inHistory[1],
                sizeof(double) * (CHART_HISTORY_MAX - 1));
        memmove(&state->outHistory[0], &state->outHistory[1],
                sizeof(double) * (CHART_HISTORY_MAX - 1));
        state->inHistory[CHART_HISTORY_MAX - 1] = inKBps;
        state->outHistory[CHART_HISTORY_MAX - 1] = outKBps;
    }

    if (inKBps > state->peakInRate) state->peakInRate = inKBps;
    if (outKBps > state->peakOutRate) state->peakOutRate = outKBps;
}
