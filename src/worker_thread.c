/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * worker_thread.c - Asynchronous Monitoring Engine
 *
 * Runs network interface sampling and TCP endpoint probing on a background thread.
 * Synchronizes with the GUI via critical section and PostMessage.
 */

#include "worker_thread.h"
#include <stdio.h>

static DWORD WINAPI MonitoringWorkerProc(LPVOID lpParam)
{
    AppState *state = (AppState *)lpParam;
    if (!state) return 1;

    InterfaceTraffic ifaces[MAX_INTERFACES];
    DWORD lastSampleTick = GetTickCount();
    int sampleCounter = 0;
    double sumIn = 0.0;
    double sumOut = 0.0;

    /* Prime initial sample */
    AppState_Lock(state);
    int ifCount = network_monitor_sample(&state->trafficStats, ifaces, MAX_INTERFACES);
    state->activeAdapterCount = state->trafficStats.activeInterfaceCount;
    for (int i = 0; i < ifCount; i++) {
        if (ifaces[i].isUp && !ifaces[i].isLoopback) {
            snprintf(state->primaryAdapterDesc, sizeof(state->primaryAdapterDesc),
                     "%ls", ifaces[i].description);
            break;
        }
    }
    AppState_Unlock(state);

    /* Initial service probe */
    AppState_Lock(state);
    for (int i = 0; i < state->serviceCount; i++) {
        service_check_tcp(&state->services[i], state->serviceTimeoutMs);
        logger_log_service(&state->services[i]);
    }
    AppState_Unlock(state);

    if (state->hwndMain) {
        PostMessage(state->hwndMain, WM_APP_TELEMETRY_UPDATE, 0, 0);
    }

    while (state->workerRunning) {
        /* Sleep in short 50ms increments to allow rapid thread termination on exit */
        Sleep(50);

        DWORD nowTick = GetTickCount();
        bool timeForSample = (nowTick - lastSampleTick >= state->sampleIntervalMs);
        bool forceCheck = state->forceCheckRequested;

        if (!timeForSample && !forceCheck) {
            continue;
        }

        lastSampleTick = nowTick;

        if (state->monitoringPaused && !forceCheck) {
            continue;
        }

        /* 1. Take Network Traffic Sample */
        AppState_Lock(state);

        ifCount = network_monitor_sample(&state->trafficStats, ifaces, MAX_INTERFACES);
        state->activeAdapterCount = state->trafficStats.activeInterfaceCount;
        state->totalSamplesTaken++;
        sampleCounter++;

        /* Update primary adapter description if not set yet */
        if (state->primaryAdapterDesc[0] == '\0') {
            for (int i = 0; i < ifCount; i++) {
                if (ifaces[i].isUp && !ifaces[i].isLoopback) {
                    snprintf(state->primaryAdapterDesc, sizeof(state->primaryAdapterDesc),
                             "%ls", ifaces[i].description);
                    break;
                }
            }
        }

        double curInRate = state->trafficStats.aggregateInKBps;
        double curOutRate = state->trafficStats.aggregateOutKBps;

        /* Append to rolling chart buffer */
        AppState_AddTrafficSample(state, curInRate, curOutRate);

        /* Log traffic to CSV */
        logger_log_traffic(&state->trafficStats);

        /* Update summary statistics */
        sumIn += curInRate;
        sumOut += curOutRate;
        if (state->totalSamplesTaken > 0) {
            state->summary.avgInKBps = sumIn / (double)state->totalSamplesTaken;
            state->summary.avgOutKBps = sumOut / (double)state->totalSamplesTaken;
        }

        /* 2. Run Statistical Anomaly Detection */
        int anomalies = anomaly_detector_update(&state->anomalyDetector, curInRate, curOutRate);
        for (int a = 0; a < anomalies; a++) {
            logger_log_anomaly(&state->anomalyDetector.lastEvents[a]);
        }

        /* 3. Service Reachability Check */
        bool runServiceCheck = forceCheck || (sampleCounter % state->serviceCheckInterval == 0);
        if (forceCheck) {
            state->forceCheckRequested = false;
        }

        if (runServiceCheck) {
            for (int s = 0; s < state->serviceCount; s++) {
                service_check_tcp(&state->services[s], state->serviceTimeoutMs);
                logger_log_service(&state->services[s]);
            }
        }

        /* Update elapsed session timing */
        LARGE_INTEGER nowPerf;
        QueryPerformanceCounter(&nowPerf);
        state->elapsedSec = (double)(nowPerf.QuadPart - state->sessionStartTime.QuadPart)
                            / (double)state->perfFreq.QuadPart;

        AppState_Unlock(state);

        /* 4. Notify GUI window to repaint */
        if (state->hwndMain) {
            PostMessage(state->hwndMain, WM_APP_TELEMETRY_UPDATE, 0, 0);
        }
    }

    return 0;
}

bool WorkerThread_Start(AppState *state)
{
    if (!state) return false;

    state->workerRunning = true;
    state->hWorkerThread = CreateThread(NULL, 0, MonitoringWorkerProc, state, 0, NULL);
    if (!state->hWorkerThread) {
        state->workerRunning = false;
        return false;
    }

    return true;
}

void WorkerThread_Stop(AppState *state)
{
    if (!state || !state->hWorkerThread) return;

    state->workerRunning = false;
    /* Wait up to 3 seconds for thread to finish cleanly */
    WaitForSingleObject(state->hWorkerThread, 3000);
    CloseHandle(state->hWorkerThread);
    state->hWorkerThread = NULL;
}
