/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * worker_thread.h - Multi-threaded Network Monitoring Worker
 *
 * Runs asynchronously to prevent GUI freezing.
 */

#ifndef WORKER_THREAD_H
#define WORKER_THREAD_H

#include "app_state.h"

/* Start the background monitoring thread */
bool WorkerThread_Start(AppState *state);

/* Signal and wait for the background monitoring thread to stop */
void WorkerThread_Stop(AppState *state);

#endif /* WORKER_THREAD_H */
