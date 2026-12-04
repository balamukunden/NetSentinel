/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * service_monitor.h - TCP service availability and downtime tracking
 */

#ifndef SERVICE_MONITOR_H
#define SERVICE_MONITOR_H

#include "network_monitor.h"  /* Brings in winsock2, windows, etc. */
#include <stdbool.h>
#include <stdint.h>

/* Maximum services to monitor */
#define MAX_SERVICES 16

/* Maximum outage records per service */
#define MAX_OUTAGES 100

/* One outage event */
typedef struct {
    char startTime[32];
    char endTime[32];        /* empty if ongoing */
    double durationSec;      /* 0 if ongoing */
    bool ongoing;
} OutageRecord;

/* Service endpoint definition and state */
typedef struct {
    char hostname[256];
    int port;
    char label[64];            /* Friendly name e.g. "Google HTTPS" */
    bool isUp;
    bool wasUp;                /* Previous state */
    int totalChecks;
    int successCount;
    int failCount;
    int consecutiveFailures;
    double lastCheckMs;        /* Last check duration in ms */
    double totalMonitoringSec; /* Total time we've been monitoring */

    /* Downtime tracking */
    OutageRecord outages[MAX_OUTAGES];
    int outageCount;
    double totalDowntimeSec;
    char lastStatusChange[32];
    char monitoringStart[32];

    /* Internal timing */
    LARGE_INTEGER firstCheckTime;
    LARGE_INTEGER outageStartTime;
    bool firstCheck;
} ServiceEndpoint;

/* Initialize Winsock. Must be called once before service monitoring. */
bool service_monitor_wsa_init(void);

/* Cleanup Winsock */
void service_monitor_wsa_cleanup(void);

/* Initialize a service endpoint */
void service_endpoint_init(ServiceEndpoint *ep, const char *hostname,
                            int port, const char *label);

/* Check TCP reachability of a service. Returns true if UP.
   timeoutMs is the connection timeout in milliseconds. */
bool service_check_tcp(ServiceEndpoint *ep, int timeoutMs);

/* Get downtime summary for display */
void service_get_summary(const ServiceEndpoint *ep,
                          int *totalChecks, int *successes, int *failures,
                          int *outages, double *totalDowntime,
                          double *availabilityPct);

/* Finalize ongoing outage (call when monitoring stops) */
void service_finalize(ServiceEndpoint *ep);

#endif /* SERVICE_MONITOR_H */
