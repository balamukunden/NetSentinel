/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * service_monitor.c - TCP service availability monitoring via Winsock
 *
 * Uses non-blocking connect + select for timeout-safe TCP reachability checks.
 */

#include "service_monitor.h"
#include <stdio.h>
#include <string.h>

/* Initialize Winsock */
bool service_monitor_wsa_init(void)
{
    WSADATA wsaData;
    int result = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (result != 0) {
        fprintf(stderr, "[ERROR] WSAStartup failed: %d\n", result);
        return false;
    }
    return true;
}

/* Cleanup Winsock */
void service_monitor_wsa_cleanup(void)
{
    WSACleanup();
}

/* Initialize a service endpoint */
void service_endpoint_init(ServiceEndpoint *ep, const char *hostname,
                            int port, const char *label)
{
    if (!ep) return;
    memset(ep, 0, sizeof(ServiceEndpoint));
    strncpy(ep->hostname, hostname, sizeof(ep->hostname) - 1);
    ep->port = port;
    if (label) {
        strncpy(ep->label, label, sizeof(ep->label) - 1);
    } else {
        snprintf(ep->label, sizeof(ep->label), "%s:%d", hostname, port);
    }
    ep->wasUp = true;  /* Assume initially up to avoid false outage at start */
    ep->firstCheck = true;
    get_timestamp_ms(ep->monitoringStart, sizeof(ep->monitoringStart));
}

/* Check TCP reachability using non-blocking connect + select */
bool service_check_tcp(ServiceEndpoint *ep, int timeoutMs)
{
    if (!ep) return false;

    LARGE_INTEGER startTime, endTime, freq;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&startTime);

    if (ep->firstCheck) {
        ep->firstCheckTime = startTime;
        ep->firstCheck = false;
    }

    /* Resolve hostname */
    struct addrinfo hints, *result = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%d", ep->port);

    int gaiResult = getaddrinfo(ep->hostname, portStr, &hints, &result);
    if (gaiResult != 0) {
        /* DNS resolution failed */
        QueryPerformanceCounter(&endTime);
        ep->lastCheckMs = (double)(endTime.QuadPart - startTime.QuadPart)
                          / (double)freq.QuadPart * 1000.0;
        goto check_failed;
    }

    /* Create socket */
    SOCKET sock = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (sock == INVALID_SOCKET) {
        freeaddrinfo(result);
        QueryPerformanceCounter(&endTime);
        ep->lastCheckMs = (double)(endTime.QuadPart - startTime.QuadPart)
                          / (double)freq.QuadPart * 1000.0;
        goto check_failed;
    }

    /* Set non-blocking mode */
    u_long mode = 1;
    ioctlsocket(sock, FIONBIO, &mode);

    /* Attempt connection */
    int connectResult = connect(sock, result->ai_addr, (int)result->ai_addrlen);
    freeaddrinfo(result);

    if (connectResult == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            closesocket(sock);
            QueryPerformanceCounter(&endTime);
            ep->lastCheckMs = (double)(endTime.QuadPart - startTime.QuadPart)
                              / (double)freq.QuadPart * 1000.0;
            goto check_failed;
        }

        /* Wait for connection with timeout using select */
        fd_set writefds, exceptfds;
        FD_ZERO(&writefds);
        FD_ZERO(&exceptfds);
        FD_SET(sock, &writefds);
        FD_SET(sock, &exceptfds);

        struct timeval tv;
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;

        int selectResult = select(0, NULL, &writefds, &exceptfds, &tv);

        if (selectResult <= 0 || FD_ISSET(sock, &exceptfds)) {
            closesocket(sock);
            QueryPerformanceCounter(&endTime);
            ep->lastCheckMs = (double)(endTime.QuadPart - startTime.QuadPart)
                              / (double)freq.QuadPart * 1000.0;
            goto check_failed;
        }

        /* Check if connection actually succeeded */
        int optVal = 0;
        int optLen = sizeof(optVal);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&optVal, &optLen) != 0
            || optVal != 0) {
            closesocket(sock);
            QueryPerformanceCounter(&endTime);
            ep->lastCheckMs = (double)(endTime.QuadPart - startTime.QuadPart)
                              / (double)freq.QuadPart * 1000.0;
            goto check_failed;
        }
    }

    /* Connection successful */
    closesocket(sock);
    QueryPerformanceCounter(&endTime);
    ep->lastCheckMs = (double)(endTime.QuadPart - startTime.QuadPart)
                      / (double)freq.QuadPart * 1000.0;

    /* Update monitoring time */
    ep->totalMonitoringSec = (double)(endTime.QuadPart - ep->firstCheckTime.QuadPart)
                             / (double)freq.QuadPart;

    /* Record success */
    ep->totalChecks++;
    ep->successCount++;
    ep->consecutiveFailures = 0;

    /* State transition: was DOWN, now UP */
    if (!ep->wasUp && ep->outageCount > 0) {
        OutageRecord *outage = &ep->outages[ep->outageCount - 1];
        if (outage->ongoing) {
            get_timestamp_ms(outage->endTime, sizeof(outage->endTime));
            /* Calculate outage duration */
            LARGE_INTEGER now;
            QueryPerformanceCounter(&now);
            outage->durationSec = (double)(now.QuadPart - ep->outageStartTime.QuadPart)
                                  / (double)freq.QuadPart;
            ep->totalDowntimeSec += outage->durationSec;
            outage->ongoing = false;
        }
    }

    ep->isUp = true;
    ep->wasUp = true;
    get_timestamp_ms(ep->lastStatusChange, sizeof(ep->lastStatusChange));
    return true;

check_failed:
    /* Update monitoring time */
    QueryPerformanceCounter(&endTime);
    ep->totalMonitoringSec = (double)(endTime.QuadPart - ep->firstCheckTime.QuadPart)
                             / (double)freq.QuadPart;

    ep->totalChecks++;
    ep->failCount++;
    ep->consecutiveFailures++;

    /* State transition: was UP, now DOWN - start new outage */
    if (ep->wasUp) {
        if (ep->outageCount < MAX_OUTAGES) {
            OutageRecord *outage = &ep->outages[ep->outageCount];
            get_timestamp_ms(outage->startTime, sizeof(outage->startTime));
            outage->endTime[0] = '\0';
            outage->durationSec = 0;
            outage->ongoing = true;
            QueryPerformanceCounter(&ep->outageStartTime);
            ep->outageCount++;
        }
    }

    ep->isUp = false;
    ep->wasUp = false;
    get_timestamp_ms(ep->lastStatusChange, sizeof(ep->lastStatusChange));
    return false;
}

/* Get downtime summary */
void service_get_summary(const ServiceEndpoint *ep,
                          int *totalChecks, int *successes, int *failures,
                          int *outages, double *totalDowntime,
                          double *availabilityPct)
{
    if (!ep) return;
    if (totalChecks) *totalChecks = ep->totalChecks;
    if (successes) *successes = ep->successCount;
    if (failures) *failures = ep->failCount;
    if (outages) *outages = ep->outageCount;
    if (totalDowntime) *totalDowntime = ep->totalDowntimeSec;
    if (availabilityPct) {
        if (ep->totalChecks > 0) {
            *availabilityPct = (double)ep->successCount / (double)ep->totalChecks * 100.0;
        } else {
            *availabilityPct = 100.0;
        }
    }
}

/* Finalize ongoing outage when monitoring stops */
void service_finalize(ServiceEndpoint *ep)
{
    if (!ep) return;

    LARGE_INTEGER freq, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);

    ep->totalMonitoringSec = (double)(now.QuadPart - ep->firstCheckTime.QuadPart)
                             / (double)freq.QuadPart;

    if (ep->outageCount > 0) {
        OutageRecord *outage = &ep->outages[ep->outageCount - 1];
        if (outage->ongoing) {
            get_timestamp_ms(outage->endTime, sizeof(outage->endTime));
            snprintf(outage->endTime + strlen(outage->endTime),
                     sizeof(outage->endTime) - strlen(outage->endTime),
                     " (ongoing)");
            outage->durationSec = (double)(now.QuadPart - ep->outageStartTime.QuadPart)
                                  / (double)freq.QuadPart;
            ep->totalDowntimeSec += outage->durationSec;
        }
    }
}
