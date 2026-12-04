/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * network_monitor.c - Live network traffic monitoring via Windows IP Helper API
 *
 * Reads actual NIC byte counters using GetIfTable2/FreeMibTable.
 * Calculates per-interface and aggregate traffic speeds.
 */

#include "network_monitor.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

/* Initialize traffic stats */
bool network_monitor_init(TrafficStats *stats, DWORD sampleIntervalMs)
{
    if (!stats) return false;

    memset(stats, 0, sizeof(TrafficStats));
    stats->sampleIntervalMs = sampleIntervalMs;
    stats->firstSample = true;

    /* Get performance counter frequency for precise timing */
    if (!QueryPerformanceFrequency(&stats->perfFrequency)) {
        fprintf(stderr, "[ERROR] QueryPerformanceFrequency failed\n");
        return false;
    }
    QueryPerformanceCounter(&stats->lastSampleTime);

    return true;
}

/* Sample all network interfaces and compute speeds */
int network_monitor_sample(TrafficStats *stats, InterfaceTraffic ifaces[], int maxIfaces)
{
    PMIB_IF_TABLE2 pIfTable = NULL;
    DWORD dwRetVal;
    int count = 0;

    if (!stats || !ifaces || maxIfaces <= 0) return 0;

    /* Query the interface table from Windows */
    dwRetVal = GetIfTable2(&pIfTable);
    if (dwRetVal != NO_ERROR) {
        fprintf(stderr, "[ERROR] GetIfTable2 failed with error %lu\n", dwRetVal);
        return 0;
    }

    /* Calculate elapsed time since last sample */
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    double elapsedSec = (double)(now.QuadPart - stats->lastSampleTime.QuadPart)
                        / (double)stats->perfFrequency.QuadPart;

    /* Avoid division by zero on first sample or very short intervals */
    if (elapsedSec < 0.001) elapsedSec = 0.001;

    /* Save previous totals */
    stats->prevTotalInBytes = stats->totalInBytes;
    stats->prevTotalOutBytes = stats->totalOutBytes;

    /* Reset current totals */
    uint64_t currentTotalIn = 0;
    uint64_t currentTotalOut = 0;
    int activeCount = 0;

    for (DWORD i = 0; i < pIfTable->NumEntries && count < maxIfaces; i++) {
        MIB_IF_ROW2 *row = &pIfTable->Table[i];

        InterfaceTraffic *iface = &ifaces[count];
        memset(iface, 0, sizeof(InterfaceTraffic));

        /* Copy interface info */
        wcsncpy(iface->name, row->Alias, 255);
        iface->name[255] = L'\0';
        wcsncpy(iface->description, row->Description, 255);
        iface->description[255] = L'\0';
        iface->ifIndex = row->InterfaceIndex;
        iface->ifType = row->Type;

        /* Check if loopback */
        iface->isLoopback = (row->Type == IF_TYPE_SOFTWARE_LOOPBACK);

        /* Check if interface is up */
        iface->isUp = (row->OperStatus == IfOperStatusUp);

        /* Read byte counters - these are real hardware counters */
        iface->inBytes = row->InOctets;
        iface->outBytes = row->OutOctets;
        iface->inPackets = row->InUcastPkts + row->InNUcastPkts;
        iface->outPackets = row->OutUcastPkts + row->OutNUcastPkts;

        /*
         * Only count physical/base interfaces for aggregate traffic.
         * Filter layers (WFP, QoS, Virtual WiFi, etc.) duplicate the same
         * counters, so we only count interfaces whose InterfaceLuid type
         * indicates they are the base adapter (not a filter or tunnel).
         * We use the LUID type: IF_TYPE 6 (Ethernet) or 71 (Wi-Fi 802.11)
         * and check that the Alias does NOT contain filter-layer indicators.
         */
        bool isPhysical = false;
        if (iface->isUp && !iface->isLoopback) {
            /* Use the InterfaceLuid to identify base interfaces.
               The LUID info type for base NIC adapters is typically
               IF_TYPE_ETHERNET_CSMACD (6) or IF_TYPE_IEEE80211 (71).
               Filter layers have different LUID types. */
            NET_LUID luid = row->InterfaceLuid;
            /* The LUID encodes the interface type in bits 48-63 */
            ULONG luidType = (ULONG)((luid.Value >> 48) & 0xFFFF);

            /* Only count Ethernet (6) and Wi-Fi (71) base adapters */
            if (luidType == 6 || luidType == 71) {
                isPhysical = true;
            }
        }

        if (isPhysical) {
            currentTotalIn += iface->inBytes;
            currentTotalOut += iface->outBytes;
            activeCount++;
        }

        count++;
    }

    /* Calculate aggregate speeds */
    if (!stats->firstSample && activeCount > 0) {
        uint64_t deltaIn = 0, deltaOut = 0;
        if (currentTotalIn >= stats->totalInBytes)
            deltaIn = currentTotalIn - stats->totalInBytes;
        if (currentTotalOut >= stats->totalOutBytes)
            deltaOut = currentTotalOut - stats->totalOutBytes;

        stats->aggregateInKBps = (double)deltaIn / elapsedSec / 1024.0;
        stats->aggregateOutKBps = (double)deltaOut / elapsedSec / 1024.0;
        stats->aggregateInMBps = stats->aggregateInKBps / 1024.0;
        stats->aggregateOutMBps = stats->aggregateOutKBps / 1024.0;
    } else {
        stats->aggregateInKBps = 0;
        stats->aggregateOutKBps = 0;
        stats->aggregateInMBps = 0;
        stats->aggregateOutMBps = 0;
    }

    /* Update state */
    stats->totalInBytes = currentTotalIn;
    stats->totalOutBytes = currentTotalOut;
    stats->activeInterfaceCount = activeCount;
    stats->lastSampleTime = now;
    stats->firstSample = false;

    FreeMibTable(pIfTable);
    return count;
}

/* Get current timestamp as YYYY-MM-DD HH:MM:SS */
void get_timestamp(char *buf, size_t bufsize)
{
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    if (tm_info) {
        strftime(buf, bufsize, "%Y-%m-%d %H:%M:%S", tm_info);
    } else {
        snprintf(buf, bufsize, "unknown");
    }
}

/* Get current timestamp with milliseconds */
void get_timestamp_ms(char *buf, size_t bufsize)
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    snprintf(buf, bufsize, "%04d-%02d-%02d %02d:%02d:%02d.%03d",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}
