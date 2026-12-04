/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * network_monitor.h - Network interface traffic monitoring
 * Uses Windows IP Helper API (GetIfTable2/FreeMibTable)
 */

#ifndef NETWORK_MONITOR_H
#define NETWORK_MONITOR_H

/* Ensure Vista+ APIs are available (GetIfTable2, MIB_IF_TABLE2) */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x06000000
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ifdef.h>
#include <netioapi.h>
#include <stdint.h>
#include <stdbool.h>

/* Maximum interfaces we track */
#define MAX_INTERFACES 32

/* Traffic snapshot for one interface */
typedef struct {
    WCHAR name[256];
    WCHAR description[256];
    DWORD ifIndex;
    DWORD ifType;
    uint64_t inBytes;
    uint64_t outBytes;
    uint64_t inPackets;
    uint64_t outPackets;
    double inSpeedKBps;   /* KB/s */
    double outSpeedKBps;  /* KB/s */
    bool isUp;
    bool isLoopback;
} InterfaceTraffic;

/* Aggregate traffic stats across all non-loopback interfaces */
typedef struct {
    uint64_t totalInBytes;
    uint64_t totalOutBytes;
    uint64_t prevTotalInBytes;
    uint64_t prevTotalOutBytes;
    double aggregateInKBps;
    double aggregateOutKBps;
    double aggregateInMBps;
    double aggregateOutMBps;
    int activeInterfaceCount;
    DWORD sampleIntervalMs;
    LARGE_INTEGER lastSampleTime;
    LARGE_INTEGER perfFrequency;
    bool firstSample;
} TrafficStats;

/* Initialize the traffic monitoring system */
bool network_monitor_init(TrafficStats *stats, DWORD sampleIntervalMs);

/* Take one traffic sample. Returns number of active interfaces.
   Populates ifaces[] array and updates aggregate stats. */
int network_monitor_sample(TrafficStats *stats, InterfaceTraffic ifaces[], int maxIfaces);

/* Get a formatted timestamp string (YYYY-MM-DD HH:MM:SS) */
void get_timestamp(char *buf, size_t bufsize);

/* Get timestamp with milliseconds */
void get_timestamp_ms(char *buf, size_t bufsize);

#endif /* NETWORK_MONITOR_H */
