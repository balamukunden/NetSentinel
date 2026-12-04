/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * logger.c - CSV file logging
 *
 * Creates and manages CSV log files for traffic, anomalies,
 * service checks, and downtime events.
 */

#include "logger.h"
#include <stdio.h>
#include <string.h>
#include <direct.h>   /* _mkdir */
#include <sys/stat.h>

/* Ensure log directory exists */
static bool ensure_log_dir(void)
{
    struct stat st;
    if (stat(LOG_DIR, &st) != 0) {
        if (_mkdir(LOG_DIR) != 0) {
            fprintf(stderr, "[ERROR] Could not create '%s' directory\n", LOG_DIR);
            return false;
        }
    }
    return true;
}

/* Write CSV header if file is new/empty */
static bool write_header_if_needed(const char *filename, const char *header)
{
    struct stat st;
    bool needHeader = false;

    if (stat(filename, &st) != 0 || st.st_size == 0)
        needHeader = true;

    if (needHeader) {
        FILE *f = fopen(filename, "w");
        if (!f) {
            fprintf(stderr, "[ERROR] Cannot create %s\n", filename);
            return false;
        }
        fprintf(f, "%s\n", header);
        fclose(f);
    }
    return true;
}

/* Initialize logging: create directory, write CSV headers */
bool logger_init(void)
{
    if (!ensure_log_dir())
        return false;

    write_header_if_needed(TRAFFIC_LOG_FILE,
        "Timestamp,InRate_KBps,OutRate_KBps,TotalRecvBytes,TotalSentBytes");

    write_header_if_needed(ANOMALY_LOG_FILE,
        "Timestamp,AnomalyType,ObservedRate_KBps,Threshold_KBps,Description");

    write_header_if_needed(SERVICE_LOG_FILE,
        "Timestamp,Hostname,Port,Status,Duration_ms,ConsecutiveFailures");

    write_header_if_needed(DOWNTIME_LOG_FILE,
        "Hostname,Port,OutageStart,OutageEnd,Duration_sec");

    return true;
}

/* Log traffic data */
bool logger_log_traffic(const TrafficStats *stats)
{
    if (!stats) return false;

    FILE *f = fopen(TRAFFIC_LOG_FILE, "a");
    if (!f) return false;

    char ts[32];
    get_timestamp_ms(ts, sizeof(ts));

    fprintf(f, "%s,%.2f,%.2f,%llu,%llu\n",
            ts,
            stats->aggregateInKBps,
            stats->aggregateOutKBps,
            (unsigned long long)stats->totalInBytes,
            (unsigned long long)stats->totalOutBytes);

    fclose(f);
    return true;
}

/* Log anomaly event */
bool logger_log_anomaly(const AnomalyEvent *event)
{
    if (!event) return false;

    FILE *f = fopen(ANOMALY_LOG_FILE, "a");
    if (!f) return false;

    /* Escape description for CSV (wrap in quotes if it contains commas) */
    fprintf(f, "%s,%s,%.2f,%.2f,\"%s\"\n",
            event->timestamp,
            anomaly_type_name(event->type),
            event->observedRate,
            event->threshold,
            event->description);

    fclose(f);
    return true;
}

/* Log service check result */
bool logger_log_service(const ServiceEndpoint *ep)
{
    if (!ep) return false;

    FILE *f = fopen(SERVICE_LOG_FILE, "a");
    if (!f) return false;

    char ts[32];
    get_timestamp_ms(ts, sizeof(ts));

    fprintf(f, "%s,%s,%d,%s,%.1f,%d\n",
            ts,
            ep->hostname,
            ep->port,
            ep->isUp ? "UP" : "DOWN",
            ep->lastCheckMs,
            ep->consecutiveFailures);

    fclose(f);
    return true;
}

/* Log a single downtime record */
bool logger_log_downtime(const ServiceEndpoint *ep, const OutageRecord *outage)
{
    if (!ep || !outage) return false;

    FILE *f = fopen(DOWNTIME_LOG_FILE, "a");
    if (!f) return false;

    fprintf(f, "%s,%d,%s,%s,%.1f\n",
            ep->hostname,
            ep->port,
            outage->startTime,
            outage->endTime[0] ? outage->endTime : "ongoing",
            outage->durationSec);

    fclose(f);
    return true;
}

/* Write all downtimes for a service */
bool logger_write_all_downtimes(const ServiceEndpoint *ep)
{
    if (!ep) return false;

    for (int i = 0; i < ep->outageCount; i++) {
        logger_log_downtime(ep, &ep->outages[i]);
    }
    return true;
}

/* Cleanup - nothing to do if we open/close per-write */
void logger_cleanup(void)
{
    /* Currently we open/close files per write, so nothing to cleanup */
}
