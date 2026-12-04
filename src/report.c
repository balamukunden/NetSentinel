/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * report.c - Summary report generation (console + file)
 */

#include "report.h"
#include "logger.h"
#include <stdio.h>
#include <string.h>

/* Helper to format bytes into human-readable form */
static void format_bytes(uint64_t bytes, char *buf, size_t bufsize)
{
    if (bytes >= (uint64_t)1024 * 1024 * 1024) {
        snprintf(buf, bufsize, "%.2f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    } else if (bytes >= 1024 * 1024) {
        snprintf(buf, bufsize, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
    } else if (bytes >= 1024) {
        snprintf(buf, bufsize, "%.2f KB", (double)bytes / 1024.0);
    } else {
        snprintf(buf, bufsize, "%llu bytes", (unsigned long long)bytes);
    }
}

/* Helper to format seconds into human-readable duration */
static void format_duration(double seconds, char *buf, size_t bufsize)
{
    int hrs = (int)(seconds / 3600);
    int mins = (int)((seconds - hrs * 3600) / 60);
    int secs = (int)(seconds - hrs * 3600 - mins * 60);

    if (hrs > 0) {
        snprintf(buf, bufsize, "%dh %dm %ds", hrs, mins, secs);
    } else if (mins > 0) {
        snprintf(buf, bufsize, "%dm %ds", mins, secs);
    } else {
        snprintf(buf, bufsize, "%ds", secs);
    }
}

/* Write report to file and/or stream */
static void write_report(FILE *f, const MonitoringSummary *summary,
                          const ServiceEndpoint services[], int serviceCount,
                          const AnomalyDetector *detector)
{
    char byteBuf[64], durBuf[64];

    fprintf(f, "========================================================================\n");
    fprintf(f, "                    NETSENTINEL - MONITORING REPORT                      \n");
    fprintf(f, "         Network Traffic Anomaly Detection & Service Analysis            \n");
    fprintf(f, "========================================================================\n\n");

    /* 1. Session Info */
    fprintf(f, "--- MONITORING SESSION ---\n");
    fprintf(f, "  Start Time  : %s\n", summary->startTime);
    fprintf(f, "  End Time    : %s\n", summary->endTime);
    format_duration(summary->durationSec, durBuf, sizeof(durBuf));
    fprintf(f, "  Duration    : %s (%.1f seconds)\n", durBuf, summary->durationSec);
    fprintf(f, "  Samples     : %d\n\n", summary->trafficSamples);

    /* 2. Traffic Statistics */
    fprintf(f, "--- NETWORK TRAFFIC STATISTICS ---\n");
    format_bytes(summary->totalBytesIn, byteBuf, sizeof(byteBuf));
    fprintf(f, "  Total Received   : %s\n", byteBuf);
    format_bytes(summary->totalBytesOut, byteBuf, sizeof(byteBuf));
    fprintf(f, "  Total Sent       : %s\n", byteBuf);
    fprintf(f, "  Peak Incoming    : %.2f KB/s (%.2f MB/s)\n",
            summary->peakInKBps, summary->peakInKBps / 1024.0);
    fprintf(f, "  Peak Outgoing    : %.2f KB/s (%.2f MB/s)\n",
            summary->peakOutKBps, summary->peakOutKBps / 1024.0);
    fprintf(f, "  Average Incoming : %.2f KB/s\n", summary->avgInKBps);
    fprintf(f, "  Average Outgoing : %.2f KB/s\n\n", summary->avgOutKBps);

    /* 3. Anomaly Summary */
    fprintf(f, "--- ANOMALY DETECTION SUMMARY ---\n");
    fprintf(f, "  Total Anomalies Detected : %d\n", summary->totalAnomalies);
    if (detector) {
        fprintf(f, "  Detection Configuration:\n");
        fprintf(f, "    Incoming Threshold  : %.1f KB/s\n", detector->config.inThresholdKBps);
        fprintf(f, "    Outgoing Threshold  : %.1f KB/s\n", detector->config.outThresholdKBps);
        fprintf(f, "    Spike Multiplier    : %.1fx average\n", detector->config.spikeMultiplier);
        fprintf(f, "    Deviation Factor    : %.1f standard deviations\n", detector->config.deviationFactor);
        fprintf(f, "    Warm-up Samples     : %d\n", ANOMALY_WARMUP_SAMPLES);
        fprintf(f, "    Window Size         : %d samples\n", ANOMALY_WINDOW_SIZE);
    }
    fprintf(f, "\n");

    /* 4. Service Availability */
    if (serviceCount > 0) {
        fprintf(f, "--- SERVICE AVAILABILITY ---\n");
        fprintf(f, "  %-25s %-8s %-8s %-8s %-8s %-12s %-10s\n",
                "Service", "Checks", "Up", "Down", "Outages", "Downtime", "Avail%%");
        fprintf(f, "  %-25s %-8s %-8s %-8s %-8s %-12s %-10s\n",
                "-------------------------", "------", "------", "------",
                "------", "----------", "--------");

        for (int i = 0; i < serviceCount; i++) {
            int checks, succ, fail, outages;
            double downtime, avail;
            service_get_summary(&services[i], &checks, &succ, &fail,
                              &outages, &downtime, &avail);
            format_duration(downtime, durBuf, sizeof(durBuf));

            char svcLabel[32];
            snprintf(svcLabel, sizeof(svcLabel), "%s:%d",
                     services[i].hostname, services[i].port);

            fprintf(f, "  %-25s %-8d %-8d %-8d %-8d %-12s %.2f%%\n",
                    svcLabel, checks, succ, fail, outages, durBuf, avail);
        }
        fprintf(f, "\n");

        /* Downtime details */
        fprintf(f, "--- DOWNTIME DETAILS ---\n");
        bool anyOutage = false;
        for (int i = 0; i < serviceCount; i++) {
            if (services[i].outageCount > 0) {
                anyOutage = true;
                fprintf(f, "  Service: %s:%d\n", services[i].hostname, services[i].port);
                for (int j = 0; j < services[i].outageCount; j++) {
                    const OutageRecord *o = &services[i].outages[j];
                    format_duration(o->durationSec, durBuf, sizeof(durBuf));
                    fprintf(f, "    Outage #%d: %s -> %s (%s)\n",
                            j + 1, o->startTime,
                            o->endTime[0] ? o->endTime : "ongoing",
                            durBuf);
                }
                fprintf(f, "\n");
            }
        }
        if (!anyOutage) {
            fprintf(f, "  No outages recorded during this monitoring session.\n\n");
        }
    }

    /* 5. Notes */
    fprintf(f, "--- NOTES ---\n");
    fprintf(f, "  - Traffic monitoring reads actual NIC byte counters (not packet contents).\n");
    fprintf(f, "  - Service monitoring uses TCP reachability checks (not HTTP/application level).\n");
    fprintf(f, "  - Anomaly detection uses statistical methods (moving average, std deviation).\n");
    fprintf(f, "  - This tool does not perform deep packet inspection.\n");
    fprintf(f, "\n");
    fprintf(f, "========================================================================\n");
    fprintf(f, "                Report generated by NetSentinel v1.0                     \n");
    fprintf(f, "========================================================================\n");
}

/* Generate report to file */
bool report_generate(const MonitoringSummary *summary,
                     const ServiceEndpoint services[], int serviceCount,
                     const AnomalyDetector *detector)
{
    FILE *f = fopen(REPORT_FILE, "w");
    if (!f) {
        fprintf(stderr, "[ERROR] Cannot create report file: %s\n", REPORT_FILE);
        return false;
    }

    write_report(f, summary, services, serviceCount, detector);
    fclose(f);

    printf("\n[INFO] Report saved to: %s\n", REPORT_FILE);
    return true;
}

/* Display report on console */
void report_display(const MonitoringSummary *summary,
                    const ServiceEndpoint services[], int serviceCount,
                    const AnomalyDetector *detector)
{
    write_report(stdout, summary, services, serviceCount, detector);
}
