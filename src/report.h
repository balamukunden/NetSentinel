/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * report.h - Summary report generation
 */

#ifndef REPORT_H
#define REPORT_H

#include "network_monitor.h"
#include "anomaly_detector.h"
#include "service_monitor.h"
#include <stdbool.h>

/* Monitoring session summary data */
typedef struct {
    /* Timing */
    char startTime[32];
    char endTime[32];
    double durationSec;

    /* Traffic summary */
    uint64_t totalBytesIn;
    uint64_t totalBytesOut;
    double peakInKBps;
    double peakOutKBps;
    double avgInKBps;
    double avgOutKBps;
    int trafficSamples;

    /* Anomaly summary */
    int totalAnomalies;
    int inSpikes;
    int outSpikes;
    int thresholdExceeded;
    int deviationAnomalies;

    /* Services */
    int servicesMonitored;
} MonitoringSummary;

/* Generate the summary report.txt file */
bool report_generate(const MonitoringSummary *summary,
                     const ServiceEndpoint services[], int serviceCount,
                     const AnomalyDetector *detector);

/* Display the summary report on console */
void report_display(const MonitoringSummary *summary,
                    const ServiceEndpoint services[], int serviceCount,
                    const AnomalyDetector *detector);

#endif /* REPORT_H */
