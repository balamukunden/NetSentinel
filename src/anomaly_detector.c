/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * anomaly_detector.c - Statistical anomaly detection engine
 *
 * Uses moving average, standard deviation, absolute thresholds,
 * and spike multipliers to detect unusual traffic patterns.
 */

#include "anomaly_detector.h"
#include "network_monitor.h"  /* for get_timestamp_ms */
#include <math.h>
#include <string.h>
#include <stdio.h>

/* Return default anomaly detection configuration */
AnomalyConfig anomaly_default_config(void)
{
    AnomalyConfig cfg;
    cfg.inThresholdKBps = 50000.0;   /* 50 MB/s absolute threshold */
    cfg.outThresholdKBps = 25000.0;  /* 25 MB/s absolute threshold */
    cfg.spikeMultiplier = 5.0;       /* 5x moving average = spike */
    cfg.deviationFactor = 3.0;       /* 3 standard deviations */
    return cfg;
}

/* Initialize the anomaly detector */
void anomaly_detector_init(AnomalyDetector *det, const AnomalyConfig *config)
{
    if (!det) return;
    memset(det, 0, sizeof(AnomalyDetector));

    if (config) {
        det->config = *config;
    } else {
        det->config = anomaly_default_config();
    }
}

/* Compute moving average from circular buffer */
static double compute_average(const double *history, int count)
{
    if (count <= 0) return 0.0;
    double sum = 0.0;
    for (int i = 0; i < count; i++) {
        sum += history[i];
    }
    return sum / (double)count;
}

/* Compute standard deviation from circular buffer */
static double compute_stddev(const double *history, int count, double mean)
{
    if (count <= 1) return 0.0;
    double sumSqDiff = 0.0;
    for (int i = 0; i < count; i++) {
        double diff = history[i] - mean;
        sumSqDiff += diff * diff;
    }
    return sqrt(sumSqDiff / (double)(count - 1));
}

/* Feed a new sample and check for anomalies */
int anomaly_detector_update(AnomalyDetector *det, double inKBps, double outKBps)
{
    if (!det) return 0;

    det->lastEventCount = 0;
    det->sampleCount++;

    /* Store in circular buffer */
    int idx = det->historyIndex % ANOMALY_WINDOW_SIZE;
    det->inHistory[idx] = inKBps;
    det->outHistory[idx] = outKBps;
    det->historyIndex++;
    if (det->historyCount < ANOMALY_WINDOW_SIZE)
        det->historyCount++;

    /* Compute statistics */
    det->inMovingAvg = compute_average(det->inHistory, det->historyCount);
    det->outMovingAvg = compute_average(det->outHistory, det->historyCount);
    det->inStdDev = compute_stddev(det->inHistory, det->historyCount, det->inMovingAvg);
    det->outStdDev = compute_stddev(det->outHistory, det->historyCount, det->outMovingAvg);

    /* Skip detection during warm-up */
    if (det->sampleCount < ANOMALY_WARMUP_SAMPLES)
        return 0;

    int anomalyCount = 0;
    char ts[32];
    get_timestamp_ms(ts, sizeof(ts));

    /* Helper macro to record an anomaly */
    #define RECORD_ANOMALY(atype, rate, thresh, desc_fmt, ...)          \
        do {                                                            \
            if (anomalyCount < 8) {                                     \
                AnomalyEvent *ev = &det->lastEvents[anomalyCount];     \
                memcpy(ev->timestamp, ts, 31);                          \
                ev->timestamp[31] = '\0';                               \
                ev->type = (atype);                                     \
                ev->observedRate = (rate);                               \
                ev->threshold = (thresh);                                \
                snprintf(ev->description, sizeof(ev->description),      \
                         desc_fmt, ##__VA_ARGS__);                      \
                anomalyCount++;                                         \
            }                                                           \
            /* Also record in persistent history buffer */              \
            int hIdx = det->historyTotal % ANOMALY_MAX_HISTORY;         \
            AnomalyEvent *hev = &det->history[hIdx];                    \
            memcpy(hev->timestamp, ts, 31);                             \
            hev->timestamp[31] = '\0';                                  \
            hev->type = (atype);                                        \
            hev->observedRate = (rate);                                 \
            hev->threshold = (thresh);                                   \
            snprintf(hev->description, sizeof(hev->description),         \
                     desc_fmt, ##__VA_ARGS__);                         \
            det->historyTotal++;                                        \
            det->totalAnomalies++;                                      \
        } while(0)

    /* Check 1: Absolute threshold - incoming */
    if (inKBps > det->config.inThresholdKBps) {
        RECORD_ANOMALY(ANOMALY_IN_THRESHOLD, inKBps, det->config.inThresholdKBps,
                        "Incoming traffic %.1f KB/s exceeds threshold %.1f KB/s",
                        inKBps, det->config.inThresholdKBps);
    }

    /* Check 2: Absolute threshold - outgoing */
    if (outKBps > det->config.outThresholdKBps) {
        RECORD_ANOMALY(ANOMALY_OUT_THRESHOLD, outKBps, det->config.outThresholdKBps,
                        "Outgoing traffic %.1f KB/s exceeds threshold %.1f KB/s",
                        outKBps, det->config.outThresholdKBps);
    }

    /* Check 3: Spike detection (rate >> moving average) */
    if (det->inMovingAvg > 0.1 && inKBps > det->inMovingAvg * det->config.spikeMultiplier) {
        RECORD_ANOMALY(ANOMALY_IN_SPIKE, inKBps, det->inMovingAvg * det->config.spikeMultiplier,
                        "Incoming spike: %.1f KB/s (avg: %.1f KB/s, %.1fx)",
                        inKBps, det->inMovingAvg, inKBps / det->inMovingAvg);
    }

    if (det->outMovingAvg > 0.1 && outKBps > det->outMovingAvg * det->config.spikeMultiplier) {
        RECORD_ANOMALY(ANOMALY_OUT_SPIKE, outKBps, det->outMovingAvg * det->config.spikeMultiplier,
                        "Outgoing spike: %.1f KB/s (avg: %.1f KB/s, %.1fx)",
                        outKBps, det->outMovingAvg, outKBps / det->outMovingAvg);
    }

    /* Check 4: Standard deviation anomaly */
    if (det->inStdDev > 0.01) {
        double deviationThresh = det->inMovingAvg + det->config.deviationFactor * det->inStdDev;
        if (inKBps > deviationThresh && inKBps > 1.0) {
            RECORD_ANOMALY(ANOMALY_IN_DEVIATION, inKBps, deviationThresh,
                            "Incoming deviation: %.1f KB/s (mean+%.0f*sd = %.1f KB/s)",
                            inKBps, det->config.deviationFactor, deviationThresh);
        }
    }

    if (det->outStdDev > 0.01) {
        double deviationThresh = det->outMovingAvg + det->config.deviationFactor * det->outStdDev;
        if (outKBps > deviationThresh && outKBps > 1.0) {
            RECORD_ANOMALY(ANOMALY_OUT_DEVIATION, outKBps, deviationThresh,
                            "Outgoing deviation: %.1f KB/s (mean+%.0f*sd = %.1f KB/s)",
                            outKBps, det->config.deviationFactor, deviationThresh);
        }
    }

    #undef RECORD_ANOMALY

    det->lastEventCount = anomalyCount;
    return anomalyCount;
}

/* Return human-readable name for anomaly type */
const char *anomaly_type_name(AnomalyType type)
{
    switch (type) {
        case ANOMALY_IN_SPIKE:      return "Incoming Spike";
        case ANOMALY_OUT_SPIKE:     return "Outgoing Spike";
        case ANOMALY_IN_THRESHOLD:  return "Incoming Threshold Exceeded";
        case ANOMALY_OUT_THRESHOLD: return "Outgoing Threshold Exceeded";
        case ANOMALY_IN_DEVIATION:  return "Incoming Unusual Pattern";
        case ANOMALY_OUT_DEVIATION: return "Outgoing Unusual Pattern";
        default:                    return "None";
    }
}
