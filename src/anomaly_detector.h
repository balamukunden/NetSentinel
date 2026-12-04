/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * anomaly_detector.h - Statistical anomaly detection for network traffic
 */

#ifndef ANOMALY_DETECTOR_H
#define ANOMALY_DETECTOR_H

#include <stdbool.h>
#include <stdint.h>

/* Rolling window size for moving average */
#define ANOMALY_WINDOW_SIZE 20

/* Minimum samples before detection starts (warm-up period) */
#define ANOMALY_WARMUP_SAMPLES 5

/* Anomaly types */
typedef enum {
    ANOMALY_NONE = 0,
    ANOMALY_IN_SPIKE,       /* Sudden incoming traffic spike */
    ANOMALY_OUT_SPIKE,      /* Sudden outgoing traffic spike */
    ANOMALY_IN_THRESHOLD,   /* Incoming exceeds absolute threshold */
    ANOMALY_OUT_THRESHOLD,  /* Outgoing exceeds absolute threshold */
    ANOMALY_IN_DEVIATION,   /* Incoming unusual vs recent average */
    ANOMALY_OUT_DEVIATION   /* Outgoing unusual vs recent average */
} AnomalyType;

/* Configuration for anomaly detection */
typedef struct {
    double inThresholdKBps;    /* Absolute incoming threshold in KB/s */
    double outThresholdKBps;   /* Absolute outgoing threshold in KB/s */
    double spikeMultiplier;    /* Multiplier vs moving average for spike */
    double deviationFactor;    /* Std-dev multiplier for deviation anomaly */
} AnomalyConfig;

/* A single detected anomaly event */
typedef struct {
    char timestamp[32];
    AnomalyType type;
    double observedRate;       /* KB/s */
    double threshold;          /* KB/s - what it was compared against */
    char description[128];
} AnomalyEvent;

/* Maximum historical anomaly events retained in memory for UI viewing */
#define ANOMALY_MAX_HISTORY 64

/* State for the anomaly detector */
typedef struct {
    double inHistory[ANOMALY_WINDOW_SIZE];
    double outHistory[ANOMALY_WINDOW_SIZE];
    int historyCount;
    int historyIndex;
    double inMovingAvg;
    double outMovingAvg;
    double inStdDev;
    double outStdDev;
    int sampleCount;
    AnomalyConfig config;
    AnomalyEvent lastEvents[8];  /* Recent anomaly events buffer from last sample */
    int lastEventCount;
    AnomalyEvent history[ANOMALY_MAX_HISTORY]; /* Rolling history for UI display */
    int historyTotal;
    int totalAnomalies;
} AnomalyDetector;

/* Initialize detector with default or custom config */
void anomaly_detector_init(AnomalyDetector *det, const AnomalyConfig *config);

/* Feed new traffic sample. Returns number of anomalies detected (0 if none).
   Detected anomalies are stored in det->lastEvents[] */
int anomaly_detector_update(AnomalyDetector *det, double inKBps, double outKBps);

/* Get a human-readable name for an anomaly type */
const char *anomaly_type_name(AnomalyType type);

/* Get default config */
AnomalyConfig anomaly_default_config(void);

#endif /* ANOMALY_DETECTOR_H */
