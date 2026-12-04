/*
 * NetSentinel - Network Traffic Anomaly Detection System
 * logger.h - CSV logging and file management
 */

#ifndef LOGGER_H
#define LOGGER_H

#include "network_monitor.h"
#include "anomaly_detector.h"
#include "service_monitor.h"
#include <stdbool.h>
#include <stdio.h>

/* Log directory path */
#define LOG_DIR "logs"

/* Log file names */
#define TRAFFIC_LOG_FILE  LOG_DIR "\\traffic_log.csv"
#define ANOMALY_LOG_FILE  LOG_DIR "\\anomaly_log.csv"
#define SERVICE_LOG_FILE  LOG_DIR "\\service_log.csv"
#define DOWNTIME_LOG_FILE LOG_DIR "\\downtime_report.csv"
#define REPORT_FILE       LOG_DIR "\\report.txt"

/* Initialize the logging system (create directory, write headers) */
bool logger_init(void);

/* Log a traffic sample */
bool logger_log_traffic(const TrafficStats *stats);

/* Log an anomaly event */
bool logger_log_anomaly(const AnomalyEvent *event);

/* Log a service check result */
bool logger_log_service(const ServiceEndpoint *ep);

/* Log a downtime record */
bool logger_log_downtime(const ServiceEndpoint *ep, const OutageRecord *outage);

/* Write all downtime records for a service */
bool logger_write_all_downtimes(const ServiceEndpoint *ep);

/* Close any open log files (cleanup) */
void logger_cleanup(void);

#endif /* LOGGER_H */
