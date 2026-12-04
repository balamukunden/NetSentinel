/*
 * NetSentinel - Automated Test Suite
 * test_netsentinel.c - Tests core modules without interactive UI
 *
 * Compile: gcc -std=c11 -O2 -Wall tests\test_netsentinel.c src\network_monitor.c
 *          src\anomaly_detector.c src\service_monitor.c src\logger.c src\report.c
 *          -o test_netsentinel.exe -liphlpapi -lws2_32 -lm
 */

#define _CRT_SECURE_NO_WARNINGS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include "../src/network_monitor.h"
#include "../src/anomaly_detector.h"
#include "../src/service_monitor.h"
#include "../src/logger.h"
#include "../src/report.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) printf("\n--- TEST: %s ---\n", name)
#define PASS(msg) do { tests_passed++; printf("  [PASS] %s\n", msg); } while(0)
#define FAIL(msg) do { tests_failed++; printf("  [FAIL] %s\n", msg); } while(0)
#define CHECK(cond, msg) do { if (cond) { PASS(msg); } else { FAIL(msg); } } while(0)

/* Test 1: Network Monitor - Interface Enumeration */
static void test_network_monitor(void)
{
    TEST("Network Monitor - Live Interface Enumeration");

    TrafficStats stats;
    CHECK(network_monitor_init(&stats, 1000), "Init traffic stats");

    InterfaceTraffic ifaces[MAX_INTERFACES];
    int count = network_monitor_sample(&stats, ifaces, MAX_INTERFACES);
    CHECK(count > 0, "Found at least 1 network interface");
    printf("  [INFO] Found %d interfaces\n", count);

    int activeCount = 0;
    for (int i = 0; i < count; i++) {
        if (ifaces[i].isUp && !ifaces[i].isLoopback) {
            activeCount++;
            printf("  [INFO] Active: %ls (In: %llu bytes, Out: %llu bytes)\n",
                   ifaces[i].description,
                   (unsigned long long)ifaces[i].inBytes,
                   (unsigned long long)ifaces[i].outBytes);
        }
    }
    CHECK(activeCount > 0, "At least 1 active non-loopback interface");

    /* Second sample to test speed calculation */
    Sleep(1100);
    int count2 = network_monitor_sample(&stats, ifaces, MAX_INTERFACES);
    CHECK(count2 > 0, "Second sample successful");
    printf("  [INFO] Aggregate speed: IN=%.2f KB/s  OUT=%.2f KB/s\n",
           stats.aggregateInKBps, stats.aggregateOutKBps);
    CHECK(stats.totalInBytes > 0 || stats.totalOutBytes > 0,
          "Byte counters read from real interfaces");
    CHECK(!stats.firstSample, "First sample flag cleared after two samples");
}

/* Test 2: Anomaly Detector */
static void test_anomaly_detector(void)
{
    TEST("Anomaly Detector - Statistical Detection");

    AnomalyConfig cfg;
    cfg.inThresholdKBps = 100.0;
    cfg.outThresholdKBps = 100.0;
    cfg.spikeMultiplier = 3.0;
    cfg.deviationFactor = 2.5;

    AnomalyDetector det;
    anomaly_detector_init(&det, &cfg);

    /* Feed warm-up samples (normal traffic) */
    for (int i = 0; i < ANOMALY_WARMUP_SAMPLES; i++) {
        int a = anomaly_detector_update(&det, 10.0 + i, 5.0 + i);
        if (i < ANOMALY_WARMUP_SAMPLES - 1) {
            CHECK(a == 0, "No anomalies during warm-up");
        }
    }
    CHECK(det.sampleCount == ANOMALY_WARMUP_SAMPLES,
          "Warm-up sample count correct");
    CHECK(det.inMovingAvg > 0, "Moving average computed");
    printf("  [INFO] Moving avg after warmup: IN=%.2f  OUT=%.2f\n",
           det.inMovingAvg, det.outMovingAvg);

    /* Feed a few more normal samples */
    for (int i = 0; i < 5; i++) {
        anomaly_detector_update(&det, 10.0, 5.0);
    }

    /* Inject a spike - should trigger anomaly */
    int spikeResult = anomaly_detector_update(&det, 500.0, 5.0);
    CHECK(spikeResult > 0, "Incoming spike detected");
    printf("  [INFO] Spike test: %d anomalies detected\n", spikeResult);
    for (int i = 0; i < det.lastEventCount; i++) {
        printf("  [INFO]   - %s: %s\n",
               anomaly_type_name(det.lastEvents[i].type),
               det.lastEvents[i].description);
    }

    /* Test outgoing spike */
    for (int i = 0; i < 5; i++) {
        anomaly_detector_update(&det, 10.0, 5.0);
    }
    int outSpikeResult = anomaly_detector_update(&det, 10.0, 500.0);
    CHECK(outSpikeResult > 0, "Outgoing spike detected");

    CHECK(det.totalAnomalies > 0, "Total anomaly counter incremented");
    printf("  [INFO] Total anomalies: %d\n", det.totalAnomalies);
}

/* Test 3: Service Monitor - TCP Reachability */
static void test_service_monitor(void)
{
    TEST("Service Monitor - TCP Reachability");

    CHECK(service_monitor_wsa_init(), "Winsock initialized");

    /* Test reachable service */
    ServiceEndpoint ep1;
    service_endpoint_init(&ep1, "google.com", 443, "Google HTTPS");
    bool result1 = service_check_tcp(&ep1, 5000);
    printf("  [INFO] google.com:443 -> %s (%.1f ms)\n",
           result1 ? "UP" : "DOWN", ep1.lastCheckMs);
    /* Don't assert UP because network might be down in sandbox */

    CHECK(ep1.totalChecks == 1, "Check counter incremented");

    /* Test with localhost on a likely-closed port */
    ServiceEndpoint ep2;
    service_endpoint_init(&ep2, "127.0.0.1", 65535, "Unlikely Port");
    bool result2 = service_check_tcp(&ep2, 2000);
    printf("  [INFO] 127.0.0.1:65535 -> %s (%.1f ms)\n",
           result2 ? "UP" : "DOWN", ep2.lastCheckMs);
    CHECK(ep2.totalChecks == 1, "Unreachable service check counted");

    /* Test downtime tracking */
    if (!result2) {
        CHECK(ep2.failCount == 1, "Failure counted");
        CHECK(ep2.consecutiveFailures == 1, "Consecutive failures tracked");
        /* Second check should be down too */
        service_check_tcp(&ep2, 1000);
        CHECK(ep2.consecutiveFailures == 2, "Consecutive failures incremented");
    }

    /* Test summary */
    int checks, succ, fail, outages;
    double downtime, avail;
    service_get_summary(&ep2, &checks, &succ, &fail, &outages, &downtime, &avail);
    printf("  [INFO] Summary: checks=%d succ=%d fail=%d outages=%d avail=%.1f%%\n",
           checks, succ, fail, outages, avail);
    CHECK(checks > 0, "Summary returns valid data");

    /* Test finalize */
    service_finalize(&ep2);
    CHECK(ep2.totalMonitoringSec >= 0, "Monitoring time calculated");
}

/* Test 4: Logger - CSV File Generation */
static void test_logger(void)
{
    TEST("Logger - CSV File Generation");

    CHECK(logger_init(), "Logger initialized, directory created");

    /* Test traffic logging */
    TrafficStats ts;
    memset(&ts, 0, sizeof(ts));
    ts.aggregateInKBps = 123.45;
    ts.aggregateOutKBps = 67.89;
    ts.totalInBytes = 1000000;
    ts.totalOutBytes = 500000;
    CHECK(logger_log_traffic(&ts), "Traffic log written");

    /* Test anomaly logging */
    AnomalyEvent evt;
    memset(&evt, 0, sizeof(evt));
    strcpy(evt.timestamp, "2026-01-01 12:00:00.000");
    evt.type = ANOMALY_IN_SPIKE;
    evt.observedRate = 999.99;
    evt.threshold = 100.0;
    strcpy(evt.description, "Test spike event");
    CHECK(logger_log_anomaly(&evt), "Anomaly log written");

    /* Test service logging */
    ServiceEndpoint ep;
    service_endpoint_init(&ep, "test.example.com", 443, "Test");
    ep.isUp = true;
    ep.lastCheckMs = 42.5;
    CHECK(logger_log_service(&ep), "Service log written");

    /* Verify files exist */
    FILE *f;
    f = fopen("logs\\traffic_log.csv", "r");
    CHECK(f != NULL, "traffic_log.csv exists");
    if (f) fclose(f);

    f = fopen("logs\\anomaly_log.csv", "r");
    CHECK(f != NULL, "anomaly_log.csv exists");
    if (f) fclose(f);

    f = fopen("logs\\service_log.csv", "r");
    CHECK(f != NULL, "service_log.csv exists");
    if (f) fclose(f);

    logger_cleanup();
}

/* Test 5: Report Generation */
static void test_report(void)
{
    TEST("Report Generation");

    MonitoringSummary summary;
    memset(&summary, 0, sizeof(summary));
    strcpy(summary.startTime, "2026-01-01 12:00:00.000");
    strcpy(summary.endTime, "2026-01-01 12:05:00.000");
    summary.durationSec = 300.0;
    summary.totalBytesIn = 50000000;
    summary.totalBytesOut = 10000000;
    summary.peakInKBps = 500.0;
    summary.peakOutKBps = 200.0;
    summary.avgInKBps = 150.0;
    summary.avgOutKBps = 50.0;
    summary.trafficSamples = 150;
    summary.totalAnomalies = 3;
    summary.servicesMonitored = 2;

    ServiceEndpoint services[2];
    service_endpoint_init(&services[0], "google.com", 443, "Google");
    services[0].totalChecks = 100;
    services[0].successCount = 98;
    services[0].failCount = 2;

    service_endpoint_init(&services[1], "1.1.1.1", 53, "Cloudflare");
    services[1].totalChecks = 100;
    services[1].successCount = 100;
    services[1].failCount = 0;

    AnomalyDetector det;
    anomaly_detector_init(&det, NULL);
    det.totalAnomalies = 3;

    CHECK(report_generate(&summary, services, 2, &det),
          "Report file generated");

    FILE *f = fopen("logs\\report.txt", "r");
    CHECK(f != NULL, "report.txt exists");
    if (f) {
        char line[256];
        bool foundHeader = false;
        while (fgets(line, sizeof(line), f)) {
            if (strstr(line, "NETSENTINEL")) foundHeader = true;
        }
        CHECK(foundHeader, "Report contains NETSENTINEL header");
        fclose(f);
    }
}

/* Test 6: Timestamp Functions */
static void test_timestamps(void)
{
    TEST("Timestamp Functions");

    char ts1[32], ts2[32];
    get_timestamp(ts1, sizeof(ts1));
    get_timestamp_ms(ts2, sizeof(ts2));

    CHECK(strlen(ts1) > 10, "get_timestamp produces valid output");
    CHECK(strlen(ts2) > 10, "get_timestamp_ms produces valid output");
    printf("  [INFO] Timestamp:    %s\n", ts1);
    printf("  [INFO] Timestamp MS: %s\n", ts2);
}

int main(void)
{
    printf("============================================================\n");
    printf("  NetSentinel - Automated Test Suite\n");
    printf("============================================================\n");

    test_timestamps();
    test_network_monitor();
    test_anomaly_detector();
    test_service_monitor();
    test_logger();
    test_report();

    printf("\n============================================================\n");
    printf("  Test Results: %d passed, %d failed\n",
           tests_passed, tests_failed);
    printf("============================================================\n");

    service_monitor_wsa_cleanup();

    return tests_failed > 0 ? 1 : 0;
}
