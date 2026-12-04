/*
 * NetSentinel - UI Automated Test Suite
 * test_ui.c - Validates UI rendering, sparkline generation, formatting, and screen logic
 */

#define _CRT_SECURE_NO_WARNINGS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include "../src/ui.h"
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

/* Test formatting helpers */
static void test_formatters(void)
{
    TEST("UI String Formatting Functions");

    char buf[64];
    ui_format_bytes(512, buf, sizeof(buf));
    CHECK(strcmp(buf, "512 B") == 0, "Format bytes < 1KB");

    ui_format_bytes(2048, buf, sizeof(buf));
    CHECK(strstr(buf, "KB") != NULL, "Format bytes in KB");

    ui_format_bytes(1048576 * 5, buf, sizeof(buf));
    CHECK(strstr(buf, "MB") != NULL, "Format bytes in MB");

    ui_format_bytes((uint64_t)1073741824 * 3, buf, sizeof(buf));
    CHECK(strstr(buf, "GB") != NULL, "Format bytes in GB");

    ui_format_rate(450.5, buf, sizeof(buf));
    CHECK(strstr(buf, "KB/s") != NULL, "Format rate in KB/s");

    ui_format_rate(2500.0, buf, sizeof(buf));
    CHECK(strstr(buf, "MB/s") != NULL, "Format rate in MB/s");

    ui_format_time(65.0, buf, sizeof(buf));
    CHECK(strcmp(buf, "00:01:05") == 0, "Format duration 65 sec to 00:01:05");

    ui_format_time(3665.0, buf, sizeof(buf));
    CHECK(strcmp(buf, "01:01:05") == 0, "Format duration 3665 sec to 01:01:05");
}

/* Test sparkline generator */
static void test_sparkline(void)
{
    TEST("ASCII Sparkline Generation");

    double data[10] = { 10, 20, 30, 40, 50, 60, 70, 80, 90, 100 };
    char spark[32];
    ui_draw_sparkline(data, 10, 10, spark, sizeof(spark));

    CHECK(strlen(spark) == 10, "Sparkline length matches requested width");
    CHECK(spark[0] == '_' || spark[0] == '.', "Lowest value represented by low glyph");
    CHECK(spark[9] == '^' || spark[9] == '#', "Highest value represented by high glyph");
    printf("  [INFO] Generated Sparkline: [%s]\n", spark);
}

/* Test rolling traffic history buffer */
static void test_traffic_history(void)
{
    TEST("Rolling Traffic History Buffer");

    UIContext ctx;
    memset(&ctx, 0, sizeof(ctx));

    /* Add samples up to capacity */
    for (int i = 1; i <= UI_GRAPH_HISTORY; i++) {
        ui_add_traffic_sample(&ctx, (double)i * 10.0, (double)i * 5.0);
    }
    CHECK(ctx.historyCount == UI_GRAPH_HISTORY, "History reaches max capacity");
    CHECK(ctx.peakInRate == UI_GRAPH_HISTORY * 10.0, "Peak incoming rate tracked");
    CHECK(ctx.peakOutRate == UI_GRAPH_HISTORY * 5.0, "Peak outgoing rate tracked");

    /* Add one more to verify shifting */
    ui_add_traffic_sample(&ctx, 999.0, 888.0);
    CHECK(ctx.historyCount == UI_GRAPH_HISTORY, "History stays at max capacity");
    CHECK(ctx.inHistory[UI_GRAPH_HISTORY - 1] == 999.0, "Latest sample at end of array");
    CHECK(ctx.peakInRate == 999.0, "New peak recorded");
}

/* Test screen render calls without crashing */
static void test_screen_rendering(void)
{
    TEST("Screen Render Execution (Smoke Test)");

    UIContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ui_init(&ctx);

    /* Populate sample data */
    ctx.stats.aggregateInKBps = 125.45;
    ctx.stats.aggregateOutKBps = 45.20;
    ctx.stats.totalInBytes = 150000000;
    ctx.stats.totalOutBytes = 40000000;
    ctx.peakInRate = 500.0;
    ctx.peakOutRate = 180.0;
    strcpy(ctx.primaryIfaceDesc, "Intel(R) Wi-Fi 6E AX211 160MHz");

    /* Add sample endpoints */
    service_endpoint_init(&ctx.services[0], "google.com", 443, "Google HTTPS");
    ctx.services[0].isUp = true;
    ctx.services[0].lastCheckMs = 32.5;
    ctx.serviceCount = 1;

    /* Add sample traffic history */
    for (int i = 0; i < 20; i++) {
        ui_add_traffic_sample(&ctx, (double)(i * 15), (double)(i * 5));
    }

    /* Render all screens */
    ctx.currentScreen = SCREEN_DASHBOARD;
    ui_render(&ctx);
    PASS("Screen 1 (Dashboard) rendered successfully");

    ctx.currentScreen = SCREEN_TRAFFIC;
    ui_render(&ctx);
    PASS("Screen 2 (Traffic Monitor) rendered successfully");

    ctx.currentScreen = SCREEN_ANOMALIES;
    ui_render(&ctx);
    PASS("Screen 3 (Anomalies) rendered successfully");

    ctx.currentScreen = SCREEN_SERVICES;
    ui_render(&ctx);
    PASS("Screen 4 (Services) rendered successfully");

    ctx.currentScreen = SCREEN_DOWNTIME;
    ui_render(&ctx);
    PASS("Screen 5 (Downtime) rendered successfully");

    ctx.currentScreen = SCREEN_REPORTS;
    ui_render(&ctx);
    PASS("Screen 6 (Reports) rendered successfully");

    ctx.currentScreen = SCREEN_SETTINGS;
    ui_render(&ctx);
    PASS("Screen 7 (Settings) rendered successfully");

    ctx.currentScreen = SCREEN_DEMO;
    ui_render(&ctx);
    PASS("Screen 8 (Demo/Simulation) rendered successfully");

    ui_cleanup();
}

int main(void)
{
    printf("============================================================\n");
    printf("  NetSentinel - Terminal UI Test Suite\n");
    printf("============================================================\n");

    test_formatters();
    test_sparkline();
    test_traffic_history();
    test_screen_rendering();

    printf("\n============================================================\n");
    printf("  UI Test Results: %d passed, %d failed\n", tests_passed, tests_failed);
    printf("============================================================\n");

    return tests_failed > 0 ? 1 : 0;
}
