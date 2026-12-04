/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * dashboard.c - GUI Screen Rendering Implementation
 *
 * Professional Dark Cybersecurity Theme (Cyan, Blue, Green, Yellow, Red)
 */

#include "dashboard.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

ButtonHitBoxes g_buttons;

void Dashboard_DrawButton(HDC hdc, RECT rect, const char *label, COLORREF bgColor,
                          COLORREF textColor, COLORREF borderColor, bool isHovered)
{
    COLORREF fill = isHovered ? RGB(GetRValue(bgColor) + 20, GetGValue(bgColor) + 20, GetBValue(bgColor) + 20) : bgColor;
    Charts_DrawRoundedPanel(hdc, rect, fill, borderColor, 6);

    HFONT hFont = CreateFontA(-12, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldFont = SelectObject(hdc, hFont);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, textColor);
    DrawTextA(hdc, label, -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, oldFont);
    DeleteObject(hFont);
}

/* Common Header Banner across all screens */
void Dashboard_RenderHeader(HDC hdc, RECT rect, AppState *state)
{
    SetBkMode(hdc, TRANSPARENT);

    /* 1. Header Title & Subtitle */
    RECT titleRect = rect;
    titleRect.top += 10;
    titleRect.bottom = titleRect.top + 24;
    titleRect.right -= 220;

    HFONT hTitleFont = CreateFontA(-20, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldFont = SelectObject(hdc, hTitleFont);
    SetTextColor(hdc, COLOR_TEXT_WHITE);
    DrawTextA(hdc, "NETSENTINEL", -1, &titleRect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* Version & subtitle */
    RECT subRect = rect;
    subRect.top += 34;
    subRect.bottom = subRect.top + 18;
    subRect.right -= 220;

    HFONT hSubFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hSubFont);
    SetTextColor(hdc, COLOR_TEXT_MUTED);
    DrawTextA(hdc, "Network Traffic Anomaly Detection & Service Downtime Analysis", -1, &subRect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* 2. Top-right Controls: LIVE Badge, Date/Time, Refresh Button */
    RECT liveBadgeRect;
    liveBadgeRect.right = rect.right - 140;
    liveBadgeRect.left = liveBadgeRect.right - 65;
    liveBadgeRect.top = rect.top + 14;
    liveBadgeRect.bottom = liveBadgeRect.top + 22;

    const char *statusText = state->monitoringPaused ? "PAUSED" : "LIVE";
    COLORREF statusBg = state->monitoringPaused ? RGB(70, 50, 10) : RGB(10, 60, 30);
    COLORREF statusFg = state->monitoringPaused ? COLOR_YELLOW : COLOR_GREEN;
    Charts_DrawBadge(hdc, liveBadgeRect, statusText, statusFg, statusBg, statusFg);

    /* Refresh Button */
    RECT refBtn;
    refBtn.right = rect.right - 12;
    refBtn.left = refBtn.right - 110;
    refBtn.top = rect.top + 12;
    refBtn.bottom = refBtn.top + 26;
    g_buttons.rcRefresh = refBtn;

    Dashboard_DrawButton(hdc, refBtn, "Refresh Data", COLOR_CARD, COLOR_TEXT_WHITE, COLOR_CYAN, false);

    /* Current Date & Time string */
    time_t rawtime;
    struct tm *timeinfo;
    time(&rawtime);
    timeinfo = localtime(&rawtime);
    char timeStr[64] = {0};
    if (timeinfo) {
        strftime(timeStr, sizeof(timeStr), "%Y-%m-%d  %H:%M:%S", timeinfo);
    }

    RECT clockRect = rect;
    clockRect.right = rect.right - 14;
    clockRect.top = rect.top + 42;
    clockRect.bottom = clockRect.top + 16;
    clockRect.left = clockRect.right - 200;

    SelectObject(hdc, hSubFont);
    SetTextColor(hdc, COLOR_TEXT_DIM);
    DrawTextA(hdc, timeStr, -1, &clockRect, DT_RIGHT | DT_TOP | DT_SINGLELINE);

    /* Status Notification Bar if active */
    if (state->statusNotification[0] != '\0' && (GetTickCount() - state->statusNotificationTick < 6000)) {
        RECT notifRect = rect;
        notifRect.top += 60;
        notifRect.bottom = notifRect.top + 20;

        HFONT hNotifFont = CreateFontA(-11, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                      DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                      CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
        SelectObject(hdc, hNotifFont);
        SetTextColor(hdc, COLOR_BCYAN);
        char notifMsg[256];
        snprintf(notifMsg, sizeof(notifMsg), ">> NOTE: %s", state->statusNotification);
        DrawTextA(hdc, notifMsg, -1, &notifRect, DT_LEFT | DT_TOP | DT_SINGLELINE);
        DeleteObject(hNotifFont);
    }

    SelectObject(hdc, oldFont);
    DeleteObject(hTitleFont);
    DeleteObject(hSubFont);
}

/* ==========================================================================
 * SCREEN 1: MAIN DASHBOARD
 * ========================================================================== */
void Dashboard_RenderMain(HDC hdc, RECT rect, AppState *state)
{
    /* 1. Header */
    RECT hdrRect = rect;
    hdrRect.bottom = hdrRect.top + 70;
    Dashboard_RenderHeader(hdc, hdrRect, state);

    int contentTop = hdrRect.bottom + 12;
    int availableWidth = rect.right - rect.left - 24;

    /* 2. Four Stat Cards (Row 1) */
    int cardGap = 12;
    int cardWidth = (availableWidth - (cardGap * 3)) / 4;
    int cardHeight = 94;

    char inRateStr[32], outRateStr[32], inTotalStr[32], outTotalStr[32];
    FormatRateReadable(state->trafficStats.aggregateInKBps, inRateStr, sizeof(inRateStr));
    FormatRateReadable(state->trafficStats.aggregateOutKBps, outRateStr, sizeof(outRateStr));
    FormatBytesReadable(state->trafficStats.totalInBytes, inTotalStr, sizeof(inTotalStr));
    FormatBytesReadable(state->trafficStats.totalOutBytes, outTotalStr, sizeof(outTotalStr));

    char subIn[64], subOut[64];
    snprintf(subIn, sizeof(subIn), "Total Recv: %s", inTotalStr);
    snprintf(subOut, sizeof(subOut), "Total Sent: %s", outTotalStr);

    /* Card 1: Incoming Traffic */
    RECT rcCard1;
    rcCard1.left = rect.left + 12;
    rcCard1.right = rcCard1.left + cardWidth;
    rcCard1.top = contentTop;
    rcCard1.bottom = rcCard1.top + cardHeight;
    Charts_DrawStatCard(hdc, rcCard1, "INCOMING TRAFFIC", inRateStr, subIn,
                        state->inHistory, state->historyCount, COLOR_BCYAN);

    /* Card 2: Outgoing Traffic */
    RECT rcCard2;
    rcCard2.left = rcCard1.right + cardGap;
    rcCard2.right = rcCard2.left + cardWidth;
    rcCard2.top = contentTop;
    rcCard2.bottom = rcCard2.top + cardHeight;
    Charts_DrawStatCard(hdc, rcCard2, "OUTGOING TRAFFIC", outRateStr, subOut,
                        state->outHistory, state->historyCount, COLOR_BBLUE);

    /* Card 3: Detected Anomalies */
    RECT rcCard3;
    rcCard3.left = rcCard2.right + cardGap;
    rcCard3.right = rcCard3.left + cardWidth;
    rcCard3.top = contentTop;
    rcCard3.bottom = rcCard3.top + cardHeight;

    char anomCountStr[32];
    snprintf(anomCountStr, sizeof(anomCountStr), "%d Events", state->anomalyDetector.totalAnomalies);
    const char *anomSub = (state->anomalyDetector.lastEventCount > 0) ? "Alert: Spike Detected!" : "Status: Normal Pattern";
    COLORREF anomClr = (state->anomalyDetector.lastEventCount > 0) ? COLOR_RED : COLOR_GREEN;
    Charts_DrawStatCard(hdc, rcCard3, "TRAFFIC ANOMALIES", anomCountStr, anomSub,
                        NULL, 0, anomClr);

    /* Card 4: Service Availability */
    RECT rcCard4;
    rcCard4.left = rcCard3.right + cardGap;
    rcCard4.right = rcCard4.left + cardWidth;
    rcCard4.top = contentTop;
    rcCard4.bottom = rcCard4.top + cardHeight;

    int upCount = 0;
    for (int i = 0; i < state->serviceCount; i++) {
        if (state->services[i].isUp) upCount++;
    }
    char availStr[32], availSub[64];
    snprintf(availStr, sizeof(availStr), "%d / %d UP", upCount, state->serviceCount);
    double pct = (state->serviceCount > 0) ? ((double)upCount / state->serviceCount * 100.0) : 100.0;
    snprintf(availSub, sizeof(availSub), "Availability: %.1f%%", pct);
    COLORREF svcClr = (upCount == state->serviceCount) ? COLOR_GREEN : ((upCount > 0) ? COLOR_YELLOW : COLOR_RED);
    Charts_DrawStatCard(hdc, rcCard4, "SERVICE REACHABILITY", availStr, availSub,
                        NULL, 0, svcClr);

    /* 3. Middle Section: Traffic Line Chart (65% width) + Anomaly Box (35% width) */
    int midTop = rcCard1.bottom + 12;
    int midHeight = 220;
    int chartWidth = (int)(availableWidth * 0.65);
    int anomBoxWidth = availableWidth - chartWidth - cardGap;

    RECT rcChart;
    rcChart.left = rect.left + 12;
    rcChart.right = rcChart.left + chartWidth;
    rcChart.top = midTop;
    rcChart.bottom = rcChart.top + midHeight;
    Charts_DrawLineChart(hdc, rcChart, state->inHistory, state->outHistory,
                        state->historyCount, state->peakInRate, state->peakOutRate,
                        "NETWORK TRAFFIC TELEMETRY SPECTRUM", true);

    /* Anomaly Box */
    RECT rcAnomBox;
    rcAnomBox.left = rcChart.right + cardGap;
    rcAnomBox.right = rcAnomBox.left + anomBoxWidth;
    rcAnomBox.top = midTop;
    rcAnomBox.bottom = rcAnomBox.top + midHeight;
    Charts_DrawRoundedPanel(hdc, rcAnomBox, COLOR_CARD, COLOR_CARD_BORDER, 10);

    /* Anomaly Box Content */
    RECT anomTitle = rcAnomBox;
    anomTitle.left += 16;
    anomTitle.top += 12;
    anomTitle.right -= 16;
    anomTitle.bottom = anomTitle.top + 20;

    HFONT hSubHeaderFont = CreateFontA(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                      DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                      CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldF = SelectObject(hdc, hSubHeaderFont);
    SetTextColor(hdc, COLOR_TEXT_WHITE);
    DrawTextA(hdc, "ANOMALY DETECTION ENGINE", -1, &anomTitle, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* Status badge */
    RECT badgeRect;
    badgeRect.right = rcAnomBox.right - 16;
    badgeRect.left = badgeRect.right - 90;
    badgeRect.top = rcAnomBox.top + 10;
    badgeRect.bottom = badgeRect.top + 20;

    const char *anomBadgeText = (state->anomalyDetector.sampleCount < ANOMALY_WARMUP_SAMPLES) ? "WARMING UP" :
                                ((state->anomalyDetector.lastEventCount > 0) ? "ALERT ACTIVE" : "NORMAL");
    COLORREF anomBadgeClr = (state->anomalyDetector.sampleCount < ANOMALY_WARMUP_SAMPLES) ? COLOR_YELLOW :
                            ((state->anomalyDetector.lastEventCount > 0) ? COLOR_RED : COLOR_GREEN);
    Charts_DrawBadge(hdc, badgeRect, anomBadgeText, anomBadgeClr, COLOR_CARD, anomBadgeClr);

    /* Engine statistics lines */
    HFONT hTextFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                 DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                 CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hTextFont);

    char statLine1[128], statLine2[128], statLine3[128];
    snprintf(statLine1, sizeof(statLine1), "Rolling Avg: In: %.1f KB/s | Out: %.1f KB/s",
             state->anomalyDetector.inMovingAvg, state->anomalyDetector.outMovingAvg);
    snprintf(statLine2, sizeof(statLine2), "Std Dev Z-Score: In: %.2f | Out: %.2f",
             state->anomalyDetector.inStdDev, state->anomalyDetector.outStdDev);
    snprintf(statLine3, sizeof(statLine3), "Alert Thresholds: In: %.0f K | Out: %.0f K (Spike: %.1fx)",
             state->anomalyDetector.config.inThresholdKBps, state->anomalyDetector.config.outThresholdKBps,
             state->anomalyDetector.config.spikeMultiplier);

    RECT line1Rect = rcAnomBox;
    line1Rect.left += 16;
    line1Rect.right -= 16;
    line1Rect.top += 40;
    line1Rect.bottom = line1Rect.top + 18;
    SetTextColor(hdc, COLOR_TEXT_LIGHT);
    DrawTextA(hdc, statLine1, -1, &line1Rect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    RECT line2Rect = line1Rect;
    line2Rect.top += 20;
    line2Rect.bottom = line2Rect.top + 18;
    DrawTextA(hdc, statLine2, -1, &line2Rect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    RECT line3Rect = line2Rect;
    line3Rect.top += 20;
    line3Rect.bottom = line3Rect.top + 18;
    DrawTextA(hdc, statLine3, -1, &line3Rect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* Recent alerts box */
    RECT alertBoxRect = rcAnomBox;
    alertBoxRect.left += 16;
    alertBoxRect.right -= 16;
    alertBoxRect.top = line3Rect.bottom + 10;
    alertBoxRect.bottom = rcAnomBox.bottom - 12;
    Charts_DrawPanel(hdc, alertBoxRect, COLOR_SIDEBAR, COLOR_CARD_BORDER);

    RECT alertTitleRect = alertBoxRect;
    alertTitleRect.left += 8;
    alertTitleRect.top += 6;
    alertTitleRect.bottom = alertTitleRect.top + 16;
    SetTextColor(hdc, COLOR_TEXT_MUTED);
    DrawTextA(hdc, "Recent Anomaly Incidents:", -1, &alertTitleRect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    if (state->anomalyDetector.historyTotal == 0) {
        RECT noAlertRect = alertBoxRect;
        noAlertRect.top += 26;
        noAlertRect.bottom = alertBoxRect.bottom - 6;
        noAlertRect.left += 8;
        SetTextColor(hdc, COLOR_GREEN);
        DrawTextA(hdc, "✓ No traffic spikes detected. Baseline is healthy.", -1, &noAlertRect, DT_LEFT | DT_TOP | DT_SINGLELINE);
    } else {
        int count = state->anomalyDetector.historyTotal;
        int maxItems = 2;
        int start = (count > maxItems) ? count - maxItems : 0;
        int itemY = alertBoxRect.top + 24;

        for (int i = count - 1; i >= start; i--) {
            int idx = i % ANOMALY_MAX_HISTORY;
            AnomalyEvent *ev = &state->anomalyDetector.history[idx];

            RECT itemRect = alertBoxRect;
            itemRect.left += 8;
            itemRect.right -= 8;
            itemRect.top = itemY;
            itemRect.bottom = itemY + 16;

            char alertMsg[128];
            const char *shortTime = (strlen(ev->timestamp) > 11) ? (ev->timestamp + 11) : ev->timestamp;
            snprintf(alertMsg, sizeof(alertMsg), "[%s] %s: %.1f KB/s", shortTime, anomaly_type_name(ev->type), ev->observedRate);

            SetTextColor(hdc, COLOR_YELLOW);
            DrawTextA(hdc, alertMsg, -1, &itemRect, DT_LEFT | DT_TOP | DT_SINGLELINE);
            itemY += 18;
        }
    }

    /* 4. Bottom Section: Service Monitoring Table (60%) + System Summary (40%) */
    int botTop = rcChart.bottom + 12;
    int botHeight = rect.bottom - botTop - 12;
    if (botHeight < 160) botHeight = 160;

    int svcTableW = (int)(availableWidth * 0.60);
    int sysSumW = availableWidth - svcTableW - cardGap;

    /* Service Table Panel */
    RECT rcSvcTable;
    rcSvcTable.left = rect.left + 12;
    rcSvcTable.right = rcSvcTable.left + svcTableW;
    rcSvcTable.top = botTop;
    rcSvcTable.bottom = rcSvcTable.top + botHeight;
    Charts_DrawRoundedPanel(hdc, rcSvcTable, COLOR_CARD, COLOR_CARD_BORDER, 10);

    RECT svcTitle = rcSvcTable;
    svcTitle.left += 16;
    svcTitle.top += 12;
    svcTitle.bottom = svcTitle.top + 20;
    SelectObject(hdc, hSubHeaderFont);
    SetTextColor(hdc, COLOR_TEXT_WHITE);
    DrawTextA(hdc, "TCP SERVICE AVAILABILITY (ACTIVE TARGETS)", -1, &svcTitle, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* Table Header */
    int thY = rcSvcTable.top + 36;
    RECT thRect = rcSvcTable;
    thRect.left += 16;
    thRect.right -= 16;
    thRect.top = thY;
    thRect.bottom = thY + 18;
    Charts_DrawPanel(hdc, thRect, COLOR_SIDEBAR, COLOR_CARD_BORDER);

    SelectObject(hdc, hTextFont);
    SetTextColor(hdc, COLOR_TEXT_MUTED);

    RECT colTarget = thRect; colTarget.left += 8; colTarget.right = colTarget.left + 180;
    DrawTextA(hdc, "Service / Target", -1, &colTarget, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT colPort = colTarget; colPort.left = colTarget.right; colPort.right = colPort.left + 50;
    DrawTextA(hdc, "Port", -1, &colPort, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT colStatus = colPort; colStatus.left = colPort.right; colStatus.right = colStatus.left + 70;
    DrawTextA(hdc, "Status", -1, &colStatus, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT colLatency = colStatus; colLatency.left = colStatus.right; colLatency.right = colLatency.left + 80;
    DrawTextA(hdc, "Latency", -1, &colLatency, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT colAvail = colLatency; colAvail.left = colLatency.right; colAvail.right = thRect.right - 8;
    DrawTextA(hdc, "Availability", -1, &colAvail, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* Table Rows */
    int rowY = thY + 22;
    int maxRows = (rcSvcTable.bottom - rowY - 10) / 24;
    int limit = (state->serviceCount > maxRows) ? maxRows : state->serviceCount;

    for (int i = 0; i < limit; i++) {
        ServiceEndpoint *ep = &state->services[i];
        int checks, succ, fail, outages;
        double downtime, avail;
        service_get_summary(ep, &checks, &succ, &fail, &outages, &downtime, &avail);

        RECT rowRect = rcSvcTable;
        rowRect.left += 16;
        rowRect.right -= 16;
        rowRect.top = rowY;
        rowRect.bottom = rowY + 22;

        COLORREF rowBg = (i % 2 == 0) ? COLOR_CARD : RGB(34, 46, 68);
        Charts_DrawPanel(hdc, rowRect, rowBg, COLOR_CARD_BORDER);

        /* Target Name */
        RECT rTarget = rowRect; rTarget.left += 8; rTarget.right = rTarget.left + 180;
        SetTextColor(hdc, COLOR_TEXT_WHITE);
        DrawTextA(hdc, ep->label[0] ? ep->label : ep->hostname, -1, &rTarget, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        /* Port */
        RECT rPort = rTarget; rPort.left = rTarget.right; rPort.right = rPort.left + 50;
        char portStr[16]; snprintf(portStr, sizeof(portStr), "%d", ep->port);
        SetTextColor(hdc, COLOR_TEXT_MUTED);
        DrawTextA(hdc, portStr, -1, &rPort, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        /* Status Badge */
        RECT rStatus = rPort; rStatus.left = rPort.right; rStatus.right = rStatus.left + 55;
        rStatus.top += 2; rStatus.bottom -= 2;
        const char *stText = ep->isUp ? "UP" : "DOWN";
        COLORREF stColor = ep->isUp ? COLOR_GREEN : COLOR_RED;
        Charts_DrawBadge(hdc, rStatus, stText, stColor, COLOR_SIDEBAR, stColor);

        /* Latency */
        RECT rLat = rStatus; rLat.left = rStatus.right + 15; rLat.right = rLat.left + 80;
        rLat.top = rowRect.top; rLat.bottom = rowRect.bottom;
        char latStr[32]; snprintf(latStr, sizeof(latStr), "%.1f ms", ep->lastCheckMs);
        SetTextColor(hdc, COLOR_TEXT_LIGHT);
        DrawTextA(hdc, latStr, -1, &rLat, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        /* Availability Pct */
        RECT rAv = rLat; rAv.left = rLat.right; rAv.right = rowRect.right - 8;
        char avStr[32]; snprintf(avStr, sizeof(avStr), "%.1f%%", avail);
        SetTextColor(hdc, (avail >= 99.0) ? COLOR_GREEN : ((avail >= 90.0) ? COLOR_YELLOW : COLOR_RED));
        DrawTextA(hdc, avStr, -1, &rAv, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        rowY += 24;
    }

    /* System Summary Panel */
    RECT rcSysSum;
    rcSysSum.left = rcSvcTable.right + cardGap;
    rcSysSum.right = rcSysSum.left + sysSumW;
    rcSysSum.top = botTop;
    rcSysSum.bottom = rcSysSum.top + botHeight;
    Charts_DrawRoundedPanel(hdc, rcSysSum, COLOR_CARD, COLOR_CARD_BORDER, 10);

    RECT sumTitle = rcSysSum;
    sumTitle.left += 16;
    sumTitle.top += 12;
    sumTitle.bottom = sumTitle.top + 20;
    SelectObject(hdc, hSubHeaderFont);
    SetTextColor(hdc, COLOR_TEXT_WHITE);
    DrawTextA(hdc, "SYSTEM SUMMARY & INTERFACE", -1, &sumTitle, DT_LEFT | DT_TOP | DT_SINGLELINE);

    char durStr[32];
    FormatDurationReadable(state->elapsedSec, durStr, sizeof(durStr));

    const char *labels[] = {
        "Monitoring Duration:",
        "Network State:",
        "Active Adapter:",
        "Telemetry Samples:",
        "Active Alerts:"
    };

    char valDur[64], valNet[64], valAdp[64], valSmp[64], valAlr[64];
    snprintf(valDur, sizeof(valDur), "%s (%.0f s)", durStr, state->elapsedSec);
    snprintf(valNet, sizeof(valNet), "%s", "CONNECTED (Normal)");
    snprintf(valAdp, sizeof(valAdp), "%s", state->primaryAdapterDesc[0] ? state->primaryAdapterDesc : "Ethernet / Wi-Fi");
    snprintf(valSmp, sizeof(valSmp), "%d Cycles", state->totalSamplesTaken);
    snprintf(valAlr, sizeof(valAlr), "%d Active Alerts", state->anomalyDetector.lastEventCount);

    const char *vals[] = { valDur, valNet, valAdp, valSmp, valAlr };

    int sY = rcSysSum.top + 40;
    SelectObject(hdc, hTextFont);
    for (int k = 0; k < 5; k++) {
        RECT rLbl = rcSysSum;
        rLbl.left += 16;
        rLbl.right = rLbl.left + 140;
        rLbl.top = sY;
        rLbl.bottom = sY + 20;
        SetTextColor(hdc, COLOR_TEXT_MUTED);
        DrawTextA(hdc, labels[k], -1, &rLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rVal = rLbl;
        rVal.left = rLbl.right;
        rVal.right = rcSysSum.right - 16;
        SetTextColor(hdc, (k == 1) ? COLOR_GREEN : ((k == 4 && state->anomalyDetector.lastEventCount > 0) ? COLOR_RED : COLOR_TEXT_WHITE));
        DrawTextA(hdc, vals[k], -1, &rVal, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        sY += 24;
    }

    SelectObject(hdc, oldF);
    DeleteObject(hSubHeaderFont);
    DeleteObject(hTextFont);
}

/* ==========================================================================
 * SCREEN 2: LIVE TRAFFIC MONITOR
 * ========================================================================== */
void Dashboard_RenderLiveTraffic(HDC hdc, RECT rect, AppState *state)
{
    RECT hdrRect = rect;
    hdrRect.bottom = hdrRect.top + 70;
    Dashboard_RenderHeader(hdc, hdrRect, state);

    int contentTop = hdrRect.bottom + 12;
    int availableWidth = rect.right - rect.left - 24;

    /* Metric Cards */
    int cardGap = 12;
    int cardWidth = (availableWidth - (cardGap * 3)) / 4;
    int cardHeight = 84;

    char inRateStr[32], outRateStr[32], inTotalStr[32], outTotalStr[32];
    FormatRateReadable(state->trafficStats.aggregateInKBps, inRateStr, sizeof(inRateStr));
    FormatRateReadable(state->trafficStats.aggregateOutKBps, outRateStr, sizeof(outRateStr));
    FormatBytesReadable(state->trafficStats.totalInBytes, inTotalStr, sizeof(inTotalStr));
    FormatBytesReadable(state->trafficStats.totalOutBytes, outTotalStr, sizeof(outTotalStr));

    char subIn[64], subOut[64], subAvgIn[64], subAvgOut[64];
    snprintf(subIn, sizeof(subIn), "Peak: %.1f KB/s", state->peakInRate);
    snprintf(subOut, sizeof(subOut), "Peak: %.1f KB/s", state->peakOutRate);
    snprintf(subAvgIn, sizeof(subAvgIn), "Avg: %.1f KB/s", state->summary.avgInKBps);
    snprintf(subAvgOut, sizeof(subAvgOut), "Avg: %.1f KB/s", state->summary.avgOutKBps);

    RECT rc1 = { rect.left + 12, contentTop, rect.left + 12 + cardWidth, contentTop + cardHeight };
    Charts_DrawStatCard(hdc, rc1, "DOWNLOAD SPEED", inRateStr, subIn, state->inHistory, state->historyCount, COLOR_BCYAN);

    RECT rc2 = { rc1.right + cardGap, contentTop, rc1.right + cardGap + cardWidth, contentTop + cardHeight };
    Charts_DrawStatCard(hdc, rc2, "UPLOAD SPEED", outRateStr, subOut, state->outHistory, state->historyCount, COLOR_BBLUE);

    RECT rc3 = { rc2.right + cardGap, contentTop, rc2.right + cardGap + cardWidth, contentTop + cardHeight };
    Charts_DrawStatCard(hdc, rc3, "TOTAL DOWNLOADED", inTotalStr, subAvgIn, NULL, 0, COLOR_GREEN);

    RECT rc4 = { rc3.right + cardGap, contentTop, rc3.right + cardGap + cardWidth, contentTop + cardHeight };
    Charts_DrawStatCard(hdc, rc4, "TOTAL UPLOADED", outTotalStr, subAvgOut, NULL, 0, COLOR_YELLOW);

    /* Full-width Line Chart */
    RECT chartRect;
    chartRect.left = rect.left + 12;
    chartRect.right = rect.right - 12;
    chartRect.top = rc1.bottom + 14;
    chartRect.bottom = rect.bottom - 14;

    Charts_DrawLineChart(hdc, chartRect, state->inHistory, state->outHistory,
                        state->historyCount, state->peakInRate, state->peakOutRate,
                        "LIVE BANDWIDTH SPECTRUM & SCROLLING LINE GRAPH", true);
}

/* ==========================================================================
 * SCREEN 3: ANOMALY DETECTION SCREEN
 * ========================================================================== */
void Dashboard_RenderAnomalies(HDC hdc, RECT rect, AppState *state)
{
    RECT hdrRect = rect;
    hdrRect.bottom = hdrRect.top + 70;
    Dashboard_RenderHeader(hdc, hdrRect, state);

    int contentTop = hdrRect.bottom + 12;

    /* Overview Panel */
    RECT rcOverview;
    rcOverview.left = rect.left + 12;
    rcOverview.right = rect.right - 12;
    rcOverview.top = contentTop;
    rcOverview.bottom = rcOverview.top + 76;
    Charts_DrawRoundedPanel(hdc, rcOverview, COLOR_CARD, COLOR_CARD_BORDER, 8);

    HFONT hTitleFont = CreateFontA(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldF = SelectObject(hdc, hTitleFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COLOR_TEXT_WHITE);

    RECT tR = rcOverview; tR.left += 16; tR.top += 10; tR.bottom = tR.top + 18;
    DrawTextA(hdc, "STATISTICAL ANOMALY DETECTION ENGINE STATUS", -1, &tR, DT_LEFT | DT_TOP | DT_SINGLELINE);

    HFONT hTextFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                 DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                 CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hTextFont);
    SetTextColor(hdc, COLOR_TEXT_MUTED);

    char descBuf[256];
    snprintf(descBuf, sizeof(descBuf),
             "Moving Average: In=%.1f KB/s, Out=%.1f KB/s | StdDev: In=%.2f, Out=%.2f | Thresholds: In=%.0f KB/s, Out=%.0f KB/s (%.1fx Spike Mult)",
             state->anomalyDetector.inMovingAvg, state->anomalyDetector.outMovingAvg,
             state->anomalyDetector.inStdDev, state->anomalyDetector.outStdDev,
             state->anomalyDetector.config.inThresholdKBps, state->anomalyDetector.config.outThresholdKBps,
             state->anomalyDetector.config.spikeMultiplier);

    RECT dR = rcOverview; dR.left += 16; dR.top += 32; dR.bottom = dR.top + 18;
    DrawTextA(hdc, descBuf, -1, &dR, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* Anomaly Table */
    RECT rcTable;
    rcTable.left = rect.left + 12;
    rcTable.right = rect.right - 12;
    rcTable.top = rcOverview.bottom + 12;
    rcTable.bottom = rect.bottom - 12;
    Charts_DrawRoundedPanel(hdc, rcTable, COLOR_CARD, COLOR_CARD_BORDER, 8);

    /* Table Header */
    RECT thRect = rcTable;
    thRect.left += 14; thRect.right -= 14; thRect.top += 14; thRect.bottom = thRect.top + 24;
    Charts_DrawPanel(hdc, thRect, COLOR_SIDEBAR, COLOR_CARD_BORDER);

    SetTextColor(hdc, COLOR_TEXT_MUTED);
    RECT c1 = thRect; c1.left += 10; c1.right = c1.left + 140;
    DrawTextA(hdc, "Timestamp", -1, &c1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c2 = c1; c2.left = c1.right; c2.right = c2.left + 180;
    DrawTextA(hdc, "Classification", -1, &c2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c3 = c2; c3.left = c2.right; c3.right = c3.left + 120;
    DrawTextA(hdc, "Observed Rate", -1, &c3, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c4 = c3; c4.left = c3.right; c4.right = c4.left + 120;
    DrawTextA(hdc, "Threshold", -1, &c4, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c5 = c4; c5.left = c4.right; c5.right = thRect.right - 10;
    DrawTextA(hdc, "Severity / Action", -1, &c5, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* Rows */
    int rY = thRect.bottom + 4;
    int maxRows = (rcTable.bottom - rY - 10) / 24;
    int totalEvents = state->anomalyDetector.historyTotal;

    if (totalEvents == 0) {
        RECT emptyRect = rcTable;
        emptyRect.top = rY + 20;
        emptyRect.bottom = emptyRect.top + 30;
        SetTextColor(hdc, COLOR_GREEN);
        DrawTextA(hdc, "✓ No anomaly events recorded. Traffic levels are operating strictly within baseline bounds.", -1, &emptyRect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else {
        int start = (totalEvents > maxRows) ? (totalEvents - maxRows) : 0;
        for (int i = totalEvents - 1; i >= start; i--) {
            int idx = i % ANOMALY_MAX_HISTORY;
            AnomalyEvent *ev = &state->anomalyDetector.history[idx];

            RECT rowR = rcTable;
            rowR.left += 14; rowR.right -= 14; rowR.top = rY; rowR.bottom = rY + 22;
            COLORREF rowBg = (i % 2 == 0) ? COLOR_CARD : RGB(34, 46, 68);
            Charts_DrawPanel(hdc, rowR, rowBg, COLOR_CARD_BORDER);

            /* Timestamp */
            RECT rcT = rowR; rcT.left += 10; rcT.right = rcT.left + 140;
            SetTextColor(hdc, COLOR_TEXT_LIGHT);
            DrawTextA(hdc, ev->timestamp, -1, &rcT, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            /* Class */
            RECT rcC = rcT; rcC.left = rcT.right; rcC.right = rcC.left + 180;
            SetTextColor(hdc, COLOR_TEXT_WHITE);
            DrawTextA(hdc, anomaly_type_name(ev->type), -1, &rcC, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            /* Observed */
            RECT rcO = rcC; rcO.left = rcC.right; rcO.right = rcO.left + 120;
            char obsStr[32]; snprintf(obsStr, sizeof(obsStr), "%.1f KB/s", ev->observedRate);
            SetTextColor(hdc, COLOR_BCYAN);
            DrawTextA(hdc, obsStr, -1, &rcO, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            /* Threshold */
            RECT rcTh = rcO; rcTh.left = rcO.right; rcTh.right = rcTh.left + 120;
            char thStr[32]; snprintf(thStr, sizeof(thStr), "%.1f KB/s", ev->threshold);
            SetTextColor(hdc, COLOR_TEXT_MUTED);
            DrawTextA(hdc, thStr, -1, &rcTh, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            /* Severity Badge */
            RECT rcSev = rcTh; rcSev.left = rcTh.right; rcSev.right = rcSev.left + 80;
            rcSev.top += 2; rcSev.bottom -= 2;
            bool isCrit = (ev->type == ANOMALY_IN_THRESHOLD || ev->type == ANOMALY_OUT_THRESHOLD);
            const char *sevTxt = isCrit ? "CRITICAL" : "WARNING";
            COLORREF sevClr = isCrit ? COLOR_RED : COLOR_YELLOW;
            Charts_DrawBadge(hdc, rcSev, sevTxt, sevClr, COLOR_SIDEBAR, sevClr);

            rY += 24;
        }
    }

    SelectObject(hdc, oldF);
    DeleteObject(hTitleFont);
    DeleteObject(hTextFont);
}

/* ==========================================================================
 * SCREEN 4: SERVICE MONITORING SCREEN
 * ========================================================================== */
void Dashboard_RenderServices(HDC hdc, RECT rect, AppState *state)
{
    RECT hdrRect = rect;
    hdrRect.bottom = hdrRect.top + 70;
    Dashboard_RenderHeader(hdc, hdrRect, state);

    int contentTop = hdrRect.bottom + 12;

    /* Top Action Bar */
    RECT rcAction;
    rcAction.left = rect.left + 12;
    rcAction.right = rect.right - 12;
    rcAction.top = contentTop;
    rcAction.bottom = rcAction.top + 50;
    Charts_DrawRoundedPanel(hdc, rcAction, COLOR_CARD, COLOR_CARD_BORDER, 8);

    /* Buttons inside Action Bar */
    RECT btnProbe;
    btnProbe.left = rcAction.left + 14;
    btnProbe.right = btnProbe.left + 180;
    btnProbe.top = rcAction.top + 10;
    btnProbe.bottom = btnProbe.top + 30;
    g_buttons.rcProbeServices = btnProbe;
    Dashboard_DrawButton(hdc, btnProbe, "Probe All Targets Now", COLOR_SIDEBAR, COLOR_BCYAN, COLOR_CYAN, false);

    RECT btnAdd;
    btnAdd.left = btnProbe.right + 12;
    btnAdd.right = btnAdd.left + 160;
    btnAdd.top = btnProbe.top;
    btnAdd.bottom = btnProbe.bottom;
    g_buttons.rcAddService = btnAdd;
    Dashboard_DrawButton(hdc, btnAdd, "+ Add Endpoint", COLOR_SIDEBAR, COLOR_GREEN, COLOR_GREEN, false);

    RECT btnDel;
    btnDel.left = btnAdd.right + 12;
    btnDel.right = btnDel.left + 160;
    btnDel.top = btnProbe.top;
    btnDel.bottom = btnProbe.bottom;
    g_buttons.rcDeleteService = btnDel;
    Dashboard_DrawButton(hdc, btnDel, "- Remove Endpoint", COLOR_SIDEBAR, COLOR_RED, COLOR_RED, false);

    /* Table */
    RECT rcTable;
    rcTable.left = rect.left + 12;
    rcTable.right = rect.right - 12;
    rcTable.top = rcAction.bottom + 12;
    rcTable.bottom = rect.bottom - 12;
    Charts_DrawRoundedPanel(hdc, rcTable, COLOR_CARD, COLOR_CARD_BORDER, 8);

    /* Header */
    RECT thRect = rcTable;
    thRect.left += 14; thRect.right -= 14; thRect.top += 14; thRect.bottom = thRect.top + 24;
    Charts_DrawPanel(hdc, thRect, COLOR_SIDEBAR, COLOR_CARD_BORDER);

    HFONT hFont = CreateFontA(-11, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldF = SelectObject(hdc, hFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COLOR_TEXT_MUTED);

    RECT c1 = thRect; c1.left += 8; c1.right = c1.left + 40;
    DrawTextA(hdc, "#", -1, &c1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c2 = c1; c2.left = c1.right; c2.right = c2.left + 180;
    DrawTextA(hdc, "Target Label", -1, &c2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c3 = c2; c3.left = c2.right; c3.right = c3.left + 180;
    DrawTextA(hdc, "Hostname / IP", -1, &c3, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c4 = c3; c4.left = c3.right; c4.right = c4.left + 60;
    DrawTextA(hdc, "Port", -1, &c4, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c5 = c4; c5.left = c4.right; c5.right = c5.left + 75;
    DrawTextA(hdc, "Status", -1, &c5, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c6 = c5; c6.left = c5.right; c6.right = c6.left + 85;
    DrawTextA(hdc, "Latency", -1, &c6, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c7 = c6; c7.left = c6.right; c7.right = c7.left + 65;
    DrawTextA(hdc, "Fails", -1, &c7, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c8 = c7; c8.left = c7.right; c8.right = thRect.right - 8;
    DrawTextA(hdc, "Availability %", -1, &c8, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* Rows */
    int rY = thRect.bottom + 4;
    HFONT hRowFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hRowFont);

    for (int i = 0; i < state->serviceCount; i++) {
        ServiceEndpoint *ep = &state->services[i];
        int checks, succ, fail, outages;
        double downtime, avail;
        service_get_summary(ep, &checks, &succ, &fail, &outages, &downtime, &avail);

        RECT rR = rcTable;
        rR.left += 14; rR.right -= 14; rR.top = rY; rR.bottom = rY + 24;
        COLORREF rBg = (i % 2 == 0) ? COLOR_CARD : RGB(34, 46, 68);
        Charts_DrawPanel(hdc, rR, rBg, COLOR_CARD_BORDER);

        char numStr[16]; snprintf(numStr, sizeof(numStr), "%d", i + 1);
        RECT rcNum = rR; rcNum.left += 8; rcNum.right = rcNum.left + 40;
        SetTextColor(hdc, COLOR_TEXT_MUTED);
        DrawTextA(hdc, numStr, -1, &rcNum, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rcLbl = rcNum; rcLbl.left = rcNum.right; rcLbl.right = rcLbl.left + 180;
        SetTextColor(hdc, COLOR_TEXT_WHITE);
        DrawTextA(hdc, ep->label, -1, &rcLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rcHost = rcLbl; rcHost.left = rcLbl.right; rcHost.right = rcHost.left + 180;
        SetTextColor(hdc, COLOR_TEXT_LIGHT);
        DrawTextA(hdc, ep->hostname, -1, &rcHost, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rcP = rcHost; rcP.left = rcHost.right; rcP.right = rcP.left + 60;
        char pStr[16]; snprintf(pStr, sizeof(pStr), "%d", ep->port);
        SetTextColor(hdc, COLOR_TEXT_MUTED);
        DrawTextA(hdc, pStr, -1, &rcP, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rcSt = rcP; rcSt.left = rcP.right; rcSt.right = rcSt.left + 55;
        rcSt.top += 2; rcSt.bottom -= 2;
        const char *sTxt = ep->isUp ? "UP" : "DOWN";
        COLORREF sClr = ep->isUp ? COLOR_GREEN : COLOR_RED;
        Charts_DrawBadge(hdc, rcSt, sTxt, sClr, COLOR_SIDEBAR, sClr);

        RECT rcLat = rcSt; rcLat.left = rcSt.right + 20; rcLat.right = rcLat.left + 85;
        rcLat.top = rR.top; rcLat.bottom = rR.bottom;
        char lStr[32]; snprintf(lStr, sizeof(lStr), "%.1f ms", ep->lastCheckMs);
        SetTextColor(hdc, COLOR_TEXT_LIGHT);
        DrawTextA(hdc, lStr, -1, &rcLat, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rcF = rcLat; rcF.left = rcLat.right; rcF.right = rcF.left + 65;
        char fStr[16]; snprintf(fStr, sizeof(fStr), "%d", ep->consecutiveFailures);
        SetTextColor(hdc, (ep->consecutiveFailures > 0) ? COLOR_RED : COLOR_TEXT_MUTED);
        DrawTextA(hdc, fStr, -1, &rcF, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rcAv = rcF; rcAv.left = rcF.right; rcAv.right = rR.right - 8;
        char aStr[32]; snprintf(aStr, sizeof(aStr), "%.2f%%", avail);
        SetTextColor(hdc, (avail >= 99.0) ? COLOR_GREEN : ((avail >= 90.0) ? COLOR_YELLOW : COLOR_RED));
        DrawTextA(hdc, aStr, -1, &rcAv, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        rY += 26;
    }

    SelectObject(hdc, oldF);
    DeleteObject(hFont);
    DeleteObject(hRowFont);
}

/* ==========================================================================
 * SCREEN 5: DOWNTIME ANALYSIS SCREEN
 * ========================================================================== */
void Dashboard_RenderDowntime(HDC hdc, RECT rect, AppState *state)
{
    RECT hdrRect = rect;
    hdrRect.bottom = hdrRect.top + 70;
    Dashboard_RenderHeader(hdc, hdrRect, state);

    int contentTop = hdrRect.bottom + 12;
    int availableWidth = rect.right - rect.left - 24;

    /* Metrics Summary Cards */
    int cardGap = 12;
    int cardWidth = (availableWidth - (cardGap * 3)) / 4;
    int cardHeight = 84;

    int totalChecks = 0, totalSuccess = 0, totalFails = 0, totalOutages = 0;
    double totalDowntimeSec = 0.0;
    for (int i = 0; i < state->serviceCount; i++) {
        totalChecks += state->services[i].totalChecks;
        totalSuccess += state->services[i].successCount;
        totalFails += state->services[i].failCount;
        totalOutages += state->services[i].outageCount;
        totalDowntimeSec += state->services[i].totalDowntimeSec;
    }

    double overallUptime = (totalChecks > 0) ? ((double)totalSuccess / (double)totalChecks * 100.0) : 100.0;

    char durStr[32]; FormatDurationReadable(state->elapsedSec, durStr, sizeof(durStr));
    char dtStr[32]; FormatDurationReadable(totalDowntimeSec, dtStr, sizeof(dtStr));
    char upStr[32]; snprintf(upStr, sizeof(upStr), "%.2f%%", overallUptime);
    char outStr[32]; snprintf(outStr, sizeof(outStr), "%d Incidents", totalOutages);
    char chkStr[32]; snprintf(chkStr, sizeof(chkStr), "%d Succ / %d Fail", totalSuccess, totalFails);

    RECT rc1 = { rect.left + 12, contentTop, rect.left + 12 + cardWidth, contentTop + cardHeight };
    Charts_DrawStatCard(hdc, rc1, "OVERALL UPTIME", upStr, "Fleet Availability", NULL, 0, (overallUptime >= 99.0) ? COLOR_GREEN : COLOR_YELLOW);

    RECT rc2 = { rc1.right + cardGap, contentTop, rc1.right + cardGap + cardWidth, contentTop + cardHeight };
    Charts_DrawStatCard(hdc, rc2, "TOTAL DOWNTIME", dtStr, "Accumulated Outage", NULL, 0, (totalDowntimeSec > 0) ? COLOR_RED : COLOR_GREEN);

    RECT rc3 = { rc2.right + cardGap, contentTop, rc2.right + cardGap + cardWidth, contentTop + cardHeight };
    Charts_DrawStatCard(hdc, rc3, "OUTAGE INCIDENTS", outStr, "Recorded Failovers", NULL, 0, COLOR_YELLOW);

    RECT rc4 = { rc3.right + cardGap, contentTop, rc3.right + cardGap + cardWidth, contentTop + cardHeight };
    Charts_DrawStatCard(hdc, rc4, "TCP CHECK RESULTS", chkStr, "Probes Dispatched", NULL, 0, COLOR_BCYAN);

    /* Outage Incident History Table */
    RECT rcTable;
    rcTable.left = rect.left + 12;
    rcTable.right = rect.right - 12;
    rcTable.top = rc1.bottom + 14;
    rcTable.bottom = rect.bottom - 12;
    Charts_DrawRoundedPanel(hdc, rcTable, COLOR_CARD, COLOR_CARD_BORDER, 8);

    RECT thRect = rcTable;
    thRect.left += 14; thRect.right -= 14; thRect.top += 14; thRect.bottom = thRect.top + 24;
    Charts_DrawPanel(hdc, thRect, COLOR_SIDEBAR, COLOR_CARD_BORDER);

    HFONT hFont = CreateFontA(-11, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldF = SelectObject(hdc, hFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COLOR_TEXT_MUTED);

    RECT c1 = thRect; c1.left += 10; c1.right = c1.left + 200;
    DrawTextA(hdc, "Service Target", -1, &c1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c2 = c1; c2.left = c1.right; c2.right = c2.left + 180;
    DrawTextA(hdc, "Outage Start Time", -1, &c2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c3 = c2; c3.left = c2.right; c3.right = c3.left + 180;
    DrawTextA(hdc, "Outage Recovery Time", -1, &c3, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c4 = c3; c4.left = c3.right; c4.right = c4.left + 120;
    DrawTextA(hdc, "Duration", -1, &c4, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT c5 = c4; c5.left = c4.right; c5.right = thRect.right - 10;
    DrawTextA(hdc, "Incident Status", -1, &c5, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    int rY = thRect.bottom + 4;
    int rowsRendered = 0;

    HFONT hRowFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hRowFont);

    for (int i = 0; i < state->serviceCount; i++) {
        ServiceEndpoint *ep = &state->services[i];
        for (int j = 0; j < ep->outageCount; j++) {
            OutageRecord *o = &ep->outages[j];

            RECT rR = rcTable;
            rR.left += 14; rR.right -= 14; rR.top = rY; rR.bottom = rY + 24;
            Charts_DrawPanel(hdc, rR, (rowsRendered % 2 == 0) ? COLOR_CARD : RGB(34, 46, 68), COLOR_CARD_BORDER);

            RECT rcT = rR; rcT.left += 10; rcT.right = rcT.left + 200;
            SetTextColor(hdc, COLOR_TEXT_WHITE);
            DrawTextA(hdc, ep->label, -1, &rcT, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            RECT rcS = rcT; rcS.left = rcT.right; rcS.right = rcS.left + 180;
            SetTextColor(hdc, COLOR_TEXT_LIGHT);
            DrawTextA(hdc, o->startTime, -1, &rcS, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            RECT rcE = rcS; rcE.left = rcS.right; rcE.right = rcE.left + 180;
            SetTextColor(hdc, COLOR_TEXT_LIGHT);
            DrawTextA(hdc, o->endTime[0] ? o->endTime : "Ongoing (Active Incident)", -1, &rcE, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            RECT rcD = rcE; rcD.left = rcE.right; rcD.right = rcD.left + 120;
            char dBuf[32]; snprintf(dBuf, sizeof(dBuf), "%.1f sec", o->durationSec);
            SetTextColor(hdc, COLOR_YELLOW);
            DrawTextA(hdc, dBuf, -1, &rcD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            RECT rcSt = rcD; rcSt.left = rcD.right; rcSt.right = rcSt.left + 80;
            rcSt.top += 2; rcSt.bottom -= 2;
            const char *stText = o->ongoing ? "ACTIVE" : "RESOLVED";
            COLORREF stColor = o->ongoing ? COLOR_RED : COLOR_GREEN;
            Charts_DrawBadge(hdc, rcSt, stText, stColor, COLOR_SIDEBAR, stColor);

            rY += 26;
            rowsRendered++;
        }
    }

    if (rowsRendered == 0) {
        RECT emptyRect = rcTable;
        emptyRect.top = rY + 20;
        emptyRect.bottom = emptyRect.top + 30;
        SetTextColor(hdc, COLOR_GREEN);
        DrawTextA(hdc, "✓ No service outages recorded during this session. 100% endpoint reachability maintained.", -1, &emptyRect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    SelectObject(hdc, oldF);
    DeleteObject(hFont);
    DeleteObject(hRowFont);
}

/* ==========================================================================
 * SCREEN 6: REPORTS & LOGS SCREEN
 * ========================================================================== */
void Dashboard_RenderReports(HDC hdc, RECT rect, AppState *state)
{
    RECT hdrRect = rect;
    hdrRect.bottom = hdrRect.top + 70;
    Dashboard_RenderHeader(hdc, hdrRect, state);

    int contentTop = hdrRect.bottom + 12;

    /* Left Panel: Available Log Streams & Buttons (50%) */
    int leftWidth = (rect.right - rect.left - 36) / 2;

    RECT rcLeft;
    rcLeft.left = rect.left + 12;
    rcLeft.right = rcLeft.left + leftWidth;
    rcLeft.top = contentTop;
    rcLeft.bottom = rect.bottom - 12;
    Charts_DrawRoundedPanel(hdc, rcLeft, COLOR_CARD, COLOR_CARD_BORDER, 8);

    HFONT hTitleFont = CreateFontA(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldF = SelectObject(hdc, hTitleFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COLOR_TEXT_WHITE);

    RECT tR = rcLeft; tR.left += 16; tR.top += 14; tR.bottom = tR.top + 20;
    DrawTextA(hdc, "TELEMETRY AUDIT LOGS (RFC 4180 CSV)", -1, &tR, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* Six Interactive Buttons in Left Panel */
    int btnY = rcLeft.top + 45;
    int btnW = leftWidth - 32;
    int btnH = 34;

    RECT b1 = { rcLeft.left + 16, btnY, rcLeft.left + 16 + btnW, btnY + btnH };
    g_buttons.rcViewTrafficLog = b1;
    Dashboard_DrawButton(hdc, b1, "📊  View Traffic Logs (traffic_log.csv)", COLOR_SIDEBAR, COLOR_TEXT_WHITE, COLOR_CYAN, false);

    RECT b2 = { b1.left, b1.bottom + 10, b1.right, b1.bottom + 10 + btnH };
    g_buttons.rcViewAnomalyLog = b2;
    Dashboard_DrawButton(hdc, b2, "⚠️  View Anomaly Logs (anomaly_log.csv)", COLOR_SIDEBAR, COLOR_TEXT_WHITE, COLOR_YELLOW, false);

    RECT b3 = { b2.left, b2.bottom + 10, b2.right, b2.bottom + 10 + btnH };
    g_buttons.rcViewServiceLog = b3;
    Dashboard_DrawButton(hdc, b3, "🌐  View Service Logs (service_log.csv)", COLOR_SIDEBAR, COLOR_TEXT_WHITE, COLOR_BLUE, false);

    RECT b4 = { b3.left, b3.bottom + 10, b3.right, b3.bottom + 10 + btnH };
    g_buttons.rcViewDowntimeLog = b4;
    Dashboard_DrawButton(hdc, b4, "⏱️  View Downtime Reports (downtime_report.csv)", COLOR_SIDEBAR, COLOR_TEXT_WHITE, COLOR_RED, false);

    RECT b5 = { b4.left, b4.bottom + 16, b4.right, b4.bottom + 16 + btnH };
    g_buttons.rcGenerateReport = b5;
    Dashboard_DrawButton(hdc, b5, "📄  Generate Fresh Summary Report (report.txt)", COLOR_CARD, COLOR_BCYAN, COLOR_BCYAN, false);

    RECT b6 = { b5.left, b5.bottom + 10, b5.right, b5.bottom + 10 + btnH };
    g_buttons.rcOpenLogsFolder = b6;
    Dashboard_DrawButton(hdc, b6, "📁  Open 'logs/' Folder in Windows Explorer", COLOR_SIDEBAR, COLOR_GREEN, COLOR_GREEN, false);

    /* Right Panel: Executive Report Preview / Summary */
    RECT rcRight;
    rcRight.left = rcLeft.right + 12;
    rcRight.right = rect.right - 12;
    rcRight.top = contentTop;
    rcRight.bottom = rect.bottom - 12;
    Charts_DrawRoundedPanel(hdc, rcRight, COLOR_CARD, COLOR_CARD_BORDER, 8);

    RECT rTR = rcRight; rTR.left += 16; rTR.top += 14; rTR.bottom = rTR.top + 20;
    DrawTextA(hdc, "EXECUTIVE SUMMARY METRICS", -1, &rTR, DT_LEFT | DT_TOP | DT_SINGLELINE);

    HFONT hFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hFont);
    SetTextColor(hdc, COLOR_TEXT_LIGHT);

    char summaryText[512];
    char timeBuf[32]; FormatDurationReadable(state->elapsedSec, timeBuf, sizeof(timeBuf));
    char inByteBuf[32]; FormatBytesReadable(state->trafficStats.totalInBytes, inByteBuf, sizeof(inByteBuf));
    char outByteBuf[32]; FormatBytesReadable(state->trafficStats.totalOutBytes, outByteBuf, sizeof(outByteBuf));

    snprintf(summaryText, sizeof(summaryText),
             "Monitoring Session Overview:\n\n"
             "  • Active Session Duration: %s\n"
             "  • Total Telemetry Samples: %d\n"
             "  • Total Received Data: %s (Peak: %.1f KB/s)\n"
             "  • Total Transmitted Data: %s (Peak: %.1f KB/s)\n"
             "  • Total Statistical Anomalies: %d events\n"
             "  • Monitored Service Targets: %d\n"
             "  • Log File Output Format: RFC 4180 CSV / UTF-8 Plaintext\n\n"
             "To produce an archival report file, click 'Generate Fresh Summary Report'.\n"
             "Files are persisted in C:\\nets\\NetSentinel\\logs\\ for auditing.",
             timeBuf, state->totalSamplesTaken,
             inByteBuf, state->peakInRate,
             outByteBuf, state->peakOutRate,
             state->anomalyDetector.totalAnomalies,
             state->serviceCount);

    RECT rBody = rcRight; rBody.left += 16; rBody.right -= 16; rBody.top += 45; rBody.bottom -= 16;
    DrawTextA(hdc, summaryText, -1, &rBody, DT_LEFT | DT_TOP | DT_WORDBREAK);

    SelectObject(hdc, oldF);
    DeleteObject(hTitleFont);
    DeleteObject(hFont);
}

/* ==========================================================================
 * SCREEN 7: SETTINGS SCREEN
 * ========================================================================== */
void Dashboard_RenderSettings(HDC hdc, RECT rect, AppState *state)
{
    RECT hdrRect = rect;
    hdrRect.bottom = hdrRect.top + 70;
    Dashboard_RenderHeader(hdc, hdrRect, state);

    int contentTop = hdrRect.bottom + 12;

    RECT rcMain;
    rcMain.left = rect.left + 12;
    rcMain.right = rect.right - 12;
    rcMain.top = contentTop;
    rcMain.bottom = rect.bottom - 12;
    Charts_DrawRoundedPanel(hdc, rcMain, COLOR_CARD, COLOR_CARD_BORDER, 8);

    HFONT hTitleFont = CreateFontA(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldF = SelectObject(hdc, hTitleFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COLOR_TEXT_WHITE);

    RECT tR = rcMain; tR.left += 20; tR.top += 16; tR.bottom = tR.top + 20;
    DrawTextA(hdc, "SYSTEM CONFIGURATION & ANOMALY THRESHOLDS", -1, &tR, DT_LEFT | DT_TOP | DT_SINGLELINE);

    HFONT hFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hFont);

    const char *paramNames[] = {
        "Traffic Sample Interval (ms):",
        "Incoming Alert Threshold (KB/s):",
        "Outgoing Alert Threshold (KB/s):",
        "Anomaly Spike Multiplier (ratio):",
        "Standard Deviation Sigma (factor):",
        "TCP Socket Connect Timeout (ms):"
    };

    char val1[32], val2[32], val3[32], val4[32], val5[32], val6[32];
    snprintf(val1, sizeof(val1), "%lu ms", state->sampleIntervalMs);
    snprintf(val2, sizeof(val2), "%.0f KB/s (%.1f MB/s)", state->anomalyDetector.config.inThresholdKBps, state->anomalyDetector.config.inThresholdKBps / 1024.0);
    snprintf(val3, sizeof(val3), "%.0f KB/s (%.1f MB/s)", state->anomalyDetector.config.outThresholdKBps, state->anomalyDetector.config.outThresholdKBps / 1024.0);
    snprintf(val4, sizeof(val4), "%.1fx average", state->anomalyDetector.config.spikeMultiplier);
    snprintf(val5, sizeof(val5), "%.1f sigma", state->anomalyDetector.config.deviationFactor);
    snprintf(val6, sizeof(val6), "%d ms", state->serviceTimeoutMs);

    const char *paramVals[] = { val1, val2, val3, val4, val5, val6 };
    RECT *hitBoxes[] = {
        &g_buttons.rcInputInterval,
        &g_buttons.rcInputInThresh,
        &g_buttons.rcInputOutThresh,
        &g_buttons.rcInputSpikeMult,
        &g_buttons.rcInputStdDev,
        &g_buttons.rcInputTimeout
    };

    int pY = rcMain.top + 50;
    for (int p = 0; p < 6; p++) {
        RECT rRow;
        rRow.left = rcMain.left + 20;
        rRow.right = rcMain.right - 20;
        rRow.top = pY;
        rRow.bottom = pY + 36;
        Charts_DrawPanel(hdc, rRow, COLOR_SIDEBAR, COLOR_CARD_BORDER);

        RECT rLbl = rRow;
        rLbl.left += 14; rLbl.right = rLbl.left + 260;
        SetTextColor(hdc, COLOR_TEXT_LIGHT);
        DrawTextA(hdc, paramNames[p], -1, &rLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT rVal = rLbl;
        rVal.left = rLbl.right; rVal.right = rVal.left + 220;
        SetTextColor(hdc, COLOR_BCYAN);
        DrawTextA(hdc, paramVals[p], -1, &rVal, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        /* Edit Button */
        RECT rEdit;
        rEdit.right = rRow.right - 10;
        rEdit.left = rEdit.right - 80;
        rEdit.top = rRow.top + 6;
        rEdit.bottom = rRow.bottom - 6;
        *hitBoxes[p] = rEdit;
        Dashboard_DrawButton(hdc, rEdit, "Edit", COLOR_CARD, COLOR_TEXT_WHITE, COLOR_CYAN, false);

        pY += 44;
    }

    /* Restore Defaults Button */
    RECT rDef;
    rDef.left = rcMain.left + 20;
    rDef.right = rDef.left + 200;
    rDef.top = pY + 14;
    rDef.bottom = rDef.top + 34;
    g_buttons.rcRestoreDefaults = rDef;
    Dashboard_DrawButton(hdc, rDef, "Restore Production Defaults", COLOR_SIDEBAR, COLOR_YELLOW, COLOR_YELLOW, false);

    SelectObject(hdc, oldF);
    DeleteObject(hTitleFont);
    DeleteObject(hFont);
}

/* ==========================================================================
 * SCREEN 8: ABOUT SCREEN
 * ========================================================================== */
void Dashboard_RenderAbout(HDC hdc, RECT rect, AppState *state)
{
    (void)state;
    RECT hdrRect = rect;
    hdrRect.bottom = hdrRect.top + 70;
    Dashboard_RenderHeader(hdc, hdrRect, state);

    int contentTop = hdrRect.bottom + 12;

    RECT rcMain;
    rcMain.left = rect.left + 12;
    rcMain.right = rect.right - 12;
    rcMain.top = contentTop;
    rcMain.bottom = rect.bottom - 12;
    Charts_DrawRoundedPanel(hdc, rcMain, COLOR_CARD, COLOR_CARD_BORDER, 8);

    HFONT hTitleFont = CreateFontA(-14, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldF = SelectObject(hdc, hTitleFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COLOR_TEXT_WHITE);

    RECT tR = rcMain; tR.left += 20; tR.top += 16; tR.bottom = tR.top + 22;
    DrawTextA(hdc, "ABOUT NETSENTINEL: ARCHITECTURE & TECHNICAL SPECIFICATIONS", -1, &tR, DT_LEFT | DT_TOP | DT_SINGLELINE);

    HFONT hFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hFont);
    SetTextColor(hdc, COLOR_TEXT_LIGHT);

    const char *aboutText =
        "NetSentinel is a high-performance native Windows cybersecurity dashboard engineered entirely in C (C11).\n"
        "It provides real-time traffic anomaly detection, Layer-4 TCP reachability monitoring, and downtime auditing.\n\n"
        "Technical Stack & Architectural Principles:\n"
        "  • Programming Language: Pure C11 (ISO/IEC 9899:2011) compiled with MinGW-w64 GCC.\n"
        "  • Graphical Subsystem: Native Win32 API & Windows GDI with double-buffered flicker-free rendering.\n"
        "  • Network Interface Telemetry: Windows IP Helper API (GetIfTable2 / MIB_IF_ROW2) reading real NIC byte octets.\n"
        "  • Service Reachability Engine: Winsock 2.2 non-blocking sockets with select() microsecond timeouts.\n"
        "  • Anomaly Detection Mathematics: Circular rolling baseline moving average with Bessel standard deviation.\n"
        "  • Threading Architecture: Dedicated background monitoring worker thread synchronized via Critical Sections.\n"
        "  • Zero External Dependencies: No Python, C++, Java, Node.js, HTML, CSS, or third-party GUI frameworks.\n\n"
        "Scope & Operational Boundary:\n"
        "  NetSentinel monitors physical NIC hardware counters and Layer-4 TCP availability. It does not perform\n"
        "  deep packet inspection (DPI) or decode application payloads, ensuring ultra-lightweight execution (< 8 MB RAM).\n\n"
        "Developed as a College Capstone Project in Systems Programming & Network Telemetry.";

    RECT bR = rcMain; bR.left += 20; bR.right -= 20; bR.top += 48; bR.bottom -= 16;
    DrawTextA(hdc, aboutText, -1, &bR, DT_LEFT | DT_TOP | DT_WORDBREAK);

    SelectObject(hdc, oldF);
    DeleteObject(hTitleFont);
    DeleteObject(hFont);
}
