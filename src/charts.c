/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * charts.c - GDI Graphics and Chart Drawing Engine Implementation
 *
 * Professional Dark Cybersecurity Theme (Cyan, Blue, Green, Yellow, Red)
 */

#include "charts.h"
#include <stdio.h>
#include <string.h>
#include <math.h>

void FormatBytesReadable(uint64_t bytes, char *buf, size_t sz)
{
    if (bytes >= (uint64_t)1024 * 1024 * 1024) {
        snprintf(buf, sz, "%.2f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    } else if (bytes >= 1024 * 1024) {
        snprintf(buf, sz, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
    } else if (bytes >= 1024) {
        snprintf(buf, sz, "%.2f KB", (double)bytes / 1024.0);
    } else {
        snprintf(buf, sz, "%llu B", (unsigned long long)bytes);
    }
}

void FormatRateReadable(double kbps, char *buf, size_t sz)
{
    if (kbps >= 1024.0) {
        snprintf(buf, sz, "%.2f MB/s", kbps / 1024.0);
    } else {
        snprintf(buf, sz, "%.2f KB/s", kbps);
    }
}

void FormatDurationReadable(double seconds, char *buf, size_t sz)
{
    int total = (int)seconds;
    int hrs = total / 3600;
    int mins = (total % 3600) / 60;
    int secs = total % 60;
    snprintf(buf, sz, "%02d:%02d:%02d", hrs, mins, secs);
}

void Charts_DrawPanel(HDC hdc, RECT rect, COLORREF bgColor, COLORREF borderColor)
{
    HBRUSH hBrush = CreateSolidBrush(bgColor);
    HPEN hPen = CreatePen(PS_SOLID, 1, borderColor);
    HGDIOBJ oldBrush = SelectObject(hdc, hBrush);
    HGDIOBJ oldPen = SelectObject(hdc, hPen);

    Rectangle(hdc, rect.left, rect.top, rect.right, rect.bottom);

    SelectObject(hdc, oldBrush);
    SelectObject(hdc, oldPen);
    DeleteObject(hBrush);
    DeleteObject(hPen);
}

void Charts_DrawRoundedPanel(HDC hdc, RECT rect, COLORREF bgColor, COLORREF borderColor, int radius)
{
    HBRUSH hBrush = CreateSolidBrush(bgColor);
    HPEN hPen = CreatePen(PS_SOLID, 1, borderColor);
    HGDIOBJ oldBrush = SelectObject(hdc, hBrush);
    HGDIOBJ oldPen = SelectObject(hdc, hPen);

    RoundRect(hdc, rect.left, rect.top, rect.right, rect.bottom, radius, radius);

    SelectObject(hdc, oldBrush);
    SelectObject(hdc, oldPen);
    DeleteObject(hBrush);
    DeleteObject(hPen);
}

void Charts_DrawBadge(HDC hdc, RECT rect, const char *text, COLORREF textColor, COLORREF bgColor, COLORREF borderColor)
{
    Charts_DrawRoundedPanel(hdc, rect, bgColor, borderColor, 8);

    HFONT hFont = CreateFontA(-11, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldFont = SelectObject(hdc, hFont);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, textColor);

    DrawTextA(hdc, text, -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, oldFont);
    DeleteObject(hFont);
}

void Charts_DrawSparkline(HDC hdc, RECT rect, const double *data, int count, COLORREF lineColor)
{
    int width = rect.right - rect.left;
    int height = rect.bottom - rect.top;
    if (width <= 4 || height <= 4 || count <= 1 || !data) return;

    double maxVal = 0.001;
    for (int i = 0; i < count; i++) {
        if (data[i] > maxVal) maxVal = data[i];
    }

    HPEN hPen = CreatePen(PS_SOLID, 2, lineColor);
    HGDIOBJ oldPen = SelectObject(hdc, hPen);

    POINT *points = (POINT *)malloc(sizeof(POINT) * count);
    if (!points) {
        SelectObject(hdc, oldPen);
        DeleteObject(hPen);
        return;
    }

    for (int i = 0; i < count; i++) {
        double xRatio = (double)i / (double)(count - 1);
        double yRatio = data[i] / maxVal;
        if (yRatio < 0.0) yRatio = 0.0;
        if (yRatio > 1.0) yRatio = 1.0;

        points[i].x = rect.left + (int)(xRatio * (width - 2));
        points[i].y = rect.bottom - 2 - (int)(yRatio * (height - 4));
    }

    Polyline(hdc, points, count);

    free(points);
    SelectObject(hdc, oldPen);
    DeleteObject(hPen);
}

void Charts_DrawGauge(HDC hdc, RECT rect, double value, double maxVal,
                      COLORREF fillColor, COLORREF emptyColor)
{
    int width = rect.right - rect.left;
    int height = rect.bottom - rect.top;
    if (width <= 2 || height <= 2) return;

    /* Background bar */
    HBRUSH hEmptyBrush = CreateSolidBrush(emptyColor);
    FillRect(hdc, &rect, hEmptyBrush);
    DeleteObject(hEmptyBrush);

    if (maxVal <= 0.001) maxVal = 1.0;
    double ratio = value / maxVal;
    if (ratio < 0.0) ratio = 0.0;
    if (ratio > 1.0) ratio = 1.0;

    int fillW = (int)(ratio * width);
    if (fillW > 0) {
        RECT fillRect = rect;
        fillRect.right = rect.left + fillW;
        HBRUSH hFillBrush = CreateSolidBrush(fillColor);
        FillRect(hdc, &fillRect, hFillBrush);
        DeleteObject(hFillBrush);
    }
}

void Charts_DrawStatCard(HDC hdc, RECT rect, const char *title, const char *primaryValue,
                         const char *subValue, const double *sparkData, int sparkCount,
                         COLORREF accentColor)
{
    /* Card panel with rounded corners */
    Charts_DrawRoundedPanel(hdc, rect, COLOR_CARD, COLOR_CARD_BORDER, 10);

    /* Left accent vertical stripe */
    RECT stripeRect = rect;
    stripeRect.right = rect.left + 4;
    HBRUSH hStripe = CreateSolidBrush(accentColor);
    FillRect(hdc, &stripeRect, hStripe);
    DeleteObject(hStripe);

    SetBkMode(hdc, TRANSPARENT);

    /* 1. Card Title */
    RECT titleRect = rect;
    titleRect.left += 16;
    titleRect.top += 12;
    titleRect.right -= 16;
    titleRect.bottom = titleRect.top + 18;

    HFONT hTitleFont = CreateFontA(-12, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldFont = SelectObject(hdc, hTitleFont);
    SetTextColor(hdc, COLOR_TEXT_MUTED);
    DrawTextA(hdc, title, -1, &titleRect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* 2. Primary Large Value */
    RECT valRect = rect;
    valRect.left += 16;
    valRect.top += 30;
    valRect.right -= 16;
    valRect.bottom = valRect.top + 32;

    HFONT hValFont = CreateFontA(-22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hValFont);
    SetTextColor(hdc, COLOR_TEXT_WHITE);
    DrawTextA(hdc, primaryValue, -1, &valRect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* 3. Subtitle / Auxiliary info */
    RECT subRect = rect;
    subRect.left += 16;
    subRect.top += 64;
    subRect.right -= 16;
    subRect.bottom = subRect.top + 18;

    HFONT hSubFont = CreateFontA(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hSubFont);
    SetTextColor(hdc, COLOR_TEXT_LIGHT);
    DrawTextA(hdc, subValue, -1, &subRect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* 4. Mini Sparkline in top right if data provided */
    if (sparkData && sparkCount > 1) {
        RECT sparkRect;
        sparkRect.right = rect.right - 14;
        sparkRect.left = sparkRect.right - 70;
        sparkRect.top = rect.top + 14;
        sparkRect.bottom = sparkRect.top + 28;
        Charts_DrawSparkline(hdc, sparkRect, sparkData, sparkCount, accentColor);
    }

    SelectObject(hdc, oldFont);
    DeleteObject(hTitleFont);
    DeleteObject(hValFont);
    DeleteObject(hSubFont);
}

void Charts_DrawLineChart(HDC hdc, RECT rect, const double *inData, const double *outData,
                          int count, double peakIn, double peakOut,
                          const char *title, bool showLegend)
{
    /* Background card */
    Charts_DrawRoundedPanel(hdc, rect, COLOR_CARD, COLOR_CARD_BORDER, 10);

    SetBkMode(hdc, TRANSPARENT);

    /* Title */
    RECT titleRect = rect;
    titleRect.left += 16;
    titleRect.top += 12;
    titleRect.bottom = titleRect.top + 20;

    HFONT hTitleFont = CreateFontA(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    HGDIOBJ oldFont = SelectObject(hdc, hTitleFont);
    SetTextColor(hdc, COLOR_TEXT_WHITE);
    DrawTextA(hdc, title ? title : "TRAFFIC ANALYSIS", -1, &titleRect, DT_LEFT | DT_TOP | DT_SINGLELINE);

    /* Legend pills */
    if (showLegend) {
        char legendIn[64], legendOut[64];
        double curIn = (count > 0 && inData) ? inData[count - 1] : 0.0;
        double curOut = (count > 0 && outData) ? outData[count - 1] : 0.0;

        char inRateStr[32], outRateStr[32];
        FormatRateReadable(curIn, inRateStr, sizeof(inRateStr));
        FormatRateReadable(curOut, outRateStr, sizeof(outRateStr));

        snprintf(legendIn, sizeof(legendIn), "In: %s (Peak: %.1f KB/s)", inRateStr, peakIn);
        snprintf(legendOut, sizeof(legendOut), "Out: %s (Peak: %.1f KB/s)", outRateStr, peakOut);

        RECT legRect = rect;
        legRect.right -= 16;
        legRect.top += 12;
        legRect.bottom = legRect.top + 18;
        legRect.left = legRect.right - 280;

        HFONT hLegFont = CreateFontA(-11, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                    DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                    CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
        SelectObject(hdc, hLegFont);

        /* Outgoing indicator */
        RECT outLeg = legRect;
        outLeg.left = legRect.right - 140;
        SetTextColor(hdc, COLOR_BBLUE);
        DrawTextA(hdc, legendOut, -1, &outLeg, DT_RIGHT | DT_TOP | DT_SINGLELINE);

        /* Incoming indicator */
        RECT inLeg = legRect;
        inLeg.right = outLeg.left - 10;
        inLeg.left = inLeg.right - 140;
        SetTextColor(hdc, COLOR_BCYAN);
        DrawTextA(hdc, legendIn, -1, &inLeg, DT_RIGHT | DT_TOP | DT_SINGLELINE);

        DeleteObject(hLegFont);
    }

    /* Plotting area bounds */
    RECT plotArea = rect;
    plotArea.left += 65;    /* Y-axis labels room */
    plotArea.top += 40;     /* Header room */
    plotArea.right -= 20;   /* Right padding */
    plotArea.bottom -= 28;  /* X-axis labels room */

    int plotW = plotArea.right - plotArea.left;
    int plotH = plotArea.bottom - plotArea.top;
    if (plotW <= 20 || plotH <= 20) {
        SelectObject(hdc, oldFont);
        DeleteObject(hTitleFont);
        return;
    }

    /* Max rate calculation */
    double maxRate = (peakIn > peakOut) ? peakIn : peakOut;
    if (maxRate < 10.0) maxRate = 10.0;
    maxRate = maxRate * 1.15; /* 15% headroom */

    /* 1. Grid Lines and Y-Axis Labels */
    HPEN hGridPen = CreatePen(PS_SOLID, 1, COLOR_GRID);
    HGDIOBJ oldPen = SelectObject(hdc, hGridPen);

    HFONT hAxisFont = CreateFontA(-10, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                 DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                 CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
    SelectObject(hdc, hAxisFont);
    SetTextColor(hdc, COLOR_TEXT_DIM);

    int numGridLines = 4;
    for (int g = 0; g <= numGridLines; g++) {
        double ratio = (double)g / (double)numGridLines;
        int y = plotArea.bottom - (int)(ratio * plotH);

        /* Grid horizontal line */
        MoveToEx(hdc, plotArea.left, y, NULL);
        LineTo(hdc, plotArea.right, y);

        /* Y-axis text */
        double yVal = ratio * maxRate;
        char yBuf[32];
        if (yVal >= 1024.0) {
            snprintf(yBuf, sizeof(yBuf), "%.1f MB/s", yVal / 1024.0);
        } else {
            snprintf(yBuf, sizeof(yBuf), "%.0f KB/s", yVal);
        }

        RECT labelRect;
        labelRect.left = rect.left + 8;
        labelRect.right = plotArea.left - 6;
        labelRect.top = y - 7;
        labelRect.bottom = y + 7;
        DrawTextA(hdc, yBuf, -1, &labelRect, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    }

    /* 2. X-Axis Time Markers */
    const char *timeMarks[] = { "-60s", "-45s", "-30s", "-15s", "Now" };
    int numMarks = sizeof(timeMarks) / sizeof(timeMarks[0]);
    for (int m = 0; m < numMarks; m++) {
        double ratio = (double)m / (double)(numMarks - 1);
        int x = plotArea.left + (int)(ratio * plotW);

        /* Vertical grid tick */
        MoveToEx(hdc, x, plotArea.bottom, NULL);
        LineTo(hdc, x, plotArea.bottom + 4);

        RECT timeRect;
        timeRect.left = x - 25;
        timeRect.right = x + 25;
        timeRect.top = plotArea.bottom + 6;
        timeRect.bottom = timeRect.top + 16;
        DrawTextA(hdc, timeMarks[m], -1, &timeRect, DT_CENTER | DT_TOP | DT_SINGLELINE);
    }

    SelectObject(hdc, oldPen);
    DeleteObject(hGridPen);

    /* 3. Draw Lines (Incoming: Cyan, Outgoing: Blue) */
    if (count > 1) {
        POINT *ptsIn = (POINT *)malloc(sizeof(POINT) * count);
        POINT *ptsOut = (POINT *)malloc(sizeof(POINT) * count);

        if (ptsIn && ptsOut) {
            for (int i = 0; i < count; i++) {
                double xRatio = (double)i / (double)(count - 1);
                int x = plotArea.left + (int)(xRatio * plotW);

                double inVal = (inData) ? inData[i] : 0.0;
                double outVal = (outData) ? outData[i] : 0.0;

                double inRatio = inVal / maxRate;
                if (inRatio > 1.0) inRatio = 1.0;
                if (inRatio < 0.0) inRatio = 0.0;
                int yIn = plotArea.bottom - (int)(inRatio * plotH);

                double outRatio = outVal / maxRate;
                if (outRatio > 1.0) outRatio = 1.0;
                if (outRatio < 0.0) outRatio = 0.0;
                int yOut = plotArea.bottom - (int)(outRatio * plotH);

                ptsIn[i].x = x;
                ptsIn[i].y = yIn;

                ptsOut[i].x = x;
                ptsOut[i].y = yOut;
            }

            /* Incoming line (Bright Cyan) */
            HPEN hPenIn = CreatePen(PS_SOLID, 2, COLOR_BCYAN);
            HGDIOBJ prevPen = SelectObject(hdc, hPenIn);
            Polyline(hdc, ptsIn, count);

            /* Outgoing line (Bright Blue) */
            HPEN hPenOut = CreatePen(PS_SOLID, 2, COLOR_BBLUE);
            SelectObject(hdc, hPenOut);
            Polyline(hdc, ptsOut, count);

            SelectObject(hdc, prevPen);
            DeleteObject(hPenIn);
            DeleteObject(hPenOut);
        }

        if (ptsIn) free(ptsIn);
        if (ptsOut) free(ptsOut);
    }

    SelectObject(hdc, oldFont);
    DeleteObject(hTitleFont);
    DeleteObject(hAxisFont);
}
