/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * charts.h - GDI Graphics and Chart Drawing Engine
 *
 * Professional Dark Cybersecurity Theme (Cyan, Blue, Green, Yellow, Red)
 */

#ifndef CHARTS_H
#define CHARTS_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdbool.h>
#include <stdint.h>

/* Cybersecurity Theme Color Palette */
#define COLOR_BG            RGB(15, 23, 42)    /* #0F172A Deep Navy */
#define COLOR_SIDEBAR       RGB(11, 17, 32)    /* #0B1120 Darker Charcoal */
#define COLOR_SIDEBAR_HOVER RGB(23, 37, 63)    /* #17253F Highlight */
#define COLOR_CARD          RGB(30, 41, 59)    /* #1E293B Card Background */
#define COLOR_CARD_BORDER   RGB(51, 65, 85)    /* #334155 Border */
#define COLOR_GRID          RGB(45, 58, 80)    /* Grid lines */

#define COLOR_CYAN          RGB(6, 182, 212)   /* #06B6D4 Primary Cyan */
#define COLOR_BCYAN         RGB(34, 211, 238)  /* #22D3EE Bright Cyan */
#define COLOR_BLUE          RGB(59, 130, 246)  /* #3B82F6 Secondary Blue */
#define COLOR_BBLUE         RGB(96, 165, 250)  /* #60A5FA Bright Blue */
#define COLOR_GREEN         RGB(34, 197, 94)   /* #22C55E Normal / UP */
#define COLOR_YELLOW        RGB(234, 179, 8)   /* #EAB308 Warning */
#define COLOR_RED           RGB(239, 68, 68)   /* #EF4444 Critical / DOWN */

#define COLOR_TEXT_WHITE    RGB(248, 250, 252) /* #F8FAFC Heading text */
#define COLOR_TEXT_LIGHT    RGB(203, 213, 225) /* #CBD5E1 Body text */
#define COLOR_TEXT_MUTED    RGB(148, 163, 184) /* #94A3B8 Secondary text */
#define COLOR_TEXT_DIM      RGB(100, 116, 139) /* #64748B Dim labels */

/* GDI Drawing Functions */
void Charts_DrawPanel(HDC hdc, RECT rect, COLORREF bgColor, COLORREF borderColor);
void Charts_DrawRoundedPanel(HDC hdc, RECT rect, COLORREF bgColor, COLORREF borderColor, int radius);

void Charts_DrawBadge(HDC hdc, RECT rect, const char *text, COLORREF textColor, COLORREF bgColor, COLORREF borderColor);

void Charts_DrawStatCard(HDC hdc, RECT rect, const char *title, const char *primaryValue,
                         const char *subValue, const double *sparkData, int sparkCount,
                         COLORREF accentColor);

void Charts_DrawSparkline(HDC hdc, RECT rect, const double *data, int count, COLORREF lineColor);

void Charts_DrawGauge(HDC hdc, RECT rect, double value, double maxVal,
                      COLORREF fillColor, COLORREF emptyColor);

void Charts_DrawLineChart(HDC hdc, RECT rect, const double *inData, const double *outData,
                          int count, double peakIn, double peakOut,
                          const char *title, bool showLegend);

/* String formatters */
void FormatBytesReadable(uint64_t bytes, char *buf, size_t sz);
void FormatRateReadable(double kbps, char *buf, size_t sz);
void FormatDurationReadable(double seconds, char *buf, size_t sz);

#endif /* CHARTS_H */
