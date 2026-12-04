/*
 * NetSentinel - Network Traffic Anomaly Detection and Service Downtime Analysis
 * gui.h - Native Win32 Desktop Window & Event Handling
 *
 * Professional Dark Cybersecurity Theme (Cyan, Blue, Green, Yellow, Red)
 */

#ifndef GUI_H
#define GUI_H

#include "app_state.h"
#include "dashboard.h"

#define SIDEBAR_WIDTH 210
#define WINDOW_MIN_WIDTH 960
#define WINDOW_MIN_HEIGHT 620

/* Window procedure and GUI entry points */
LRESULT CALLBACK MainWindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

/* Initialize and run the GUI window and message loop */
int GUI_Run(HINSTANCE hInstance, int nCmdShow);

/* Interactive input dialogs */
bool GUI_PromptAddEndpoint(HWND hwndParent, AppState *state);
bool GUI_PromptEditDouble(HWND hwndParent, const char *title, const char *prompt, double curVal, double *outVal);
bool GUI_PromptEditInt(HWND hwndParent, const char *title, const char *prompt, int curVal, int *outVal);

#endif /* GUI_H */
