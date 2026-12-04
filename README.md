# NetSentinel: Network Security Monitoring & Downtime Analysis Desktop Application

**NetSentinel v1.0** is an enterprise-grade **native Windows desktop GUI application** developed entirely in **pure C (C11)**. Engineered as a complete Security Operations Center (SOC) network monitoring console, it monitors physical network adapter throughput, detects statistical bandwidth anomalies, tracks Layer-4 TCP endpoint availability, analyzes service downtime incidents, and generates CSV telemetry and executive reports.

Built with **zero external GUI frameworks, web technologies, or non-C languages**, NetSentinel runs as an independent Windows desktop application using the **Win32 API**, **Windows GDI**, **Windows IP Helper API (`iphlpapi.dll`)**, and **Windows Sockets 2.2 (`ws2_32.dll`)**. It launches directly in its own resizable desktop window with **no Command Prompt or Windows Terminal window**.

---

## 1. Key Architectural Highlights

- **100% Pure C11 Desktop GUI:** Uses `WinMain`, `RegisterClassExA`, `CreateWindowExA`, and a standard Win32 message loop (`GetMessage`, `TranslateMessage`, `DispatchMessage`).
- **No Console Window:** Compiled with the `-mwindows` subsystem flag (`IMAGE_SUBSYSTEM_WINDOWS_GUI`). Launching `NetSentinel.exe` creates a desktop window directly.
- **Multi-Threaded Architecture:** A background worker thread performs physical NIC polling and non-blocking TCP socket handshakes, communicating telemetry back to the GUI message loop via Win32 `PostMessage` (`WM_APP_TELEMETRY_UPDATE`). The GUI never blocks or freezes during network checks.
- **Thread-Safe State Synchronization:** Access to shared metrics, anomaly events, and service downtime tables is synchronized using native Win32 `CRITICAL_SECTION` primitives.
- **GDI Double-Buffering:** All rendering is performed off-screen on an in-memory Device Context (`CreateCompatibleDC`, `CreateCompatibleBitmap`) and transferred to the display via a single `BitBlt` blit, delivering smooth 60fps rendering with zero flicker.
- **Cybersecurity SOC Dark Theme:** Designed with a dark navy background (`RGB(15, 23, 42)`), slate cards (`RGB(30, 41, 59)`), cyan highlights (`RGB(34, 211, 238)`), green normal status (`RGB(34, 197, 94)`), yellow warning (`RGB(234, 179, 8)`), and critical alert red (`RGB(239, 68, 68)`).

---

## 2. Desktop GUI Architecture

```
+---------------------------------------------------------------------------------------------+
|                          NETSENTINEL WINDOWS DESKTOP APPLICATION                           |
|                      (HWND MainWindowProc - Win32 UI Message Thread)                        |
+---------------------------------------------------------------------------------------------+
|  SIDEBAR (210px)  |  HEADER: Brand, [● LIVE], System Status, Date/Time, [Refresh Data]      |
|  ---------------- |  ---------------------------------------------------------------------  |
|  [D] Dashboard    |  STAT CARDS (Row 1):                                                    |
|  [T] Live Traffic |  [Incoming Traffic]  [Outgoing Traffic]  [Anomalies]  [Service Avail]   |
|  [!] Anomalies    |  ---------------------------------------------------------------------  |
|  [S] Services     |  MIDDLE SECTION (Row 2):                                                |
|  [O] Downtime     |  +-------------------------------------+  +--------------------------+  |
|  [R] Reports      |  | GDI Live Bandwidth Line Chart       |  | Anomaly Detection Box    |  |
|  [*] Settings     |  | (Cyan In / Blue Out / Grid / Time)  |  | (Status, StdDev, Alerts) |  |
|  [?] About        |  +-------------------------------------+  +--------------------------+  |
|                   |  ---------------------------------------------------------------------  |
|                   |  BOTTOM SECTION (Row 3):                                                |
|                   |  +-------------------------------------+  +--------------------------+  |
|                   |  | TCP Service Reachability Table      |  | System Summary Panel     |  |
|                   |  | (Target, Port, Status, Latency, %)  |  | (Duration, Adapter, Pkts)|  |
|                   |  +-------------------------------------+  +--------------------------+  |
+---------------------------------------------------------------------------------------------+
                                       ^                      |
                       PostMessage     |                      | Thread-safe Access
               WM_APP_TELEMETRY_UPDATE |                      | Enter/LeaveCriticalSection
                                       |                      v
+---------------------------------------------------------------------------------------------+
|                       BACKGROUND MONITORING WORKER THREAD                                   |
|                          (MonitoringWorkerProc - Win32 Thread)                              |
+---------------------------------------------------------------------------------------------+
|  • IP Helper API: GetIfTable2() hardware byte counters -> Throughput Speed (KB/s, MB/s)     |
|  • Anomaly Detector: Rolling baseline average, Bessel StdDev Z-score, Spike Multiplier     |
|  • Winsock 2.2: Non-blocking socket connect() + select() timeout -> Latency & Failures     |
|  • Downtime Engine: State transitions (UP/DOWN), outage duration, availability calculation  |
|  • Logger Engine: Persists traffic_log.csv, anomaly_log.csv, service_log.csv, reports      |
+---------------------------------------------------------------------------------------------+
```

---

## 3. Screen-by-Screen Feature Walkthrough

### Sidebar Navigation
The left sidebar (width: 210px) is clickable and provides seamless switching between the 8 application screens. The active item displays a cyan vertical accent bar and an illuminated slate background.

---

### Screen 1: Dashboard
- **Top Header:**
  - NetSentinel branding and version badge.
  - Real-time `● LIVE` status badge.
  - Active network connectivity indicator.
  - Live local date and time (updated every 500 ms).
  - **`[Refresh Data]` Button:** Triggers an immediate telemetry poll and service probe.
  - Status notification banner for user feedback.
- **Four Statistic Cards:**
  1. **Incoming Traffic:** Current download rate (KB/s or MB/s), total received bytes, and live rate sparkline.
  2. **Outgoing Traffic:** Current upload rate, total sent bytes, and live rate sparkline.
  3. **Traffic Anomalies:** Total detected incidents count and status badge (`NORMAL` / `ALERT ACTIVE`).
  4. **Service Reachability:** Endpoint health breakdown (`X / Y UP`) and overall fleet availability percentage.
- **Middle Section:**
  - **Live Bandwidth Line Chart:** Real-time GDI chart plotting incoming (Cyan) and outgoing (Blue) rates over time with grid lines and dynamic Y-axis benchmarks.
  - **Anomaly Engine Card:** Baseline moving average, standard deviation, configured sensitivity thresholds, and recent anomaly events list.
- **Bottom Section:**
  - **Active Service Reachability Table:** Displays monitored endpoints with port, status badges, response latency, and availability percentage.
  - **System Summary Panel:** Active adapter description, session uptime, total samples collected, and network status.

---

### Screen 2: Live Traffic
- Dedicated high-resolution bandwidth telemetry view.
- Metric summary cards: Download speed, Upload speed, Total downloaded, Total uploaded, Peak rates, and Averages.
- **Full-Width GDI Scrolling Line Graph:**
  - 120 rolling data points.
  - Dynamic Y-axis scale based on peak bandwidth.
  - Horizontal grid lines with rate markers.
  - Relative time markers (`-60s`, `-45s`, `-30s`, `-15s`, `Now`).
  - Dual line series (Bright Cyan for In, Bright Blue for Out).

---

### Screen 3: Anomaly Detection
- Displays statistical baseline parameters: moving average ($\mu$), sample standard deviation ($\sigma$), absolute thresholds, and spike multipliers ($k \times \mu$).
- **Chronological Anomaly Audit Table:**
  - Columns: Timestamp, Classification, Observed Rate, Threshold, Severity.
  - Color-coded badges: Yellow for Spikes, Red for Threshold Breaches, Cyan for Deviations.

---

### Screen 4: Service Monitoring
- Displays monitored TCP target endpoints with hostname, port, connection status (`[UP]` in bright green / `[DOWN]` in bright red), latency (ms), consecutive failures, outage counts, and availability percentage.
- **Interactive Action Buttons:**
  - **`[ Probe All Targets Now ]`:** Dispatches an immediate TCP check across all endpoints.
  - **`[ + Add Endpoint ]`:** Opens a native Win32 modal dialog to add a new target (Hostname, Port, Label).
  - **`[ - Remove Endpoint ]`:** Removes the selected endpoint from the monitoring matrix.

---

### Screen 5: Downtime Analysis
- Overall session metrics cards: Overall Fleet Uptime %, Total Downtime Accumulated, Outage Incidents, Total Checks Performed.
- **Outage Incident History Table:**
  - Columns: Target Service, Outage Start Time, Recovery Time, Incident Duration, Status (`RESOLVED` in green / `ACTIVE` in red).

---

### Screen 6: Reports & Telemetry Logs
- Manages the 5 persistent log streams in `logs/`:
  - `traffic_log.csv` (Raw interface bandwidth and byte counters)
  - `anomaly_log.csv` (Spike timestamps, threshold levels, and classifications)
  - `service_log.csv` (Socket connect durations, latencies, and failure logs)
  - `downtime_report.csv` (Incident response outage durations and timestamps)
  - `report.txt` (Comprehensive executive summary report)
- **Interactive Buttons:**
  - **`[ View Traffic Logs ]`:** Opens `traffic_log.csv` in the system default CSV viewer / Excel / Notepad.
  - **`[ View Anomaly Logs ]`:** Opens `anomaly_log.csv`.
  - **`[ View Service Logs ]`:** Opens `service_log.csv`.
  - **`[ View Downtime Reports ]`:** Opens `downtime_report.csv`.
  - **`[ Generate Fresh Summary Report ]`:** Compiles a fresh `report.txt` and displays a confirmation dialog.
  - **`[ Open Logs Folder in Explorer ]`:** Launches the `logs/` directory in Windows File Explorer.
- Right panel displays an executive summary preview of the active session.

---

### Screen 7: System Settings & Anomaly Tuning
- Interactive configuration panel allowing on-the-fly adjustment of:
  - Traffic Sample Interval (ms)
  - Incoming Alert Threshold (KB/s)
  - Outgoing Alert Threshold (KB/s)
  - Anomaly Spike Multiplier ($k \times \mu$)
  - Standard Deviation Sigma factor ($Z$-score)
  - TCP Socket Connect Timeout (ms)
- Each row includes an **`[ Edit ]`** button opening a native input dialog to change the value with input validation.
- **`[ Restore Production Defaults ]`** button resets all parameters to recommended operational settings.

---

### Screen 8: About
- Detailed technical overview of NetSentinel's architectural stack:
  - Pure C11 specification.
  - Native Win32 GDI double-buffering.
  - IP Helper API hardware counter extraction.
  - Winsock 2.2 non-blocking Layer-4 state machine.
  - Zero external dependencies declaration.
  - College Capstone project details.

---

## 4. Directory Structure

```
NetSentinel/
├── src/
│   ├── main.c              # WinMain entry point & lifecycle orchestration
│   ├── app_state.c         # Central state management & critical section locking
│   ├── app_state.h         # AppState structures, screen enums, prototypes
│   ├── worker_thread.c     # Multi-threaded background monitoring worker
│   ├── worker_thread.h     # Worker thread management prototypes
│   ├── charts.c            # GDI chart drawing engine (lines, sparklines, gauges)
│   ├── charts.h            # Chart drawing prototypes and color definitions
│   ├── dashboard.c         # All 8 GUI screen rendering functions & button layouts
│   ├── dashboard.h         # Dashboard rendering prototypes & button hit-boxes
│   ├── gui.c               # Win32 window class, message loop, double buffering, dialogs
│   ├── gui.h               # Window dimensions, message definitions, dialog prototypes
│   ├── network_monitor.c   # IP Helper API physical adapter traffic sampling
│   ├── network_monitor.h   # Network interface structures & prototypes
│   ├── anomaly_detector.c  # Statistical anomaly detection engine & baseline math
│   ├── anomaly_detector.h  # Anomaly detector configuration & prototypes
│   ├── service_monitor.c   # Winsock non-blocking TCP reachability & downtime tracking
│   ├── service_monitor.h   # Service structures & outage prototypes
│   ├── logger.c            # RFC 4180 CSV telemetry file logger
│   ├── logger.h            # Logger prototypes and file paths
│   ├── report.c            # Text executive summary report generator
│   ├── report.h            # Report summary structures & prototypes
│   └── resources.rc        # Windows VersionInfo & Common Controls manifest
├── logs/                   # Auto-generated telemetry directory
│   ├── traffic_log.csv     # Raw incoming/outgoing bandwidth & byte counters
│   ├── anomaly_log.csv     # Anomaly alert records
│   ├── service_log.csv     # TCP check results & latencies
│   ├── downtime_report.csv # Service outage incidents & durations
│   └── report.txt          # Executive summary report
├── tests/
│   ├── test_netsentinel.c  # Core backend unit test suite (35 tests)
│   └── test_ui.c           # Visual and formatting unit test suite (25 tests)
├── build.bat               # Automated Windows MinGW build script (-mwindows)
├── NetSentinel.exe         # Compiled native GUI executable (~162 KB)
└── README.md               # Complete technical documentation
```

---

## 5. Compilation Instructions

### Option A: Using the Automated Build Script (MinGW GCC)
1. Open PowerShell or Command Prompt.
2. Navigate to the project directory:
   ```cmd
   cd C:\nets\NetSentinel
   ```
3. Run the build script:
   ```cmd
   build.bat
   ```

### Option B: Compiling Directly with MinGW-w64 GCC
Run:
```cmd
windres src\resources.rc -O coff -o src\resources.o

gcc -std=c11 -O2 -Wall -Wextra -Wno-format-truncation -mwindows ^
    src\main.c ^
    src\app_state.c ^
    src\worker_thread.c ^
    src\charts.c ^
    src\dashboard.c ^
    src\gui.c ^
    src\network_monitor.c ^
    src\anomaly_detector.c ^
    src\service_monitor.c ^
    src\logger.c ^
    src\report.c ^
    src\resources.o ^
    -o NetSentinel.exe ^
    -liphlpapi -lws2_32 -lgdi32 -luser32 -lkernel32 -lcomctl32 -lcomdlg32 -lshell32 -lm
```

### Option C: Compiling with Microsoft Visual C++ (MSVC)
From the Developer Command Prompt for Visual Studio:
```cmd
rc /fo src\resources.res src\resources.rc

cl /std:c11 /O2 /W3 /subsystem:windows ^
    src\main.c src\app_state.c src\worker_thread.c src\charts.c src\dashboard.c src\gui.c ^
    src\network_monitor.c src\anomaly_detector.c src\service_monitor.c src\logger.c src\report.c ^
    src\resources.res ^
    /Fe:NetSentinel.exe ^
    iphlpapi.lib ws2_32.lib gdi32.lib user32.lib kernel32.lib comctl32.lib comdlg32.lib shell32.lib
```

---

## 6. Execution Instructions

1. Double-click **`NetSentinel.exe`** in Windows File Explorer, or run:
   ```cmd
   start NetSentinel.exe
   ```
2. The application opens directly in its own standalone desktop window.
3. **No Command Prompt or Terminal window is created.**
4. Click on any sidebar item to switch screens.
5. Click **`[Refresh Data]`** to force an immediate probe.
6. Closing the window prompts for exit confirmation, cleanly stops the background worker thread, finalizes downtime calculations, generates `logs/report.txt`, and exits without memory leaks.

---

## 7. Verification & Automated Test Results

Two independent test suites validate the core algorithms and mathematical functions:

```
=== CORE BACKEND UNIT TESTS (tests/test_netsentinel.c) ===
  [PASS] get_timestamp produces valid output
  [PASS] get_timestamp_ms produces valid output
  [PASS] Found at least 1 network interface (Intel Wi-Fi 6E AX211)
  [PASS] Byte counters read from real hardware interfaces
  [PASS] No anomalies during warm-up calibration
  [PASS] Moving average & standard deviation computed
  [PASS] Incoming spike detected (threshold & multiplier)
  [PASS] Outgoing spike detected
  [PASS] Winsock non-blocking socket reachability verified
  [PASS] Downtime calculation & state transitions validated
  [PASS] CSV file creation (traffic, anomaly, service, downtime)
  [PASS] Summary report generation (logs/report.txt)
  Result: 35 passed, 0 failed

=== VISUAL & FORMATTING UNIT TESTS (tests/test_ui.c) ===
  [PASS] Format bytes (<1KB, KB, MB, GB)
  [PASS] Format transmission rates (KB/s, MB/s)
  [PASS] Format duration to HH:MM:SS
  [PASS] Rolling traffic history buffer shifting & peak tracking
  [PASS] Screen rendering smoke tests (All 8 screens)
  Result: 25 passed, 0 failed

Total Automated Tests: 60 passed, 0 failed
```

---

## 8. Limitations & Scope

1. **Layer 3/4 Scope:** Reads physical network interface hardware byte octets and checks Layer-4 TCP availability. It does not perform deep packet inspection (DPI) or decode application payloads.
2. **Platform Specificity:** Designed natively for Windows 10/11 using standard Win32 APIs, GDI, Winsock 2.2, and IP Helper API.
3. **Transport Layer:** Probes availability using standard TCP three-way handshakes (`SYN` $\rightarrow$ `SYN-ACK` $\rightarrow$ `ACK`). It does not probe UDP or ICMP raw sockets.

---

## 9. Academic Honor Code & Attribution

Developed as a college capstone project in systems programming, native Windows desktop application development, network telemetry, and statistical anomaly detection using pure C.
