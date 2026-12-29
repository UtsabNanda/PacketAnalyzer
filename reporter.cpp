
#include "reporter.h"
#include "backend_client.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

// ============================================================
// CONSTRUCTOR
// ============================================================

Reporter::Reporter(double summaryIntervalSeconds,
                   const std::string& alertLogPath,
                   const std::string& csvLogPath,
                   const std::string& dashboardPath)
    : summaryIntervalSeconds_(summaryIntervalSeconds),
      lastSummaryTime_(std::chrono::steady_clock::now()),
      startWallClockTime_(std::chrono::system_clock::now()),
      startSteadyTime_(std::chrono::steady_clock::now()),
      dashboardPath_(dashboardPath) {

    alertLogFile_.open(alertLogPath, std::ios::app);

    if (!alertLogFile_.is_open()) {
        std::cerr << "[WARN] Could not open "
                  << alertLogPath
                  << " for logging.\n";
    }
    else {
        alertLogFile_
            << "\n--- New run started: "
            << currentTimestampString()
            << " ---\n";

        alertLogFile_.flush();
    }

    writeCsvHeaderIfNew(csvLogPath);

    csvLogFile_.open(csvLogPath, std::ios::app);

    if (!csvLogFile_.is_open()) {
        std::cerr << "[WARN] Could not open "
                  << csvLogPath
                  << " for logging.\n";
    }
}

// ============================================================
// DESTRUCTOR
// ============================================================

Reporter::~Reporter() {

    if (alertLogFile_.is_open()) {
        alertLogFile_.close();
    }

    if (csvLogFile_.is_open()) {
        csvLogFile_.close();
    }
}

// ============================================================
// TIMESTAMP
// ============================================================

std::string Reporter::currentTimestampString() const {

    auto now = std::chrono::system_clock::now();

    std::time_t t =
        std::chrono::system_clock::to_time_t(now);

    std::tm* tmPtr = std::localtime(&t);

    std::ostringstream oss;

    if (tmPtr) {

        oss << std::put_time(
            tmPtr,
            "%Y-%m-%d %H:%M:%S"
        );
    }
    else {

        oss << "unknown-time";
    }

    return oss.str();
}

// ============================================================
// CSV HEADER
// ============================================================

void Reporter::writeCsvHeaderIfNew(
    const std::string& csvLogPath) {

    std::ifstream checkFile(csvLogPath);

    bool needsHeader =
        !checkFile.good() ||
        checkFile.peek() == std::ifstream::traits_type::eof();

    checkFile.close();

    if (needsHeader) {

        std::ofstream headerFile(
            csvLogPath,
            std::ios::app
        );

        if (headerFile.is_open()) {

            headerFile
                << "timestamp,total_packets,"
                   "packets_this_window,"
                   "packet_rate_per_sec,"
                   "active_flows,"
                   "alerts_total,"
                   "alerts_this_window,"
                   "top_alert_severity\n";
        }
    }
}

// ============================================================
// RECORD PACKET
// ============================================================

void Reporter::recordPacket(const Packet& pkt) {

    // --------------------------------------------------------
    // Keep packet history
    // --------------------------------------------------------

    recentPackets_.push_back({
        currentTimestampString(),
        pkt.srcIp,
        pkt.dstIp,
        pkt.srcPort,
        pkt.dstPort,
        protocolToString(pkt.protocol),
        pkt.sizeBytes,
        pkt.flags.syn,
        pkt.flags.ack,
        pkt.flags.fin,
        pkt.flags.rst
    });

    if (recentPackets_.size() > kMaxRecentPackets) {
        recentPackets_.pop_front();
    }

    // --------------------------------------------------------
    // Protocol statistics
    // --------------------------------------------------------

    protocolCounts_[protocolToString(pkt.protocol)]++;

    // --------------------------------------------------------
    // Source IP statistics
    // --------------------------------------------------------

    sourceIpCounts_[pkt.srcIp]++;

    // --------------------------------------------------------
    // Destination port statistics
    // --------------------------------------------------------

    if (pkt.dstPort != 0) {
        destinationPortCounts_[pkt.dstPort]++;
    }

    // --------------------------------------------------------
    // SEND PACKET TO NODE.JS BACKEND
    // --------------------------------------------------------

    static BackendClient backendClient;

    backendClient.sendPacket(pkt);
}

// ============================================================
// IMMEDIATE ALERT
// ============================================================

void Reporter::printAlertImmediate(
    const Alert& alert) {

    std::string line =
        "[ALERT][" +
        severityToString(alert.severity) +
        "] " +
        alertTypeToString(alert.type) +
        " from " +
        alert.sourceIp +
        " -- " +
        alert.description;

    std::cout << line << std::endl;

    alertsRaisedTotal_++;

    // --------------------------------------------------------
    // Alert log
    // --------------------------------------------------------

    if (alertLogFile_.is_open()) {

        alertLogFile_
            << "["
            << currentTimestampString()
            << "] "
            << line
            << "\n";

        alertLogFile_.flush();
    }

    // --------------------------------------------------------
    // Recent alert history
    // --------------------------------------------------------

    recentAlerts_.push_back({
        currentTimestampString(),
        alert.severity,
        alert.type,
        alert.sourceIp,
        alert.description
    });

    if (recentAlerts_.size() > kMaxRecentAlerts) {
        recentAlerts_.pop_front();
    }

    // --------------------------------------------------------
    // SEND ALERT TO NODE.JS BACKEND
    // --------------------------------------------------------

    static BackendClient backendClient;

    backendClient.sendAlert(alert);
}

// ============================================================
// SUMMARY
// ============================================================

void Reporter::maybePrintSummary(
    uint64_t totalPackets,
    size_t activeFlows,
    AlertQueue& alertQueue) {

    auto now =
        std::chrono::steady_clock::now();

    double elapsed =
        std::chrono::duration<double>(
            now - lastSummaryTime_
        ).count();

    if (elapsed < summaryIntervalSeconds_) {
        return;
    }

    std::vector<Alert> alertsSinceLast =
        alertQueue.drainAll();

    printSummaryBlock(
        totalPackets,
        activeFlows,
        alertsSinceLast
    );

    uint64_t packetsThisWindow =
        totalPackets -
        lastSummaryPacketCount_;

    double rate =
        packetsThisWindow /
        summaryIntervalSeconds_;

    // --------------------------------------------------------
    // CSV
    // --------------------------------------------------------

    if (csvLogFile_.is_open()) {

        std::string topSeverity = "none";

        if (!alertsSinceLast.empty()) {

            topSeverity =
                severityToString(
                    alertsSinceLast.front().severity
                );
        }

        csvLogFile_
            << currentTimestampString()
            << ","
            << totalPackets
            << ","
            << packetsThisWindow
            << ","
            << std::fixed
            << std::setprecision(1)
            << rate
            << ","
            << activeFlows
            << ","
            << alertsRaisedTotal_
            << ","
            << alertsSinceLast.size()
            << ","
            << topSeverity
            << "\n";

        csvLogFile_.flush();
    }

    // --------------------------------------------------------
    // Rate history
    // --------------------------------------------------------

    rateHistory_.push_back({
        currentTimestampString(),
        rate
    });

    if (rateHistory_.size() > kMaxRateHistory) {
        rateHistory_.pop_front();
    }

    // --------------------------------------------------------
    // Dashboard
    // --------------------------------------------------------

    writeDashboard(
        totalPackets,
        activeFlows,
        rate,
        alertsSinceLast
    );

    lastSummaryTime_ = now;

    lastSummaryPacketCount_ =
        totalPackets;
}

// ============================================================
// SUMMARY PRINT
// ============================================================

void Reporter::printSummaryBlock(
    uint64_t totalPackets,
    size_t activeFlows,
    const std::vector<Alert>& alertsSinceLast) {

    uint64_t packetsThisWindow =
        totalPackets -
        lastSummaryPacketCount_;

    double rate =
        packetsThisWindow /
        summaryIntervalSeconds_;

    std::cout
        << "\n==================== SUMMARY ====================\n";

    std::cout
        << "Total packets processed : "
        << totalPackets
        << "\n";

    std::cout
        << "Packets this window     : "
        << packetsThisWindow
        << " ("
        << std::fixed
        << std::setprecision(1)
        << rate
        << " pkt/s)\n";

    std::cout
        << "Active flows (unique IPs): "
        << activeFlows
        << "\n";

    std::cout
        << "Alerts raised (total)   : "
        << alertsRaisedTotal_
        << "\n";

    if (alertsSinceLast.empty()) {

        std::cout
            << "Alerts this window      : none\n";
    }
    else {

        std::cout
            << "Alerts this window (by severity):\n";

        for (const auto& a : alertsSinceLast) {

            std::cout
                << "  ["
                << severityToString(a.severity)
                << "] "
                << alertTypeToString(a.type)
                << " - "
                << a.sourceIp
                << " : "
                << a.description
                << "\n";
        }
    }

    std::cout
        << "==================================================\n"
        << std::endl;
}

// ============================================================
// SEVERITY COLOR
// ============================================================

std::string Reporter::severityColor(
    Severity s) {

    switch (s) {

        case Severity::CRITICAL:
            return "#dc2626";

        case Severity::HIGH:
            return "#ea580c";

        case Severity::MEDIUM:
            return "#ca8a04";

        case Severity::LOW:
            return "#16a34a";

        default:
            return "#6b7280";
    }
}

// ============================================================
// HTML ESCAPE
// ============================================================

static std::string htmlEscape(
    const std::string& input) {

    std::string output;

    for (char c : input) {

        switch (c) {

            case '&':
                output += "&amp;";
                break;

            case '<':
                output += "&lt;";
                break;

            case '>':
                output += "&gt;";
                break;

            case '"':
                output += "&quot;";
                break;

            case '\'':
                output += "&#39;";
                break;

            default:
                output += c;
                break;
        }
    }

    return output;
}

// ============================================================
// DASHBOARD
// ============================================================

void Reporter::writeDashboard(
    uint64_t totalPackets,
    size_t activeFlows,
    double currentRate,
    const std::vector<Alert>&) {

    std::ofstream html(
        dashboardPath_,
        std::ios::trunc
    );

    if (!html.is_open()) {

        std::cerr
            << "[WARN] Could not write "
            << dashboardPath_
            << "\n";

        return;
    }

    // ========================================================
    // HTML START
    // ========================================================

    html << R"HTML(
<!DOCTYPE html>

<html lang="en">

<head>

<meta charset="UTF-8">

<title>NetPulse - Network Security Command Center</title>

<meta name="viewport"
      content="width=device-width, initial-scale=1.0">

<style>

* {
    box-sizing: border-box;
}

body {

    margin: 0;

    font-family:
        "Segoe UI",
        Arial,
        sans-serif;

    background: #070b14;

    color: #e5e7eb;
}

/* ==========================================================
   LAYOUT
   ========================================================== */

.app {

    display: flex;

    min-height: 100vh;
}

/* ==========================================================
   SIDEBAR
   ========================================================== */

.sidebar {

    width: 230px;

    background: #0b1120;

    border-right:
        1px solid #1e293b;

    padding: 22px 14px;

    position: fixed;

    left: 0;
    top: 0;
    bottom: 0;
}

.logo {

    font-size: 22px;

    font-weight: 800;

    color: #60a5fa;

    padding: 0 12px 25px;
}

.logo span {

    color: #e5e7eb;
}

.nav-title {

    color: #64748b;

    font-size: 10px;

    font-weight: 700;

    letter-spacing: 1px;

    padding: 15px 12px 8px;
}

.nav-item {

    padding: 11px 12px;

    margin-bottom: 4px;

    border-radius: 7px;

    color: #94a3b8;

    cursor: pointer;

    font-size: 13px;

    transition: 0.2s;
}

.nav-item:hover {

    background: #111c31;

    color: #e2e8f0;
}

.nav-item.active {

    background: #172554;

    color: #60a5fa;
}

/* ==========================================================
   MAIN
   ========================================================== */

.main {

    margin-left: 230px;

    width: calc(100% - 230px);

    min-height: 100vh;
}

/* ==========================================================
   HEADER
   ========================================================== */

.header {

    height: 76px;

    border-bottom:
        1px solid #1e293b;

    background: #0b1120;

    display: flex;

    align-items: center;

    justify-content: space-between;

    padding: 0 28px;
}

.header-title {

    font-size: 18px;

    font-weight: 700;
}

.header-subtitle {

    color: #64748b;

    font-size: 11px;

    margin-top: 3px;
}

.header-right {

    display: flex;

    align-items: center;

    gap: 10px;
}

/* ==========================================================
   STATUS
   ========================================================== */

.backend-status {

    padding: 7px 12px;

    border-radius: 6px;

    background: #3a2020;

    color: #ff7777;

    font-size: 10px;

    font-weight: 700;

    letter-spacing: 0.5px;
}

.backend-status.connected {

    background: #163d2b;

    color: #55e6a5;
}

.live-pill {

    padding: 7px 12px;

    border-radius: 6px;

    background: #13251d;

    color: #55e6a5;

    font-size: 10px;

    font-weight: 700;
}

.live-dot {

    display: inline-block;

    width: 7px;
    height: 7px;

    border-radius: 50%;

    background: #55e6a5;

    margin-right: 5px;
}

.refresh-btn {

    border: 1px solid #334155;

    background: #111827;

    color: #cbd5e1;

    padding: 7px 12px;

    border-radius: 6px;

    cursor: pointer;
}

.refresh-btn:hover {

    background: #1e293b;
}

/* ==========================================================
   CONTENT
   ========================================================== */

.content {

    padding: 25px 28px;
}

.page {

    display: none;
}

.page.active {

    display: block;
}

/* ==========================================================
   METRIC CARDS
   ========================================================== */

.metrics {

    display: grid;

    grid-template-columns:
        repeat(4, 1fr);

    gap: 15px;

    margin-bottom: 20px;
}

.metric-card {

    background: #0d1526;

    border: 1px solid #1e293b;

    border-radius: 10px;

    padding: 18px;

    position: relative;
}

.metric-label {

    color: #64748b;

    font-size: 10px;

    font-weight: 700;

    letter-spacing: 0.8px;

    text-transform: uppercase;
}

.metric-value {

    font-size: 28px;

    font-weight: 700;

    margin-top: 8px;
}

.metric-sub {

    color: #64748b;

    font-size: 10px;

    margin-top: 4px;
}

/* ==========================================================
   PANELS
   ========================================================== */

.grid-2 {

    display: grid;

    grid-template-columns:
        1.6fr 1fr;

    gap: 16px;

    margin-bottom: 16px;
}

.panel {

    background: #0d1526;

    border: 1px solid #1e293b;

    border-radius: 10px;

    overflow: hidden;
}

.panel-header {

    padding: 15px 18px;

    border-bottom:
        1px solid #1e293b;

    display: flex;

    justify-content: space-between;

    align-items: center;
}

.panel-title {

    font-size: 12px;

    font-weight: 700;

    letter-spacing: 0.5px;

    color: #cbd5e1;
}

.panel-body {

    padding: 18px;
}

/* ==========================================================
   TRAFFIC GRAPH
   ========================================================== */

.chart {

    height: 210px;

    display: flex;

    align-items: flex-end;

    gap: 6px;

    padding-top: 20px;
}

.bar {

    flex: 1;

    min-width: 4px;

    background: #2563eb;

    border-radius:
        3px 3px 0 0;

    opacity: 0.8;
}

/* ==========================================================
   HISTORICAL ALERT TREND
   ========================================================== */

.trend-chart {

    min-height: 260px;

    display: flex;

    align-items: stretch;

    gap: 10px;

    padding: 10px 4px 0;

    overflow-x: auto;
}

.trend-y-axis {

    width: 42px;

    flex: 0 0 42px;

    display: flex;

    flex-direction: column;

    justify-content: space-between;

    padding: 4px 0 30px;

    color: #64748b;

    font-size: 9px;

    text-align: right;
}

.trend-plot {

    flex: 1;

    min-width: 620px;

    height: 240px;

    position: relative;

    border-left: 1px solid #334155;

    border-bottom: 1px solid #334155;

    background: repeating-linear-gradient(
        to bottom,
        transparent 0,
        transparent 47px,
        #172033 48px
    );
}

.trend-svg {

    position: absolute;

    left: 0;
    top: 0;
    width: 100%;
    height: 205px;
}

.trend-line {

    fill: none;

    stroke: #60a5fa;

    stroke-width: 2.5;

    vector-effect: non-scaling-stroke;
}

.trend-point {

    fill: #60a5fa;

    stroke: #0d1526;

    stroke-width: 2;
}

.trend-labels {

    position: absolute;

    left: 0;
    right: 0;
    bottom: 0;
    height: 30px;

    display: flex;

    justify-content: space-between;

    align-items: flex-end;

    color: #64748b;

    font-size: 9px;
}

.trend-labels span {

    transform: translateX(-50%);

    white-space: nowrap;
}

.trend-empty {

    width: 100%;

    min-height: 240px;

    display: flex;

    align-items: center;

    justify-content: center;

    color: #64748b;

    font-size: 11px;
}

/* ==========================================================
   HISTORICAL ANALYTICS BAR CHARTS
   ========================================================== */

.analytics-bar-chart {

    min-height: 210px;

    padding: 8px 4px;
}

.analytics-bar-row {

    display: grid;

    grid-template-columns: 120px 1fr 70px;

    align-items: center;

    gap: 12px;

    margin-bottom: 14px;
}

.analytics-bar-label {

    color: #cbd5e1;

    font-size: 11px;

    font-weight: 600;
}

.analytics-bar-track {

    height: 24px;

    background: #111827;

    border: 1px solid #1e293b;

    border-radius: 5px;

    overflow: hidden;
}

.analytics-bar-fill {

    height: 100%;

    min-width: 2px;

    background: #60a5fa;

    border-radius: 4px;

    transition: width 0.35s ease;
}

.analytics-bar-value {

    color: #e5e7eb;

    font-size: 11px;

    font-weight: 700;

    text-align: right;
}

/* ==========================================================
   THREAT OVERVIEW
   ========================================================== */

.threat-row {

    display: flex;

    justify-content: space-between;

    align-items: center;

    padding: 10px 0;

    border-bottom:
        1px solid #1e293b;
}

.threat-row:last-child {

    border-bottom: none;
}

.threat-name {

    font-size: 12px;

    color: #94a3b8;
}

.threat-count {

    font-weight: 700;

    font-size: 13px;
}

/* ==========================================================
   DETECTION MODULES
   ========================================================== */

.module-grid {

    display: grid;

    grid-template-columns:
        repeat(4, 1fr);

    gap: 10px;
}

.module {

    background: #101a2e;

    border: 1px solid #1e293b;

    padding: 14px;

    border-radius: 7px;
}

.module-name {

    font-size: 11px;

    color: #cbd5e1;

    margin-bottom: 8px;
}

.module-status {

    font-size: 10px;

    color: #55e6a5;

    font-weight: 700;
}

/* ==========================================================
   TABLE
   ========================================================== */

.table-wrapper {

    overflow-x: auto;
}

table {

    width: 100%;

    border-collapse: collapse;
}

th {

    color: #64748b;

    font-size: 9px;

    text-transform: uppercase;

    letter-spacing: 0.7px;

    text-align: left;

    padding: 12px;

    border-bottom:
        1px solid #1e293b;
}

td {

    color: #cbd5e1;

    font-size: 11px;

    padding: 11px 12px;

    border-bottom:
        1px solid #111827;
}

tr:hover td {

    background: #0f1a2e;
}

/* ==========================================================
   SEARCH
   ========================================================== */

.toolbar {

    display: flex;

    gap: 10px;

    margin-bottom: 15px;
}

.search {

    flex: 1;

    background: #0d1526;

    border: 1px solid #1e293b;

    color: #e5e7eb;

    border-radius: 6px;

    padding: 9px 12px;

    outline: none;
}

.search:focus {

    border-color: #2563eb;
}

.filter {

    background: #0d1526;

    border: 1px solid #1e293b;

    color: #cbd5e1;

    padding: 8px 10px;

    border-radius: 6px;
}

/* ==========================================================
   BADGES
   ========================================================== */

.badge {

    display: inline-block;

    padding: 4px 8px;

    border-radius: 4px;

    font-size: 9px;

    font-weight: 700;
}

.badge-low {

    background: #143326;

    color: #55e6a5;
}

.badge-medium {

    background: #3b3012;

    color: #ffd166;
}

.badge-high {

    background: #3d2514;

    color: #ff9f43;
}

.badge-critical {

    background: #3d1717;

    color: #ff5c5c;
}

.live-indicator {

    font-size: 8px;

    padding: 3px 6px;

    border-radius: 4px;

    background: #173d2c;

    color: #55e6a5;
}

/* ==========================================================
   SETTINGS
   ========================================================== */

.setting {

    padding: 15px 0;

    border-bottom:
        1px solid #1e293b;
}

.setting-name {

    font-size: 12px;

    color: #cbd5e1;
}

.setting-value {

    color: #64748b;

    font-size: 11px;

    margin-top: 5px;
}

.setting-input {

    width: 100%;

    max-width: 520px;

    margin-top: 8px;

    padding: 9px 10px;

    border: 1px solid #334155;

    border-radius: 6px;

    background: #080f1d;

    color: #e2e8f0;

    font-size: 11px;
}

.setting-input:focus {

    outline: none;

    border-color: #3b82f6;
}

.settings-actions {

    display: flex;

    align-items: center;

    gap: 10px;

    margin-top: 18px;
}

.settings-btn {

    border: 1px solid #334155;

    background: #172554;

    color: #bfdbfe;

    padding: 9px 14px;

    border-radius: 6px;

    cursor: pointer;

    font-size: 11px;

    font-weight: 700;
}

.settings-btn:hover {

    background: #1e3a8a;
}

.settings-message {

    color: #64748b;

    font-size: 11px;
}

/* ==========================================================
   ADVANCED INCIDENT MANAGEMENT
   ========================================================== */

.incident-toolbar {
    display: grid;
    grid-template-columns: 1fr 180px 180px auto;
    gap: 10px;
    margin-bottom: 15px;
}

.incident-toolbar .search,
.incident-toolbar .filter {
    width: 100%;
}

.incident-refresh-btn {
    border: 1px solid #334155;
    background: #172554;
    color: #bfdbfe;
    padding: 9px 13px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 10px;
    font-weight: 700;
}

.incident-refresh-btn:hover {
    background: #1e3a8a;
}

.incident-count {
     color: #64748b;
     font-size: 10px;
     margin-top: 10px;
 }

.incident-correlation {
     display: inline-flex;
     align-items: center;
     gap: 5px;
     padding: 4px 7px;
     border-radius: 4px;
     background: #172554;
     color: #bfdbfe;
     font-size: 9px;
     font-weight: 700;
     white-space: nowrap;
 }

.incident-correlation.none {
     background: #111827;
     color: #64748b;
     font-weight: 600;
 }

.incident-correlation-family {
     color: #64748b;
     font-size: 9px;
     margin-top: 4px;
 }

.incident-correlation-summary {
     background: #080f1d;
     border: 1px solid #1e293b;
     border-radius: 7px;
     padding: 12px;
     margin-top: 12px;
 }

.incident-correlation-summary-title {
     color: #64748b;
     font-size: 9px;
     text-transform: uppercase;
     letter-spacing: 0.6px;
     margin-bottom: 5px;
 }

.incident-correlation-summary-value {
     color: #e5e7eb;
     font-size: 12px;
     font-weight: 700;
 }

.incident-correlation-summary-sub {
     color: #64748b;
     font-size: 10px;
     margin-top: 4px;
 }


.incident-clickable {
    cursor: pointer;
}

.incident-clickable:hover td {
    background: #111c31;
}

.incident-detail-grid {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 12px;
}

.incident-detail-item {
    background: #080f1d;
    border: 1px solid #1e293b;
    border-radius: 7px;
    padding: 12px;
}

.incident-detail-label {
    color: #64748b;
    font-size: 9px;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    margin-bottom: 5px;
}

.incident-detail-value {
    color: #e5e7eb;
    font-size: 11px;
    line-height: 1.5;
    word-break: break-word;
}

.incident-detail-full {
    grid-column: 1 / -1;
}

.incident-workflow {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    margin-top: 15px;
}

.incident-workflow-step {
    padding: 7px 10px;
    border: 1px solid #334155;
    border-radius: 5px;
    color: #94a3b8;
    background: #111827;
    font-size: 9px;
    font-weight: 700;
}

.incident-workflow-step.active {
    border-color: #3b82f6;
    background: #172554;
    color: #bfdbfe;
}

.incident-workflow-arrow {
    color: #475569;
    font-size: 11px;
}

@media(max-width:1000px) {
    .incident-toolbar {
        grid-template-columns: 1fr 1fr;
    }
}

@media(max-width:650px) {
    .incident-toolbar {
        grid-template-columns: 1fr;
    }

    .incident-detail-grid {
        grid-template-columns: 1fr;
    }

    .incident-detail-full {
        grid-column: auto;
    }
}

/* ==========================================================
   EXPORT & REPORTING
   ========================================================== */

.export-grid {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 14px;
}

.export-card {
    background: #101a2e;
    border: 1px solid #1e293b;
    border-radius: 8px;
    padding: 18px;
}

.export-card-title {
    color: #e2e8f0;
    font-size: 13px;
    font-weight: 700;
    margin-bottom: 7px;
}

.export-card-text {
    color: #64748b;
    font-size: 10px;
    line-height: 1.6;
    margin-bottom: 14px;
}

.export-btn {
    border: 1px solid #334155;
    background: #172554;
    color: #bfdbfe;
    padding: 9px 13px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 10px;
    font-weight: 700;
}

.export-btn:hover {
    background: #1e3a8a;
}

.export-btn.secondary {
    background: #111827;
}

.export-btn.secondary:hover {
    background: #1e293b;
}

.report-summary {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
    margin-bottom: 18px;
}

.report-stat {
    background: #080f1d;
    border: 1px solid #1e293b;
    border-radius: 7px;
    padding: 12px;
}

.report-stat-label {
    color: #64748b;
    font-size: 9px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

.report-stat-value {
    color: #e5e7eb;
    font-size: 20px;
    font-weight: 700;
    margin-top: 5px;
}

.report-status {
    color: #55e6a5;
    font-size: 10px;
    margin-top: 15px;
}

@media(max-width:1000px) {
    .export-grid {
        grid-template-columns: 1fr;
    }

    .report-summary {
        grid-template-columns: repeat(2, 1fr);
    }
}

/* ==========================================================
   RESPONSIVE
   ========================================================== */

@media(max-width:1000px) {

    .metrics {

        grid-template-columns:
            repeat(2, 1fr);
    }

    .grid-2 {

        grid-template-columns: 1fr;
    }

    .module-grid {

        grid-template-columns:
            repeat(2, 1fr);
    }
}


/* ==========================================================
   FINAL UI POLISH
   ========================================================== */
html { scroll-behavior:smooth; }
body { line-height:1.45; }
.sidebar { box-shadow:8px 0 24px rgba(0,0,0,.18); z-index:20; }
.logo { letter-spacing:.2px; user-select:none; }
.nav-item { position:relative; border:1px solid transparent; }
.nav-item.active { border-color:#1e3a8a; box-shadow:inset 3px 0 0 #60a5fa; }
.nav-item:hover { transform:translateX(1px); }
.header { position:sticky; top:0; z-index:15; box-shadow:0 4px 18px rgba(0,0,0,.12); }
.header-right { flex-wrap:wrap; }
.metric-card,.panel,.export-card,.module { transition:border-color .2s ease,transform .2s ease,box-shadow .2s ease; }
.metric-card:hover,.export-card:hover,.module:hover { border-color:#334155; transform:translateY(-1px); box-shadow:0 8px 20px rgba(0,0,0,.14); }
.panel { box-shadow:0 5px 18px rgba(0,0,0,.08); }
.panel-header { min-height:48px; }
.metric-card:nth-child(2) .metric-value { color:#60a5fa; }
.metric-card:nth-child(3) .metric-value { color:#c4b5fd; }
.metric-card:nth-child(4) .metric-value { color:#fb7185; }
button { font-family:inherit; transition:background .2s ease,border-color .2s ease,transform .15s ease; }
button:hover { transform:translateY(-1px); }
button:active { transform:translateY(0); }
button:focus-visible,input:focus-visible,select:focus-visible { outline:2px solid #60a5fa; outline-offset:2px; }
.search,.filter,.setting-input { transition:border-color .2s ease,box-shadow .2s ease; }
.search:focus,.filter:focus,.setting-input:focus { border-color:#3b82f6; box-shadow:0 0 0 2px rgba(59,130,246,.12); }
.table-wrapper { scrollbar-width:thin; scrollbar-color:#334155 transparent; }
table { min-width:680px; }
th { background:#0b1220; position:sticky; top:0; z-index:2; }
td { vertical-align:middle; }
tr:last-child td { border-bottom:none; }
.backend-status,.live-pill { white-space:nowrap; }
.live-dot { box-shadow:0 0 8px rgba(85,230,165,.55); }
.incident-toolbar,.toolbar,.settings-actions { align-items:center; }
.incident-refresh-btn,.export-btn,.settings-btn,.refresh-btn { white-space:nowrap; }
#packetDetailsModal > div,#incidentDetailsModal > div { box-shadow:0 20px 50px rgba(0,0,0,.45); }
.analytics-bar-chart { overflow-x:auto; }
.analytics-bar-row { min-width:520px; }
.report-stat { transition:border-color .2s ease; }
.report-stat:hover { border-color:#334155; }
@media(max-width:1000px) {
 .sidebar { width:190px; }
 .main { margin-left:190px; width:calc(100% - 190px); }
 .content { padding:20px; }
 .header { padding:0 20px; }
}
@media(max-width:700px) {
 .sidebar { position:static; width:100%; min-height:auto; padding:14px 12px; border-right:none; border-bottom:1px solid #1e293b; }
 .main { margin-left:0; width:100%; }
 .app { display:block; }
 .logo { padding-bottom:12px; }
 .nav-title { display:inline-block; padding:8px 8px 5px; margin-right:4px; }
 .nav-item { display:inline-block; margin:2px; padding:8px 10px; }
 .nav-item.active { box-shadow:inset 0 -2px 0 #60a5fa; }
 .header { position:static; height:auto; min-height:76px; padding:14px 16px; gap:12px; }
 .header-title { font-size:15px; }
 .header-right { justify-content:flex-end; }
 .content { padding:16px; }
 .metrics { grid-template-columns:1fr; }
 .module-grid,.report-summary { grid-template-columns:1fr; }
 .toolbar { flex-direction:column; align-items:stretch; }
 .search,.filter { width:100%; }
 .settings-actions { flex-wrap:wrap; }
}
@media(max-width:480px) {
 .header-right { width:100%; justify-content:flex-start; }
 .backend-status,.live-pill,.refresh-btn { font-size:9px; }
 .metric-value { font-size:24px; }
 .panel-header { padding:12px 14px; }
 .panel-body { padding:14px; }
 .incident-detail-grid { grid-template-columns:1fr; }
 .incident-detail-full { grid-column:auto; }
}

</style>

</head>

<body>

<div class="app">

<!-- =======================================================
     SIDEBAR
     ======================================================= -->

<div class="sidebar">

    <div class="logo">
        Net<span>Pulse</span>
    </div>

    <div class="nav-title">
        MONITOR
    </div>

    <div class="nav-item active"
         data-page="dashboard">
        Dashboard
    </div>

    <div class="nav-item"
         data-page="traffic">
        Live Traffic
    </div>

    <div class="nav-item"
         data-page="incidents">
        Incidents
    </div>

    <div class="nav-item"
         data-page="analytics">
        Analytics
    </div>

    <div class="nav-item"
         data-page="packets">
        Packets
    </div>

    <div class="nav-title">
        SYSTEM
    </div>

    <div class="nav-item"
         data-page="settings">
        Settings
    </div>

    <div class="nav-item"
         data-page="reports">
        Export &amp; Reporting
    </div>

</div>

<!-- =======================================================
     MAIN
     ======================================================= -->

<div class="main">

<div class="header">

    <div>

        <div class="header-title">
            Security Operations / Network Command Center
        </div>

        <div class="header-subtitle">
            Real-time network visibility and threat monitoring
        </div>

    </div>

    <div class="header-right">

        <div class="backend-status">
            BACKEND CONNECTING...
        </div>

        <div class="live-pill">

            <span class="live-dot"></span>

            LIVE

        </div>

        <button class="refresh-btn"
                onclick="location.reload()">

            Refresh

        </button>

    </div>

</div>

<div class="content">

<!-- =======================================================
     DASHBOARD PAGE
     ======================================================= -->

<div class="page active"
     id="page-dashboard">

<div class="metrics">

    <div class="metric-card">

        <div class="metric-label">
            Total Packets
        </div>

        <div class="metric-value"
             id="totalPackets">

)HTML";

    html << totalPackets;

    html << R"HTML(
        </div>

        <div class="metric-sub">
            Captured packets
        </div>

    </div>

    <div class="metric-card">

        <div class="metric-label">
            Packet Rate
        </div>

        <div class="metric-value"
             id="packetRate">

)HTML";

    html << std::fixed
         << std::setprecision(1)
         << currentRate;

    html << R"HTML(
            /s
        </div>

        <div class="metric-sub">
            Current traffic rate
        </div>

    </div>

    <div class="metric-card">

        <div class="metric-label">
            Active Flows
        </div>

        <div class="metric-value"
             id="activeFlows">

)HTML";

    html << activeFlows;

    html << R"HTML(
        </div>

        <div class="metric-sub">
            Active network activity
        </div>

    </div>

    <div class="metric-card">

        <div class="metric-label">
            Alerts Raised
        </div>

        <div class="metric-value"
             id="alertCount">

)HTML";

    // Backend is the authoritative source for the dashboard counter.
    // Start at zero; the WebSocket initial_state will replace this value
    // with the backend total after the dashboard connects.
    html << 0;

    html << R"HTML(
        </div>

        <div class="metric-sub">
            Detected security events
        </div>

    </div>

</div>

<!-- =======================================================
     TRAFFIC + THREATS
     ======================================================= -->

<div class="grid-2">

<div class="panel">

    <div class="panel-header">

        <div class="panel-title">
            LIVE TRAFFIC RATE
        </div>

        <div id="livePacketCount">
            0
        </div>

    </div>

    <div class="panel-body">

        <div class="chart"
             id="trafficChart">

)HTML";

    // Existing rate history
    for (const auto& entry : rateHistory_) {

        double height =
            std::min(
                100.0,
                entry.rate * 5.0
            );

        if (height < 3.0) {
            height = 3.0;
        }

        html << "<div class=\"bar\" "
             << "style=\"height:"
             << height
             << "%\"></div>\n";
    }

    html << R"HTML(

        </div>

    </div>

</div>

<div class="panel">

    <div class="panel-header">

        <div class="panel-title">
            THREAT OVERVIEW
        </div>

    </div>

    <div class="panel-body">

)HTML";

    int low = 0;
    int medium = 0;
    int high = 0;
    int critical = 0;

    for (const auto& alert : recentAlerts_) {

        switch (alert.severity) {

            case Severity::LOW:
                low++;
                break;

            case Severity::MEDIUM:
                medium++;
                break;

            case Severity::HIGH:
                high++;
                break;

            case Severity::CRITICAL:
                critical++;
                break;
        }
    }

    // The values below are only initial placeholders.
    // Historical severity totals are loaded from PostgreSQL through
    // the backend API by JavaScript after the dashboard starts.
    html << "<div class=\"threat-row\">"
         << "<div class=\"threat-name\">LOW</div>"
         << "<div class=\"threat-count\" id=\"threatLow\">"
         << 0
         << "</div></div>\n";

    html << "<div class=\"threat-row\">"
         << "<div class=\"threat-name\">MEDIUM</div>"
         << "<div class=\"threat-count\" id=\"threatMedium\">"
         << 0
         << "</div></div>\n";

    html << "<div class=\"threat-row\">"
         << "<div class=\"threat-name\">HIGH</div>"
         << "<div class=\"threat-count\" id=\"threatHigh\">"
         << 0
         << "</div></div>\n";

    html << "<div class=\"threat-row\">"
         << "<div class=\"threat-name\">CRITICAL</div>"
         << "<div class=\"threat-count\" id=\"threatCritical\">"
         << 0
         << "</div></div>\n";

    html << R"HTML(

    </div>

</div>

</div>

<!-- =======================================================
     DETECTION MODULES
     ======================================================= -->

<div class="panel">

    <div class="panel-header">

        <div class="panel-title">
            DETECTION MODULES
        </div>

    </div>

    <div class="panel-body">

        <div class="module-grid">

            <div class="module">

                <div class="module-name">
                    Port Scan Detection
                </div>

                <div class="module-status">
                    ● ACTIVE
                </div>

            </div>

            <div class="module">

                <div class="module-name">
                    SYN Flood Detection
                </div>

                <div class="module-status">
                    ● ACTIVE
                </div>

            </div>

            <div class="module">

                <div class="module-name">
                    Payload Signatures
                </div>

                <div class="module-status">
                    ● ACTIVE
                </div>

            </div>

            <div class="module">

                <div class="module-name">
                    Traffic Anomaly
                </div>

                <div class="module-status">
                    ● ACTIVE
                </div>

            </div>

        </div>

    </div>

</div>

<br>

<!-- =======================================================
     RECENT ALERTS
     ======================================================= -->

<div class="panel">

    <div class="panel-header">

        <div class="panel-title">
            SECURITY ALERTS
        </div>

    </div>

    <div class="table-wrapper">

        <table>

            <thead>

                <tr>

                    <th>Time</th>
                    <th>Severity</th>
                    <th>Type</th>
                    <th>Source IP</th>
                    <th>Description</th>

                </tr>

            </thead>

            <tbody id="dashboardAlertTableBody">

)HTML";

    for (auto it = recentAlerts_.rbegin();
         it != recentAlerts_.rend();
         ++it) {

        std::string badgeClass =
            "badge-low";

        if (it->severity == Severity::MEDIUM)
            badgeClass = "badge-medium";

        else if (it->severity == Severity::HIGH)
            badgeClass = "badge-high";

        else if (it->severity == Severity::CRITICAL)
            badgeClass = "badge-critical";

        html << "<tr>"
             << "<td>"
             << htmlEscape(it->timestamp)
             << "</td>"

             << "<td><span class=\"badge "
             << badgeClass
             << "\">"
             << severityToString(it->severity)
             << "</span></td>"

             << "<td>"
             << htmlEscape(
                    alertTypeToString(it->type)
                )
             << "</td>"

             << "<td>"
             << htmlEscape(it->sourceIp)
             << "</td>"

             << "<td>"
             << htmlEscape(it->description)
             << "</td>"

             << "</tr>\n";
    }

    html << R"HTML(

            </tbody>

        </table>

    </div>

</div>

</div>

<!-- =======================================================
     LIVE TRAFFIC PAGE
     ======================================================= -->

<div class="page"
     id="page-traffic">

    <div class="panel">

        <div class="panel-header">

            <div class="panel-title">
                LIVE NETWORK TRAFFIC
            </div>

            <div>
                <span id="livePacketCount2">
                    0
                </span>
                packets
            </div>

        </div>

        <div class="panel-body">

            <div class="toolbar">

                <input
                    id="trafficSearch"
                    class="search"
                    placeholder="Search IP, port or protocol..."
                    onkeyup="filterTable('trafficSearch',
                                          'livePacketTableBody')">

                <select
                    class="filter"
                    id="protocolFilter"
                    onchange="filterProtocol()">

                    <option value="ALL">
                        All protocols
                    </option>

                    <option value="TCP">
                        TCP
                    </option>

                    <option value="UDP">
                        UDP
                    </option>

                    <option value="ICMP">
                        ICMP
                    </option>

                </select>

            </div>

        </div>

        <div class="table-wrapper">

            <table>

                <thead>

                    <tr>

                        <th>Source IP</th>
                        <th>Destination IP</th>
                        <th>Source Port</th>
                        <th>Destination Port</th>
                        <th>Protocol</th>
                        <th>Size</th>
                        <th>Status</th>

                    </tr>

                </thead>

                <tbody id="livePacketTableBody">

)HTML";

    for (auto it = recentPackets_.rbegin();
         it != recentPackets_.rend();
         ++it) {

        html << "<tr>"
             << "<td>"
             << htmlEscape(it->srcIp)
             << "</td>"

             << "<td>"
             << htmlEscape(it->dstIp)
             << "</td>"

             << "<td>"
             << it->srcPort
             << "</td>"

             << "<td>"
             << it->dstPort
             << "</td>"

             << "<td>"
             << htmlEscape(it->protocol)
             << "</td>"

             << "<td>"
             << it->sizeBytes
             << "</td>"

             << "<td>"
             << "<span class=\"live-indicator\">LIVE</span>"
             << "</td>"

             << "</tr>\n";
    }

    html << R"HTML(

                </tbody>

            </table>

        </div>

    </div>

</div>

<!-- =======================================================
     INCIDENTS PAGE
     ======================================================= -->

<div class="page"
     id="page-incidents">

    <div class="panel">

        <div class="panel-header">

            <div class="panel-title">
                SECURITY INCIDENTS
            </div>

        </div>

        <div class="panel-body">

            <div class="incident-toolbar">

                <input
                    id="incidentSearch"
                    class="search"
                    placeholder="Search incident ID, IP, type or description..."
                    oninput="filterIncidents()">

                <select
                    id="incidentSeverityFilter"
                    class="filter"
                    onchange="filterIncidents()">
                    <option value="ALL">All severities</option>
                    <option value="LOW">LOW</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="HIGH">HIGH</option>
                    <option value="CRITICAL">CRITICAL</option>
                </select>

                <select
                    id="incidentStatusFilter"
                    class="filter"
                    onchange="filterIncidents()">
                    <option value="ALL">All statuses</option>
                    <option value="OPEN">OPEN</option>
                    <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
                    <option value="INVESTIGATING">INVESTIGATING</option>
                    <option value="RESOLVED">RESOLVED</option>
                </select>

                <button
                    type="button"
                    class="incident-refresh-btn"
                    onclick="loadIncidentsFromBackend()">
                    Refresh Incidents
                </button>

            </div>

            <div class="incident-count" id="incidentResultCount">
                Showing all incidents
            </div>

        </div>

        <div class="table-wrapper">

            <table>

                <thead>

                    <tr>

                        <th>Incident ID</th>
                        <th>Time</th>
                        <th>Severity</th>
                        <th>Type</th>
                        <th>Source</th>
                        <th>Description</th>
                        <th>Correlation</th>
                        <th>Status</th>
                        <th>Action</th>

                    </tr>

                </thead>

                <tbody id="incidentTableBody">

)HTML";

    html << R"HTML(

                <tr>
                    <td colspan="9" style="text-align:center;color:#64748b;padding:25px;">
                        Waiting for backend incident state...
                    </td>
                </tr>

)HTML";

    html << R"HTML(

                </tbody>

            </table>

        </div>

    </div>

</div>

<!-- =======================================================
     ANALYTICS PAGE
     ======================================================= -->

<div class="page"
     id="page-analytics">

    <div class="panel">

        <div class="panel-header">

            <div class="panel-title">
                HISTORICAL ALERTS BY SEVERITY
            </div>

            <div id="historicalSeverityStatus">
                Loading...
            </div>

        </div>

        <div class="panel-body">

            <div class="analytics-bar-chart"
                 id="historicalSeverityChart">
                Loading historical severity chart...
            </div>

            <table style="margin-top:18px;">

                <thead>

                    <tr>
                        <th>Severity</th>
                        <th>Alert Count</th>
                    </tr>

                </thead>

                <tbody id="historicalSeverityBody">

                    <tr>
                        <td colspan="2">
                            Loading historical data...
                        </td>
                    </tr>

                </tbody>

            </table>

        </div>

    </div>

    <!-- =======================================================
         HISTORICAL ALERTS BY TYPE
         ======================================================= -->

    <div class="panel" style="margin-top:16px;">

        <div class="panel-header">

            <div class="panel-title">
                HISTORICAL ALERTS BY TYPE
            </div>

            <div id="historicalTypeStatus">
                Loading...
            </div>

        </div>

        <div class="panel-body">

            <div class="analytics-bar-chart"
                 id="historicalTypeChart">
                Loading historical alert type chart...
            </div>

            <table style="margin-top:18px;">

                <thead>

                    <tr>
                        <th>Alert Type</th>
                        <th>Alert Count</th>
                    </tr>

                </thead>

                <tbody id="historicalTypeBody">

                    <tr>
                        <td colspan="2">
                            Loading historical data...
                        </td>
                    </tr>

                </tbody>

            </table>

        </div>

    </div>

    <!-- =======================================================
         HISTORICAL ALERT TREND
         ======================================================= -->

    <div class="panel" style="margin-top:16px;">

        <div class="panel-header">

            <div class="panel-title">
                ALERT TREND - LAST 24 HOURS
            </div>

            <div id="historicalTrendStatus">
                Loading...
            </div>

        </div>

        <div class="panel-body">

            <div class="trend-chart" id="historicalTrendChart">

                <div class="trend-empty">
                    Loading historical alert trend...
                </div>

            </div>

        </div>

    </div>

    <div class="grid-2">

        <div class="panel">

            <div class="panel-header">

                <div class="panel-title">
                    PROTOCOL DISTRIBUTION
                </div>

            </div>

            <div class="panel-body">

                <table>

                    <thead>

                        <tr>
                            <th>Protocol</th>
                            <th>Packets</th>
                        </tr>

                    </thead>

                    <tbody>

)HTML";

    for (const auto& entry : protocolCounts_) {

        html << "<tr>"
             << "<td>"
             << htmlEscape(entry.first)
             << "</td>"
             << "<td>"
             << entry.second
             << "</td>"
             << "</tr>\n";
    }

    html << R"HTML(

                    </tbody>

                </table>

            </div>

        </div>

        <div class="panel">

            <div class="panel-header">

                <div class="panel-title">
                    TOP SOURCE IPS
                </div>

            </div>

            <div class="panel-body">

                <table>

                    <thead>

                        <tr>
                            <th>Source IP</th>
                            <th>Packets</th>
                        </tr>

                    </thead>

                    <tbody>

)HTML";

    std::vector<
        std::pair<std::string, uint64_t>
    > sources(
        sourceIpCounts_.begin(),
        sourceIpCounts_.end()
    );

    std::sort(
        sources.begin(),
        sources.end(),
        [](const auto& a, const auto& b) {

            return a.second > b.second;
        }
    );

    size_t sourceLimit =
        std::min<size_t>(
            10,
            sources.size()
        );

    for (size_t i = 0;
         i < sourceLimit;
         ++i) {

        html << "<tr>"
             << "<td>"
             << htmlEscape(sources[i].first)
             << "</td>"
             << "<td>"
             << sources[i].second
             << "</td>"
             << "</tr>\n";
    }

    html << R"HTML(

                    </tbody>

                </table>

            </div>

        </div>

    </div>

    <div class="panel">

        <div class="panel-header">

            <div class="panel-title">
                TOP DESTINATION PORTS
            </div>

        </div>

        <div class="panel-body">

            <table>

                <thead>

                    <tr>
                        <th>Port</th>
                        <th>Packets</th>
                    </tr>

                </thead>

                <tbody>

)HTML";

    std::vector<
        std::pair<unsigned short, uint64_t>
    > ports(
        destinationPortCounts_.begin(),
        destinationPortCounts_.end()
    );

    std::sort(
        ports.begin(),
        ports.end(),
        [](const auto& a, const auto& b) {

            return a.second > b.second;
        }
    );

    size_t portLimit =
        std::min<size_t>(
            10,
            ports.size()
        );

    for (size_t i = 0;
         i < portLimit;
         ++i) {

        html << "<tr>"
             << "<td>"
             << ports[i].first
             << "</td>"
             << "<td>"
             << ports[i].second
             << "</td>"
             << "</tr>\n";
    }

    html << R"HTML(

                </tbody>

            </table>

        </div>

    </div>

</div>

<!-- =======================================================
     PACKETS PAGE
     ======================================================= -->

<div class="page"
     id="page-packets">

    <div class="panel">

        <div class="panel-header">

            <div class="panel-title">
                PACKET EXPLORER
            </div>

        </div>

        <div class="panel-body">

            <div class="toolbar">

                <input
                    id="packetSearch"
                    class="search"
                    placeholder="Search packets..."
                    onkeyup="filterTable('packetSearch',
                                          'packetExplorerBody')">

            </div>

        </div>

        <div class="table-wrapper">

            <table>

                <thead>

                    <tr>

                        <th>Time</th>
                        <th>Source</th>
                        <th>Destination</th>
                        <th>Src Port</th>
                        <th>Dst Port</th>
                        <th>Protocol</th>
                        <th>Size</th>

                    </tr>

                </thead>

                <tbody id="packetExplorerBody">

)HTML";

    for (auto it = recentPackets_.rbegin();
         it != recentPackets_.rend();
         ++it) {

        html << "<tr>"

             << "<td>"
             << htmlEscape(it->timestamp)
             << "</td>"

             << "<td>"
             << htmlEscape(it->srcIp)
             << "</td>"

             << "<td>"
             << htmlEscape(it->dstIp)
             << "</td>"

             << "<td>"
             << it->srcPort
             << "</td>"

             << "<td>"
             << it->dstPort
             << "</td>"

             << "<td>"
             << htmlEscape(it->protocol)
             << "</td>"

             << "<td>"
             << it->sizeBytes
             << "</td>"

             << "</tr>\n";
    }

    html << R"HTML(

                </tbody>

            </table>

        </div>

    </div>

</div>

<!-- =======================================================
     EXPORT & REPORTING PAGE
     ======================================================= -->

<div class="page"
     id="page-reports">

    <div class="panel">

        <div class="panel-header">

            <div class="panel-title">
                EXPORT &amp; REPORTING
            </div>

            <div>
                Security monitoring data
            </div>

        </div>

        <div class="panel-body">

            <div class="report-summary">

                <div class="report-stat">
                    <div class="report-stat-label">Total Alerts</div>
                    <div class="report-stat-value" id="reportTotalAlerts">-</div>
                </div>

                <div class="report-stat">
                    <div class="report-stat-label">Incidents</div>
                    <div class="report-stat-value" id="reportTotalIncidents">-</div>
                </div>

                <div class="report-stat">
                    <div class="report-stat-label">High / Critical</div>
                    <div class="report-stat-value" id="reportHighCritical">-</div>
                </div>

                <div class="report-stat">
                    <div class="report-stat-label">Last 24h Alerts</div>
                    <div class="report-stat-value" id="reportLast24h">-</div>
                </div>

            </div>

            <div class="export-grid">

                <div class="export-card">
                    <div class="export-card-title">Alert Export</div>
                    <div class="export-card-text">
                        Export the recent security alerts currently available in the dashboard as a CSV file.
                    </div>
                    <button class="export-btn"
                            onclick="exportAlertsCsv()">
                        Export Alerts CSV
                    </button>
                </div>

                <div class="export-card">
                    <div class="export-card-title">Incident Export</div>
                    <div class="export-card-text">
                        Export the current incident list, including severity, source, status and timestamps.
                    </div>
                    <button class="export-btn"
                            onclick="exportIncidentsCsv()">
                        Export Incidents CSV
                    </button>
                </div>

                <div class="export-card">
                    <div class="export-card-title">Analytics Export</div>
                    <div class="export-card-text">
                        Export historical severity totals, alert types and the 24-hour alert trend into one CSV report.
                    </div>
                    <button class="export-btn"
                            onclick="exportAnalyticsCsv()">
                        Export Analytics CSV
                    </button>
                </div>

                <div class="export-card">
                    <div class="export-card-title">Security Report</div>
                    <div class="export-card-text">
                        Generate a readable text report combining alert statistics, incidents and historical analytics.
                    </div>
                    <button class="export-btn"
                            onclick="generateSecurityReport()">
                        Generate Security Report
                    </button>
                </div>

            </div>

            <div class="settings-actions">
                <button class="export-btn secondary"
                        onclick="refreshReportSummary()">
                    Refresh Report Data
                </button>

                <span id="reportStatus"
                      class="report-status">
                    Ready for export.
                </span>
            </div>

        </div>

    </div>

</div>

<!-- =======================================================
     SETTINGS PAGE
     ======================================================= -->

<div class="page"
     id="page-settings">

    <div class="panel">

        <div class="panel-header">

            <div class="panel-title">
                SYSTEM SETTINGS
            </div>

        </div>

        <div class="panel-body">

            <div class="setting">

                <div class="setting-name">
                    Backend API
                </div>

                <input
                    id="backendApiUrlInput"
                    class="setting-input"
                    type="text"
                    value="http://127.0.0.1:8080"
                    placeholder="http://127.0.0.1:8080">

                <div class="setting-value">
                    Used for REST API requests.
                </div>

            </div>

            <div class="setting">

                <div class="setting-name">
                    WebSocket
                </div>

                <input
                    id="backendWsUrlInput"
                    class="setting-input"
                    type="text"
                    value="ws://127.0.0.1:8080/ws"
                    placeholder="ws://127.0.0.1:8080/ws">

                <div class="setting-value">
                    Used for real-time backend events.
                </div>

            </div>

            <div class="setting">

                <div class="setting-name">
                    Dashboard Update
                </div>

                <div class="setting-value">
                    WebSocket real-time events
                </div>

            </div>

            <div class="setting">

                <div class="setting-name">
                    Packet History
                </div>

                <div class="setting-value">
                    Last 100 packets
                </div>

            </div>

            <div class="setting">

                <div class="setting-name">
                    Alert History
                </div>

                <div class="setting-value">
                    Last 30 alerts
                </div>

            </div>

            <div class="settings-actions">

                <button
                    class="settings-btn"
                    onclick="applyBackendSettings()">
                    Save &amp; Reconnect
                </button>

                <button
                    class="settings-btn"
                    onclick="resetBackendSettings()">
                    Reset Defaults
                </button>

                <span
                    id="settingsMessage"
                    class="settings-message">
                </span>

            </div>

        </div>

    </div>

</div>

</div>

</div>

</div>

<!-- =======================================================
     JAVASCRIPT
     ======================================================= -->

<script>

// ==========================================================
// PAGE NAVIGATION
// ==========================================================

document
    .querySelectorAll(".nav-item")
    .forEach(function(item) {

        item.addEventListener(
            "click",
            function() {

                const page =
                    this.dataset.page;

                document
                    .querySelectorAll(".nav-item")
                    .forEach(function(nav) {

                        nav.classList.remove(
                            "active"
                        );

                    });

                this.classList.add(
                    "active"
                );

                document
                    .querySelectorAll(".page")
                    .forEach(function(section) {

                        section.classList.remove(
                            "active"
                        );

                    });

                const selectedPage =
                    document.getElementById(
                        "page-" + page
                    );

                if (selectedPage) {

                    selectedPage.classList.add(
                        "active"
                    );
                }

                // Historical analytics are loaded from the backend
                // only when the Analytics page is opened.
                if (page === "analytics") {
                    loadHistoricalSeverityAnalytics();
                    loadHistoricalTypeAnalytics();
                    loadHistoricalAlertTrend();
                }

                if (page === "incidents") {
                    filterIncidents();
                }

                if (page === "reports") {
                    refreshReportSummary();
                }

                sessionStorage.setItem(
                    "netpulsePage",
                    page
                );
            }
        );
    });


// ==========================================================
// RESTORE LAST PAGE
// ==========================================================

const savedPage =
    sessionStorage.getItem(
        "netpulsePage"
    );

if (savedPage) {

    const savedNav =
        document.querySelector(
            '.nav-item[data-page="' +
            savedPage +
            '"]'
        );

    if (savedNav) {

        savedNav.click();
    }
}


// ==========================================================
// BACKEND API / ERROR HANDLING
// ==========================================================

const NETPULSE_DEFAULT_CONFIG = {
    API_BASE_URL: "http://127.0.0.1:8080",
    WS_URL: "ws://127.0.0.1:8080/ws"
};

let netpulseConfig = {
    API_BASE_URL: NETPULSE_DEFAULT_CONFIG.API_BASE_URL,
    WS_URL: NETPULSE_DEFAULT_CONFIG.WS_URL
};

try {
    const savedConfig =
        JSON.parse(
            localStorage.getItem("netpulseConfig") || "null"
        );

    if (savedConfig &&
        typeof savedConfig.API_BASE_URL === "string" &&
        typeof savedConfig.WS_URL === "string") {

        netpulseConfig = {
            API_BASE_URL: savedConfig.API_BASE_URL,
            WS_URL: savedConfig.WS_URL
        };
    }
} catch (error) {
    console.warn("[NetPulse] Could not load saved settings:", error);
}

const BACKEND_REQUEST_TIMEOUT = 8000;

function getBackendApiUrl(path) {
    return netpulseConfig.API_BASE_URL.replace(/\/$/, "") + path;
}

async function fetchBackendJson(path, options = {}) {

    const controller = new AbortController();
    const timeoutId = setTimeout(
        function() {
            controller.abort();
        },
        BACKEND_REQUEST_TIMEOUT
    );

    try {

        const requestOptions = {
            ...options,
            signal: controller.signal
        };

        const response =
            await fetch(
                getBackendApiUrl(path),
                requestOptions
            );

        const contentType =
            response.headers.get("content-type") || "";

        let result = null;

        if (contentType.includes("application/json")) {
            result = await response.json();
        } else {
            const text = await response.text();
            result = text ? { error: text } : null;
        }

        if (!response.ok) {
            throw new Error(
                (result && result.error)
                    ? result.error
                    : "HTTP " + response.status
            );
        }

        if (!result || typeof result !== "object") {
            throw new Error("Invalid backend response");
        }

        return result;

    } catch (error) {

        if (error && error.name === "AbortError") {
            throw new Error(
                "Backend request timed out"
            );
        }

        throw error;

    } finally {
        clearTimeout(timeoutId);
    }
}


function showBackendError(context, error) {

    const message =
        error && error.message
            ? error.message
            : "Unknown backend error";

    console.error(
        "[NetPulse] " + context + ":",
        message
    );

    updateBackendStatus(
        false,
        message
    );
}


// ==========================================================
// SETTINGS & CONFIGURATION
// ==========================================================

function isValidHttpUrl(value) {

    try {
        const url = new URL(value);
        return url.protocol === "http:" ||
               url.protocol === "https:";
    } catch (error) {
        return false;
    }
}

function isValidWebSocketUrl(value) {

    try {
        const url = new URL(value);
        return url.protocol === "ws:" ||
               url.protocol === "wss:";
    } catch (error) {
        return false;
    }
}

function loadBackendSettingsIntoForm() {

    const apiInput =
        document.getElementById("backendApiUrlInput");

    const wsInput =
        document.getElementById("backendWsUrlInput");

    if (apiInput) {
        apiInput.value = netpulseConfig.API_BASE_URL;
    }

    if (wsInput) {
        wsInput.value = netpulseConfig.WS_URL;
    }
}

function setSettingsMessage(message, isError = false) {

    const element =
        document.getElementById("settingsMessage");

    if (!element) {
        return;
    }

    element.textContent = message;
    element.style.color =
        isError ? "#ff7777" : "#55e6a5";
}

function applyBackendSettings() {

    const apiInput =
        document.getElementById("backendApiUrlInput");

    const wsInput =
        document.getElementById("backendWsUrlInput");

    if (!apiInput || !wsInput) {
        return;
    }

    const apiUrl = apiInput.value.trim().replace(/\/$/, "");
    const wsUrl = wsInput.value.trim();

    if (!isValidHttpUrl(apiUrl)) {
        setSettingsMessage(
            "Invalid Backend API URL",
            true
        );
        return;
    }

    if (!isValidWebSocketUrl(wsUrl)) {
        setSettingsMessage(
            "Invalid WebSocket URL",
            true
        );
        return;
    }

    netpulseConfig = {
        API_BASE_URL: apiUrl,
        WS_URL: wsUrl
    };

    localStorage.setItem(
        "netpulseConfig",
        JSON.stringify(netpulseConfig)
    );

    setSettingsMessage(
        "Settings saved. Reconnecting..."
    );

    clearTimeout(reconnectTimer);
    reconnectTimer = null;
    reconnectDelay = 3000;

    if (ws) {
        try {
            ws.close();
        } catch (error) {
            console.warn(
                "[NetPulse] Could not close previous WebSocket:",
                error
            );
        }
    }

    ws = null;
    updateBackendStatus(false, "Reconnecting...");
    connectWebSocket();

    setTimeout(function() {
        setSettingsMessage(
            "Settings saved."
        );
    }, 1000);
}

function resetBackendSettings() {

    netpulseConfig = {
        API_BASE_URL: NETPULSE_DEFAULT_CONFIG.API_BASE_URL,
        WS_URL: NETPULSE_DEFAULT_CONFIG.WS_URL
    };

    localStorage.setItem(
        "netpulseConfig",
        JSON.stringify(netpulseConfig)
    );

    loadBackendSettingsIntoForm();
    applyBackendSettings();
}

loadBackendSettingsIntoForm();


// ==========================================================
// THREAT OVERVIEW - HISTORICAL SEVERITY TOTALS
// ==========================================================

async function loadThreatOverview() {

    const elements = {

        LOW:
            document.getElementById("threatLow"),

        MEDIUM:
            document.getElementById("threatMedium"),

        HIGH:
            document.getElementById("threatHigh"),

        CRITICAL:
            document.getElementById("threatCritical")
    };

    try {

        const result =
            await fetchBackendJson(
                "/api/analytics/alerts/severity"
            );

        if (!result.success || !Array.isArray(result.data)) {
            throw new Error(
                "Invalid severity analytics response"
            );
        }

        // Reset all four categories first.
        // This also handles a category that has no alerts.
        Object.keys(elements).forEach(function(severity) {

            if (elements[severity]) {
                elements[severity].textContent = "0";
            }
        });

        // Fill the dashboard using the historical PostgreSQL totals.
        result.data.forEach(function(item) {

            const severity =
                String(item.severity || "")
                    .toUpperCase();

            if (elements[severity]) {

                elements[severity].textContent =
                    Number(item.alert_count) || 0;
            }
        });

    }
    catch (error) {

        showBackendError(
            "Threat overview failed",
            error
        );
    }
}


// ==========================================================
// HISTORICAL ANALYTICS - ALERTS BY SEVERITY
// ==========================================================

async function loadHistoricalSeverityAnalytics() {

    const body =
        document.getElementById(
            "historicalSeverityBody"
        );

    const chart =
        document.getElementById(
            "historicalSeverityChart"
        );

    const status =
        document.getElementById(
            "historicalSeverityStatus"
        );

    if (!body) {
        return;
    }

    if (status) {
        status.textContent = "Loading...";
    }

    try {

        const result =
            await fetchBackendJson(
                "/api/analytics/alerts/severity"
            );

        if (!result.success || !Array.isArray(result.data)) {
            throw new Error(
                "Invalid severity analytics response"
            );
        }

        body.innerHTML = "";

        if (result.data.length === 0) {

            body.innerHTML =
                "<tr><td colspan=\"2\">No historical alerts found.</td></tr>";

            if (chart) {
                chart.innerHTML =
                    '<div class="trend-empty">No historical severity data.</div>';
            }

        } else {

            let maxCount = 0;

            result.data.forEach(function(item) {

                const count =
                    Number(item.alert_count) || 0;

                if (count > maxCount) {
                    maxCount = count;
                }

                const row =
                    document.createElement("tr");

                const severityCell =
                    document.createElement("td");

                const countCell =
                    document.createElement("td");

                severityCell.textContent =
                    item.severity || "UNKNOWN";

                countCell.textContent = count;

                row.appendChild(severityCell);
                row.appendChild(countCell);
                body.appendChild(row);
            });

            if (chart) {

                chart.innerHTML = "";

                result.data.forEach(function(item) {

                    const severity =
                        item.severity || "UNKNOWN";

                    const count =
                        Number(item.alert_count) || 0;

                    const percent =
                        maxCount > 0
                            ? (count / maxCount) * 100
                            : 0;

                    const row =
                        document.createElement("div");

                    row.className =
                        "analytics-bar-row";

                    const label =
                        document.createElement("div");

                    label.className =
                        "analytics-bar-label";

                    label.textContent = severity;

                    const track =
                        document.createElement("div");

                    track.className =
                        "analytics-bar-track";

                    const fill =
                        document.createElement("div");

                    fill.className =
                        "analytics-bar-fill";

                    fill.style.width =
                        percent + "%";

                    const value =
                        document.createElement("div");

                    value.className =
                        "analytics-bar-value";

                    value.textContent = count;

                    track.appendChild(fill);
                    row.appendChild(label);
                    row.appendChild(track);
                    row.appendChild(value);
                    chart.appendChild(row);
                });
            }
        }

        if (status) {
            status.textContent =
                "PostgreSQL historical data";
        }

    } catch (error) {

        showBackendError(
            "Historical severity analytics failed",
            error
        );

        body.innerHTML =
            "<tr><td colspan=\"2\">Unable to load historical analytics.</td></tr>";

        if (chart) {
            chart.innerHTML =
                '<div class="trend-empty">Unable to load severity chart.</div>';
        }

        if (status) {
            status.textContent = "Backend unavailable";
        }
    }
}


// ==========================================================
// HISTORICAL ANALYTICS - ALERTS BY TYPE
// ==========================================================

async function loadHistoricalTypeAnalytics() {

    const body =
        document.getElementById(
            "historicalTypeBody"
        );

    const chart =
        document.getElementById(
            "historicalTypeChart"
        );

    const status =
        document.getElementById(
            "historicalTypeStatus"
        );

    if (!body) {
        return;
    }

    if (status) {
        status.textContent = "Loading...";
    }

    try {

        const result =
            await fetchBackendJson(
                "/api/analytics/alerts/types"
            );

        if (!result.success || !Array.isArray(result.data)) {
            throw new Error(
                "Invalid alert type analytics response"
            );
        }

        body.innerHTML = "";

        if (result.data.length === 0) {

            body.innerHTML =
                "<tr><td colspan=\"2\">No historical alerts found.</td></tr>";

            if (chart) {
                chart.innerHTML =
                    '<div class="trend-empty">No historical alert type data.</div>';
            }

        } else {

            let maxCount = 0;

            result.data.forEach(function(item) {

                const count =
                    Number(item.alert_count) || 0;

                if (count > maxCount) {
                    maxCount = count;
                }

                const row =
                    document.createElement("tr");

                const typeCell =
                    document.createElement("td");

                const countCell =
                    document.createElement("td");

                typeCell.textContent =
                    item.alert_type || "UNKNOWN";

                countCell.textContent = count;

                row.appendChild(typeCell);
                row.appendChild(countCell);
                body.appendChild(row);
            });

            if (chart) {

                chart.innerHTML = "";

                result.data.forEach(function(item) {

                    const type =
                        item.alert_type || "UNKNOWN";

                    const count =
                        Number(item.alert_count) || 0;

                    const percent =
                        maxCount > 0
                            ? (count / maxCount) * 100
                            : 0;

                    const row =
                        document.createElement("div");

                    row.className =
                        "analytics-bar-row";

                    const label =
                        document.createElement("div");

                    label.className =
                        "analytics-bar-label";

                    label.textContent = type;

                    const track =
                        document.createElement("div");

                    track.className =
                        "analytics-bar-track";

                    const fill =
                        document.createElement("div");

                    fill.className =
                        "analytics-bar-fill";

                    fill.style.width =
                        percent + "%";

                    const value =
                        document.createElement("div");

                    value.className =
                        "analytics-bar-value";

                    value.textContent = count;

                    track.appendChild(fill);
                    row.appendChild(label);
                    row.appendChild(track);
                    row.appendChild(value);
                    chart.appendChild(row);
                });
            }
        }

        if (status) {
            status.textContent =
                "PostgreSQL historical data";
        }

    } catch (error) {

        console.error(
            "[NetPulse] Historical alert type analytics failed:",
            error
        );

        body.innerHTML =
            "<tr><td colspan=\"2\">Unable to load historical analytics.</td></tr>";

        if (chart) {
            chart.innerHTML =
                '<div class="trend-empty">Unable to load alert type chart.</div>';
        }

        if (status) {
            status.textContent = "Backend unavailable";
        }
    }
}


// ==========================================================
// HISTORICAL ANALYTICS - ALERT TREND
// ==========================================================

async function loadHistoricalAlertTrend() {

    const chart =
        document.getElementById(
            "historicalTrendChart"
        );

    const status =
        document.getElementById(
            "historicalTrendStatus"
        );

    if (!chart) {
        return;
    }

    if (status) {
        status.textContent = "Loading...";
    }

    try {

        const result =
            await fetchBackendJson(
                "/api/analytics/alerts/trend"
            );

        if (!result.success || !Array.isArray(result.data)) {
            throw new Error(
                "Invalid analytics response"
            );
        }

        if (result.data.length === 0) {

            chart.innerHTML =
                '<div class="trend-empty">No alerts found in the last 24 hours.</div>';

            if (status) {
                status.textContent = "No recent alert data";
            }

            return;
        }

        const points = result.data.map(function(item) {

            const value =
                Number(item.alert_count) || 0;

            const rawTime =
                item.time_bucket;

            const date =
                new Date(rawTime);

            return {
                time: date,
                label: Number.isNaN(date.getTime())
                    ? String(rawTime)
                    : date.toLocaleTimeString([], {
                        hour: "2-digit",
                        minute: "2-digit"
                    }),
                value: value
            };
        });

        const maxValue =
            Math.max(1, ...points.map(function(point) {
                return point.value;
            }));

        const width = 900;
        const height = 205;
        const paddingX = 10;
        const paddingY = 12;

        const usableWidth =
            width - (paddingX * 2);

        const usableHeight =
            height - (paddingY * 2);

        const xStep =
            points.length === 1
                ? 0
                : usableWidth / (points.length - 1);

        const svgPoints =
            points.map(function(point, index) {

                const x =
                    paddingX +
                    (index * xStep);

                const y =
                    height -
                    paddingY -
                    ((point.value / maxValue) * usableHeight);

                return {
                    x: x,
                    y: y,
                    value: point.value,
                    label: point.label
                };
            });

        const path =
            svgPoints.map(function(point, index) {
                return (index === 0 ? "M " : "L ") +
                    point.x.toFixed(2) +
                    " " +
                    point.y.toFixed(2);
            }).join(" ");

        let svg =
            '<svg class="trend-svg" viewBox="0 0 ' +
            width +
            ' ' +
            height +
            '" preserveAspectRatio="none">';

        svg +=
            '<path class="trend-line" d="' +
            path +
            '"></path>';

        svgPoints.forEach(function(point) {

            svg +=
                '<circle class="trend-point" cx="' +
                point.x.toFixed(2) +
                '" cy="' +
                point.y.toFixed(2) +
                '" r="4">' +
                '<title>' +
                htmlEscapeClient(
                    point.label +
                    " - " +
                    point.value +
                    " alert(s)"
                ) +
                '</title></circle>';
        });

        svg += '</svg>';

        const labels =
            svgPoints.map(function(point) {
                return '<span style="position:absolute;left:' +
                    ((point.x / width) * 100).toFixed(2) +
                    '%">' +
                    htmlEscapeClient(point.label) +
                    '</span>';
            }).join("");

        const yTop = maxValue;
        const yMiddle = Math.round(maxValue / 2);

        chart.innerHTML =
            '<div class="trend-y-axis">' +
                '<span>' + yTop + '</span>' +
                '<span>' + yMiddle + '</span>' +
                '<span>0</span>' +
            '</div>' +
            '<div class="trend-plot">' +
                svg +
                '<div class="trend-labels">' +
                    labels +
                '</div>' +
            '</div>';

        if (status) {
            status.textContent =
                "PostgreSQL historical data";
        }

    } catch (error) {

        showBackendError(
            "Historical alert trend failed",
            error
        );

        chart.innerHTML =
            '<div class="trend-empty">Unable to load alert trend.</div>';

        if (status) {
            status.textContent = "Backend unavailable";
        }
    }
}


function htmlEscapeClient(value) {

    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}


// ==========================================================
// TABLE SEARCH
// ==========================================================

function filterTable(
    searchId,
    tableId) {

    const input =
        document.getElementById(searchId);

    const filter =
        input.value.toLowerCase();

    const table =
        document.getElementById(tableId);

    if (!table) {
        return;
    }

    const rows =
        table.getElementsByTagName("tr");

    for (let i = 0;
         i < rows.length;
         i++) {

        const text =
            rows[i].textContent.toLowerCase();

        rows[i].style.display =
            text.includes(filter)
                ? ""
                : "none";
    }
}


// ==========================================================
// PROTOCOL FILTER
// ==========================================================

function filterProtocol() {

    const filter =
        document
            .getElementById(
                "protocolFilter"
            )
            .value;

    const table =
        document.getElementById(
            "livePacketTableBody"
        );

    if (!table) {
        return;
    }

    const rows =
        table.getElementsByTagName(
            "tr"
        );

    for (let i = 0;
         i < rows.length;
         i++) {

        const protocol =
            rows[i]
                .cells[4]
                ?.textContent
                .trim();

        rows[i].style.display =
            filter === "ALL" ||
            protocol === filter
                ? ""
                : "none";
    }
}


// ==========================================================
// WEBSOCKET
// ==========================================================

let ws = null;
let reconnectTimer = null;
let reconnectDelay = 3000;
const MAX_RECONNECT_DELAY = 30000;


function scheduleWebSocketReconnect() {

    clearTimeout(reconnectTimer);

    reconnectTimer =
        setTimeout(
            function() {
                reconnectTimer = null;
                connectWebSocket();
            },
            reconnectDelay
        );

    console.log(
        "[NetPulse] Reconnecting in " +
        (reconnectDelay / 1000) +
        " seconds..."
    );

    reconnectDelay = Math.min(
        reconnectDelay * 2,
        MAX_RECONNECT_DELAY
    );
}


function connectWebSocket() {

    if (
        ws &&
        (ws.readyState === WebSocket.OPEN ||
         ws.readyState === WebSocket.CONNECTING)
    ) {
        return;
    }

    console.log(
        "[NetPulse] Connecting to backend..."
    );

    let socket;

    try {
        socket = new WebSocket(netpulseConfig.WS_URL);
        ws = socket;
    } catch (error) {
        showBackendError(
            "WebSocket connection failed",
            error
        );
        scheduleWebSocketReconnect();
        return;
    }

    socket.onopen = function() {

        if (ws !== socket) {
            return;
        }

        console.log(
            "[NetPulse] WebSocket connected"
        );

        reconnectDelay = 3000;
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
        updateBackendStatus(true);
    };


    socket.onmessage = function(event) {

        if (ws !== socket) {
            return;
        }

        try {

            const message =
                JSON.parse(event.data);

            console.log(
                "[NetPulse] Event:",
                message
            );

            if (message.event === "initial_state") {

                const data = message.data || {};

                if (Array.isArray(data.packets)) {
                    data.packets.forEach(addLivePacket);
                }

                if (Array.isArray(data.alerts)) {

                    const dashboardTable =
                        document.getElementById(
                            "dashboardAlertTableBody"
                        );

                    if (dashboardTable) {
                        dashboardTable.innerHTML = "";
                    }

                    data.alerts
                        .slice()
                        .reverse()
                        .forEach(function(alert) {
                            addLiveAlert(alert, false);
                        });
                }

                if (Array.isArray(data.incidents)) {

                    const incidentTable =
                        document.getElementById(
                            "incidentTableBody"
                        );

                    if (incidentTable) {
                        incidentTable.innerHTML = "";
                    }

                    data.incidents
                        .slice()
                        .reverse()
                        .forEach(function(incident) {
                            renderIncident(incident, false);
                        });
                }

                if (typeof data.alertCount === "number") {

                    const alertCountElement =
                        document.getElementById("alertCount");

                    if (alertCountElement) {
                        alertCountElement.textContent =
                            data.alertCount;
                    }
                }

                loadThreatOverview();
            }

            else if (message.event === "packet") {
                if (message.data) {
                    addLivePacket(message.data);
                }
            }

            else if (message.event === "alert") {

                if (message.data) {
                    addLiveAlert(
                        message.data,
                        false,
                        message.incident
                    );
                }

                if (typeof message.alertCount === "number") {

                    const alertCountElement =
                        document.getElementById("alertCount");

                    if (alertCountElement) {
                        alertCountElement.textContent =
                            message.alertCount;
                    }
                }

                loadThreatOverview();
            }

            else if (message.event === "incident_created") {

                console.log(
                    "[NetPulse] New incident:",
                    message.data
                );

                if (message.data) {
                    renderIncident(message.data, true);
                }
            }

            else if (message.event === "incident_updated") {

                console.log(
                    "[NetPulse] Incident updated:",
                    message.data
                );

                if (message.data) {
                    updateIncidentRow(message.data);
                }
            }

        } catch (error) {

            console.error(
                "[NetPulse] Invalid WebSocket message:",
                error
            );
        }
    };


    socket.onclose = function() {

        if (ws !== socket) {
            return;
        }

        ws = null;

        console.log(
            "[NetPulse] WebSocket disconnected"
        );

        updateBackendStatus(false);
        scheduleWebSocketReconnect();
    };


    socket.onerror = function(error) {

        if (ws !== socket) {
            return;
        }

        console.error(
            "[NetPulse] WebSocket error:",
            error
        );

        updateBackendStatus(false, "WebSocket connection error");
    };
}


// ==========================================================
// BACKEND STATUS
// ==========================================================

function updateBackendStatus(
    connected,
    detailMessage = "") {

    const elements =
        document.querySelectorAll(
            ".backend-status"
        );

    elements.forEach(
        function(element) {

            if (connected) {

                element.textContent =
                    "BACKEND CONNECTED";

                element.classList.add(
                    "connected"
                );

            }
            else {

                element.textContent =
                    detailMessage
                        ? "BACKEND OFFLINE - " + detailMessage
                        : "BACKEND OFFLINE";

                element.classList.remove(
                    "connected"
                );
            }
        }
    );
}


// ==========================================================
// ADD LIVE PACKET
// ==========================================================

function addLivePacket(packet) {

    if (!packet) {
        return;
    }

    console.log(
        "[NetPulse] New packet:",
        packet
    );


    // ------------------------------------------------------
    // Live Traffic table
    // ------------------------------------------------------

    const liveTable =
        document.getElementById(
            "livePacketTableBody"
        );

    if (liveTable) {

        const row =
            document.createElement("tr");

        row.innerHTML =

            "<td>" +
            escapeHtml(
                packet.srcIp || "-"
            ) +
            "</td>" +

            "<td>" +
            escapeHtml(
                packet.dstIp || "-"
            ) +
            "</td>" +

            "<td>" +
            (packet.srcPort || 0) +
            "</td>" +

            "<td>" +
            (packet.dstPort || 0) +
            "</td>" +

            "<td>" +
            getProtocolName(
                packet.protocol
            ) +
            "</td>" +

            "<td>" +
            (packet.sizeBytes || 0) +
            "</td>" +

            "<td>" +
            "<span class='live-indicator'>LIVE</span>" +
            "</td>";

        // Make the packet row clickable
        row.style.cursor = "pointer";
        row.title = "Click to view packet details";

        row.addEventListener("click", function() {
            showPacketDetails(packet);
        });

        liveTable.prepend(row);

        while (
            liveTable.children.length >
            100
        ) {

            liveTable.removeChild(
                liveTable.lastChild
            );
        }
    }


    // ------------------------------------------------------
    // Packet Explorer
    // ------------------------------------------------------

    const packetTable =
        document.getElementById(
            "packetExplorerBody"
        );

    if (packetTable) {

        const row =
            document.createElement("tr");

        row.innerHTML =

            "<td>" +
            new Date()
                .toLocaleTimeString() +
            "</td>" +

            "<td>" +
            escapeHtml(
                packet.srcIp || "-"
            ) +
            "</td>" +

            "<td>" +
            escapeHtml(
                packet.dstIp || "-"
            ) +
            "</td>" +

            "<td>" +
            (packet.srcPort || 0) +
            "</td>" +

            "<td>" +
            (packet.dstPort || 0) +
            "</td>" +

            "<td>" +
            getProtocolName(
                packet.protocol
            ) +
            "</td>" +

            "<td>" +
            (packet.sizeBytes || 0) +
            "</td>";

        // Make the packet row clickable
        row.style.cursor = "pointer";
        row.title = "Click to view packet details";

        row.addEventListener("click", function() {
            showPacketDetails(packet);
        });

        packetTable.prepend(row);

        while (
            packetTable.children.length >
            100
        ) {

            packetTable.removeChild(
                packetTable.lastChild
            );
        }
    }


    // ------------------------------------------------------
    // Counters
    // ------------------------------------------------------

    const liveCount =
        document.getElementById(
            "livePacketCount"
        );

    if (liveCount) {

        liveCount.textContent =
            document
                .getElementById(
                    "livePacketTableBody"
                )
                ?.children.length || 0;
    }


    const liveCount2 =
        document.getElementById(
            "livePacketCount2"
        );

    if (liveCount2) {

        liveCount2.textContent =
            document
                .getElementById(
                    "livePacketTableBody"
                )
                ?.children.length || 0;
    }
}


// ==========================================================
// ADD LIVE ALERT
// ==========================================================

function addLiveAlert(alert, countAsNewAlert, incident) {

    if (!alert) {
        return;
    }

    // This function only renders alerts. The backend owns the
    // authoritative alert count. countAsNewAlert is kept as a
    // compatibility parameter for existing calls, but the browser
    // must never calculate the total itself.
    if (typeof countAsNewAlert === "undefined") {
        countAsNewAlert = false;
    }

    console.log(
        "[NetPulse] New alert:",
        alert
    );


    const severity =
        getSeverityName(
            alert.severity
        );

    const badgeClass =
        getSeverityClass(
            alert.severity
        );


    // ------------------------------------------------------
    // Dashboard alert table
    // ------------------------------------------------------

    const dashboardTable =
        document.getElementById(
            "dashboardAlertTableBody"
        );

    if (dashboardTable) {

        const row =
            document.createElement("tr");

        row.innerHTML =

            "<td>" +
            new Date()
                .toLocaleTimeString() +
            "</td>" +

            "<td>" +
            "<span class='badge " +
            badgeClass +
            "'>" +
            severity +
            "</span>" +
            "</td>" +

            "<td>" +
            getAlertTypeName(
                alert.type
            ) +
            "</td>" +

            "<td>" +
            escapeHtml(
                alert.sourceIp || "-"
            ) +
            "</td>" +

            "<td>" +
            escapeHtml(
                alert.description || "-"
            ) +
            "</td>";

        dashboardTable.prepend(row);

        while (
            dashboardTable.children.length >
            30
        ) {

            dashboardTable.removeChild(
                dashboardTable.lastChild
            );
        }
    }


    // ------------------------------------------------------
    // Incident management
    // ------------------------------------------------------

    // A new alert comes with exactly one incident created by the backend.
    if (incident) {
        renderIncident(incident, true);
    }


    // ------------------------------------------------------
    // Alert counter
    // ------------------------------------------------------
    // The counter is updated only from the backend-provided
    // alertCount value in the WebSocket handlers above.
    // Do not increment it here.

}


// ==========================================================
// INCIDENT STATUS HELPERS
// ==========================================================

function incidentStatusClass(status) {

    switch (String(status || "OPEN").toUpperCase()) {

        case "ACKNOWLEDGED":
            return "badge-medium";

        case "INVESTIGATING":
            return "badge-high";

        case "RESOLVED":
            return "badge-low";

        default:
            return "badge-critical";
    }
}


function getIncidentId(incident) {

    if (!incident) {
        return "";
    }

    return String(
        incident.incidentId ||
        incident.id ||
        ""
    );
}


function incidentStatusButtons(incident) {

    const incidentId =
        getIncidentId(incident);

    const currentStatus =
        String(incident.status || "OPEN").toUpperCase();

    const actions = [
        { label: "ACK", status: "ACKNOWLEDGED" },
        { label: "INVESTIGATE", status: "INVESTIGATING" },
        { label: "RESOLVE", status: "RESOLVED" }
    ];

    let html =
        "<div style='display:flex;gap:5px;flex-wrap:wrap;'>";

    actions.forEach(function(action) {

        const active =
            currentStatus === action.status;

        html +=
            "<button type='button' " +
            "onclick=\"updateIncidentStatus('" +
            escapeHtml(incidentId) +
            "','" +
            action.status +
            "')\" " +
            "style='border:1px solid #334155;" +
            "background:" +
            (active ? "#1d4ed8" : "#111827") +
            ";color:#e5e7eb;padding:5px 7px;border-radius:4px;" +
            "font-size:9px;cursor:pointer;'>" +
            action.label +
            "</button>";
    });

    html += "</div>";

    return html;
}



function filterIncidents() {

    const searchElement =
        document.getElementById("incidentSearch");

    const severityElement =
        document.getElementById("incidentSeverityFilter");

    const statusElement =
        document.getElementById("incidentStatusFilter");

    const search =
        String(
            searchElement ? searchElement.value : ""
        ).trim().toLowerCase();

    const severity =
        String(
            severityElement ? severityElement.value : "ALL"
        ).toUpperCase();

    const status =
        String(
            statusElement ? statusElement.value : "ALL"
        ).toUpperCase();

    const table =
        document.getElementById("incidentTableBody");

    if (!table) {
        return;
    }

    let visible = 0;
    let total = 0;

    table.querySelectorAll("tr[data-incident-id]")
        .forEach(function(row) {

            total++;

            const text =
                row.textContent.toLowerCase();

            const rowSeverity =
                String(
                    row.getAttribute("data-severity") || ""
                ).toUpperCase();

            const rowStatus =
                String(
                    row.getAttribute("data-status") || ""
                ).toUpperCase();

            const matchesSearch =
                !search ||
                text.includes(search);

            const matchesSeverity =
                severity === "ALL" ||
                rowSeverity === severity;

            const matchesStatus =
                status === "ALL" ||
                rowStatus === status;

            const show =
                matchesSearch &&
                matchesSeverity &&
                matchesStatus;

            row.style.display =
                show ? "" : "none";

            if (show) {
                visible++;
            }
        });

    const count =
        document.getElementById(
            "incidentResultCount"
        );

    if (count) {
        count.textContent =
            "Showing " +
            visible +
            " of " +
            total +
            " incident(s)";
    }
}


async function loadIncidentsFromBackend() {

    try {

        const result =
            await fetchBackendJson(
                "/api/incidents"
            );

        if (
            !result ||
            !Array.isArray(result.incidents)
        ) {
            throw new Error(
                "Invalid incident response from backend"
            );
        }

        const table =
            document.getElementById(
                "incidentTableBody"
            );

        if (table) {
            table.innerHTML = "";
        }

        result.incidents
            .slice()
            .reverse()
            .forEach(function(incident) {
                renderIncident(
                    incident,
                    false
                );
            });

        filterIncidents();

    }
    catch (error) {

        console.error(
            "[NetPulse] Could not load incidents:",
            error
        );

        showBackendError(
            "Incident list refresh failed",
            error
        );
    }
}


function showIncidentDetails(incident) {

    if (!incident) {
        return;
    }

    const existing =
        document.getElementById(
            "incidentDetailsModal"
        );

    if (existing) {
        existing.remove();
    }

    const incidentId =
        getIncidentId(incident);

    const severity =
        getSeverityName(incident.severity);

    const type =
        getAlertTypeName(incident.type);

    const status =
        String(
            incident.status || "OPEN"
        ).toUpperCase();

    const detectedAt =
        incident.detectedAt ||
        incident.createdAt ||
        incident.timestamp ||
        "-";

    const updatedAt =
        incident.updatedAt ||
        incident.createdAt ||
        "-";

    const modal =
        document.createElement("div");

    modal.id =
        "incidentDetailsModal";

    modal.style.cssText =
        "position:fixed;inset:0;" +
        "background:rgba(0,0,0,0.72);" +
        "display:flex;align-items:center;" +
        "justify-content:center;" +
        "z-index:9999;padding:20px;";

    modal.innerHTML =
        "<div style='width:min(720px,100%);" +
        "max-height:90vh;overflow:auto;" +
        "background:#0d1526;border:1px solid #334155;" +
        "border-radius:10px;padding:20px;'>" +

        "<div style='display:flex;justify-content:space-between;" +
        "align-items:center;margin-bottom:16px;'>" +

        "<div>" +
        "<div style='font-size:15px;font-weight:700;color:#e5e7eb;'>" +
        "Incident Details" +
        "</div>" +
        "<div style='font-size:10px;color:#64748b;margin-top:4px;'>" +
        escapeHtml(incidentId) +
        "</div>" +
        "</div>" +

        "<button type='button' " +
        "id='closeIncidentDetails' " +
        "style='border:1px solid #334155;background:#111827;" +
        "color:#cbd5e1;padding:6px 10px;border-radius:5px;" +
        "cursor:pointer;'>Close</button>" +

        "</div>" +

        "<div class='incident-detail-grid'>" +

        "<div class='incident-detail-item'>" +
        "<div class='incident-detail-label'>Incident ID</div>" +
        "<div class='incident-detail-value'>" +
        escapeHtml(incidentId) +
        "</div></div>" +

        "<div class='incident-detail-item'>" +
        "<div class='incident-detail-label'>Status</div>" +
        "<div class='incident-detail-value'>" +
        "<span class='badge " +
        incidentStatusClass(status) +
        "'>" +
        escapeHtml(status) +
        "</span>" +
        "</div></div>" +

        "<div class='incident-detail-item'>" +
        "<div class='incident-detail-label'>Severity</div>" +
        "<div class='incident-detail-value'>" +
        "<span class='badge " +
        getSeverityClass(incident.severity) +
        "'>" +
        escapeHtml(severity) +
        "</span>" +
        "</div></div>" +

        "<div class='incident-detail-item'>" +
        "<div class='incident-detail-label'>Attack Type</div>" +
        "<div class='incident-detail-value'>" +
        escapeHtml(type) +
        "</div></div>" +

        "<div class='incident-detail-item'>" +
        "<div class='incident-detail-label'>Source IP</div>" +
        "<div class='incident-detail-value'>" +
        escapeHtml(incident.sourceIp || "-") +
        "</div></div>" +

        "<div class='incident-detail-item'>" +
        "<div class='incident-detail-label'>Detected At</div>" +
        "<div class='incident-detail-value'>" +
        formatIncidentTime(detectedAt) +
        "</div></div>" +

        "<div class='incident-detail-item'>" +
        "<div class='incident-detail-label'>Last Updated</div>" +
        "<div class='incident-detail-value'>" +
        formatIncidentTime(updatedAt) +
        "</div></div>" +

        "<div class='incident-detail-item incident-detail-full'>" +
        "<div class='incident-detail-label'>Description</div>" +
        "<div class='incident-detail-value'>" +
        escapeHtml(incident.description || "-") +
        "</div></div>" +

        "</div>" +

        "<div class='incident-correlation-summary'>" +
        "<div class='incident-correlation-summary-title'>Correlation</div>" +
        "<div class='incident-correlation-summary-value'>" +
        getCorrelationCount(incident) +
        " alert" +
        (getCorrelationCount(incident) === 1 ? "" : "s") +
        " grouped into this incident" +
        "</div>" +
        "<div class='incident-correlation-summary-sub'>" +
        "Attack family: " +
        escapeHtml(getAttackFamilyName(incident.type)) +
        " · Last alert: " +
        escapeHtml(
            incident.lastAlertType ||
            type
        ) +
        "</div>" +
        "</div>" +

        "<div class='incident-detail-label' style='margin-top:18px;'>Incident Workflow</div>" +

        "<div class='incident-workflow'>" +
        workflowStep("OPEN", status) +
        "<span class='incident-workflow-arrow'>→</span>" +
        workflowStep("ACKNOWLEDGED", status) +
        "<span class='incident-workflow-arrow'>→</span>" +
        workflowStep("INVESTIGATING", status) +
        "<span class='incident-workflow-arrow'>→</span>" +
        workflowStep("RESOLVED", status) +
        "</div>" +

        "<div style='margin-top:18px;'>" +
        incidentStatusButtons(incident) +
        "</div>" +

        "</div>";

    document.body.appendChild(modal);

    document
        .getElementById("closeIncidentDetails")
        .addEventListener(
            "click",
            function() {
                modal.remove();
            }
        );

    modal.addEventListener(
        "click",
        function(event) {
            if (event.target === modal) {
                modal.remove();
            }
        }
    );
}


function workflowStep(step, currentStatus) {

    const order = {
        OPEN: 0,
        ACKNOWLEDGED: 1,
        INVESTIGATING: 2,
        RESOLVED: 3
    };

    const current =
        Object.prototype.hasOwnProperty.call(
            order,
            currentStatus
        )
        ? order[currentStatus]
        : 0;

    const stepIndex =
        order[step];

    const active =
        stepIndex <= current;

    return (
        "<span class='incident-workflow-step " +
        (active ? "active" : "") +
        "'>" +
        step +
        "</span>"
    );
}


function getCorrelationCount(incident) {

    if (!incident) {
        return 1;
    }

    const value =
        Number(
            incident.correlatedAlertCount
        );

    if (
        Number.isFinite(value) &&
        value >= 1
    ) {
        return value;
    }

    return 1;
}


function getAttackFamilyName(type) {

    const typeName =
        getAlertTypeName(type);

    switch (String(typeName).toUpperCase()) {

        case "PORT_SCAN":
            return "RECONNAISSANCE";

        case "SYN_FLOOD":
            return "DOS";

        case "TRAFFIC_ANOMALY":
            return "TRAFFIC";

        case "SIGNATURE_MATCH":
            return "SIGNATURE";

        default:
            return "OTHER";
    }
}


function correlationBadge(incident) {

    const count =
        getCorrelationCount(incident);

    const family =
        getAttackFamilyName(incident.type);

    if (count > 1) {
        return (
            "<div class='incident-correlation'>" +
            "CORRELATED × " +
            count +
            "</div>" +
            "<div class='incident-correlation-family'>" +
            escapeHtml(family) +
            "</div>"
        );
    }

    return (
        "<div class='incident-correlation none'>" +
        "SINGLE ALERT" +
        "</div>" +
        "<div class='incident-correlation-family'>" +
        escapeHtml(family) +
        "</div>"
    );
}


function renderIncident(incident, prepend) {

    if (!incident) {
        return;
    }

    const incidentId =
        getIncidentId(incident);

    if (!incidentId) {
        console.warn(
            "[NetPulse] Incident has no incidentId:",
            incident
        );
        return;
    }

    const table =
        document.getElementById("incidentTableBody");

    if (!table) {
        return;
    }

    // Remove an existing row for this incident before rendering
    // the latest version.
    const rows =
        table.querySelectorAll("tr[data-incident-id]");

    rows.forEach(function(row) {

        if (
            row.getAttribute("data-incident-id") ===
            incidentId
        ) {
            row.remove();
        }
    });

    const row =
        document.createElement("tr");

    row.setAttribute(
        "data-incident-id",
        incidentId
    );

    row.classList.add("incident-clickable");
    row.setAttribute(
        "data-severity",
        getSeverityName(incident.severity).toUpperCase()
    );
    row.setAttribute(
        "data-status",
        String(incident.status || "OPEN").toUpperCase()
    );
    row.addEventListener("click", function(event) {
        if (event.target.closest("button")) {
            return;
        }
        showIncidentDetails(incident);
    });

    const severity =
        getSeverityName(incident.severity);

    const badgeClass =
        getSeverityClass(incident.severity);

    const status =
        String(
            incident.status || "OPEN"
        ).toUpperCase();

    const time =
        incident.detectedAt ||
        incident.createdAt ||
        incident.timestamp ||
        "-";

    row.innerHTML =
        "<td>" +
        "<strong>" +
        escapeHtml(incidentId) +
        "</strong>" +
        "</td>" +

        "<td>" +
        formatIncidentTime(time) +
        "</td>" +

        "<td>" +
        "<span class='badge " +
        badgeClass +
        "'>" +
        escapeHtml(severity) +
        "</span>" +
        "</td>" +

        "<td>" +
        escapeHtml(
            getAlertTypeName(incident.type)
        ) +
        "</td>" +

        "<td>" +
        escapeHtml(
            incident.sourceIp || "-"
        ) +
        "</td>" +

        "<td>" +
        escapeHtml(
            incident.description || "-"
        ) +
        "</td>" +

        "<td>" +
        correlationBadge(incident) +
        "</td>" +

        "<td>" +
        "<span class='badge " +
        incidentStatusClass(status) +
        "' id='status-" +
        escapeHtml(incidentId) +
        "'>" +
        escapeHtml(status) +
        "</span>" +
        "</td>" +

        "<td>" +
        incidentStatusButtons(incident) +
        "</td>";

    if (prepend) {
        table.prepend(row);
    }
    else {
        table.appendChild(row);
    }

    while (table.children.length > 100) {
        table.removeChild(table.lastChild);
    }

    filterIncidents();
}


function formatIncidentTime(timestamp) {

    if (!timestamp) {
        return "-";
    }

    const date = new Date(timestamp);

    if (Number.isNaN(date.getTime())) {
        return escapeHtml(String(timestamp));
    }

    return escapeHtml(
        date.toLocaleString()
    );
}


async function updateIncidentStatus(incidentId, status) {

    try {

        const result =
            await fetchBackendJson(
                "/api/incidents/" +
                encodeURIComponent(incidentId),
                {
                    method: "PATCH",
                    headers: {
                        "Content-Type":
                            "application/json"
                    },
                    body: JSON.stringify({
                        status: status
                    })
                }
            );

        if (!result.success) {
            throw new Error(
                result.error ||
                "Incident update was rejected by the backend"
            );
        }

        // The backend also broadcasts incident_updated.
        // Rendering here gives immediate feedback even if
        // the WebSocket event arrives a moment later.
        renderIncident(
            result.incident,
            true
        );

        filterIncidents();

        const modal =
            document.getElementById(
                "incidentDetailsModal"
            );

        if (modal) {
            modal.remove();
        }

    }
    catch (error) {

        console.error(
            "[NetPulse] Could not update incident:",
            error
        );
    }
}


function updateIncidentRow(incident) {

    if (!incident) {
        return;
    }

    renderIncident(
        incident,
        true
    );
}


// ==========================================================
// EXPORT & REPORTING
// ==========================================================

function setReportStatus(message, isError = false) {

    const element =
        document.getElementById("reportStatus");

    if (!element) {
        return;
    }

    element.textContent = message;
    element.style.color =
        isError ? "#ff7777" : "#55e6a5";
}


function downloadTextFile(
    filename,
    content,
    mimeType) {

    const blob =
        new Blob(
            [content],
            { type: mimeType }
        );

    const url =
        URL.createObjectURL(blob);

    const link =
        document.createElement("a");

    link.href = url;
    link.download = filename;

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(function() {
        URL.revokeObjectURL(url);
    }, 1000);
}


function csvEscape(value) {

    if (value === null ||
        value === undefined) {
        return "";
    }

    const text =
        String(value);

    if (
        text.includes(",") ||
        text.includes('"') ||
        text.includes("\n") ||
        text.includes("\r")
    ) {
        return '"' +
            text.replaceAll('"', '""') +
            '"';
    }

    return text;
}


function rowsToCsv(headers, rows) {

    const output = [];

    output.push(
        headers.map(csvEscape).join(",")
    );

    rows.forEach(function(row) {

        output.push(
            row.map(csvEscape).join(",")
        );
    });

    return output.join("\r\n");
}


function exportAlertsCsv() {

    const table =
        document.getElementById(
            "dashboardAlertTableBody"
        );

    if (!table) {
        setReportStatus(
            "Alert table is unavailable.",
            true
        );
        return;
    }

    const rows = [];

    Array.from(table.querySelectorAll("tr"))
        .forEach(function(row) {

            const cells =
                Array.from(
                    row.querySelectorAll("td")
                ).map(function(cell) {
                    return cell.textContent.trim();
                });

            if (cells.length >= 5) {
                rows.push(cells.slice(0, 5));
            }
        });

    if (rows.length === 0) {
        setReportStatus(
            "No recent alerts available for export.",
            true
        );
        return;
    }

    const csv =
        rowsToCsv(
            [
                "Time",
                "Severity",
                "Type",
                "Source IP",
                "Description"
            ],
            rows
        );

    downloadTextFile(
        "netpulse_alerts_" +
        new Date().toISOString()
            .replaceAll(":", "-") +
        ".csv",
        csv,
        "text/csv;charset=utf-8"
    );

    setReportStatus(
        rows.length +
        " alert record(s) exported."
    );
}


async function getIncidentsForExport() {

    const result =
        await fetchBackendJson(
            "/api/incidents"
        );

    if (
        !result ||
        !Array.isArray(result.incidents)
    ) {
        throw new Error(
            "Invalid incident response"
        );
    }

    return result.incidents;
}


async function exportIncidentsCsv() {

    try {

        setReportStatus(
            "Loading incidents..."
        );

        const incidents =
            await getIncidentsForExport();

        const rows =
            incidents.map(function(incident) {

                return [
                    incident.incidentId || "-",
                    incident.detectedAt ||
                        incident.createdAt ||
                        "-",
                    getSeverityName(
                        incident.severity
                    ),
                    getAlertTypeName(
                        incident.type
                    ),
                    incident.sourceIp || "-",
                    incident.description || "-",
                    incident.status || "OPEN",
                    incident.updatedAt || "-"
                ];
            });

        const csv =
            rowsToCsv(
                [
                    "Incident ID",
                    "Detected At",
                    "Severity",
                    "Type",
                    "Source IP",
                    "Description",
                    "Status",
                    "Updated At"
                ],
                rows
            );

        downloadTextFile(
            "netpulse_incidents_" +
            new Date().toISOString()
                .replaceAll(":", "-") +
            ".csv",
            csv,
            "text/csv;charset=utf-8"
        );

        setReportStatus(
            incidents.length +
            " incident record(s) exported."
        );

    } catch (error) {

        showBackendError(
            "Incident export failed",
            error
        );

        setReportStatus(
            "Incident export failed: " +
            error.message,
            true
        );
    }
}


async function getAnalyticsForExport() {

    const severity =
        await fetchBackendJson(
            "/api/analytics/alerts/severity"
        );

    const types =
        await fetchBackendJson(
            "/api/analytics/alerts/types"
        );

    const trend =
        await fetchBackendJson(
            "/api/analytics/alerts/trend"
        );

    if (
        !severity ||
        !Array.isArray(severity.data) ||
        !types ||
        !Array.isArray(types.data) ||
        !trend ||
        !Array.isArray(trend.data)
    ) {
        throw new Error(
            "Invalid analytics response"
        );
    }

    return {
        severity: severity.data,
        types: types.data,
        trend: trend.data
    };
}


async function exportAnalyticsCsv() {

    try {

        setReportStatus(
            "Loading analytics..."
        );

        const analytics =
            await getAnalyticsForExport();

        const rows = [];

        analytics.severity.forEach(
            function(item) {

                rows.push([
                    "SEVERITY",
                    item.severity || "UNKNOWN",
                    item.alert_count || 0,
                    ""
                ]);
            }
        );

        analytics.types.forEach(
            function(item) {

                rows.push([
                    "ALERT TYPE",
                    item.alert_type || "UNKNOWN",
                    item.alert_count || 0,
                    ""
                ]);
            }
        );

        analytics.trend.forEach(
            function(item) {

                rows.push([
                    "24H TREND",
                    item.time_bucket || "-",
                    item.alert_count || 0,
                    ""
                ]);
            }
        );

        const csv =
            rowsToCsv(
                [
                    "Category",
                    "Metric",
                    "Count",
                    "Notes"
                ],
                rows
            );

        downloadTextFile(
            "netpulse_analytics_" +
            new Date().toISOString()
                .replaceAll(":", "-") +
            ".csv",
            csv,
            "text/csv;charset=utf-8"
        );

        setReportStatus(
            "Analytics exported successfully."
        );

    } catch (error) {

        showBackendError(
            "Analytics export failed",
            error
        );

        setReportStatus(
            "Analytics export failed: " +
            error.message,
            true
        );
    }
}


async function refreshReportSummary() {

    try {

        const totalAlerts =
            await fetchBackendJson(
                "/api/status"
            );

        const analytics =
            await getAnalyticsForExport();

        const incidents =
            await getIncidentsForExport();

        const severityMap = {};

        analytics.severity.forEach(
            function(item) {

                severityMap[
                    String(
                        item.severity || ""
                    ).toUpperCase()
                ] =
                    Number(
                        item.alert_count
                    ) || 0;
            }
        );

        const last24h =
            analytics.trend.reduce(
                function(total, item) {

                    return total +
                        (Number(
                            item.alert_count
                        ) || 0);
                },
                0
            );

        const totalAlertElement =
            document.getElementById(
                "reportTotalAlerts"
            );

        const incidentElement =
            document.getElementById(
                "reportTotalIncidents"
            );

        const highCriticalElement =
            document.getElementById(
                "reportHighCritical"
            );

        const last24hElement =
            document.getElementById(
                "reportLast24h"
            );

        if (totalAlertElement) {
            totalAlertElement.textContent =
                Number(
                    totalAlerts.totalAlerts
                ) || 0;
        }

        if (incidentElement) {
            incidentElement.textContent =
                incidents.length;
        }

        if (highCriticalElement) {
            highCriticalElement.textContent =
                (severityMap.HIGH || 0) +
                (severityMap.CRITICAL || 0);
        }

        if (last24hElement) {
            last24hElement.textContent =
                last24h;
        }

        setReportStatus(
            "Report data refreshed."
        );

    } catch (error) {

        showBackendError(
            "Report summary failed",
            error
        );

        setReportStatus(
            "Could not refresh report data: " +
            error.message,
            true
        );
    }
}


async function generateSecurityReport() {

    try {

        setReportStatus(
            "Generating security report..."
        );

        const status =
            await fetchBackendJson(
                "/api/status"
            );

        const analytics =
            await getAnalyticsForExport();

        const incidents =
            await getIncidentsForExport();

        const generatedAt =
            new Date().toLocaleString();

        const severityLines =
            analytics.severity.map(
                function(item) {

                    return (
                        "  " +
                        (item.severity || "UNKNOWN") +
                        ": " +
                        (item.alert_count || 0)
                    );
                }
            );

        const typeLines =
            analytics.types.map(
                function(item) {

                    return (
                        "  " +
                        (item.alert_type || "UNKNOWN") +
                        ": " +
                        (item.alert_count || 0)
                    );
                }
            );

        const trendTotal =
            analytics.trend.reduce(
                function(total, item) {

                    return total +
                        (Number(
                            item.alert_count
                        ) || 0);
                },
                0
            );

        const incidentLines =
            incidents.map(
                function(incident) {

                    return (
                        "  " +
                        (incident.incidentId || "-") +
                        " | " +
                        getSeverityName(
                            incident.severity
                        ) +
                        " | " +
                        getAlertTypeName(
                            incident.type
                        ) +
                        " | " +
                        (incident.sourceIp || "-") +
                        " | Status: " +
                        (incident.status || "OPEN") +
                        " | " +
                        (incident.description || "-")
                    );
                }
            );

        const report =
`============================================================
NETPULSE SECURITY MONITORING REPORT
============================================================

Generated At:
${generatedAt}

BACKEND STATUS
-------------
Status: ${status.status || "UNKNOWN"}
Total Alerts: ${status.totalAlerts ?? 0}
Recent Packets Stored: ${status.packetsStored ?? 0}
Recent Alerts Stored: ${status.alertsStored ?? 0}
Incidents Stored: ${status.incidentsStored ?? 0}
WebSocket Clients: ${status.websocketClients ?? 0}

ALERTS BY SEVERITY
------------------
${severityLines.length
    ? severityLines.join("\n")
    : "  No severity data available."}

ALERTS BY TYPE
--------------
${typeLines.length
    ? typeLines.join("\n")
    : "  No alert type data available."}

LAST 24 HOURS
-------------
Alert Count: ${trendTotal}

INCIDENTS
---------
Total Current Incidents: ${incidents.length}

${incidentLines.length
    ? incidentLines.join("\n")
    : "No current incidents available."}

============================================================
END OF NETPULSE SECURITY REPORT
============================================================
`;

        downloadTextFile(
            "netpulse_security_report_" +
            new Date().toISOString()
                .replaceAll(":", "-") +
            ".txt",
            report,
            "text/plain;charset=utf-8"
        );

        setReportStatus(
            "Security report generated successfully."
        );

    } catch (error) {

        showBackendError(
            "Security report generation failed",
            error
        );

        setReportStatus(
            "Report generation failed: " +
            error.message,
            true
        );
    }
}


// ==========================================================
// PACKET DETAILS POPUP
// ==========================================================

function showPacketDetails(packet) {

    if (!packet) {
        return;
    }

    const existing =
        document.getElementById(
            "packetDetailsModal"
        );

    if (existing) {
        existing.remove();
    }

    const modal =
        document.createElement("div");

    modal.id = "packetDetailsModal";

    modal.style.position = "fixed";
    modal.style.top = "0";
    modal.style.left = "0";
    modal.style.width = "100%";
    modal.style.height = "100%";
    modal.style.background =
        "rgba(0, 0, 0, 0.75)";
    modal.style.display = "flex";
    modal.style.alignItems = "center";
    modal.style.justifyContent = "center";
    modal.style.zIndex = "99999";

    const content =
        document.createElement("div");

    content.style.width = "520px";
    content.style.maxWidth = "90%";
    content.style.background = "#111827";
    content.style.border =
        "1px solid #374151";
    content.style.borderRadius = "12px";
    content.style.padding = "24px";
    content.style.color = "#ffffff";
    content.style.boxShadow =
        "0 20px 50px rgba(0,0,0,0.5)";

    const syn =
        packet.syn !== undefined
            ? packet.syn
            : packet.flags && packet.flags.syn !== undefined
                ? packet.flags.syn
                : false;

    const ack =
        packet.ack !== undefined
            ? packet.ack
            : packet.flags && packet.flags.ack !== undefined
                ? packet.flags.ack
                : false;

    const fin =
        packet.fin !== undefined
            ? packet.fin
            : packet.flags && packet.flags.fin !== undefined
                ? packet.flags.fin
                : false;

    const rst =
        packet.rst !== undefined
            ? packet.rst
            : packet.flags && packet.flags.rst !== undefined
                ? packet.flags.rst
                : false;

    content.innerHTML =

        "<div style='display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;'>" +

        "<h2 style='margin:0;'>Packet Details</h2>" +

        "<button id='closePacketModal' " +
        "style='background:none;border:none;color:#fff;font-size:26px;cursor:pointer;'>×</button>" +

        "</div>" +

        "<div style='display:grid;grid-template-columns:1fr 1fr;gap:12px;'>" +

        packetDetail("Source IP", packet.srcIp || "-") +
        packetDetail("Destination IP", packet.dstIp || "-") +
        packetDetail("Source Port", packet.srcPort || 0) +
        packetDetail("Destination Port", packet.dstPort || 0) +
        packetDetail("Protocol", getProtocolName(packet.protocol)) +
        packetDetail("Packet Size", (packet.sizeBytes || 0) + " bytes") +
        packetDetail("SYN", String(syn)) +
        packetDetail("ACK", String(ack)) +
        packetDetail("FIN", String(fin)) +
        packetDetail("RST", String(rst)) +

        "</div>";

    modal.appendChild(content);
    document.body.appendChild(modal);

    document
        .getElementById("closePacketModal")
        .addEventListener("click", function() {
            modal.remove();
        });

    modal.addEventListener("click", function(event) {
        if (event.target === modal) {
            modal.remove();
        }
    });
}


// ==========================================================
// PACKET DETAIL FIELD
// ==========================================================

function packetDetail(label, value) {

    return (
        "<div style='background:#1f2937;padding:12px;border-radius:8px;'>" +

        "<div style='font-size:11px;color:#9ca3af;text-transform:uppercase;margin-bottom:5px;'>" +
        escapeHtml(label) +
        "</div>" +

        "<div style='font-size:14px;font-weight:600;word-break:break-word;'>" +
        escapeHtml(value) +
        "</div>" +

        "</div>"
    );
}


// ==========================================================
// PROTOCOL NAME
// ==========================================================

function getProtocolName(
    protocol) {

    switch (
        Number(protocol)
    ) {

        case 1:
            return "ICMP";

        case 6:
            return "TCP";

        case 17:
            return "UDP";

        default:
            return "OTHER";
    }
}


// ==========================================================
// SEVERITY NAME
// ==========================================================

function getSeverityName(
    severity) {

    switch (
        Number(severity)
    ) {

        case 0:
            return "LOW";

        case 1:
            return "MEDIUM";

        case 2:
            return "HIGH";

        case 3:
            return "CRITICAL";

        default:
            return "UNKNOWN";
    }
}


// ==========================================================
// SEVERITY CSS
// ==========================================================

function getSeverityClass(
    severity) {

    switch (
        Number(severity)
    ) {

        case 0:
            return "badge-low";

        case 1:
            return "badge-medium";

        case 2:
            return "badge-high";

        case 3:
            return "badge-critical";

        default:
            return "badge-low";
    }
}


// ==========================================================
// ALERT TYPE
// ==========================================================

function getAlertTypeName(
    type) {

    switch (
        Number(type)
    ) {

        case 0:
            return "PORT SCAN";

        case 1:
            return "TRAFFIC ANOMALY";

        case 2:
            return "SYN FLOOD";

        case 3:
            return "SIGNATURE MATCH";

        default:
            return "UNKNOWN";
    }
}


// ==========================================================
// HTML ESCAPE FOR JAVASCRIPT
// ==========================================================

function escapeHtml(
    value) {

    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}


// ==========================================================
// START WEBSOCKET
// ==========================================================

// Load historical severity totals immediately.
loadThreatOverview();

connectWebSocket();

window.addEventListener("online", function() {
    console.log("[NetPulse] Browser is online");
    updateBackendStatus(false, "Reconnecting...");
    connectWebSocket();
});

window.addEventListener("offline", function() {
    console.log("[NetPulse] Browser is offline");
    updateBackendStatus(false, "Network offline");
});


</script>

</body>

</html>

)HTML";

    html.close();
}