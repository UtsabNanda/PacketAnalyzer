#ifndef REPORTER_H
#define REPORTER_H

#include "alert.h"
#include "alert_queue.h"
#include "packet.h"

#include <chrono>
#include <cstdint>
#include <deque>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

class Reporter {
public:

    explicit Reporter(
        double summaryIntervalSeconds = 5.0,
        const std::string& alertLogPath = "alerts.log",
        const std::string& csvLogPath = "packet_log.csv",
        const std::string& dashboardPath = "dashboard.html"
    );

    ~Reporter();

    void recordPacket(const Packet& pkt);

    void printAlertImmediate(
        const Alert& alert
    );

    void maybePrintSummary(
        uint64_t totalPackets,
        size_t activeFlows,
        AlertQueue& alertQueue
    );

private:

    double summaryIntervalSeconds_;

    std::chrono::steady_clock::time_point
        lastSummaryTime_;

    std::chrono::system_clock::time_point
        startWallClockTime_;

    std::chrono::steady_clock::time_point
        startSteadyTime_;

    uint64_t lastSummaryPacketCount_ = 0;

    uint64_t alertsRaisedTotal_ = 0;


    std::ofstream alertLogFile_;

    std::ofstream csvLogFile_;

    std::string dashboardPath_;


    // --------------------------------------------------
    // ALERT HISTORY
    // --------------------------------------------------

    struct AlertHistoryEntry {

        std::string timestamp;

        Severity severity;

        AlertType type;

        std::string sourceIp;

        std::string description;
    };


    // --------------------------------------------------
    // PACKET HISTORY
    // --------------------------------------------------

    struct PacketHistoryEntry {

        std::string timestamp;

        std::string srcIp;

        std::string dstIp;

        uint16_t srcPort = 0;

        uint16_t dstPort = 0;

        std::string protocol;

        uint32_t sizeBytes = 0;

        bool syn = false;

        bool ack = false;

        bool fin = false;

        bool rst = false;
    };


    // --------------------------------------------------
    // RATE HISTORY
    // --------------------------------------------------

    struct RateHistoryEntry {

        std::string timestamp;

        double rate = 0.0;
    };


    std::deque<AlertHistoryEntry>
        recentAlerts_;

    std::deque<PacketHistoryEntry>
        recentPackets_;

    std::deque<RateHistoryEntry>
        rateHistory_;


    // --------------------------------------------------
    // ANALYTICS
    // --------------------------------------------------

    std::unordered_map<
        std::string,
        uint64_t
    > protocolCounts_;

    std::unordered_map<
        std::string,
        uint64_t
    > sourceIpCounts_;

    std::unordered_map<
        uint16_t,
        uint64_t
    > destinationPortCounts_;


    // --------------------------------------------------
    // HISTORY LIMITS
    // --------------------------------------------------

    static constexpr size_t
        kMaxRecentAlerts = 30;

    static constexpr size_t
        kMaxRecentPackets = 100;

    static constexpr size_t
        kMaxRateHistory = 30;


    // --------------------------------------------------
    // HELPER FUNCTIONS
    // --------------------------------------------------

    void printSummaryBlock(
        uint64_t totalPackets,
        size_t activeFlows,
        const std::vector<Alert>& alertsSinceLast
    );


    std::string currentTimestampString() const;


    void writeCsvHeaderIfNew(
        const std::string& csvLogPath
    );


    void writeDashboard(
        uint64_t totalPackets,
        size_t activeFlows,
        double currentRate,
        const std::vector<Alert>& alertsSinceLast
    );


    static std::string severityColor(
        Severity s
    );
};

#endif