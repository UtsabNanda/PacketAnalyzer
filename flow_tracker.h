#ifndef FLOW_TRACKER_H
#define FLOW_TRACKER_H

#include "packet.h"
#include "alert_queue.h"

#include <unordered_map>
#include <unordered_set>
#include <deque>
#include <chrono>
#include <string>
#include <vector>
#include <cstdint>

struct SourceActivity {

    std::deque<
        std::pair<
            uint16_t,
            std::chrono::steady_clock::time_point
        >
    > recentPorts;

    std::deque<
        std::chrono::steady_clock::time_point
    > recentSyns;

    uint64_t totalPackets = 0;

    uint64_t totalBytes = 0;

    bool portScanAlertedRecently = false;

    bool synFloodAlertedRecently = false;

    std::chrono::steady_clock::time_point
        lastAlertReset =
            std::chrono::steady_clock::now();
};


// ============================================================
// FLOW RECORD
// ============================================================

struct FlowRecord {

    std::string srcIp;

    std::string dstIp;

    uint16_t srcPort = 0;

    uint16_t dstPort = 0;

    Protocol protocol =
        Protocol::UNKNOWN;

    uint64_t packetCount = 0;

    uint64_t byteCount = 0;


    // Used internally for timeout calculations.
    std::chrono::steady_clock::time_point
        startTime;

    std::chrono::steady_clock::time_point
        lastActivity;


    // Wall-clock timestamps used when
    // persisting the flow to PostgreSQL.
    std::chrono::system_clock::time_point
        startWallTime;

    std::chrono::system_clock::time_point
        lastActivityWallTime;


    bool closed = false;
};


// ============================================================
// FLOW TRACKER
// ============================================================

class FlowTracker {

public:

    struct Config {

        int portScanDistinctPortThreshold =
            15;

        double portScanWindowSeconds =
            3.0;

        int synFloodCountThreshold =
            50;

        double synFloodWindowSeconds =
            2.0;

        double alertCooldownSeconds =
            10.0;

        double flowTimeoutSeconds =
            30.0;
    };


    explicit FlowTracker(
        Config cfg
    )
        : cfg_(cfg) {
    }


    FlowTracker()
        : cfg_(Config{}) {
    }


    void processPacket(
        const Packet& pkt,
        AlertQueue& alertQueue
    );


    uint64_t totalPacketsSeen() const {
        return totalPacketsSeen_;
    }


    size_t activeFlowCount() const;


    std::vector<FlowRecord>
    getActiveFlows() const;


    // --------------------------------------------------------
    // Return flows that have completed because of:
    //
    // 1. TCP FIN/RST
    // 2. inactivity timeout
    //
    // These flows are removed from the active table.
    // --------------------------------------------------------

    std::vector<FlowRecord>
    drainCompletedFlows();


    // --------------------------------------------------------
    // Complete all currently active flows.
    //
    // Used when the simulation finishes so that flows
    // are not left only in memory.
    // --------------------------------------------------------

    std::vector<FlowRecord>
    flushActiveFlows();


private:

    void pruneOldEntries(
        SourceActivity& activity,
        std::chrono::steady_clock::time_point now
    );


    void checkPortScan(
        const std::string& srcIp,
        SourceActivity& activity,
        std::chrono::steady_clock::time_point now,
        AlertQueue& alertQueue
    );


    void checkSynFlood(
        const std::string& srcIp,
        SourceActivity& activity,
        std::chrono::steady_clock::time_point now,
        AlertQueue& alertQueue
    );


    void updateFlow(
        const Packet& pkt
    );


    void pruneExpiredFlows(
        std::chrono::steady_clock::time_point now
    );


    Config cfg_;


    std::unordered_map<
        std::string,
        SourceActivity
    > activityByIp_;


    std::unordered_map<
        std::string,
        FlowRecord
    > flows_;


    std::vector<FlowRecord>
        completedFlows_;


    uint64_t totalPacketsSeen_ = 0;
};

#endif