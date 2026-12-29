#ifndef FLOW_BEHAVIOR_ANALYZER_H
#define FLOW_BEHAVIOR_ANALYZER_H

#include "flow_tracker.h"
#include "alert.h"

#include <string>
#include <vector>
#include <cstdint>

struct FlowBehaviorResult {

    bool suspicious = false;

    Severity severity = Severity::LOW;

    AlertType alertType = AlertType::TRAFFIC_ANOMALY;

    std::string reason;

    double durationSeconds = 0.0;

    double packetsPerSecond = 0.0;

    double bytesPerSecond = 0.0;

    uint64_t packetCount = 0;

    uint64_t byteCount = 0;
};


class FlowBehaviorAnalyzer {

public:

    struct Config {

        // Minimum packet rate considered suspicious.
        double highPacketRate = 100.0;

        // Minimum byte rate considered suspicious.
        // 1 MB/s = 1,048,576 bytes/s
        double highByteRate = 1048576.0;

        // Large number of packets in one flow.
        uint64_t highPacketCount = 1000;

        // Large amount of data in one flow.
        // 10 MB
        uint64_t highByteCount = 10485760;

        // Very long flow duration.
        double longFlowSeconds = 300.0;
    };


    FlowBehaviorAnalyzer();

    explicit FlowBehaviorAnalyzer(
        const Config& config
    );


    FlowBehaviorResult analyze(
        const FlowRecord& flow
    ) const;


    std::vector<FlowBehaviorResult> analyzeFlows(
        const std::vector<FlowRecord>& flows
    ) const;


private:

    Config cfg_;


    double calculateDuration(
        const FlowRecord& flow
    ) const;


    Severity determineSeverity(
        double packetsPerSecond,
        double bytesPerSecond,
        uint64_t packetCount,
        uint64_t byteCount,
        double durationSeconds
    ) const;


    std::string buildReason(
        double packetsPerSecond,
        double bytesPerSecond,
        uint64_t packetCount,
        uint64_t byteCount,
        double durationSeconds
    ) const;
};


#endif