#include "flow_behavior_analyzer.h"

#include <sstream>
#include <iomanip>
#include <algorithm>


// ============================================================
// CONSTRUCTORS
// ============================================================

FlowBehaviorAnalyzer::FlowBehaviorAnalyzer()
    : cfg_(Config{}) {
}


FlowBehaviorAnalyzer::FlowBehaviorAnalyzer(
    const Config& config
)
    : cfg_(config) {
}


// ============================================================
// CALCULATE FLOW DURATION
// ============================================================

double FlowBehaviorAnalyzer::calculateDuration(
    const FlowRecord& flow
) const {

    double duration =
        std::chrono::duration<double>(
            flow.lastActivity -
            flow.startTime
        ).count();


    // A flow containing only one packet can have
    // zero duration. Avoid division by zero.

    if (duration < 0.001) {
        duration = 0.001;
    }


    return duration;
}


// ============================================================
// DETERMINE SEVERITY
// ============================================================

Severity FlowBehaviorAnalyzer::determineSeverity(
    double packetsPerSecond,
    double bytesPerSecond,
    uint64_t packetCount,
    uint64_t byteCount,
    double durationSeconds
) const {

    int severityScore = 0;


    // --------------------------------------------------------
    // Packet-rate contribution
    // --------------------------------------------------------

    if (
        packetsPerSecond >=
        cfg_.highPacketRate * 5.0
    ) {

        severityScore += 3;

    } else if (
        packetsPerSecond >=
        cfg_.highPacketRate * 2.0
    ) {

        severityScore += 2;

    } else if (
        packetsPerSecond >=
        cfg_.highPacketRate
    ) {

        severityScore += 1;
    }


    // --------------------------------------------------------
    // Byte-rate contribution
    // --------------------------------------------------------

    if (
        bytesPerSecond >=
        cfg_.highByteRate * 5.0
    ) {

        severityScore += 3;

    } else if (
        bytesPerSecond >=
        cfg_.highByteRate * 2.0
    ) {

        severityScore += 2;

    } else if (
        bytesPerSecond >=
        cfg_.highByteRate
    ) {

        severityScore += 1;
    }


    // --------------------------------------------------------
    // Packet-count contribution
    // --------------------------------------------------------

    if (
        packetCount >=
        cfg_.highPacketCount * 5
    ) {

        severityScore += 3;

    } else if (
        packetCount >=
        cfg_.highPacketCount * 2
    ) {

        severityScore += 2;

    } else if (
        packetCount >=
        cfg_.highPacketCount
    ) {

        severityScore += 1;
    }


    // --------------------------------------------------------
    // Byte-count contribution
    // --------------------------------------------------------

    if (
        byteCount >=
        cfg_.highByteCount * 5
    ) {

        severityScore += 3;

    } else if (
        byteCount >=
        cfg_.highByteCount * 2
    ) {

        severityScore += 2;

    } else if (
        byteCount >=
        cfg_.highByteCount
    ) {

        severityScore += 1;
    }


    // --------------------------------------------------------
    // Long-duration contribution
    // --------------------------------------------------------

    if (
        durationSeconds >=
        cfg_.longFlowSeconds * 3.0
    ) {

        severityScore += 2;

    } else if (
        durationSeconds >=
        cfg_.longFlowSeconds
    ) {

        severityScore += 1;
    }


    // --------------------------------------------------------
    // Convert score to severity
    // --------------------------------------------------------

    if (severityScore >= 8) {

        return Severity::CRITICAL;

    } else if (severityScore >= 5) {

        return Severity::HIGH;

    } else if (severityScore >= 2) {

        return Severity::MEDIUM;

    }


    return Severity::LOW;
}


// ============================================================
// BUILD HUMAN-READABLE REASON
// ============================================================

std::string FlowBehaviorAnalyzer::buildReason(
    double packetsPerSecond,
    double bytesPerSecond,
    uint64_t packetCount,
    uint64_t byteCount,
    double durationSeconds
) const {

    std::ostringstream reason;

    reason
        << std::fixed
        << std::setprecision(2);


    bool firstReason = true;


    // --------------------------------------------------------
    // Packet-rate anomaly
    // --------------------------------------------------------

    if (
        packetsPerSecond >=
        cfg_.highPacketRate
    ) {

        reason
            << "High packet rate: "
            << packetsPerSecond
            << " packets/sec";

        firstReason = false;
    }


    // --------------------------------------------------------
    // Byte-rate anomaly
    // --------------------------------------------------------

    if (
        bytesPerSecond >=
        cfg_.highByteRate
    ) {

        if (!firstReason) {
            reason << "; ";
        }

        reason
            << "High byte rate: "
            << bytesPerSecond
            << " bytes/sec";

        firstReason = false;
    }


    // --------------------------------------------------------
    // High packet count
    // --------------------------------------------------------

    if (
        packetCount >=
        cfg_.highPacketCount
    ) {

        if (!firstReason) {
            reason << "; ";
        }

        reason
            << "High packet count: "
            << packetCount;

        firstReason = false;
    }


    // --------------------------------------------------------
    // High byte count
    // --------------------------------------------------------

    if (
        byteCount >=
        cfg_.highByteCount
    ) {

        if (!firstReason) {
            reason << "; ";
        }

        reason
            << "High data volume: "
            << byteCount
            << " bytes";

        firstReason = false;
    }


    // --------------------------------------------------------
    // Long-duration flow
    // --------------------------------------------------------

    if (
        durationSeconds >=
        cfg_.longFlowSeconds
    ) {

        if (!firstReason) {
            reason << "; ";
        }

        reason
            << "Long-lived flow: "
            << durationSeconds
            << " seconds";

        firstReason = false;
    }


    if (firstReason) {

        reason
            << "Normal flow behavior";
    }


    return reason.str();
}


// ============================================================
// ANALYZE ONE FLOW
// ============================================================

FlowBehaviorResult FlowBehaviorAnalyzer::analyze(
    const FlowRecord& flow
) const {

    FlowBehaviorResult result;


    result.packetCount =
        flow.packetCount;


    result.byteCount =
        flow.byteCount;


    result.durationSeconds =
        calculateDuration(flow);


    result.packetsPerSecond =
        static_cast<double>(
            flow.packetCount
        )
        /
        result.durationSeconds;


    result.bytesPerSecond =
        static_cast<double>(
            flow.byteCount
        )
        /
        result.durationSeconds;


    // --------------------------------------------------------
    // Determine whether flow is suspicious
    // --------------------------------------------------------

    bool highPacketRate =
        result.packetsPerSecond >=
        cfg_.highPacketRate;


    bool highByteRate =
        result.bytesPerSecond >=
        cfg_.highByteRate;


    bool highPacketCount =
        flow.packetCount >=
        cfg_.highPacketCount;


    bool highByteCount =
        flow.byteCount >=
        cfg_.highByteCount;


    bool longFlow =
        result.durationSeconds >=
        cfg_.longFlowSeconds;


    result.suspicious =
        highPacketRate ||
        highByteRate ||
        highPacketCount ||
        highByteCount ||
        longFlow;


    // --------------------------------------------------------
    // Normal flow
    // --------------------------------------------------------

    if (!result.suspicious) {

        result.severity =
            Severity::LOW;

        result.reason =
            "Normal flow behavior";

        return result;
    }


    // --------------------------------------------------------
    // Suspicious flow
    // --------------------------------------------------------

    result.severity =
        determineSeverity(
            result.packetsPerSecond,
            result.bytesPerSecond,
            flow.packetCount,
            flow.byteCount,
            result.durationSeconds
        );


    result.reason =
        buildReason(
            result.packetsPerSecond,
            result.bytesPerSecond,
            flow.packetCount,
            flow.byteCount,
            result.durationSeconds
        );


    result.alertType =
        AlertType::TRAFFIC_ANOMALY;


    return result;
}


// ============================================================
// ANALYZE MULTIPLE FLOWS
// ============================================================

std::vector<FlowBehaviorResult>
FlowBehaviorAnalyzer::analyzeFlows(
    const std::vector<FlowRecord>& flows
) const {

    std::vector<FlowBehaviorResult>
        results;


    results.reserve(
        flows.size()
    );


    for (
        const FlowRecord& flow :
        flows
    ) {

        results.push_back(
            analyze(flow)
        );
    }


    return results;
}