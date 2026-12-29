#include "flow_behavior_analyzer.h"

#include <iostream>
#include <chrono>


void printResult(
    const std::string& name,
    const FlowRecord& flow,
    const FlowBehaviorResult& result
) {

    std::cout
        << "\n========================================\n";

    std::cout
        << name << "\n";

    std::cout
        << "Source IP: "
        << flow.srcIp
        << "\n";

    std::cout
        << "Destination IP: "
        << flow.dstIp
        << "\n";

    std::cout
        << "Packets: "
        << result.packetCount
        << "\n";

    std::cout
        << "Bytes: "
        << result.byteCount
        << "\n";

    std::cout
        << "Duration: "
        << result.durationSeconds
        << " seconds\n";

    std::cout
        << "Packets/sec: "
        << result.packetsPerSecond
        << "\n";

    std::cout
        << "Bytes/sec: "
        << result.bytesPerSecond
        << "\n";

    std::cout
        << "Suspicious: "
        << (
            result.suspicious
            ? "YES"
            : "NO"
        )
        << "\n";

    std::cout
        << "Severity: "
        << severityToString(
            result.severity
        )
        << "\n";

    std::cout
        << "Alert Type: "
        << alertTypeToString(
            result.alertType
        )
        << "\n";

    std::cout
        << "Reason: "
        << result.reason
        << "\n";

    std::cout
        << "========================================\n";
}


int main() {

    std::cout
        << "Starting Flow Behavior Analyzer Test...\n";


    // ========================================================
    // Analyzer configuration
    // ========================================================

    FlowBehaviorAnalyzer::Config config;


    config.highPacketRate = 100.0;

    config.highByteRate =
        1048576.0;

    config.highPacketCount =
        1000;

    config.highByteCount =
        10485760;

    config.longFlowSeconds =
        300.0;


    FlowBehaviorAnalyzer analyzer(
        config
    );


    // ========================================================
    // FLOW 1
    // Normal flow
    // ========================================================

    FlowRecord normalFlow;

    normalFlow.srcIp =
        "10.0.0.10";

    normalFlow.dstIp =
        "10.0.0.20";

    normalFlow.srcPort =
        5000;

    normalFlow.dstPort =
        80;

    normalFlow.packetCount =
        20;

    normalFlow.byteCount =
        12000;


    normalFlow.startTime =
        std::chrono::steady_clock::now();


    normalFlow.lastActivity =
        normalFlow.startTime +
        std::chrono::seconds(10);


    FlowBehaviorResult normalResult =
        analyzer.analyze(
            normalFlow
        );


    printResult(
        "FLOW 1 - NORMAL",
        normalFlow,
        normalResult
    );


    // ========================================================
    // FLOW 2
    // High packet rate
    // ========================================================

    FlowRecord packetFloodFlow;

    packetFloodFlow.srcIp =
        "10.0.0.5";

    packetFloodFlow.dstIp =
        "10.0.0.20";

    packetFloodFlow.srcPort =
        4000;

    packetFloodFlow.dstPort =
        80;

    packetFloodFlow.packetCount =
        1500;

    packetFloodFlow.byteCount =
        900000;


    packetFloodFlow.startTime =
        std::chrono::steady_clock::now();


    packetFloodFlow.lastActivity =
        packetFloodFlow.startTime +
        std::chrono::seconds(5);


    FlowBehaviorResult packetFloodResult =
        analyzer.analyze(
            packetFloodFlow
        );


    printResult(
        "FLOW 2 - HIGH PACKET RATE",
        packetFloodFlow,
        packetFloodResult
    );


    // ========================================================
    // FLOW 3
    // High data volume
    // ========================================================

    FlowRecord largeTransferFlow;

    largeTransferFlow.srcIp =
        "10.0.0.8";

    largeTransferFlow.dstIp =
        "10.0.0.50";

    largeTransferFlow.srcPort =
        6000;

    largeTransferFlow.dstPort =
        443;

    largeTransferFlow.packetCount =
        300;

    largeTransferFlow.byteCount =
        50000000;


    largeTransferFlow.startTime =
        std::chrono::steady_clock::now();


    largeTransferFlow.lastActivity =
        largeTransferFlow.startTime +
        std::chrono::seconds(20);


    FlowBehaviorResult largeTransferResult =
        analyzer.analyze(
            largeTransferFlow
        );


    printResult(
        "FLOW 3 - HIGH DATA VOLUME",
        largeTransferFlow,
        largeTransferResult
    );


    // ========================================================
    // FLOW 4
    // Very long-lived flow
    // ========================================================

    FlowRecord longFlow;

    longFlow.srcIp =
        "10.0.0.100";

    longFlow.dstIp =
        "10.0.0.200";

    longFlow.srcPort =
        7000;

    longFlow.dstPort =
        22;

    longFlow.packetCount =
        500;

    longFlow.byteCount =
        500000;


    longFlow.startTime =
        std::chrono::steady_clock::now();


    longFlow.lastActivity =
        longFlow.startTime +
        std::chrono::seconds(600);


    FlowBehaviorResult longFlowResult =
        analyzer.analyze(
            longFlow
        );


    printResult(
        "FLOW 4 - LONG LIVED FLOW",
        longFlow,
        longFlowResult
    );


    // ========================================================
    // SUMMARY
    // ========================================================

    std::cout
        << "\n\n========== TEST SUMMARY ==========\n";

    std::cout
        << "Flow 1 -> Normal\n";

    std::cout
        << "Flow 2 -> Suspicious\n";

    std::cout
        << "Flow 3 -> Suspicious\n";

    std::cout
        << "Flow 4 -> Suspicious\n";

    std::cout
        << "==================================\n";


    return 0;
}