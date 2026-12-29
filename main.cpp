#include "packet.h"
#include "flow_tracker.h"
#include "flow_behavior_analyzer.h"
#include "alert_queue.h"
#include "simulator.h"
#include "reporter.h"
#include "pattern_matcher.h"
#include "anomaly_detector.h"
#include "capture.h"
#include "backend_client.h"

#include <iostream>
#include <chrono>
#include <ctime>
#include <sstream>
#include <deque>
#include <unordered_map>


// =============================================================
// SIMPLE PACING DELAY
// =============================================================

static void pacingDelay(int milliseconds) {

    auto start =
        std::chrono::steady_clock::now();

    while (
        std::chrono::duration_cast<
            std::chrono::milliseconds
        >(
            std::chrono::steady_clock::now()
            -
            start
        ).count()
        <
        milliseconds
    ) {
        // Busy wait.
    }
}


// =============================================================
// SIGNATURE DATABASE
// =============================================================

static PatternMatcher buildSignatureDatabase() {

    PatternMatcher matcher;

    matcher.addPattern(
        "' OR '1'='1",
        "SQL_INJECTION_ATTEMPT"
    );

    matcher.addPattern(
        "UNION SELECT",
        "SQL_INJECTION_UNION"
    );

    matcher.addPattern(
        "../../../etc/passwd",
        "DIRECTORY_TRAVERSAL"
    );

    matcher.addPattern(
        "<script>alert(",
        "XSS_ATTEMPT"
    );

    matcher.addPattern(
        "EICAR-STANDARD-ANTIVIRUS-TEST",
        "TEST_MALWARE_SIGNATURE"
    );

    matcher.build();

    return matcher;
}


// =============================================================
// FLOW PERSISTENCE HELPERS
// =============================================================

static void persistFlows(
    const std::vector<FlowRecord>& flows) {

    if (flows.empty()) {
        return;
    }

    static BackendClient backendClient;

    for (const auto& flow : flows) {

        if (backendClient.sendFlow(flow)) {

            std::cout
                << "[Flow] Persisted: "
                << flow.srcIp << ":" << flow.srcPort
                << " -> "
                << flow.dstIp << ":" << flow.dstPort
                << " "
                << protocolToString(flow.protocol)
                << " | packets="
                << flow.packetCount
                << " | bytes="
                << flow.byteCount
                << "\n";

        } else {

            std::cerr
                << "[Flow] Failed to persist flow: "
                << flow.srcIp
                << " -> "
                << flow.dstIp
                << "\n";
        }
    }
}


class FlowBehaviorAlertAggregator {
public:
    struct Config {
        size_t requiredSuspiciousFlows = 3;
        double windowSeconds = 10.0;
        double cooldownSeconds = 10.0;
    };

    FlowBehaviorAlertAggregator()
        : config_(), states_() {
    }

    explicit FlowBehaviorAlertAggregator(const Config& config)
        : config_(config), states_() {
    }

    bool process(
        const FlowRecord& flow,
        const FlowBehaviorResult& result,
        Alert& generatedAlert) {

        if (!result.suspicious) {
            return false;
        }

        const std::chrono::steady_clock::time_point now =
            std::chrono::steady_clock::now();

        SourceState& state = states_[flow.srcIp];

        prune(state, now);

        state.suspiciousTimes.push_back(now);

        if (severityRank(result.severity) >
            severityRank(state.highestSeverity)) {
            state.highestSeverity = result.severity;
        }

        if (state.suspiciousTimes.size() <
            config_.requiredSuspiciousFlows) {
            return false;
        }

        if (state.hasGeneratedAlert) {
            double sinceLastAlert =
                std::chrono::duration<double>(
                    now - state.lastAlertTime
                ).count();

            if (sinceLastAlert < config_.cooldownSeconds) {
                state.suspiciousTimes.clear();
                state.highestSeverity = Severity::LOW;
                return false;
            }
        }

        std::ostringstream desc;

        desc
            << "Repeated suspicious flow behavior detected from "
            << flow.srcIp
            << ". "
            << state.suspiciousTimes.size()
            << " suspicious flows observed within "
            << config_.windowSeconds
            << " seconds. Latest trigger: "
            << result.reason
            << ".";

        generatedAlert = Alert(
            AlertType::TRAFFIC_ANOMALY,
            state.highestSeverity,
            flow.srcIp,
            desc.str()
        );

        state.suspiciousTimes.clear();
        state.highestSeverity = Severity::LOW;
        state.lastAlertTime = now;
        state.hasGeneratedAlert = true;

        return true;
    }

    void reset() {
        states_.clear();
    }

private:
    struct SourceState {
        std::deque<std::chrono::steady_clock::time_point> suspiciousTimes;
        Severity highestSeverity = Severity::LOW;
        std::chrono::steady_clock::time_point lastAlertTime;
        bool hasGeneratedAlert = false;
    };

    Config config_;
    std::unordered_map<std::string, SourceState> states_;

    static int severityRank(Severity severity) {
        switch (severity) {
            case Severity::LOW:
                return 1;
            case Severity::MEDIUM:
                return 2;
            case Severity::HIGH:
                return 3;
            case Severity::CRITICAL:
                return 4;
            default:
                return 0;
        }
    }

    void prune(
        SourceState& state,
        const std::chrono::steady_clock::time_point& now) const {

        while (!state.suspiciousTimes.empty()) {
            double age =
                std::chrono::duration<double>(
                    now - state.suspiciousTimes.front()
                ).count();

            if (age <= config_.windowSeconds) {
                break;
            }

            state.suspiciousTimes.pop_front();
        }
    }
};


static void processCompletedFlows(
    FlowTracker& tracker,
    FlowBehaviorAnalyzer& behaviorAnalyzer,
    FlowBehaviorAlertAggregator& behaviorAggregator,
    std::vector<Alert>& newAlerts) {

    std::vector<FlowRecord> completedFlows =
        tracker.drainCompletedFlows();

    if (completedFlows.empty()) {
        return;
    }

    persistFlows(completedFlows);

    for (const auto& flow : completedFlows) {

        FlowBehaviorResult result =
            behaviorAnalyzer.analyze(flow);

        Alert aggregatedAlert(
            AlertType::TRAFFIC_ANOMALY,
            Severity::LOW,
            flow.srcIp,
            ""
        );

        if (behaviorAggregator.process(
                flow,
                result,
                aggregatedAlert)) {

            newAlerts.push_back(
                aggregatedAlert
            );
        }
    }
}


static void flushAndPersistFlows(
    FlowTracker& tracker) {

    std::vector<FlowRecord> remainingFlows =
        tracker.flushActiveFlows();

    if (remainingFlows.empty()) {
        return;
    }

    // Shutdown persistence only.
    // Do NOT turn every remaining flow into a security alert.
    persistFlows(remainingFlows);
}


// =============================================================
// PROCESS NORMAL PACKET
// =============================================================

static void processPacketFull(
    const Packet& pkt,
    FlowTracker& tracker,
    AlertQueue& alertQueue,
    Reporter& reporter,
    const PatternMatcher& patterns,
    AnomalyDetector& anomalyDetector,
    FlowBehaviorAnalyzer& behaviorAnalyzer,
    FlowBehaviorAlertAggregator& behaviorAggregator) {


    // ---------------------------------------------------------
    // IMPORTANT:
    // Give every packet to Reporter.
    //
    // This allows the dashboard and analytics system to know
    // about the actual packets being processed.
    // ---------------------------------------------------------

    reporter.recordPacket(pkt);


    std::vector<Alert> newAlerts;


    // ---------------------------------------------------------
    // STAGE 1:
    // Flow-based detection
    // ---------------------------------------------------------

    AlertQueue stageQueue;

    tracker.processPacket(
        pkt,
        stageQueue
    );

    // Persist flows that were closed or timed out.
    processCompletedFlows(tracker, behaviorAnalyzer, behaviorAggregator, newAlerts);


    while (!stageQueue.empty()) {

        newAlerts.push_back(
            stageQueue.pop()
        );
    }


    // ---------------------------------------------------------
    // STAGE 2:
    // Payload signature detection
    // ---------------------------------------------------------

    if (!pkt.payload.empty()) {

        std::string matchedLabel =
            patterns.search(
                pkt.payload
            );


        if (!matchedLabel.empty()) {

            std::ostringstream desc;

            desc
                << "Payload matched signature '"
                << matchedLabel
                << "'";


            newAlerts.push_back(
                Alert(
                    AlertType::SIGNATURE_MATCH,
                    Severity::HIGH,
                    pkt.srcIp,
                    desc.str()
                )
            );
        }
    }


    // ---------------------------------------------------------
    // STAGE 3:
    // Traffic anomaly detection
    // ---------------------------------------------------------

    AlertQueue anomalyStageQueue;

    anomalyDetector.recordPacket(
        pkt.timestamp,
        anomalyStageQueue
    );


    while (
        !anomalyStageQueue.empty()
    ) {

        newAlerts.push_back(
            anomalyStageQueue.pop()
        );
    }


    // ---------------------------------------------------------
    // Handle newly detected alerts
    // ---------------------------------------------------------

    for (
        const auto& alert :
        newAlerts
    ) {

        reporter.printAlertImmediate(
            alert
        );

        alertQueue.push(
            alert
        );
    }
}


// =============================================================
// PROCESS ATTACK PACKET
// WITHOUT VOLUME STATISTICS
// =============================================================

static void processPacketNoVolumeStats(
    const Packet& pkt,
    FlowTracker& tracker,
    AlertQueue& alertQueue,
    Reporter& reporter,
    const PatternMatcher& patterns,
    FlowBehaviorAnalyzer& behaviorAnalyzer,
    FlowBehaviorAlertAggregator& behaviorAggregator) {


    // Still record the packet for the dashboard.
    reporter.recordPacket(pkt);


    std::vector<Alert> newAlerts;


    // ---------------------------------------------------------
    // Flow detection
    // ---------------------------------------------------------

    AlertQueue stageQueue;

    tracker.processPacket(
        pkt,
        stageQueue
    );

    // Persist flows that were closed or timed out.
    processCompletedFlows(tracker, behaviorAnalyzer, behaviorAggregator, newAlerts);


    while (
        !stageQueue.empty()
    ) {

        newAlerts.push_back(
            stageQueue.pop()
        );
    }


    // ---------------------------------------------------------
    // Payload detection
    // ---------------------------------------------------------

    if (!pkt.payload.empty()) {

        std::string matchedLabel =
            patterns.search(
                pkt.payload
            );


        if (!matchedLabel.empty()) {

            std::ostringstream desc;

            desc
                << "Payload matched signature '"
                << matchedLabel
                << "'";


            newAlerts.push_back(
                Alert(
                    AlertType::SIGNATURE_MATCH,
                    Severity::HIGH,
                    pkt.srcIp,
                    desc.str()
                )
            );
        }
    }


    // ---------------------------------------------------------
    // Report alerts
    // ---------------------------------------------------------

    for (
        const auto& alert :
        newAlerts
    ) {

        reporter.printAlertImmediate(
            alert
        );

        alertQueue.push(
            alert
        );
    }
}


// =============================================================
// SIMULATOR MODE
// =============================================================

static void runSimulatorMode() {

    std::cout
        << "=== Real-Time Network Packet Analyzer "
           "(Simulator Mode) ===\n";

    std::cout
        << "Mode: SIMULATED traffic "
           "(no real network capture in this run)\n\n";


    // ---------------------------------------------------------
    // FLOW DETECTOR CONFIGURATION
    // ---------------------------------------------------------

    FlowTracker::Config flowCfg;

    flowCfg.portScanDistinctPortThreshold =
        15;

    flowCfg.portScanWindowSeconds =
        3.0;

    flowCfg.synFloodCountThreshold =
        50;

    flowCfg.synFloodWindowSeconds =
        2.0;


    // ---------------------------------------------------------
    // ANOMALY DETECTOR CONFIGURATION
    // ---------------------------------------------------------

    AnomalyDetector::Config anomalyCfg;

    anomalyCfg.bucketSeconds =
        1.0;

    anomalyCfg.windowSize =
        10;

    anomalyCfg.zScoreThreshold =
        3.0;

    anomalyCfg.minSamples =
        5;


    // ---------------------------------------------------------
    // OBJECTS
    // ---------------------------------------------------------

    FlowTracker tracker(
        flowCfg
    );

    FlowBehaviorAnalyzer behaviorAnalyzer;

    FlowBehaviorAlertAggregator behaviorAggregator;

    AlertQueue alertQueue;

    Simulator sim;


    /*
     * IMPORTANT CHANGE:
     *
     * Previously:
     *
     * Reporter reporter(5.0);
     *
     * Now:
     *
     * Reporter reporter(1.0);
     *
     * This produces one traffic-rate sample every second,
     * making the Live Traffic graph much more useful.
     */

    Reporter reporter(
        1.0
    );


    PatternMatcher patterns =
        buildSignatureDatabase();


    AnomalyDetector anomalyDetector(
        anomalyCfg
    );


    // =========================================================
    // PHASE 1
    // =========================================================

    std::cout
        << "[*] Phase 1: generating background traffic...\n";


    for (
        int i = 0;
        i < 200;
        i++
    ) {

        Packet pkt =
            sim.generateBackgroundPacket();


        processPacketFull(
            pkt,
            tracker,
            alertQueue,
            reporter,
            patterns,
            anomalyDetector,
            behaviorAnalyzer,
            behaviorAggregator
        );


        reporter.maybePrintSummary(
            tracker.totalPacketsSeen(),
            tracker.activeFlowCount(),
            alertQueue
        );


        pacingDelay(
            10
        );
    }


    // =========================================================
    // PHASE 2
    // PORT SCAN
    // =========================================================

    std::cout
        << "\n[*] Phase 2: injecting a simulated "
           "port scan from 203.0.113.50...\n";


    auto scanPackets =
        sim.injectPortScan(
            "203.0.113.50",
            "192.168.1.10",
            25
        );


    for (
        const auto& pkt :
        scanPackets
    ) {

        processPacketNoVolumeStats(
            pkt,
            tracker,
            alertQueue,
            reporter,
            patterns,
            behaviorAnalyzer,
            behaviorAggregator
        );
    }


    reporter.maybePrintSummary(
        tracker.totalPacketsSeen(),
        tracker.activeFlowCount(),
        alertQueue
    );


    // =========================================================
    // PHASE 3
    // SYN FLOOD
    // =========================================================

    std::cout
        << "\n[*] Phase 3: injecting a simulated "
           "SYN flood from 198.51.100.77...\n";


    auto floodPackets =
        sim.injectSynFlood(
            "198.51.100.77",
            "192.168.1.20",
            80
        );


    for (
        const auto& pkt :
        floodPackets
    ) {

        processPacketNoVolumeStats(
            pkt,
            tracker,
            alertQueue,
            reporter,
            patterns,
            behaviorAnalyzer,
            behaviorAggregator
        );
    }


    reporter.maybePrintSummary(
        tracker.totalPacketsSeen(),
        tracker.activeFlowCount(),
        alertQueue
    );


    // =========================================================
    // PHASE 4
    // SUSPICIOUS PAYLOADS
    // =========================================================

    std::cout
        << "\n[*] Phase 4: injecting suspicious "
           "payloads (SQLi, traversal, XSS)...\n";


    Packet sqli =
        sim.injectSuspiciousPayload(
            "198.51.100.99",
            "192.168.1.10",
            "username=admin' OR '1'='1"
        );


    processPacketNoVolumeStats(
        sqli,
        tracker,
        alertQueue,
        reporter,
        patterns,
        behaviorAnalyzer,
        behaviorAggregator
    );


    Packet traversal =
        sim.injectSuspiciousPayload(
            "198.51.100.99",
            "192.168.1.10",
            "GET ../../../etc/passwd HTTP/1.1"
        );


    processPacketNoVolumeStats(
        traversal,
        tracker,
        alertQueue,
        reporter,
        patterns,
        behaviorAnalyzer,
        behaviorAggregator
    );


    Packet xss =
        sim.injectSuspiciousPayload(
            "198.51.100.99",
            "192.168.1.10",
            "<script>alert('xss')</script>"
        );


    processPacketNoVolumeStats(
        xss,
        tracker,
        alertQueue,
        reporter,
        patterns,
        behaviorAnalyzer,
        behaviorAggregator
    );


    reporter.maybePrintSummary(
        tracker.totalPacketsSeen(),
        tracker.activeFlowCount(),
        alertQueue
    );


    // =========================================================
    // PHASE 5
    // TRAFFIC VOLUME SPIKE
    // =========================================================

    std::cout
        << "\n[*] Phase 5: traffic volume spike "
           "(for Z-score anomaly detection)...\n";


    // ---------------------------------------------------------
    // Build normal baseline
    // ---------------------------------------------------------

    for (
        int i = 0;
        i < 8;
        i++
    ) {

        for (
            int j = 0;
            j < 5;
            j++
        ) {

            Packet pkt =
                sim.generateBackgroundPacket();


            processPacketFull(
                pkt,
                tracker,
                alertQueue,
                reporter,
                patterns,
                anomalyDetector,
        behaviorAnalyzer,
        behaviorAggregator
    );


            reporter.maybePrintSummary(
                tracker.totalPacketsSeen(),
                tracker.activeFlowCount(),
                alertQueue
            );
        }


        pacingDelay(
            1000
        );
    }


    // ---------------------------------------------------------
    // Traffic spike
    // ---------------------------------------------------------

    for (
        int i = 0;
        i < 150;
        i++
    ) {

        Packet pkt =
            sim.generateBackgroundPacket();


        processPacketFull(
            pkt,
            tracker,
            alertQueue,
            reporter,
            patterns,
            anomalyDetector,
            behaviorAnalyzer,
            behaviorAggregator
        );


        reporter.maybePrintSummary(
            tracker.totalPacketsSeen(),
            tracker.activeFlowCount(),
            alertQueue
        );
    }


    pacingDelay(
        1100
    );


    Packet triggerPkt =
        sim.generateBackgroundPacket();


    processPacketFull(
        triggerPkt,
        tracker,
        alertQueue,
        reporter,
        patterns,
        anomalyDetector,
        behaviorAnalyzer,
        behaviorAggregator
    );


    reporter.maybePrintSummary(
        tracker.totalPacketsSeen(),
        tracker.activeFlowCount(),
        alertQueue
    );


    // =========================================================
    // PHASE 6
    // NORMAL TRAFFIC RESUMES
    // =========================================================

    std::cout
        << "\n[*] Phase 6: more background traffic "
           "to show normal resumes...\n";


    for (
        int i = 0;
        i < 50;
        i++
    ) {

        Packet pkt =
            sim.generateBackgroundPacket();


        processPacketFull(
            pkt,
            tracker,
            alertQueue,
            reporter,
            patterns,
            anomalyDetector,
            behaviorAnalyzer,
            behaviorAggregator
        );


        reporter.maybePrintSummary(
            tracker.totalPacketsSeen(),
            tracker.activeFlowCount(),
            alertQueue
        );


        pacingDelay(
            10
        );
    }


    reporter.maybePrintSummary(
        tracker.totalPacketsSeen(),
        tracker.activeFlowCount(),
        alertQueue
    );


    // The simulator ends immediately.
    // Persist all flows that are still active.
    flushAndPersistFlows(tracker);


    std::cout
        << "\n=== Simulation complete ===\n";
}


// =============================================================
// REAL CAPTURE MODE
// =============================================================

static void runCaptureMode(
    const std::string& localIp) {


    std::cout
        << "=== Real-Time Network Packet Analyzer "
           "(Live Capture Mode) ===\n";


    std::cout
        << "Mode: REAL traffic via Winsock raw socket on "
        << localIp
        << "\n";


    std::cout
        << "NOTE: must run as Administrator. "
           "Press Ctrl+C to stop.\n\n";


    FlowTracker tracker;

    FlowBehaviorAnalyzer behaviorAnalyzer;

    FlowBehaviorAlertAggregator behaviorAggregator;

    AlertQueue alertQueue;


    /*
     * Use 1-second dashboard updates in live mode too.
     */

    Reporter reporter(
        1.0
    );


    PatternMatcher patterns =
        buildSignatureDatabase();


    AnomalyDetector anomalyDetector;

    PacketCapture capture;


    if (
        !capture.isSupportedPlatform()
    ) {

        std::cout
            << "[!] Real capture is not supported "
               "on this platform/build.\n";

        std::cout
            << "    "
            << capture.lastError()
            << "\n";

        std::cout
            << "    Falling back to simulator mode.\n\n";


        runSimulatorMode();

        return;
    }


    auto onPacket =
        [&](const Packet& pkt) {

            processPacketFull(
                pkt,
                tracker,
                alertQueue,
                reporter,
                patterns,
                anomalyDetector,
        behaviorAnalyzer,
        behaviorAggregator
    );


            reporter.maybePrintSummary(
                tracker.totalPacketsSeen(),
                tracker.activeFlowCount(),
                alertQueue
            );
        };


    bool ok =
        capture.start(
            localIp,
            onPacket,
            0
        );


    if (!ok) {

        std::cout
            << "[!] Failed to start capture: "
            << capture.lastError()
            << "\n";


        std::cout
            << "    Falling back to simulator mode.\n\n";


        runSimulatorMode();

        return;
    }


    // If the capture loop returns normally,
    // persist any flows that are still active.
    flushAndPersistFlows(tracker);
}


// =============================================================
// MAIN
// =============================================================

int main(
    int argc,
    char* argv[]) {


    /*
     * Usage:
     *
     * packetanalyzer.exe
     *     -> Simulator mode
     *
     * packetanalyzer.exe --capture <ip>
     *     -> Real capture mode
     */


    if (
        argc >= 3
        &&
        std::string(argv[1])
            ==
        "--capture"
    ) {

        runCaptureMode(
            argv[2]
        );

    } else {

        runSimulatorMode();
    }


    return 0;
}