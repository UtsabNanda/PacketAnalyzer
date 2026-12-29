#include "flow_tracker.h"

#include <algorithm>
#include <sstream>
#include <utility>


// ============================================================
// PROCESS PACKET
// ============================================================

void FlowTracker::processPacket(
    const Packet& pkt,
    AlertQueue& alertQueue
) {

    auto now =
        pkt.timestamp;


    SourceActivity& activity =
        activityByIp_[pkt.srcIp];


    activity.totalPackets++;

    activity.totalBytes +=
        pkt.sizeBytes;

    totalPacketsSeen_++;


    activity.recentPorts.emplace_back(
        pkt.dstPort,
        now
    );


    if (
        pkt.protocol == Protocol::TCP &&
        pkt.flags.syn &&
        !pkt.flags.ack
    ) {

        activity.recentSyns.push_back(
            now
        );
    }


    pruneOldEntries(
        activity,
        now
    );


    checkPortScan(
        pkt.srcIp,
        activity,
        now,
        alertQueue
    );


    checkSynFlood(
        pkt.srcIp,
        activity,
        now,
        alertQueue
    );


    // --------------------------------------------------------
    // Update aggregated 5-tuple flow
    // --------------------------------------------------------

    updateFlow(pkt);


    // --------------------------------------------------------
    // Move expired flows into completedFlows_
    // --------------------------------------------------------

    pruneExpiredFlows(now);
}


// ============================================================
// PRUNE DETECTION HISTORY
// ============================================================

void FlowTracker::pruneOldEntries(
    SourceActivity& activity,
    std::chrono::steady_clock::time_point now
) {

    while (
        !activity.recentPorts.empty()
    ) {

        double age =
            std::chrono::duration<double>(
                now -
                activity.recentPorts.front().second
            ).count();


        if (
            age >
            cfg_.portScanWindowSeconds
        ) {

            activity.recentPorts.pop_front();

        } else {

            break;
        }
    }


    while (
        !activity.recentSyns.empty()
    ) {

        double age =
            std::chrono::duration<double>(
                now -
                activity.recentSyns.front()
            ).count();


        if (
            age >
            cfg_.synFloodWindowSeconds
        ) {

            activity.recentSyns.pop_front();

        } else {

            break;
        }
    }


    double sinceReset =
        std::chrono::duration<double>(
            now -
            activity.lastAlertReset
        ).count();


    if (
        sinceReset >
        cfg_.alertCooldownSeconds
    ) {

        activity.portScanAlertedRecently =
            false;

        activity.synFloodAlertedRecently =
            false;

        activity.lastAlertReset =
            now;
    }
}


// ============================================================
// PORT SCAN DETECTION
// ============================================================

void FlowTracker::checkPortScan(
    const std::string& srcIp,
    SourceActivity& activity,
    std::chrono::steady_clock::time_point now,
    AlertQueue& alertQueue
) {

    if (
        activity.portScanAlertedRecently
    ) {

        return;
    }


    std::unordered_set<uint16_t>
        distinctPorts;


    for (
        const auto& entry :
        activity.recentPorts
    ) {

        distinctPorts.insert(
            entry.first
        );
    }


    if (
        static_cast<int>(
            distinctPorts.size()
        ) >=
        cfg_.portScanDistinctPortThreshold
    ) {

        std::ostringstream desc;


        desc
            << distinctPorts.size()
            << " distinct ports contacted within "
            << cfg_.portScanWindowSeconds
            << "s";


        Severity sev =
            (
                distinctPorts.size() >=
                static_cast<size_t>(
                    cfg_.portScanDistinctPortThreshold * 2
                )
            )
            ?
            Severity::CRITICAL
            :
            Severity::HIGH;


        alertQueue.push(
            Alert(
                AlertType::PORT_SCAN,
                sev,
                srcIp,
                desc.str()
            )
        );


        activity.portScanAlertedRecently =
            true;

        activity.lastAlertReset =
            now;
    }
}


// ============================================================
// SYN FLOOD DETECTION
// ============================================================

void FlowTracker::checkSynFlood(
    const std::string& srcIp,
    SourceActivity& activity,
    std::chrono::steady_clock::time_point now,
    AlertQueue& alertQueue
) {

    if (
        activity.synFloodAlertedRecently
    ) {

        return;
    }


    if (
        static_cast<int>(
            activity.recentSyns.size()
        ) >=
        cfg_.synFloodCountThreshold
    ) {

        std::ostringstream desc;


        desc
            << activity.recentSyns.size()
            << " SYN packets within "
            << cfg_.synFloodWindowSeconds
            << "s (no matching ACK pattern)";


        alertQueue.push(
            Alert(
                AlertType::SYN_FLOOD,
                Severity::CRITICAL,
                srcIp,
                desc.str()
            )
        );


        activity.synFloodAlertedRecently =
            true;

        activity.lastAlertReset =
            now;
    }
}


// ============================================================
// UPDATE FLOW
// ============================================================

void FlowTracker::updateFlow(
    const Packet& pkt
) {

    const std::string key =
        pkt.flowKey();


    auto steadyNow =
        pkt.timestamp;


    auto wallNow =
        std::chrono::system_clock::now();


    auto it =
        flows_.find(key);


    // --------------------------------------------------------
    // NEW FLOW
    // --------------------------------------------------------

    if (
        it ==
        flows_.end()
    ) {

        FlowRecord flow;


        flow.srcIp =
            pkt.srcIp;

        flow.dstIp =
            pkt.dstIp;

        flow.srcPort =
            pkt.srcPort;

        flow.dstPort =
            pkt.dstPort;

        flow.protocol =
            pkt.protocol;


        flow.packetCount =
            1;

        flow.byteCount =
            pkt.sizeBytes;


        flow.startTime =
            steadyNow;

        flow.lastActivity =
            steadyNow;


        flow.startWallTime =
            wallNow;

        flow.lastActivityWallTime =
            wallNow;


        flow.closed =
            (
                pkt.protocol == Protocol::TCP &&
                (
                    pkt.flags.fin ||
                    pkt.flags.rst
                )
            );


        flows_.emplace(
            key,
            std::move(flow)
        );


        // A TCP flow that already contains
        // FIN/RST is immediately complete.
        if (
            flows_[key].closed
        ) {

            completedFlows_.push_back(
                flows_[key]
            );

            flows_.erase(key);
        }


        return;
    }


    // --------------------------------------------------------
    // EXISTING FLOW
    // --------------------------------------------------------

    FlowRecord& flow =
        it->second;


    flow.packetCount++;


    flow.byteCount +=
        pkt.sizeBytes;


    flow.lastActivity =
        steadyNow;


    flow.lastActivityWallTime =
        wallNow;


    // --------------------------------------------------------
    // TCP termination
    // --------------------------------------------------------

    if (
        pkt.protocol == Protocol::TCP &&
        (
            pkt.flags.fin ||
            pkt.flags.rst
        )
    ) {

        flow.closed =
            true;


        completedFlows_.push_back(
            flow
        );


        flows_.erase(
            it
        );
    }
}


// ============================================================
// EXPIRE INACTIVE FLOWS
// ============================================================

void FlowTracker::pruneExpiredFlows(
    std::chrono::steady_clock::time_point now
) {

    for (
        auto it = flows_.begin();
        it != flows_.end();
    ) {

        const FlowRecord& flow =
            it->second;


        double inactiveSeconds =
            std::chrono::duration<double>(
                now -
                flow.lastActivity
            ).count();


        if (
            inactiveSeconds >
            cfg_.flowTimeoutSeconds
        ) {

            completedFlows_.push_back(
                flow
            );


            it =
                flows_.erase(it);

        } else {

            ++it;
        }
    }
}


// ============================================================
// ACTIVE FLOW COUNT
// ============================================================

size_t FlowTracker::activeFlowCount() const {

    return flows_.size();
}


// ============================================================
// GET ACTIVE FLOWS
// ============================================================

std::vector<FlowRecord>
FlowTracker::getActiveFlows() const {

    std::vector<FlowRecord>
        result;


    result.reserve(
        flows_.size()
    );


    for (
        const auto& entry :
        flows_
    ) {

        result.push_back(
            entry.second
        );
    }


    return result;
}


// ============================================================
// DRAIN COMPLETED FLOWS
// ============================================================

std::vector<FlowRecord>
FlowTracker::drainCompletedFlows() {

    std::vector<FlowRecord>
        result;


    result.swap(
        completedFlows_
    );


    return result;
}


// ============================================================
// FLUSH ACTIVE FLOWS
// ============================================================

std::vector<FlowRecord>
FlowTracker::flushActiveFlows() {

    for (
        const auto& entry :
        flows_
    ) {

        completedFlows_.push_back(
            entry.second
        );
    }


    flows_.clear();


    return drainCompletedFlows();
}