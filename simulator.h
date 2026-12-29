#ifndef SIMULATOR_H
#define SIMULATOR_H

#include "packet.h"
#include <random>
#include <vector>
#include <string>

// Generates synthetic Packet objects. This produces the EXACT SAME Packet
// struct that real Winsock capture would produce — downstream code
// (FlowTracker, detection, reporter) cannot tell the difference.
//
// Two modes of generation:
//   1. generateBackgroundPacket() - normal-looking, harmless traffic
//   2. injectPortScan() / injectSynFlood() - scripted attack bursts,
//      useful for proving the detection engine actually fires.
class Simulator {
public:
    Simulator();

    // One "normal" packet: random benign-looking src/dst, common ports,
    // small-to-medium size, occasional SYN/ACK pairs but no flood pattern.
    Packet generateBackgroundPacket();

    // Returns a burst of packets simulating ONE attacker IP scanning
    // 'portCount' distinct ports on a target, fired in quick succession.
    std::vector<Packet> injectPortScan(const std::string& attackerIp,
                                        const std::string& targetIp,
                                        int portCount = 25);

    // Returns a burst of SYN packets (no ACKs) simulating a SYN flood.
    std::vector<Packet> injectSynFlood(const std::string& attackerIp,
                                        const std::string& targetIp,
                                        int synCount = 80);

    // Returns a single packet carrying a malicious-looking payload string,
    // e.g. a SQL injection attempt or known malware signature snippet.
    // Used to prove the pattern matcher actually fires on suspicious content.
    Packet injectSuspiciousPayload(const std::string& srcIp, const std::string& dstIp,
                                    const std::string& payload);

private:
    std::mt19937 rng_;
    std::vector<std::string> benignIpPool_;
    std::vector<uint16_t> commonPorts_;

    std::string randomBenignIp();
    uint16_t randomCommonPort();
};

#endif // SIMULATOR_H