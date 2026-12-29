#include "simulator.h"
#include <chrono>

Simulator::Simulator() : rng_(std::random_device{}()) {
    // A small pool of "normal" IPs so background traffic looks like it's
    // coming from a handful of recurring devices on a LAN, not pure noise.
    benignIpPool_ = {
        "192.168.1.10", "192.168.1.11", "192.168.1.12",
        "192.168.1.20", "192.168.1.21", "10.0.0.5"
    };
    commonPorts_ = {80, 443, 53, 22, 8080, 3306};
}

std::string Simulator::randomBenignIp() {
    std::uniform_int_distribution<size_t> dist(0, benignIpPool_.size() - 1);
    return benignIpPool_[dist(rng_)];
}

uint16_t Simulator::randomCommonPort() {
    std::uniform_int_distribution<size_t> dist(0, commonPorts_.size() - 1);
    return commonPorts_[dist(rng_)];
}

Packet Simulator::generateBackgroundPacket() {
    Packet pkt;
    pkt.srcIp = randomBenignIp();
    pkt.dstIp = randomBenignIp();
    // Ensure src != dst for realism
    while (pkt.dstIp == pkt.srcIp) pkt.dstIp = randomBenignIp();

    std::uniform_int_distribution<int> portDist(1024, 65535);
    pkt.srcPort = static_cast<uint16_t>(portDist(rng_));
    pkt.dstPort = randomCommonPort();

    std::uniform_int_distribution<int> protoDist(0, 2);
    int p = protoDist(rng_);
    pkt.protocol = (p == 0) ? Protocol::TCP : (p == 1) ? Protocol::UDP : Protocol::ICMP;

    std::uniform_int_distribution<int> sizeDist(64, 1500);
    pkt.sizeBytes = static_cast<uint32_t>(sizeDist(rng_));

    if (pkt.protocol == Protocol::TCP) {
        // Most background TCP traffic looks like an established connection:
        // either a SYN+ACK reply or plain ACK data, not a bare SYN.
        std::uniform_int_distribution<int> flagDist(0, 9);
        int f = flagDist(rng_);
        pkt.flags.ack = true;
        pkt.flags.syn = (f == 0); // occasional fresh connection
    }

    pkt.timestamp = std::chrono::steady_clock::now();
    return pkt;
}

std::vector<Packet> Simulator::injectPortScan(const std::string& attackerIp,
                                               const std::string& targetIp,
                                               int portCount) {
    std::vector<Packet> packets;
    packets.reserve(portCount);

    std::uniform_int_distribution<int> startPortDist(1, 60000);
    uint16_t startPort = static_cast<uint16_t>(startPortDist(rng_));

    auto now = std::chrono::steady_clock::now();
    for (int i = 0; i < portCount; i++) {
        Packet pkt;
        pkt.srcIp = attackerIp;
        pkt.dstIp = targetIp;
        pkt.srcPort = 50000; // attacker tools often reuse one source port
        pkt.dstPort = static_cast<uint16_t>(startPort + i); // sweep across ports
        pkt.protocol = Protocol::TCP;
        pkt.sizeBytes = 60; // scan packets are typically small (no payload)
        pkt.flags.syn = true;
        pkt.flags.ack = false;
        // Fire in quick succession (a few ms apart) to land inside the
        // detection window — real scans are fast.
        pkt.timestamp = now + std::chrono::milliseconds(i * 5);
        packets.push_back(pkt);
    }
    return packets;
}

std::vector<Packet> Simulator::injectSynFlood(const std::string& attackerIp,
                                               const std::string& targetIp,
                                               int synCount) {
    std::vector<Packet> packets;
    packets.reserve(synCount);

    auto now = std::chrono::steady_clock::now();
    for (int i = 0; i < synCount; i++) {
        Packet pkt;
        pkt.srcIp = attackerIp;
        pkt.dstIp = targetIp;
        pkt.srcPort = static_cast<uint16_t>(40000 + (i % 1000)); // spoof-like varying source ports
        pkt.dstPort = 80; // typically floods target a single open service port
        pkt.protocol = Protocol::TCP;
        pkt.sizeBytes = 60;
        pkt.flags.syn = true;
        pkt.flags.ack = false; // never acknowledged - that's the flood signature
        pkt.timestamp = now + std::chrono::milliseconds(i * 2);
        packets.push_back(pkt);
    }
    return packets;
}

Packet Simulator::injectSuspiciousPayload(const std::string& srcIp, const std::string& dstIp,
                                           const std::string& payload) {
    Packet pkt;
    pkt.srcIp = srcIp;
    pkt.dstIp = dstIp;
    std::uniform_int_distribution<int> portDist(1024, 65535);
    pkt.srcPort = static_cast<uint16_t>(portDist(rng_));
    pkt.dstPort = 80; // looks like an HTTP request carrying a malicious payload
    pkt.protocol = Protocol::TCP;
    pkt.flags.ack = true;
    pkt.payload = payload;
    pkt.sizeBytes = static_cast<uint32_t>(60 + payload.size());
    pkt.timestamp = std::chrono::steady_clock::now();
    return pkt;
}