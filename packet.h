#ifndef PACKET_H
#define PACKET_H

#include <cstdint>
#include <string>
#include <chrono>

// Transport-layer protocol identifiers (mirrors real IP protocol numbers)
enum class Protocol : uint8_t {
    TCP  = 6,
    UDP  = 17,
    ICMP = 1,
    UNKNOWN = 0
};

inline std::string protocolToString(Protocol p) {
    switch (p) {
        case Protocol::TCP:  return "TCP";
        case Protocol::UDP:  return "UDP";
        case Protocol::ICMP: return "ICMP";
        default:             return "UNKNOWN";
    }
}

// TCP flag bits we care about for detection (subset of real TCP flags)
struct TcpFlags {
    bool syn = false;
    bool ack = false;
    bool fin = false;
    bool rst = false;
};

// This is the canonical in-memory representation of a packet.
// BOTH the real Winsock capture module and the simulator produce
// objects of this exact struct. Everything downstream (flow tracker,
// detection engine, reporter) only ever sees a Packet — it has no idea
// whether the data came off the wire or was synthetically generated.
struct Packet {
    std::string srcIp;
    std::string dstIp;
    uint16_t    srcPort = 0;
    uint16_t    dstPort = 0;
    Protocol    protocol = Protocol::UNKNOWN;
    uint32_t    sizeBytes = 0;
    TcpFlags    flags;          // only meaningful when protocol == TCP
    std::string payload;        // raw application-layer bytes, used for pattern matching
    std::chrono::steady_clock::time_point timestamp;

    // 5-tuple key used by the flow tracker's hash map.
    // Concatenating into one string keeps the hash map key simple;
    // a production system might use a packed struct + custom hash instead.
    std::string flowKey() const {
        return srcIp + ":" + std::to_string(srcPort) + "->" +
               dstIp + ":" + std::to_string(dstPort) + "/" +
               protocolToString(protocol);
    }
};

#endif // PACKET_H