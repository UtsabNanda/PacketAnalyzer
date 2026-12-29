#include "capture.h"
#include <cstring>
#include <iostream>
#include <vector>

#ifdef _WIN32

#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

// SIO_RCVALL is normally defined in <mstcpip.h>, but some MinGW
// distributions ship without that header. Its value is a fixed, documented
// Windows constant, so we define it directly here if it's missing -
// avoids depending on a header that may not exist on every MinGW setup.
#ifndef SIO_RCVALL
#define SIO_RCVALL 0x98000001
#endif

// --- Raw header layouts -----------------------------------------------
// These mirror the real on-wire IPv4 and TCP/UDP header structures.
// We parse them by hand from the raw byte buffer Winsock hands us -
// this is the "systems programming" core of the whole project.

#pragma pack(push, 1)
struct IpHeaderRaw {
    uint8_t  versionAndHeaderLen; // top 4 bits = version, bottom 4 = header length in 32-bit words
    uint8_t  typeOfService;
    uint16_t totalLength;
    uint16_t identification;
    uint16_t flagsAndFragmentOffset;
    uint8_t  timeToLive;
    uint8_t  protocol;            // 6 = TCP, 17 = UDP, 1 = ICMP
    uint16_t headerChecksum;
    uint32_t srcAddr;
    uint32_t dstAddr;
};

struct TcpHeaderRaw {
    uint16_t srcPort;
    uint16_t dstPort;
    uint32_t sequenceNumber;
    uint32_t ackNumber;
    uint8_t  dataOffsetAndReserved; // top 4 bits = header length in 32-bit words
    uint8_t  flags;                 // bit 1=FIN, bit 2=SYN, bit 4=RST, bit 16=ACK
    uint16_t windowSize;
    uint16_t checksum;
    uint16_t urgentPointer;
};

struct UdpHeaderRaw {
    uint16_t srcPort;
    uint16_t dstPort;
    uint16_t length;
    uint16_t checksum;
};
#pragma pack(pop)

static std::string ipToString(uint32_t addr) {
    // inet_ntoa is older than inet_ntop but available in every Winsock
    // version (including MinGW builds with trimmed-down headers that lack
    // inet_ntop). It's not thread-safe (uses an internal static buffer),
    // but this project's capture loop is single-threaded, so that's fine.
    in_addr a;
    a.s_addr = addr;
    char* result = inet_ntoa(a);
    return result ? std::string(result) : std::string("0.0.0.0");
}

PacketCapture::PacketCapture() {}

PacketCapture::~PacketCapture() {
    stop();
    if (winsockInitialized_) {
        WSACleanup();
    }
}

bool PacketCapture::isSupportedPlatform() const { return true; }

bool PacketCapture::start(const std::string& localIp, PacketCallback onPacket, int maxPackets) {
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        lastError_ = "WSAStartup failed";
        return false;
    }
    winsockInitialized_ = true;

    SOCKET sock = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (sock == INVALID_SOCKET) {
        lastError_ = "Failed to create raw socket. Are you running as Administrator?";
        return false;
    }

    sockaddr_in bindAddr;
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_port = 0;
    // inet_addr is older than inet_pton but available in every Winsock
    // version. It returns INADDR_NONE (0xFFFFFFFF) on failure, which is
    // technically also a valid IP (255.255.255.255), but that's not a
    // realistic local interface address so treating it as an error is safe.
    unsigned long parsedAddr = inet_addr(localIp.c_str());
    if (parsedAddr == INADDR_NONE) {
        lastError_ = "Invalid local IP address: " + localIp;
        closesocket(sock);
        return false;
    }
    bindAddr.sin_addr.s_addr = parsedAddr;

    if (bind(sock, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) == SOCKET_ERROR) {
        lastError_ = "bind() failed - check that " + localIp + " matches an active network adapter";
        closesocket(sock);
        return false;
    }

    // Tell Winsock to include the full IP header in received data.
    int includeHeader = 1;
    setsockopt(sock, IPPROTO_IP, IP_HDRINCL, reinterpret_cast<char*>(&includeHeader), sizeof(includeHeader));

    // SIO_RCVALL puts the socket into a promiscuous-like mode, capturing
    // all IP traffic visible to this interface, not just traffic destined
    // for this socket.
    u_long enableRcvAll = 1;
    if (WSAIoctl(sock, SIO_RCVALL, &enableRcvAll, sizeof(enableRcvAll),
                 nullptr, 0, nullptr, nullptr, nullptr) == SOCKET_ERROR) {
        lastError_ = "WSAIoctl(SIO_RCVALL) failed - requires Administrator privileges";
        closesocket(sock);
        return false;
    }

    rawSocket_ = static_cast<uintptr_t>(sock);
    running_ = true;

    const int bufferSize = 65536;
    std::vector<char> buffer(bufferSize);

    int packetsCaptured = 0;
    while (running_) {
        int bytesReceived = recv(sock, buffer.data(), bufferSize, 0);
        if (bytesReceived <= 0) {
            continue; // ignore transient recv errors/timeouts, keep listening
        }
        if (static_cast<size_t>(bytesReceived) < sizeof(IpHeaderRaw)) {
            continue; // too small to even contain an IP header, discard
        }

        const IpHeaderRaw* ipHeader = reinterpret_cast<const IpHeaderRaw*>(buffer.data());
        int ipHeaderLen = (ipHeader->versionAndHeaderLen & 0x0F) * 4;
        if (ipHeaderLen < 20 || bytesReceived < ipHeaderLen) {
            continue; // malformed header length, discard
        }

        Packet pkt;
        pkt.srcIp = ipToString(ipHeader->srcAddr);
        pkt.dstIp = ipToString(ipHeader->dstAddr);
        pkt.sizeBytes = ntohs(ipHeader->totalLength);
        pkt.timestamp = std::chrono::steady_clock::now();

        const char* payloadStart = buffer.data() + ipHeaderLen;
        int remainingBytes = bytesReceived - ipHeaderLen;

        switch (ipHeader->protocol) {
            case 6: { // TCP
                if (remainingBytes < static_cast<int>(sizeof(TcpHeaderRaw))) break;
                const TcpHeaderRaw* tcp = reinterpret_cast<const TcpHeaderRaw*>(payloadStart);
                pkt.protocol = Protocol::TCP;
                pkt.srcPort = ntohs(tcp->srcPort);
                pkt.dstPort = ntohs(tcp->dstPort);
                pkt.flags.fin = tcp->flags & 0x01;
                pkt.flags.syn = tcp->flags & 0x02;
                pkt.flags.rst = tcp->flags & 0x04;
                pkt.flags.ack = tcp->flags & 0x10;

                int tcpHeaderLen = ((tcp->dataOffsetAndReserved >> 4) & 0x0F) * 4;
                if (remainingBytes > tcpHeaderLen) {
                    pkt.payload.assign(payloadStart + tcpHeaderLen, remainingBytes - tcpHeaderLen);
                }
                break;
            }
            case 17: { // UDP
                if (remainingBytes < static_cast<int>(sizeof(UdpHeaderRaw))) break;
                const UdpHeaderRaw* udp = reinterpret_cast<const UdpHeaderRaw*>(payloadStart);
                pkt.protocol = Protocol::UDP;
                pkt.srcPort = ntohs(udp->srcPort);
                pkt.dstPort = ntohs(udp->dstPort);

                int udpHeaderLen = static_cast<int>(sizeof(UdpHeaderRaw));
                if (remainingBytes > udpHeaderLen) {
                    pkt.payload.assign(payloadStart + udpHeaderLen, remainingBytes - udpHeaderLen);
                }
                break;
            }
            case 1: // ICMP
                pkt.protocol = Protocol::ICMP;
                break;
            default:
                pkt.protocol = Protocol::UNKNOWN;
                break;
        }

        onPacket(pkt);
        packetsCaptured++;
        if (maxPackets > 0 && packetsCaptured >= maxPackets) {
            break;
        }
    }

    closesocket(sock);
    running_ = false;
    return true;
}

void PacketCapture::stop() {
    running_ = false;
}

#else // not _WIN32

// Non-Windows stub: keeps the project compiling on any platform (including
// this Linux dev/test environment) without Winsock available. start() just
// reports that real capture isn't supported here, so callers can cleanly
// fall back to simulator mode.
PacketCapture::PacketCapture() {}
PacketCapture::~PacketCapture() {}

bool PacketCapture::isSupportedPlatform() const { return false; }

bool PacketCapture::start(const std::string& /*localIp*/, PacketCallback /*onPacket*/, int /*maxPackets*/) {
    lastError_ = "Real packet capture requires Windows + Winsock. Use simulator mode on this platform.";
    return false;
}

void PacketCapture::stop() { running_ = false; }

#endif