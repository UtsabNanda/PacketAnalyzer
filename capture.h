#ifndef CAPTURE_H
#define CAPTURE_H

#include "packet.h"
#include <functional>
#include <string>

// Real network packet capture using Winsock raw sockets (SIO_RCVALL).
//
// IMPORTANT - what this actually captures:
//   - Uses an IPv4 raw socket bound to a local interface with SIO_RCVALL
//     set, which puts it into a promiscuous-like receive mode.
//   - This captures the IP header onward (no Ethernet header), unlike a
//     full libpcap/Npcap capture. That's a deliberate scope choice: it
//     needs no third-party driver, only the standard Winsock API + admin
//     privileges (Run as Administrator).
//   - Only works on Windows (Winsock). On other platforms this class is
//     compiled out and capture() simply returns false immediately,
//     so the rest of the codebase still builds and runs in simulator mode.
//
// This is genuine systems programming: opening a raw socket, parsing IP
// and TCP/UDP headers directly out of raw bytes received from the OS
// network stack, with no library doing that parsing for you.
class PacketCapture {
public:
    // 'onPacket' is called once for every successfully parsed packet.
    // Capture runs on the CALLING thread and blocks until stop() is called
    // from another context, or maxPackets is reached (0 = unlimited).
    using PacketCallback = std::function<void(const Packet&)>;

    PacketCapture();
    ~PacketCapture();

    // Starts capturing on the given local IPv4 address (e.g. "192.168.1.5" -
    // the address of YOUR machine's active network interface, not a remote
    // target). Returns false immediately if raw socket setup fails (e.g.
    // not running as Administrator, or not on Windows).
    bool start(const std::string& localIp, PacketCallback onPacket, int maxPackets = 0);

    // Signals an in-progress start() loop to stop after the current packet.
    void stop();

    bool isSupportedPlatform() const;
    std::string lastError() const { return lastError_; }

private:
    bool running_ = false;
    std::string lastError_;

#ifdef _WIN32
    uintptr_t rawSocket_ = 0; // SOCKET handle, stored as uintptr_t to avoid pulling winsock2.h into this header
    bool winsockInitialized_ = false;
#endif
};

#endif // CAPTURE_H