#include "backend_client.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <iostream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <ctime>


BackendClient::BackendClient(
    const std::string& host,
    int port
)
    : host_(host),
      port_(port) {
}


// =============================================================
// ESCAPE JSON TEXT
// =============================================================

std::string BackendClient::escapeJson(
    const std::string& text
) const {

    std::string result;

    for (char c : text) {

        switch (c) {

            case '\"':
                result += "\\\"";
                break;

            case '\\':
                result += "\\\\";
                break;

            case '\n':
                result += "\\n";
                break;

            case '\r':
                result += "\\r";
                break;

            case '\t':
                result += "\\t";
                break;

            default:
                result += c;
                break;
        }
    }

    return result;
}


// =============================================================
// FORMAT FLOW TIMESTAMP
//
// Converts system_clock time into UTC ISO-8601.
//
// Example:
// 2026-09-29T19:16:21.192Z
//
// IMPORTANT:
// This version uses the older MinGW-compatible gmtime()
// instead of gmtime_s(), because your GCC 6.3.0 does not
// provide gmtime_s() in the required form.
// =============================================================

static std::string formatFlowTimestamp(
    const std::chrono::system_clock::time_point& timePoint
) {

    using namespace std::chrono;


    const milliseconds millisecondsSinceEpoch =
        duration_cast<milliseconds>(
            timePoint.time_since_epoch()
        );


    const seconds secondsSinceEpoch =
        duration_cast<seconds>(
            millisecondsSinceEpoch
        );


    const milliseconds millisecondsPart =
        millisecondsSinceEpoch
        -
        duration_cast<milliseconds>(
            secondsSinceEpoch
        );


    const std::time_t timeValue =
        static_cast<std::time_t>(
            secondsSinceEpoch.count()
        );


    // ---------------------------------------------------------
    // MinGW GCC 6.3.0 compatible UTC conversion
    // ---------------------------------------------------------

    std::tm* utcTime =
        std::gmtime(
            &timeValue
        );


    if (
        utcTime == nullptr
    ) {

        return "";
    }


    std::ostringstream output;


    output
        << std::setfill('0')
        << std::setw(4)
        << (utcTime->tm_year + 1900)

        << "-"

        << std::setw(2)
        << (utcTime->tm_mon + 1)

        << "-"

        << std::setw(2)
        << utcTime->tm_mday

        << "T"

        << std::setw(2)
        << utcTime->tm_hour

        << ":"

        << std::setw(2)
        << utcTime->tm_min

        << ":"

        << std::setw(2)
        << utcTime->tm_sec

        << "."

        << std::setw(3)
        << millisecondsPart.count()

        << "Z";


    return output.str();
}


// =============================================================
// SEND HTTP POST REQUEST
// =============================================================

bool BackendClient::postJson(
    const std::string& endpoint,
    const std::string& json
) {

    WSADATA wsaData;


    if (
        WSAStartup(
            MAKEWORD(2, 2),
            &wsaData
        ) != 0
    ) {

        std::cerr
            << "[Backend] WSAStartup failed.\n";

        return false;
    }


    SOCKET sock =
        socket(
            AF_INET,
            SOCK_STREAM,
            IPPROTO_TCP
        );


    if (
        sock == INVALID_SOCKET
    ) {

        std::cerr
            << "[Backend] Could not create socket.\n";

        WSACleanup();

        return false;
    }


    sockaddr_in serverAddress{};


    serverAddress.sin_family =
        AF_INET;


    serverAddress.sin_port =
        htons(
            static_cast<u_short>(
                port_
            )
        );


    serverAddress.sin_addr.s_addr =
        inet_addr(
            host_.c_str()
        );


    if (
        serverAddress.sin_addr.s_addr
        ==
        INADDR_NONE
    ) {

        std::cerr
            << "[Backend] Invalid backend address.\n";


        closesocket(sock);

        WSACleanup();

        return false;
    }


    // ---------------------------------------------------------
    // CONNECT TO NODE.JS BACKEND
    // ---------------------------------------------------------

    if (
        connect(
            sock,
            reinterpret_cast<sockaddr*>(
                &serverAddress
            ),
            sizeof(serverAddress)
        )
        ==
        SOCKET_ERROR
    ) {

        std::cerr
            << "[Backend] Could not connect to "
            << host_
            << ":"
            << port_
            << "\n";


        closesocket(sock);

        WSACleanup();

        return false;
    }


    // ---------------------------------------------------------
    // CONSTRUCT HTTP REQUEST
    // ---------------------------------------------------------

    std::ostringstream request;


    request
        << "POST "
        << endpoint
        << " HTTP/1.1\r\n";


    request
        << "Host: "
        << host_
        << ":"
        << port_
        << "\r\n";


    request
        << "Content-Type: application/json\r\n";


    request
        << "Content-Length: "
        << json.size()
        << "\r\n";


    request
        << "Connection: close\r\n";


    request
        << "\r\n";


    request
        << json;


    std::string requestString =
        request.str();


    // ---------------------------------------------------------
    // SEND REQUEST
    // ---------------------------------------------------------

    const char* data =
        requestString.c_str();


    int totalSent = 0;


    int totalSize =
        static_cast<int>(
            requestString.size()
        );


    while (
        totalSent < totalSize
    ) {

        int sent =
            send(
                sock,
                data + totalSent,
                totalSize - totalSent,
                0
            );


        if (
            sent == SOCKET_ERROR
        ) {

            std::cerr
                << "[Backend] Failed to send request.\n";


            closesocket(sock);

            WSACleanup();

            return false;
        }


        totalSent += sent;
    }


    // ---------------------------------------------------------
    // RECEIVE HTTP RESPONSE
    // ---------------------------------------------------------

    char buffer[1024];


    int received =
        recv(
            sock,
            buffer,
            sizeof(buffer) - 1,
            0
        );


    bool success = false;


    if (
        received > 0
    ) {

        buffer[received] =
            '\0';


        std::string response(
            buffer
        );


        // HTTP 200 response
        if (
            response.find("200")
            !=
            std::string::npos
        ) {

            success = true;
        }
    }


    closesocket(sock);

    WSACleanup();


    return success;
}


// =============================================================
// START NEW NETPULSE SESSION
// =============================================================

bool BackendClient::startSession() {

    /*
     * The Node.js backend keeps runtime state in memory.
     *
     * Starting the C++ analyzer therefore starts a new
     * monitoring session.
     */

    return postJson(
        "/api/session/start",
        "{}"
    );
}


// =============================================================
// SEND PACKET
// =============================================================

bool BackendClient::sendPacket(
    const Packet& packet
) {

    std::ostringstream json;


    json << "{";


    json
        << "\"srcIp\":\""
        << escapeJson(packet.srcIp)
        << "\",";


    json
        << "\"dstIp\":\""
        << escapeJson(packet.dstIp)
        << "\",";


    json
        << "\"srcPort\":"
        << packet.srcPort
        << ",";


    json
        << "\"dstPort\":"
        << packet.dstPort
        << ",";


    json
        << "\"protocol\":"
        << static_cast<int>(
            packet.protocol
        )
        << ",";


    json
        << "\"sizeBytes\":"
        << packet.sizeBytes
        << ",";


    json
        << "\"syn\":"
        << (
            packet.flags.syn
            ?
            "true"
            :
            "false"
        )
        << ",";


    json
        << "\"ack\":"
        << (
            packet.flags.ack
            ?
            "true"
            :
            "false"
        )
        << ",";


    json
        << "\"fin\":"
        << (
            packet.flags.fin
            ?
            "true"
            :
            "false"
        )
        << ",";


    json
        << "\"rst\":"
        << (
            packet.flags.rst
            ?
            "true"
            :
            "false"
        );


    json << "}";


    return postJson(
        "/api/packet",
        json.str()
    );
}


// =============================================================
// SEND ALERT
// =============================================================

bool BackendClient::sendAlert(
    const Alert& alert
) {

    std::ostringstream json;


    json << "{";


    json
        << "\"severity\":"
        << static_cast<int>(
            alert.severity
        )
        << ",";


    json
        << "\"type\":"
        << static_cast<int>(
            alert.type
        )
        << ",";


    json
        << "\"sourceIp\":\""
        << escapeJson(
            alert.sourceIp
        )
        << "\",";


    json
        << "\"description\":\""
        << escapeJson(
            alert.description
        )
        << "\"";


    json << "}";


    return postJson(
        "/api/alert",
        json.str()
    );
}


// =============================================================
// SEND COMPLETED FLOW
// =============================================================

bool BackendClient::sendFlow(
    const FlowRecord& flow
) {

    // ---------------------------------------------------------
    // Convert flow timestamps into PostgreSQL-compatible
    // ISO-8601 timestamps.
    // ---------------------------------------------------------

    std::string startTime =
        formatFlowTimestamp(
            flow.startWallTime
        );


    std::string endTime =
        formatFlowTimestamp(
            flow.lastActivityWallTime
        );


    if (
        startTime.empty()
        ||
        endTime.empty()
    ) {

        std::cerr
            << "[Backend] Could not format flow timestamp.\n";

        return false;
    }


    // ---------------------------------------------------------
    // BUILD FLOW JSON
    // ---------------------------------------------------------

    std::ostringstream json;


    json << "{";


    json
        << "\"srcIp\":\""
        << escapeJson(
            flow.srcIp
        )
        << "\",";


    json
        << "\"dstIp\":\""
        << escapeJson(
            flow.dstIp
        )
        << "\",";


    json
        << "\"srcPort\":"
        << flow.srcPort
        << ",";


    json
        << "\"dstPort\":"
        << flow.dstPort
        << ",";


    json
        << "\"protocol\":\""
        << escapeJson(
            protocolToString(
                flow.protocol
            )
        )
        << "\",";


    json
        << "\"startTime\":\""
        << startTime
        << "\",";


    json
        << "\"endTime\":\""
        << endTime
        << "\",";


    json
        << "\"packetCount\":"
        << flow.packetCount
        << ",";


    json
        << "\"byteCount\":"
        << flow.byteCount
        << ",";


    json
        << "\"closed\":"
        << (
            flow.closed
            ?
            "true"
            :
            "false"
        );


    json << "}";


    // ---------------------------------------------------------
    // SEND TO NODE.JS BACKEND
    // ---------------------------------------------------------

    return postJson(
        "/api/flow",
        json.str()
    );
}