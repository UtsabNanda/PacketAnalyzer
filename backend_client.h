#ifndef BACKEND_CLIENT_H
#define BACKEND_CLIENT_H

#include "packet.h"
#include "alert.h"
#include "flow_tracker.h"

#include <string>

class BackendClient {
public:

    BackendClient(
        const std::string& host = "127.0.0.1",
        int port = 8080
    );

    bool sendPacket(
        const Packet& packet
    );

    bool sendAlert(
        const Alert& alert
    );

    bool sendFlow(
        const FlowRecord& flow
    );

    bool startSession();

private:

    std::string host_;
    int port_;

    bool postJson(
        const std::string& endpoint,
        const std::string& json
    );

    std::string escapeJson(
        const std::string& text
    ) const;
};

#endif