#ifndef ALERT_H
#define ALERT_H

#include <string>
#include <chrono>

// Higher number = more severe. This becomes the priority queue's ordering key.
enum class Severity : int {
    LOW    = 1,
    MEDIUM = 2,
    HIGH   = 3,
    CRITICAL = 4
};

inline std::string severityToString(Severity s) {
    switch (s) {
        case Severity::LOW:      return "LOW";
        case Severity::MEDIUM:   return "MEDIUM";
        case Severity::HIGH:     return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
        default:                 return "UNKNOWN";
    }
}

enum class AlertType {
    PORT_SCAN,
    TRAFFIC_ANOMALY,
    SYN_FLOOD,
    SIGNATURE_MATCH
};

inline std::string alertTypeToString(AlertType t) {
    switch (t) {
        case AlertType::PORT_SCAN:       return "PORT_SCAN";
        case AlertType::TRAFFIC_ANOMALY: return "TRAFFIC_ANOMALY";
        case AlertType::SYN_FLOOD:       return "SYN_FLOOD";
        case AlertType::SIGNATURE_MATCH: return "SIGNATURE_MATCH";
        default:                         return "UNKNOWN";
    }
}

struct Alert {
    AlertType   type;
    Severity    severity;
    std::string sourceIp;       // the IP responsible for triggering this alert
    std::string description;    // human-readable detail, e.g. "47 distinct ports in 2.1s"
    std::chrono::steady_clock::time_point timestamp;

    Alert(AlertType t, Severity s, std::string ip, std::string desc)
        : type(t), severity(s), sourceIp(std::move(ip)), description(std::move(desc)),
          timestamp(std::chrono::steady_clock::now()) {}
};

#endif // ALERT_H