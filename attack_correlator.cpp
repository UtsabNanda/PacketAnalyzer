#include "attack_correlator.h"

#include <iostream>
#include <sstream>

AttackCorrelator::AttackCorrelator()
    : config_(),
      nextClusterId_(1)
{
}

AttackCorrelator::AttackCorrelator(const Config& config)
    : config_(config),
      nextClusterId_(1)
{
}

uint64_t AttackCorrelator::processAlert(const Alert& alert)
{
    cleanup();

    for (auto& cluster : clusters_) {

        if (!cluster.active) {
            continue;
        }

        if (isRelated(cluster, alert)) {

            if (cluster.alerts.size() < config_.maximumAlerts) {
                cluster.alerts.push_back(alert);
            }

            cluster.lastSeen = alert.timestamp;

            cluster.severity =
                highestSeverity(
                    cluster.severity,
                    alert.severity
                );

            cluster.attackType =
                determineAttackType(cluster.alerts);

            cluster.description =
                buildDescription(cluster);

            return cluster.clusterId;
        }
    }

    AttackCluster newCluster;

    newCluster.clusterId = nextClusterId_++;

    newCluster.sourceIp = alert.sourceIp;

    newCluster.firstSeen = alert.timestamp;
    newCluster.lastSeen = alert.timestamp;

    newCluster.alerts.push_back(alert);

    newCluster.severity = alert.severity;

    newCluster.attackType =
        determineAttackType(newCluster.alerts);

    newCluster.description =
        buildDescription(newCluster);

    newCluster.active = true;

    clusters_.push_back(newCluster);

    return newCluster.clusterId;
}

std::vector<AttackCluster>
AttackCorrelator::getActiveClusters() const
{
    std::vector<AttackCluster> result;

    for (const auto& cluster : clusters_) {

        if (cluster.active) {
            result.push_back(cluster);
        }
    }

    return result;
}

std::vector<AttackCluster>
AttackCorrelator::getConfirmedClusters() const
{
    std::vector<AttackCluster> result;

    for (const auto& cluster : clusters_) {

        if (
            cluster.active &&
            cluster.alerts.size() >= config_.minimumAlerts
        ) {
            result.push_back(cluster);
        }
    }

    return result;
}

size_t AttackCorrelator::clusterCount() const
{
    return clusters_.size();
}

const AttackCluster*
AttackCorrelator::getCluster(uint64_t clusterId) const
{
    for (const auto& cluster : clusters_) {

        if (cluster.clusterId == clusterId) {
            return &cluster;
        }
    }

    return nullptr;
}

void AttackCorrelator::cleanup()
{
    const auto now =
        std::chrono::steady_clock::now();

    for (auto& cluster : clusters_) {

        if (!cluster.active) {
            continue;
        }

        const double elapsed =
            std::chrono::duration<double>(
                now - cluster.lastSeen
            ).count();

        if (
            elapsed >
            config_.correlationWindowSeconds
        ) {
            cluster.active = false;
        }
    }
}

bool AttackCorrelator::isRelated(
    const AttackCluster& cluster,
    const Alert& alert
) const
{
    /*
        Alerts must originate from the same IP.
    */
    if (cluster.sourceIp != alert.sourceIp) {
        return false;
    }

    /*
        The new alert must occur after the
        previous alert and within the configured
        correlation window.
    */
    return isWithinTimeWindow(
        cluster.lastSeen,
        alert.timestamp
    );
}

bool AttackCorrelator::isWithinTimeWindow(
    const std::chrono::steady_clock::time_point& first,
    const std::chrono::steady_clock::time_point& second
) const
{
    /*
        Calculate the time difference in seconds.
    */
    const double difference =
        std::chrono::duration<double>(
            second - first
        ).count();

    /*
        The alert is related when:
        1. It is not before the previous alert.
        2. It is within the correlation window.
    */
    return
        difference >= 0.0 &&
        difference <=
        config_.correlationWindowSeconds;
}

int AttackCorrelator::severityRank(
    Severity severity
) const
{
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

Severity AttackCorrelator::highestSeverity(
    Severity first,
    Severity second
) const
{
    if (
        severityRank(second) >
        severityRank(first)
    ) {
        return second;
    }

    return first;
}

std::string AttackCorrelator::determineAttackType(
    const std::vector<Alert>& alerts
) const
{
    bool hasPortScan = false;
    bool hasSynFlood = false;
    bool hasTrafficAnomaly = false;
    bool hasSignatureMatch = false;

    for (const auto& alert : alerts) {

        switch (alert.type) {

            case AlertType::PORT_SCAN:
                hasPortScan = true;
                break;

            case AlertType::SYN_FLOOD:
                hasSynFlood = true;
                break;

            case AlertType::TRAFFIC_ANOMALY:
                hasTrafficAnomaly = true;
                break;

            case AlertType::SIGNATURE_MATCH:
                hasSignatureMatch = true;
                break;
        }
    }

    int detectionTypes = 0;

    if (hasPortScan) {
        detectionTypes++;
    }

    if (hasSynFlood) {
        detectionTypes++;
    }

    if (hasTrafficAnomaly) {
        detectionTypes++;
    }

    if (hasSignatureMatch) {
        detectionTypes++;
    }

    if (detectionTypes >= 2) {
        return "MULTI_STAGE_ATTACK";
    }

    if (hasPortScan) {
        return "PORT_SCAN_ACTIVITY";
    }

    if (hasSynFlood) {
        return "SYN_FLOOD_ACTIVITY";
    }

    if (hasSignatureMatch) {
        return "SIGNATURE_ATTACK";
    }

    if (hasTrafficAnomaly) {
        return "TRAFFIC_ANOMALY";
    }

    return "SUSPICIOUS_ACTIVITY";
}

std::string AttackCorrelator::buildDescription(
    const AttackCluster& cluster
) const
{
    std::ostringstream output;

    output
        << "Correlated "
        << cluster.alerts.size()
        << " alerts from source "
        << cluster.sourceIp
        << " classified as "
        << cluster.attackType
        << ".";

    return output.str();
}

void AttackCorrelator::printClusters() const
{
    std::cout << "\n";
    std::cout
        << "========== ATTACK CORRELATION =========="
        << "\n";

    bool found = false;

    const auto now =
        std::chrono::steady_clock::now();

    for (const auto& cluster : clusters_) {

        if (!cluster.active) {
            continue;
        }

        found = true;

        const double duration =
            std::chrono::duration<double>(
                now - cluster.firstSeen
            ).count();

        std::cout << "\n";

        std::cout
            << "Attack Cluster #"
            << cluster.clusterId
            << "\n";

        std::cout
            << "Source IP: "
            << cluster.sourceIp
            << "\n";

        std::cout
            << "Alerts: "
            << cluster.alerts.size()
            << "\n";

        std::cout
            << "Severity: "
            << severityToString(cluster.severity)
            << "\n";

        std::cout
            << "Attack Type: "
            << cluster.attackType
            << "\n";

        std::cout
            << "Duration: "
            << duration
            << " seconds"
            << "\n";

        std::cout
            << "Description: "
            << cluster.description
            << "\n";

        std::cout
            << "Status: "
            << (
                cluster.alerts.size() >=
                config_.minimumAlerts
                ? "CONFIRMED"
                : "PENDING"
            )
            << "\n";

        std::cout
            << "----------------------------------------"
            << "\n";

        for (size_t i = 0;
             i < cluster.alerts.size();
             ++i) {

            const auto& alert =
                cluster.alerts[i];

            std::cout
                << "  Alert "
                << (i + 1)
                << ": "
                << alertTypeToString(alert.type)
                << " | "
                << severityToString(alert.severity)
                << " | "
                << alert.description
                << "\n";
        }
    }

    if (!found) {

        std::cout
            << "No active attack clusters."
            << "\n";
    }

    std::cout
        << "========================================"
        << "\n";
}