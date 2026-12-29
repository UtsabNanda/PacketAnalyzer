#ifndef ATTACK_CORRELATOR_H
#define ATTACK_CORRELATOR_H

#include "alert.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct AttackCluster {
    uint64_t clusterId;

    std::string sourceIp;

    std::chrono::steady_clock::time_point firstSeen;
    std::chrono::steady_clock::time_point lastSeen;

    std::vector<Alert> alerts;

    Severity severity;

    std::string attackType;
    std::string description;

    bool active;
};

class AttackCorrelator {
public:

    struct Config {
        double correlationWindowSeconds = 10.0;
        size_t minimumAlerts = 2;
        size_t maximumAlerts = 50;
    };

    AttackCorrelator();

    explicit AttackCorrelator(const Config& config);

    uint64_t processAlert(const Alert& alert);

    std::vector<AttackCluster> getActiveClusters() const;

    std::vector<AttackCluster> getConfirmedClusters() const;

    size_t clusterCount() const;

    const AttackCluster* getCluster(uint64_t clusterId) const;

    void cleanup();

    void printClusters() const;

private:

    Config config_;

    std::vector<AttackCluster> clusters_;

    uint64_t nextClusterId_;

    bool isRelated(
        const AttackCluster& cluster,
        const Alert& alert
    ) const;

    bool isWithinTimeWindow(
        const std::chrono::steady_clock::time_point& first,
        const std::chrono::steady_clock::time_point& second
    ) const;

    int severityRank(Severity severity) const;

    Severity highestSeverity(
        Severity first,
        Severity second
    ) const;

    std::string determineAttackType(
        const std::vector<Alert>& alerts
    ) const;

    std::string buildDescription(
        const AttackCluster& cluster
    ) const;
};

#endif