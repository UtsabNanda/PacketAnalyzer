#include "attack_correlator.h"

#include <iostream>

int main()
{
    std::cout
        << "Starting Attack Correlator Test..."
        << "\n\n";


    // ----------------------------------------
    // CONFIGURATION
    // ----------------------------------------

    AttackCorrelator::Config config;

    config.correlationWindowSeconds = 10.0;

    config.minimumAlerts = 2;

    config.maximumAlerts = 50;

    AttackCorrelator correlator(config);


    // ----------------------------------------
    // ALERT 1
    // ----------------------------------------

    Alert alert1(
        AlertType::PORT_SCAN,
        Severity::HIGH,
        "10.0.0.5",
        "47 distinct ports scanned"
    );

    uint64_t cluster1 =
        correlator.processAlert(alert1);

    std::cout
        << "Alert 1 assigned to Cluster #"
        << cluster1
        << "\n";


    // ----------------------------------------
    // ALERT 2
    // ----------------------------------------

    Alert alert2(
        AlertType::SYN_FLOOD,
        Severity::CRITICAL,
        "10.0.0.5",
        "High number of SYN packets detected"
    );

    uint64_t cluster2 =
        correlator.processAlert(alert2);

    std::cout
        << "Alert 2 assigned to Cluster #"
        << cluster2
        << "\n";


    // ----------------------------------------
    // ALERT 3
    // ----------------------------------------

    Alert alert3(
        AlertType::TRAFFIC_ANOMALY,
        Severity::MEDIUM,
        "10.0.0.5",
        "Abnormal traffic volume detected"
    );

    uint64_t cluster3 =
        correlator.processAlert(alert3);

    std::cout
        << "Alert 3 assigned to Cluster #"
        << cluster3
        << "\n";


    // ----------------------------------------
    // ALERT 4
    // DIFFERENT SOURCE IP
    // ----------------------------------------

    Alert alert4(
        AlertType::PORT_SCAN,
        Severity::HIGH,
        "10.0.0.20",
        "Multiple ports scanned"
    );

    uint64_t cluster4 =
        correlator.processAlert(alert4);

    std::cout
        << "Alert 4 assigned to Cluster #"
        << cluster4
        << "\n";


    // ----------------------------------------
    // PRINT CLUSTERS
    // ----------------------------------------

    correlator.printClusters();


    // ----------------------------------------
    // SUMMARY
    // ----------------------------------------

    std::cout << "\n";

    std::cout
        << "Total clusters created: "
        << correlator.clusterCount()
        << "\n";

    std::cout
        << "Confirmed clusters: "
        << correlator.getConfirmedClusters().size()
        << "\n";


    // ----------------------------------------
    // EXPECTED RESULT
    // ----------------------------------------

    std::cout << "\n";

    std::cout
        << "Expected:\n";

    std::cout
        << "Cluster #1 -> 3 alerts from 10.0.0.5\n";

    std::cout
        << "Cluster #2 -> 1 alert from 10.0.0.20\n";

    std::cout
        << "Cluster #1 severity -> CRITICAL\n";

    std::cout
        << "Cluster #1 type -> MULTI_STAGE_ATTACK\n";

    std::cout
        << "Cluster #1 -> CONFIRMED\n";

    std::cout
        << "Cluster #2 -> PENDING\n";


    return 0;
}