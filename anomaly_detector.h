#ifndef ANOMALY_DETECTOR_H
#define ANOMALY_DETECTOR_H

#include "alert_queue.h"
#include <deque>
#include <chrono>

// Detects traffic VOLUME anomalies using a Z-score over a sliding window,
// as opposed to FlowTracker's fixed-threshold rules (e.g. "15+ ports = scan").
//
// How it works (for the viva/interview):
//   1. Divide time into fixed-size buckets (e.g. 1 second each).
//   2. Count packets-per-bucket for the last N buckets (the sliding window).
//   3. Compute the mean and standard deviation of those counts.
//   4. For the newest bucket, compute Z = (value - mean) / stddev.
//      Z tells you "how many standard deviations away from normal is this?"
//   5. If |Z| exceeds a threshold (commonly 3.0), the current traffic rate
//      is statistically abnormal -> raise a TRAFFIC_ANOMALY alert.
//
// This catches sudden floods/spikes that aren't necessarily tied to one
// source IP or one port pattern (which FlowTracker is good at) - e.g. a
// distributed flood from many different IPs would slip past port-scan/SYN
// rules but would still show up as an overall volume spike here.
class AnomalyDetector {
public:
    struct Config {
        double bucketSeconds   = 1.0;  // width of each time bucket
        int    windowSize      = 10;   // how many buckets to keep for mean/stddev
        double zScoreThreshold = 3.0;  // |Z| above this triggers an alert
        int    minSamples      = 5;    // need at least this many buckets before judging anomalies
        double alertCooldownSeconds = 5.0; // suppress repeat alerts
    };

    explicit AnomalyDetector(Config cfg);
    AnomalyDetector();

    // Call this once per packet. Internally buckets packets by arrival time
    // and, whenever a bucket closes, evaluates it against the rolling
    // mean/stddev of prior buckets.
    void recordPacket(std::chrono::steady_clock::time_point timestamp, AlertQueue& alertQueue);

private:
    void closeBucketIfDue(std::chrono::steady_clock::time_point now, AlertQueue& alertQueue);
    void evaluateBucket(uint64_t count, AlertQueue& alertQueue);

    Config cfg_;
    std::deque<uint64_t> bucketCounts_; // recent bucket packet counts, oldest first
    uint64_t currentBucketCount_ = 0;
    std::chrono::steady_clock::time_point currentBucketStart_;
    bool firstPacketSeen_ = false;
    bool alertedRecently_ = false;
    std::chrono::steady_clock::time_point lastAlertTime_;
};

#endif // ANOMALY_DETECTOR_H