#include "anomaly_detector.h"
#include <cmath>
#include <numeric>
#include <sstream>
#include <iomanip>

AnomalyDetector::AnomalyDetector(Config cfg) : cfg_(cfg) {}
AnomalyDetector::AnomalyDetector() : cfg_(Config{}) {}

void AnomalyDetector::recordPacket(std::chrono::steady_clock::time_point timestamp, AlertQueue& alertQueue) {
    if (!firstPacketSeen_) {
        currentBucketStart_ = timestamp;
        firstPacketSeen_ = true;
    }

    closeBucketIfDue(timestamp, alertQueue);
    currentBucketCount_++;
}

void AnomalyDetector::closeBucketIfDue(std::chrono::steady_clock::time_point now, AlertQueue& alertQueue) {
    double elapsed = std::chrono::duration<double>(now - currentBucketStart_).count();

    // A single packet's timestamp could be far enough ahead that MULTIPLE
    // bucket widths have passed (e.g. a quiet period). Close as many
    // buckets as needed, inserting zero-count buckets for the silent ones,
    // so the rolling window accurately reflects "nothing happened" periods too.
    while (elapsed >= cfg_.bucketSeconds) {
        evaluateBucket(currentBucketCount_, alertQueue);

        bucketCounts_.push_back(currentBucketCount_);
        if (static_cast<int>(bucketCounts_.size()) > cfg_.windowSize) {
            bucketCounts_.pop_front();
        }

        currentBucketCount_ = 0;
        currentBucketStart_ += std::chrono::duration_cast<std::chrono::steady_clock::duration>(
            std::chrono::duration<double>(cfg_.bucketSeconds));
        elapsed = std::chrono::duration<double>(now - currentBucketStart_).count();
    }
}

void AnomalyDetector::evaluateBucket(uint64_t count, AlertQueue& alertQueue) {
    if (static_cast<int>(bucketCounts_.size()) < cfg_.minSamples) {
        return; // not enough history yet to judge what's "normal"
    }

    // Mean of the prior buckets (NOT including the bucket we're evaluating -
    // it hasn't been pushed onto bucketCounts_ yet at this point).
    double sum = std::accumulate(bucketCounts_.begin(), bucketCounts_.end(), 0.0);
    double mean = sum / bucketCounts_.size();

    double sqSum = 0.0;
    for (uint64_t v : bucketCounts_) {
        double diff = static_cast<double>(v) - mean;
        sqSum += diff * diff;
    }
    double variance = sqSum / bucketCounts_.size();
    double stddev = std::sqrt(variance);

    if (stddev < 1e-6) {
        // Traffic has been perfectly constant (stddev == 0) - true Z-score
        // is mathematically undefined/infinite here. Rather than silently
        // suppressing this case (which would hide an obvious spike against
        // an extremely stable baseline - e.g. exactly 20 pkt/s every single
        // second, then suddenly 150), treat ANY meaningful deviation from
        // that constant mean as an anomaly directly, without dividing by
        // a near-zero stddev.
        if (mean > 0.0 && static_cast<double>(count) >= mean * 2.0) {
            auto now = std::chrono::steady_clock::now();
            double sinceLastAlert = std::chrono::duration<double>(now - lastAlertTime_).count();
            if (alertedRecently_ && sinceLastAlert < cfg_.alertCooldownSeconds) {
                return;
            }
            std::ostringstream desc;
            desc << "Traffic rate " << count << " pkt/bucket vs constant baseline of "
                 << std::fixed << std::setprecision(1) << mean
                 << " (stddev ~0, deviation flagged directly)";
            alertQueue.push(Alert(AlertType::TRAFFIC_ANOMALY, Severity::CRITICAL, "aggregate", desc.str()));
            alertedRecently_ = true;
            lastAlertTime_ = now;
        }
        return;
    }

    double zScore = (static_cast<double>(count) - mean) / stddev;

    if (std::abs(zScore) >= cfg_.zScoreThreshold) {
        auto now = std::chrono::steady_clock::now();
        double sinceLastAlert = std::chrono::duration<double>(now - lastAlertTime_).count();
        if (alertedRecently_ && sinceLastAlert < cfg_.alertCooldownSeconds) {
            return; // still in cooldown, suppress duplicate
        }

        std::ostringstream desc;
        desc << "Traffic rate " << count << " pkt/bucket vs baseline mean "
             << std::fixed << std::setprecision(1) << mean
             << " (stddev " << stddev << ", Z=" << zScore << ")";

        Severity sev = (std::abs(zScore) >= cfg_.zScoreThreshold * 1.5) ? Severity::CRITICAL : Severity::MEDIUM;

        alertQueue.push(Alert(AlertType::TRAFFIC_ANOMALY, sev, "aggregate", desc.str()));
        alertedRecently_ = true;
        lastAlertTime_ = now;
    }
}