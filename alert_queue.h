#ifndef ALERT_QUEUE_H
#define ALERT_QUEUE_H

#include "alert.h"
#include <queue>
#include <vector>

// std::priority_queue is a MAX-heap by default on the comparator's ordering.
// We want CRITICAL alerts to pop first, so we order by severity descending.
struct AlertComparator {
    // Returns true if 'a' should be popped AFTER 'b' (i.e. b has higher priority).
    // std::priority_queue uses this to keep the "largest" element at the top,
    // so "largest" here means "highest severity".
    bool operator()(const Alert& a, const Alert& b) const {
        return static_cast<int>(a.severity) < static_cast<int>(b.severity);
    }
};

// Wrapper around a priority_queue<Alert>. This project runs single-threaded
// (the simulator feeds packets in sequence on the main thread), so no
// locking is needed here.
class AlertQueue {
public:
    void push(const Alert& alert) {
        pq_.push(alert);
    }

    // Pops the single highest-severity alert. Caller must check empty() first.
    Alert pop() {
        Alert top = pq_.top();
        pq_.pop();
        return top;
    }

    bool empty() const {
        return pq_.empty();
    }

    size_t size() const {
        return pq_.size();
    }

    // Drains all currently queued alerts, highest severity first.
    // Used by the reporter for periodic summaries.
    std::vector<Alert> drainAll() {
        std::vector<Alert> out;
        out.reserve(pq_.size());
        while (!pq_.empty()) {
            out.push_back(pq_.top());
            pq_.pop();
        }
        return out;
    }

private:
    std::priority_queue<Alert, std::vector<Alert>, AlertComparator> pq_;
};

#endif // ALERT_QUEUE_H