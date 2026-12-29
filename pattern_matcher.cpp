#include "pattern_matcher.h"
#include <queue>

int PatternMatcher::addNodeIfAbsent(int fromNode, unsigned char byte) {
    if (trie_[fromNode].children[byte] == -1) {
        trie_.emplace_back();
        trie_[fromNode].children[byte] = static_cast<int>(trie_.size()) - 1;
    }
    return trie_[fromNode].children[byte];
}

void PatternMatcher::addPattern(const std::string& pattern, const std::string& label) {
    if (pattern.empty()) return; // an empty pattern would match everything trivially - skip it

    int current = 0; // start at root
    for (char c : pattern) {
        current = addNodeIfAbsent(current, static_cast<unsigned char>(c));
    }
    // Mark the final node as a pattern end. If multiple patterns happen to
    // be identical this just overwrites the label, which is fine for our use case.
    trie_[current].matchLabel = label;
}

void PatternMatcher::build() {
    // Standard Aho-Corasick failure-link construction via BFS over the trie.
    // Root's children all have failure link = root (depth-1 nodes can't
    // fail back any further than the root).
    std::queue<int> bfsQueue;

    for (int byte = 0; byte < 256; byte++) {
        int child = trie_[0].children[byte];
        if (child != -1) {
            trie_[child].failureLink = 0;
            bfsQueue.push(child);
        }
    }

    while (!bfsQueue.empty()) {
        int current = bfsQueue.front();
        bfsQueue.pop();

        for (int byte = 0; byte < 256; byte++) {
            int child = trie_[current].children[byte];
            if (child == -1) continue;

            // Follow the current node's failure link to find where this
            // same byte transition would lead if the trie edge didn't exist.
            int fail = trie_[current].failureLink;
            while (fail != 0 && trie_[fail].children[byte] == -1) {
                fail = trie_[fail].failureLink;
            }
            int failChild = trie_[fail].children[byte];
            trie_[child].failureLink = (failChild != -1 && failChild != child) ? failChild : 0;

            bfsQueue.push(child);
        }
    }

    built_ = true;
}

std::string PatternMatcher::search(const std::string& text) const {
    if (!built_ || trie_.size() <= 1) return ""; // no patterns added, or build() not called

    int current = 0;
    for (char c : text) {
        unsigned char byte = static_cast<unsigned char>(c);

        // Follow failure links until we find a node with a valid transition
        // for this byte, or we fall back to the root.
        while (current != 0 && trie_[current].children[byte] == -1) {
            current = trie_[current].failureLink;
        }
        if (trie_[current].children[byte] != -1) {
            current = trie_[current].children[byte];
        }

        if (!trie_[current].matchLabel.empty()) {
            return trie_[current].matchLabel;
        }
    }
    return "";
}