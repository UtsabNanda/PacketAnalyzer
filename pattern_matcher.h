#ifndef PATTERN_MATCHER_H
#define PATTERN_MATCHER_H

#include <string>
#include <vector>
#include <memory>

// Aho-Corasick automaton for matching MANY fixed patterns against a text
// in a single O(n) pass (n = text length), regardless of how many patterns
// exist. This is the algorithmic upgrade over naive search, which would be
// O(n*m) per pattern (m = pattern length) - i.e. O(n*m*k) for k patterns.
//
// How it works (for the viva/interview):
//   1. Build a trie of all patterns.
//   2. Add "failure links" (like KMP's failure function, but for a trie):
//      when a match attempt fails partway through, the failure link tells
//      you the longest proper suffix of what you've matched so far that is
//      ALSO a prefix of some pattern - so you never re-scan text you've
//      already looked at.
//   3. Walking the text once, following trie edges (or failure links on
//      mismatch), reports every pattern that ends at each text position.
//
// This class is intentionally generic: it doesn't know about packets,
// it just matches a set of byte/string signatures against any input string.
class PatternMatcher {
public:
    // Adds a signature pattern to be searched for. Must be called before build().
    void addPattern(const std::string& pattern, const std::string& label);

    // Builds the automaton (trie + failure links) from all added patterns.
    // Call this once after all addPattern() calls and before any search().
    void build();

    // Searches 'text' for any added pattern. Returns the label of the FIRST
    // pattern found (empty string if none found). This is enough for our
    // use case (we just need to know "is this payload suspicious", and if
    // so, which signature it matched) - we don't need every match position.
    std::string search(const std::string& text) const;

private:
    struct Node {
        // Trie edges: which child node to go to for each possible byte value.
        // -1 means "no edge for this byte".
        std::vector<int> children;
        int failureLink = 0;
        // If this node marks the end of a pattern, this holds its label.
        // Empty string means "not a pattern end".
        std::string matchLabel;

        Node() : children(256, -1) {}
    };

    std::vector<Node> trie_{Node{}}; // node 0 is the root
    bool built_ = false;

    int addNodeIfAbsent(int fromNode, unsigned char byte);
};

#endif // PATTERN_MATCHER_H