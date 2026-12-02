#ifndef TYPOSHIELD_ENGINE_HPP
#define TYPOSHIELD_ENGINE_HPP

#include <cctype>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#include "bktree.hpp"
#include "bloom.hpp"
#include "trie.hpp"

namespace typoshield {

enum class Verdict {
    CLEAN,
    EXACT_WATCHLIST_HIT,
    FUZZY_TYPOSQUAT_HIT
};

inline const char* to_string(Verdict v) {
    switch (v) {
        case Verdict::CLEAN: return "clean";
        case Verdict::EXACT_WATCHLIST_HIT: return "exact-watchlist-hit";
        case Verdict::FUZZY_TYPOSQUAT_HIT: return "fuzzy-typosquat-hit";
    }
    return "unknown";
}

struct ScanResult {
    Verdict verdict;
    std::string matched_brand;
    int distance = -1;
    bool bloom_filtered = false;

    explicit operator bool() const {
        return verdict != Verdict::CLEAN;
    }
};

inline std::string normalize_domain(const std::string& raw) {
    std::size_t start = 0;
    std::size_t end = raw.size();
    while (start < end && std::isspace(static_cast<unsigned char>(raw[start]))) {
        ++start;
    }
    while (end > start && std::isspace(static_cast<unsigned char>(raw[end - 1]))) {
        --end;
    }
    while (end > start && raw[end - 1] == '.') {
        --end;
    }
    std::string out;
    out.reserve(end - start);
    for (std::size_t i = start; i < end; ++i) {
        out.push_back(static_cast<char>(
            std::tolower(static_cast<unsigned char>(raw[i]))));
    }
    return out;
}

// 3-stage detection pipeline:
//   1. Bloom filter + exact cleared set (fast reject for previously cleared strings)
//   2. Trie exact lookup against allowlist and watchlist
//   3. BK-tree fuzzy search against watchlist (distance <= fuzzy_max_distance)
//
// Scope note: performs whole-string exact and fuzzy matching only; embedded
// brand substrings inside longer domains (e.g. "secure-paypal-login.net")
// are not flagged.
class TypoShield {
public:
    explicit TypoShield(int fuzzy_max_distance = 2,
                        std::size_t bloom_capacity = 10000,
                        double bloom_fp_rate = 0.01)
        : bloom_(bloom_capacity, bloom_fp_rate)
        , fuzzy_max_distance_(fuzzy_max_distance)
        , stats_bloom_skipped_(0)
        , stats_bloom_false_positives_(0)
        , stats_allowlist_hits_(0)
        , stats_exact_hits_(0)
        , stats_fuzzy_hits_(0)
        , stats_full_scans_(0)
    {
        if (fuzzy_max_distance < 0) {
            throw std::invalid_argument("fuzzy_max_distance must be non-negative");
        }
    }

    void load_watchlist(const std::vector<std::string>& brands) {
        invalidate_cleared_cache();
        for (const auto& brand : brands) {
            const std::string norm = normalize_domain(brand);
            if (norm.empty()) continue;
            watchlist_.insert(norm);
            bktree_.insert(norm);
        }
    }

    void load_allowlist(const std::vector<std::string>& safe_strings) {
        invalidate_cleared_cache();
        for (const auto& s : safe_strings) {
            const std::string norm = normalize_domain(s);
            if (norm.empty()) continue;
            allowlist_.insert(norm);
        }
    }

    ScanResult scan(const std::string& candidate) {
        const std::string norm = normalize_domain(candidate);
        if (norm.empty()) {
            return ScanResult{Verdict::CLEAN, "", -1, false};
        }

        if (bloom_.contains(norm)) {
            if (cleared_set_.count(norm)) {
                ++stats_bloom_skipped_;
                return ScanResult{Verdict::CLEAN, "", -1, true};
            }
            ++stats_bloom_false_positives_;
        }

        if (allowlist_.exact_match(norm)) {
            ++stats_allowlist_hits_;
            record_cleared(norm);
            return ScanResult{Verdict::CLEAN, "", -1, false};
        }

        std::string matched_exact;
        if (watchlist_.find_exact(norm, matched_exact)) {
            ++stats_exact_hits_;
            return ScanResult{Verdict::EXACT_WATCHLIST_HIT, matched_exact, 0, false};
        }

        auto matches = bktree_.query_with_distances(norm, fuzzy_max_distance_);
        if (!matches.empty()) {
            ++stats_fuzzy_hits_;
            return ScanResult{
                Verdict::FUZZY_TYPOSQUAT_HIT,
                matches.front().first,
                matches.front().second,
                false
            };
        }

        ++stats_full_scans_;
        record_cleared(norm);
        return ScanResult{Verdict::CLEAN, "", -1, false};
    }

    std::vector<std::pair<std::string, int>> scan_top_k(
        const std::string& candidate, std::size_t k = 3
    ) const {
        const std::string norm = normalize_domain(candidate);
        if (norm.empty()) return {};
        return bktree_.query_top_k(norm, fuzzy_max_distance_, k);
    }

    struct Stats {
        std::size_t bloom_skipped;
        std::size_t bloom_false_positives;
        std::size_t allowlist_hits;
        std::size_t exact_hits;
        std::size_t fuzzy_hits;
        std::size_t full_scans;
    };

    Stats get_stats() const {
        return {
            stats_bloom_skipped_,
            stats_bloom_false_positives_,
            stats_allowlist_hits_,
            stats_exact_hits_,
            stats_fuzzy_hits_,
            stats_full_scans_,
        };
    }

    void reset_stats() {
        stats_bloom_skipped_ = 0;
        stats_bloom_false_positives_ = 0;
        stats_allowlist_hits_ = 0;
        stats_exact_hits_ = 0;
        stats_fuzzy_hits_ = 0;
        stats_full_scans_ = 0;
    }

    std::size_t watchlist_size() const { return watchlist_.size(); }
    std::size_t allowlist_size() const { return allowlist_.size(); }
    const BKTree<std::string>& bktree() const { return bktree_; }

private:
    void invalidate_cleared_cache() {
        if (!cleared_set_.empty()) {
            cleared_set_.clear();
            bloom_.clear();
        }
    }

    void record_cleared(const std::string& norm) {
        if (cleared_set_.insert(norm).second) {
            bloom_.add(norm);
        }
    }

    Trie watchlist_;
    Trie allowlist_;
    BKTree<std::string> bktree_;
    BloomFilter bloom_;
    std::unordered_set<std::string> cleared_set_;
    int fuzzy_max_distance_;

    std::size_t stats_bloom_skipped_;
    std::size_t stats_bloom_false_positives_;
    std::size_t stats_allowlist_hits_;
    std::size_t stats_exact_hits_;
    std::size_t stats_fuzzy_hits_;
    std::size_t stats_full_scans_;
};

} // namespace typoshield

#endif // TYPOSHIELD_ENGINE_HPP
