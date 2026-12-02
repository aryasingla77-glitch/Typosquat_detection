#ifndef TYPOSHIELD_LEVENSHTEIN_HPP
#define TYPOSHIELD_LEVENSHTEIN_HPP

#include <algorithm>
#include <string>
#include <vector>

namespace typoshield {

// Standard Levenshtein distance (substitutions, insertions, deletions).
//
// Plain Levenshtein satisfies the triangle inequality d(x, z) <= d(x, y) + d(y, z),
// which BK-tree pruning relies on. Unrestricted Damerau-Levenshtein (with adjacent
// transpositions) does not guarantee the triangle inequality.
inline int levenshtein(const std::string& a, const std::string& b) {
    if (a == b) return 0;

    const std::size_t n = a.size();
    const std::size_t m = b.size();
    if (n == 0) return static_cast<int>(m);
    if (m == 0) return static_cast<int>(n);

    // Strip common prefix and suffix without changing edit distance.
    std::size_t start = 0;
    const std::size_t min_len = std::min(n, m);
    while (start < min_len && a[start] == b[start]) {
        ++start;
    }

    std::size_t end_a = n;
    std::size_t end_b = m;
    while (end_a > start && end_b > start && a[end_a - 1] == b[end_b - 1]) {
        --end_a;
        --end_b;
    }

    const std::size_t sub_n = end_a - start;
    const std::size_t sub_m = end_b - start;
    if (sub_n == 0) return static_cast<int>(sub_m);
    if (sub_m == 0) return static_cast<int>(sub_n);

    const std::string* s_long = &a;
    const std::string* s_short = &b;
    std::size_t len_long = sub_n;
    std::size_t len_short = sub_m;
    if (len_long < len_short) {
        std::swap(s_long, s_short);
        std::swap(len_long, len_short);
    }

    std::vector<int> prev(len_short + 1);
    std::vector<int> curr(len_short + 1);
    for (std::size_t j = 0; j <= len_short; ++j) {
        prev[j] = static_cast<int>(j);
    }

    for (std::size_t i = 1; i <= len_long; ++i) {
        curr[0] = static_cast<int>(i);
        const char ch_a = (*s_long)[start + i - 1];
        for (std::size_t j = 1; j <= len_short; ++j) {
            const int cost = (ch_a == (*s_short)[start + j - 1]) ? 0 : 1;
            curr[j] = std::min(
                std::min(prev[j] + 1, curr[j - 1] + 1),
                prev[j - 1] + cost
            );
        }
        prev.swap(curr);
    }

    return prev[len_short];
}

} // namespace typoshield

#endif // TYPOSHIELD_LEVENSHTEIN_HPP
