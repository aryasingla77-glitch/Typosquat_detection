#ifndef TYPOSHIELD_BKTREE_HPP
#define TYPOSHIELD_BKTREE_HPP

#include <algorithm>
#include <memory>
#include <queue>
#include <set>
#include <stack>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "levenshtein.hpp"

namespace typoshield {

// Burkhard-Keller tree for metric-space fuzzy search.
//
// Given query Q, node value V, and d = metric(Q, V), the triangle inequality
// bounds every descendant under edge k = metric(V, child) to:
//     |d - k| <= metric(Q, descendant) <= d + k
// Thus only children with k in [d - max_distance, d + max_distance] can contain
// matches; all other subtrees are pruned.
template<typename T = std::string>
class BKTree {
public:
    BKTree() : root_(nullptr), size_(0) {}

    void insert(const T& value) {
        if (!root_) {
            root_.reset(new Node(value));
            size_ = 1;
            return;
        }

        Node* node = root_.get();
        while (true) {
            const int d = levenshtein_dist(value, node->value);
            if (d == 0) return;

            auto it = node->children.find(d);
            if (it != node->children.end()) {
                node = it->second.get();
            } else {
                node->children[d].reset(new Node(value));
                ++size_;
                return;
            }
        }
    }

    std::vector<std::pair<T, int>> query_with_distances(
        const T& value, int max_distance
    ) const {
        std::vector<std::pair<T, int>> matches;
        if (!root_ || max_distance < 0) return matches;

        std::stack<const Node*> stack;
        stack.push(root_.get());

        while (!stack.empty()) {
            const Node* node = stack.top();
            stack.pop();

            const int d = levenshtein_dist(value, node->value);
            if (d <= max_distance) {
                matches.emplace_back(node->value, d);
            }

            const int lo = d - max_distance;
            const int hi = d + max_distance;
            for (const auto& kv : node->children) {
                if (kv.first >= lo && kv.first <= hi) {
                    stack.push(kv.second.get());
                }
            }
        }

        std::sort(matches.begin(), matches.end(),
                  [](const std::pair<T, int>& lhs, const std::pair<T, int>& rhs) {
                      if (lhs.second != rhs.second) return lhs.second < rhs.second;
                      return lhs.first < rhs.first;
                  });
        return matches;
    }

    std::set<T> query(const T& value, int max_distance) const {
        std::set<T> result;
        for (const auto& m : query_with_distances(value, max_distance)) {
            result.insert(m.first);
        }
        return result;
    }

    std::vector<std::pair<T, int>> query_top_k(
        const T& value, int max_distance, std::size_t k
    ) const {
        std::vector<std::pair<T, int>> results;
        if (!root_ || max_distance < 0 || k == 0) return results;

        // Max-heap on (distance, value) so top() is the worst retained candidate.
        struct HeapCmp {
            bool operator()(const std::pair<T, int>& lhs,
                            const std::pair<T, int>& rhs) const {
                if (lhs.second != rhs.second) return lhs.second < rhs.second;
                return lhs.first < rhs.first;
            }
        };
        std::priority_queue<std::pair<T, int>,
                            std::vector<std::pair<T, int>>,
                            HeapCmp> heap;

        std::stack<const Node*> stack;
        stack.push(root_.get());

        while (!stack.empty()) {
            const Node* node = stack.top();
            stack.pop();

            const int d = levenshtein_dist(value, node->value);
            if (d <= max_distance) {
                if (heap.size() < k) {
                    heap.emplace(node->value, d);
                } else {
                    const auto& worst = heap.top();
                    if (d < worst.second || (d == worst.second && node->value < worst.first)) {
                        heap.pop();
                        heap.emplace(node->value, d);
                    }
                }
            }

            // Tighten search radius once k candidates are in the heap.
            const int effective_max =
                (heap.size() < k) ? max_distance : std::min(max_distance, heap.top().second);
            const int lo = d - effective_max;
            const int hi = d + effective_max;

            for (const auto& kv : node->children) {
                if (kv.first >= lo && kv.first <= hi) {
                    stack.push(kv.second.get());
                }
            }
        }

        while (!heap.empty()) {
            results.push_back(heap.top());
            heap.pop();
        }
        std::reverse(results.begin(), results.end());
        return results;
    }

    std::size_t size() const { return size_; }

private:
    struct Node {
        T value;
        std::unordered_map<int, std::unique_ptr<Node>> children;
        explicit Node(const T& v) : value(v) {}
    };

    static int levenshtein_dist(const T& a, const T& b) {
        return levenshtein(a, b);
    }

    std::unique_ptr<Node> root_;
    std::size_t size_;
};

} // namespace typoshield

#endif // TYPOSHIELD_BKTREE_HPP
