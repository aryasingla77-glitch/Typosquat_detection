#ifndef TYPOSHIELD_TRIE_HPP
#define TYPOSHIELD_TRIE_HPP

#include <algorithm>
#include <cctype>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace typoshield {

// Case-insensitive prefix tree for O(L) exact and prefix lookups.
class Trie {
public:
    Trie() : root_(new Node()), size_(0) {}

    void insert(const std::string& word) {
        Node* node = root_.get();
        std::string lower;
        lower.reserve(word.size());
        for (char raw : word) {
            const char ch = static_cast<char>(
                std::tolower(static_cast<unsigned char>(raw)));
            lower.push_back(ch);
            auto it = node->children.find(ch);
            if (it == node->children.end()) {
                node->children[ch].reset(new Node());
            }
            node = node->children[ch].get();
        }
        if (!node->terminal) {
            node->terminal = true;
            node->canonical = lower;
            ++size_;
        }
    }

    bool exact_match(const std::string& word) const {
        const Node* node = walk(word);
        return node != nullptr && node->terminal;
    }

    bool find_exact(const std::string& word, std::string& matched_out) const {
        const Node* node = walk(word);
        if (node != nullptr && node->terminal) {
            matched_out = node->canonical;
            return true;
        }
        return false;
    }

    bool prefix_match(const std::string& prefix) const {
        if (size_ == 0) return false;
        return walk(prefix) != nullptr;
    }

    std::vector<std::string> words_with_prefix(const std::string& prefix) const {
        std::vector<std::string> results;
        if (size_ == 0) return results;
        const Node* start = walk(prefix);
        if (!start) return results;
        collect(start, results);
        return results;
    }

    std::size_t size() const { return size_; }

private:
    struct Node {
        std::unordered_map<char, std::unique_ptr<Node>> children;
        bool terminal = false;
        std::string canonical;
    };

    const Node* walk(const std::string& text) const {
        const Node* node = root_.get();
        for (char raw : text) {
            const char ch = static_cast<char>(
                std::tolower(static_cast<unsigned char>(raw)));
            auto it = node->children.find(ch);
            if (it == node->children.end()) return nullptr;
            node = it->second.get();
        }
        return node;
    }

    static void collect(const Node* node, std::vector<std::string>& out) {
        if (node->terminal) {
            out.push_back(node->canonical);
        }
        std::vector<char> keys;
        keys.reserve(node->children.size());
        for (const auto& kv : node->children) {
            keys.push_back(kv.first);
        }
        std::sort(keys.begin(), keys.end());
        for (char k : keys) {
            collect(node->children.at(k).get(), out);
        }
    }

    std::unique_ptr<Node> root_;
    std::size_t size_;
};

} // namespace typoshield

#endif // TYPOSHIELD_TRIE_HPP
