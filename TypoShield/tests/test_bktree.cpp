#include "test_runner.hpp"
#include "typoshield/bktree.hpp"
#include "typoshield/levenshtein.hpp"
#include <random>
#include <set>
#include <string>
#include <vector>

using namespace typoshield;

static std::set<std::string> brute_force_query(
    const std::vector<std::string>& index,
    const std::string& query,
    int max_dist)
{
    std::set<std::string> result;
    for (const auto& s : index) {
        if (levenshtein(query, s) <= max_dist) {
            result.insert(s);
        }
    }
    return result;
}

TEST(BKTree, insert_and_query_exact) {
    BKTree<std::string> tree;
    std::vector<std::string> words = {"hello", "help", "world", "word", "cat", "car", "card", "care"};
    for (const auto& w : words) tree.insert(w);
    for (const auto& w : words) {
        auto res = tree.query(w, 0);
        ASSERT_EQ(res.size(), 1u);
        ASSERT_TRUE(res.count(w) > 0);
    }
}

TEST(BKTree, query_distance_1) {
    BKTree<std::string> tree;
    std::vector<std::string> words = {"hello", "help", "world", "word", "cat", "car", "card", "care"};
    for (const auto& w : words) tree.insert(w);
    auto res = tree.query("hel", 1);
    ASSERT_EQ(res.size(), 1u);
    ASSERT_TRUE(res.count("help") > 0);
}

TEST(BKTree, query_distance_2) {
    BKTree<std::string> tree;
    std::vector<std::string> words = {"hello", "help", "world", "word", "cat", "car", "card", "care"};
    for (const auto& w : words) tree.insert(w);
    auto res = tree.query("heal", 2);
    ASSERT_TRUE(res.count("hello") > 0);
    ASSERT_TRUE(res.count("help") > 0);
}

TEST(BKTree, empty_tree_and_negative_dist) {
    BKTree<std::string> tree;
    ASSERT_TRUE(tree.query("anything", 10).empty());
    tree.insert("hello");
    ASSERT_TRUE(tree.query("hello", -1).empty());
}

TEST(BKTree, top_k_ranking) {
    BKTree<std::string> tree;
    std::vector<std::string> words = {"cat", "car", "card", "care", "cart"};
    for (const auto& w : words) tree.insert(w);
    auto top2 = tree.query_top_k("cap", 2, 2);
    ASSERT_EQ(top2.size(), 2u);
    ASSERT_EQ(top2[0].first, "car");
    ASSERT_EQ(top2[0].second, 1);
    ASSERT_EQ(top2[1].first, "cat");
    ASSERT_EQ(top2[1].second, 1);
}

TEST(BKTree, against_brute_force) {
    BKTree<std::string> tree;
    std::vector<std::string> words = {"hello", "help", "world", "word", "cat", "car", "card", "care"};
    for (const auto& w : words) tree.insert(w);

    std::vector<std::string> queries = {"hel", "heal", "c", "word", "world", "cards", "xyz"};
    for (const auto& q : queries) {
        for (int d = 0; d < 4; ++d) {
            auto bt = tree.query(q, d);
            auto bf = brute_force_query(words, q, d);
            ASSERT_EQ(bt.size(), bf.size());
            for (const auto& s : bt) {
                ASSERT_TRUE(bf.count(s) > 0);
            }
        }
    }
}

TEST(BKTree, duplicate_insert) {
    BKTree<std::string> tree;
    tree.insert("hello");
    tree.insert("hello");
    ASSERT_EQ(tree.size(), 1u);
}

TEST(BKTree, stress) {
    std::mt19937 rng(42);
    std::string vowels = "aeiou";
    std::string consonants = "bcdfghjklmnpqrstvwxyz";

    std::set<std::string> word_set;
    while (word_set.size() < 2000) {
        int len = 4 + (rng() % 7);
        std::string w;
        for (int i = 0; i < len; ++i) {
            w += (i % 2 == 0) ? consonants[rng() % consonants.size()]
                              : vowels[rng() % vowels.size()];
        }
        word_set.insert(w);
    }
    std::vector<std::string> words(word_set.begin(), word_set.end());
    ASSERT_EQ(words.size(), 2000u);

    BKTree<std::string> tree;
    for (const auto& w : words) tree.insert(w);

    std::vector<std::string> queries;
    for (int i = 0; i < 50; ++i) {
        queries.push_back(words[rng() % words.size()]);
    }
    for (int i = 0; i < 50; ++i) {
        std::string w = words[rng() % words.size()];
        if (!w.empty()) {
            int pos = rng() % w.size();
            w[pos] = 'a' + (rng() % 26);
        }
        queries.push_back(w);
    }

    for (const auto& q : queries) {
        for (int d = 1; d <= 3; ++d) {
            auto bt = tree.query(q, d);
            auto bf = brute_force_query(words, q, d);
            ASSERT_EQ(bt.size(), bf.size());
            for (const auto& s : bt) {
                ASSERT_TRUE(bf.count(s) > 0);
            }
        }
    }
}

int main() {
    return typoshield::test::run_all_tests();
}
