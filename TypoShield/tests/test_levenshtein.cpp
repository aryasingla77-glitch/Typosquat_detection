#include "test_runner.hpp"
#include "typoshield/levenshtein.hpp"
#include <string>
#include <vector>

using namespace typoshield;

TEST(Levenshtein, empty_strings) {
    ASSERT_EQ(levenshtein("", ""), 0);
    ASSERT_EQ(levenshtein("", "abc"), 3);
    ASSERT_EQ(levenshtein("abc", ""), 3);
}

TEST(Levenshtein, identical) {
    ASSERT_EQ(levenshtein("hello", "hello"), 0);
    ASSERT_EQ(levenshtein("a", "a"), 0);
}

TEST(Levenshtein, single_char_edit) {
    ASSERT_EQ(levenshtein("a", "b"), 1);
    ASSERT_EQ(levenshtein("a", "ab"), 1);
    ASSERT_EQ(levenshtein("ab", "b"), 1);
}

TEST(Levenshtein, prefix_suffix_trimming) {
    ASSERT_EQ(levenshtein("prefix_a_suffix", "prefix_b_suffix"), 1);
    ASSERT_EQ(levenshtein("paypal.com", "paypa1.com"), 1);
    ASSERT_EQ(levenshtein("aaaa", "aaaaaa"), 2);
}

TEST(Levenshtein, known_values) {
    ASSERT_EQ(levenshtein("kitten", "sitting"), 3);
    ASSERT_EQ(levenshtein("saturday", "sunday"), 3);
    ASSERT_EQ(levenshtein("book", "back"), 2);
}

TEST(Levenshtein, symmetric_and_triangle_inequality) {
    ASSERT_EQ(levenshtein("abc", "xyz"), levenshtein("xyz", "abc"));
    ASSERT_EQ(levenshtein("hello", "world"), levenshtein("world", "hello"));

    std::vector<std::string> words = {"cat", "car", "card", "care", "bat", "bath", "cathedral"};
    for (const auto& a : words) {
        for (const auto& b : words) {
            for (const auto& c : words) {
                ASSERT_TRUE(levenshtein(a, c) <= levenshtein(a, b) + levenshtein(b, c));
            }
        }
    }
}

int main() {
    return typoshield::test::run_all_tests();
}
