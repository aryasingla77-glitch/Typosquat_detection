#include "test_runner.hpp"
#include "typoshield/trie.hpp"
#include <string>
#include <vector>

using namespace typoshield;

TEST(Trie, exact_match) {
    Trie t;
    t.insert("paypal");
    t.insert("google");
    t.insert("facebook");
    ASSERT_TRUE(t.exact_match("paypal"));
    ASSERT_TRUE(t.exact_match("google"));
    ASSERT_TRUE(t.exact_match("GOOGLE"));
}

TEST(Trie, exact_no_match) {
    Trie t;
    t.insert("paypal");
    ASSERT_FALSE(t.exact_match("paypai"));
    ASSERT_FALSE(t.exact_match(""));
    ASSERT_FALSE(t.exact_match("notinserted"));
}

TEST(Trie, prefix_match) {
    Trie t;
    t.insert("paypal");
    t.insert("google");
    t.insert("facebook");
    ASSERT_TRUE(t.prefix_match("pay"));
    ASSERT_TRUE(t.prefix_match("goog"));
    ASSERT_TRUE(t.prefix_match("face"));
}

TEST(Trie, prefix_no_match) {
    Trie t;
    t.insert("paypal");
    ASSERT_FALSE(t.prefix_match("xyz"));
    ASSERT_FALSE(t.prefix_match("paypals"));
}

TEST(Trie, empty_trie) {
    Trie t;
    ASSERT_FALSE(t.exact_match("anything"));
    ASSERT_FALSE(t.prefix_match("anything"));
    ASSERT_FALSE(t.prefix_match(""));
}

TEST(Trie, against_brute_force) {
    Trie t;
    std::vector<std::string> brands = {"paypal", "google", "facebook", "amazon", "microsoft"};
    for (const auto& b : brands) t.insert(b);

    struct Case { std::string word; bool exact; bool prefix; };
    Case cases[] = {
        {"paypal", true, true},
        {"paypai", false, false},
        {"goog", false, true},
        {"google", true, true},
        {"face", false, true},
        {"facebook", true, true},
        {"amaz", false, true},
        {"amazon", true, true},
        {"soft", false, false},
        {"", false, true},
        {"xyz", false, false},
    };

    for (const auto& c : cases) {
        ASSERT_EQ(t.exact_match(c.word), c.exact);
        ASSERT_EQ(t.prefix_match(c.word), c.prefix);
    }
}

TEST(Trie, case_insensitive_and_canonical) {
    Trie t;
    t.insert("PayPal");
    t.insert("GOOGLE");
    std::string matched;
    ASSERT_TRUE(t.find_exact("PAYPAL", matched));
    ASSERT_EQ(matched, "paypal");
    ASSERT_TRUE(t.exact_match("google"));
    ASSERT_TRUE(t.prefix_match("PAY"));
    ASSERT_TRUE(t.prefix_match("GOO"));
}

int main() {
    return typoshield::test::run_all_tests();
}
