#include "test_runner.hpp"
#include "typoshield/bloom.hpp"
#include <random>
#include <string>
#include <vector>

using namespace typoshield;

TEST(Bloom, empty_contains_nothing) {
    BloomFilter bf(1000, 0.01);
    ASSERT_FALSE(bf.contains("anything"));
}

TEST(Bloom, added_item_is_contained) {
    BloomFilter bf(1000, 0.01);
    std::vector<std::string> items;
    for (int i = 0; i < 500; ++i) {
        items.push_back("item-" + std::to_string(i));
    }
    for (const auto& item : items) bf.add(item);
    for (const auto& item : items) {
        ASSERT_TRUE(bf.contains(item));
    }
}

TEST(Bloom, zero_false_negatives_stress) {
    BloomFilter bf(5000, 0.01);
    for (int i = 0; i < 5000; ++i) {
        bf.add("test-stress-" + std::to_string(i));
    }
    for (int i = 0; i < 5000; ++i) {
        ASSERT_TRUE(bf.contains("test-stress-" + std::to_string(i)));
    }
}

TEST(Bloom, false_positive_rate) {
    int n_known = 2000;
    int n_probes = 10000;
    BloomFilter bf(static_cast<std::size_t>(n_known), 0.01);

    for (int i = 0; i < n_known; ++i) {
        bf.add("known-" + std::to_string(i));
    }

    std::mt19937 rng(42);
    int fp = 0;
    for (int i = 0; i < n_probes; ++i) {
        std::string probe = "unknown-" + std::to_string(rng());
        if (bf.contains(probe)) ++fp;
    }

    double fp_rate = static_cast<double>(fp) / n_probes;
    ASSERT_TRUE(fp_rate < 0.03);
    ASSERT_TRUE(bf.theoretical_false_positive_rate() > 0.0);
}

TEST(Bloom, clear_resets_filter) {
    BloomFilter bf(100, 0.01);
    bf.add("hello");
    ASSERT_TRUE(bf.contains("hello"));
    bf.clear();
    ASSERT_EQ(bf.count(), 0u);
    ASSERT_FALSE(bf.contains("hello"));
}

int main() {
    return typoshield::test::run_all_tests();
}
