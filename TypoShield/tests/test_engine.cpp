#include "test_runner.hpp"
#include "typoshield/engine.hpp"
#include <string>
#include <vector>

using namespace typoshield;

static TypoShield make_test_engine() {
    TypoShield eng(2, 1000, 0.01);
    std::vector<std::string> brands = {
        "paypal.com", "google.com", "facebook.com", "amazon.com",
        "microsoft.com", "wikipedia.org", "apple.com", "netflix.com"
    };
    std::vector<std::string> safe = {
        "mybank.com", "trusted-site.org", "internal-test.dev"
    };
    eng.load_watchlist(brands);
    eng.load_allowlist(safe);
    return eng;
}

TEST(Engine, exact_watchlist_hit) {
    auto eng = make_test_engine();
    auto r = eng.scan("PayPal.COM.");
    ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::EXACT_WATCHLIST_HIT));
    ASSERT_EQ(r.matched_brand, "paypal.com");
    ASSERT_EQ(r.distance, 0);
    ASSERT_TRUE(static_cast<bool>(r));
}

TEST(Engine, exact_hit_google) {
    auto eng = make_test_engine();
    auto r = eng.scan("google.com");
    ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::EXACT_WATCHLIST_HIT));
}

TEST(Engine, fuzzy_typosquat_hit) {
    auto eng = make_test_engine();
    auto r = eng.scan("PAYPA1.COM");
    ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::FUZZY_TYPOSQUAT_HIT));
    ASSERT_EQ(r.matched_brand, "paypal.com");
    ASSERT_EQ(r.distance, 1);
}

TEST(Engine, fuzzy_typosquat_dist2) {
    auto eng = make_test_engine();
    auto r = eng.scan("g00gle.com");
    ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::FUZZY_TYPOSQUAT_HIT));
    ASSERT_EQ(r.matched_brand, "google.com");
}

TEST(Engine, clean_string) {
    auto eng = make_test_engine();
    auto r = eng.scan("completely-random-site.xyz");
    ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::CLEAN));
    ASSERT_FALSE(static_cast<bool>(r));
}

TEST(Engine, allowlist_bypasses_fuzzy_and_reports_cache) {
    auto eng = make_test_engine();
    auto r1 = eng.scan("mybank.com");
    ASSERT_EQ(static_cast<int>(r1.verdict), static_cast<int>(Verdict::CLEAN));
    ASSERT_FALSE(r1.bloom_filtered);
    auto r2 = eng.scan("mybank.com");
    ASSERT_EQ(static_cast<int>(r2.verdict), static_cast<int>(Verdict::CLEAN));
    ASSERT_TRUE(r2.bloom_filtered);
}

TEST(Engine, bloom_caching) {
    auto eng = make_test_engine();
    auto r1 = eng.scan("random-clean-string.net");
    ASSERT_FALSE(r1.bloom_filtered);
    auto r2 = eng.scan("random-clean-string.net");
    ASSERT_TRUE(r2.bloom_filtered);
}

TEST(Engine, bloom_false_positive_never_suppresses_hit) {
    // Undersized Bloom filter forces collisions; cleared_set_ must prevent FNs.
    TypoShield eng(2, 4, 0.5);
    eng.load_watchlist({"paypal.com"});
    for (int i = 0; i < 50; ++i) {
        eng.scan("benign-domain-" + std::to_string(i) + ".org");
    }
    auto r = eng.scan("paypa1.com");
    ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::FUZZY_TYPOSQUAT_HIT));
    ASSERT_EQ(r.matched_brand, "paypal.com");
}

TEST(Engine, watchlist_update_invalidates_cleared_cache) {
    auto eng = make_test_engine();
    ASSERT_EQ(static_cast<int>(eng.scan("newbrand.io").verdict), static_cast<int>(Verdict::CLEAN));
    ASSERT_TRUE(eng.scan("newbrand.io").bloom_filtered);

    eng.load_watchlist({"newbrand.io"});
    auto r = eng.scan("newbrand.io");
    ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::EXACT_WATCHLIST_HIT));
    ASSERT_EQ(r.matched_brand, "newbrand.io");
}

TEST(Engine, scan_top_k) {
    auto eng = make_test_engine();
    auto matches = eng.scan_top_k("app1e.com", 2);
    ASSERT_EQ(matches.size(), 1u);
    ASSERT_EQ(matches[0].first, "apple.com");
    ASSERT_EQ(matches[0].second, 1);
}

TEST(Engine, embedded_brand_not_detected) {
    auto eng = make_test_engine();
    auto r = eng.scan("secure-paypal-login.net");
    ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::CLEAN));
}

TEST(Engine, many_fuzzy_variants) {
    auto eng = make_test_engine();
    struct Case { std::string variant; std::string brand; int dist; };
    Case cases[] = {
        {"paypaI.com", "paypal.com", 1},
        {"googIe.com", "google.com", 1},
        {"faceboook.com", "facebook.com", 1},
        {"microsoftt.com", "microsoft.com", 1},
    };
    for (const auto& c : cases) {
        auto r = eng.scan(c.variant);
        ASSERT_EQ(static_cast<int>(r.verdict), static_cast<int>(Verdict::FUZZY_TYPOSQUAT_HIT));
        ASSERT_EQ(r.matched_brand, c.brand);
        ASSERT_EQ(r.distance, c.dist);
    }
}

int main() {
    return typoshield::test::run_all_tests();
}
