#include "typoshield/engine.hpp"

#include <algorithm>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <random>
#include <set>
#include <string>
#include <vector>

using namespace typoshield;

namespace {

const std::vector<std::string> BRANDS = {
    "paypal", "google", "facebook", "amazon", "microsoft", "apple",
    "netflix", "instagram", "twitter", "linkedin", "whatsapp", "youtube",
    "gmail", "outlook", "yahoo", "ebay", "walmart", "bestbuy",
    "adobe", "oracle", "ibm", "intel", "cisco", "vmware",
    "salesforce", "sap", "samsung", "sony", "nokia", "huawei",
    "spotify", "dropbox", "slack", "zoom", "github", "gitlab",
    "reddit", "pinterest", "snapchat", "tiktok", "telegram",
    "uber", "airbnb", "lyft", "doordash", "expedia",
    "chase", "wellsfargo", "bankofamerica", "citibank", "amex",
    "visa", "mastercard", "discover", "capitalone",
    "nike", "adidas", "puma", "zara", "hm", "gap", "levis",
    "cocacola", "pepsi", "starbucks", "mcdonalds", "burgerking",
    "kfc", "subway", "dominos", "pizzahut", "tacobell",
    "dell", "hp", "lenovo", "acer", "asus", "toshiba",
    "canon", "nikon", "panasonic", "lg", "philips", "bose",
    "fedex", "ups", "dhl", "usps", "royalmail",
    "bbc", "cnn", "nytimes", "foxnews", "reuters", "bloomberg",
    "wikipedia", "icloud", "playstation", "xbox", "nintendo", "steam",
};

std::string rand_word(std::mt19937& rng, int min_len = 4, int max_len = 15) {
    static const std::string cons = "bcdfghjklmnpqrstvwxyz";
    static const std::string vows = "aeiou";
    const int len = min_len + static_cast<int>(rng() % static_cast<unsigned>(max_len - min_len + 1));
    std::string w;
    w.reserve(static_cast<std::size_t>(len));
    for (int i = 0; i < len; ++i) {
        w += (i % 2 == 0) ? cons[rng() % cons.size()] : vows[rng() % vows.size()];
    }
    return w;
}

std::string make_typo(std::mt19937& rng, const std::string& word) {
    if (word.empty()) return word;
    const int op = static_cast<int>(rng() % 3);
    const std::size_t pos = rng() % word.size();
    std::string result = word;
    if (op == 0) {
        char c = static_cast<char>('a' + (rng() % 26));
        if (c == result[pos]) {
            c = (c == 'z') ? 'a' : static_cast<char>(c + 1);
        }
        result[pos] = c;
    } else if (op == 1) {
        result.erase(pos, 1);
    } else {
        result.insert(pos, 1, static_cast<char>('a' + (rng() % 26)));
    }
    return result;
}

std::string make_distinct_typo(
    std::mt19937& rng,
    const std::string& brand,
    const std::set<std::string>& brand_set
) {
    for (int attempt = 0; attempt < 16; ++attempt) {
        std::string typo = make_typo(rng, brand);
        if (!typo.empty() && !brand_set.count(typo)) {
            return typo;
        }
    }
    for (char c = 'a'; c <= 'z'; ++c) {
        std::string fallback = brand + c;
        if (!brand_set.count(fallback)) return fallback;
    }
    return brand + "x";
}

enum class SampleKind { RANDOM, EXACT, FUZZY };

struct StreamItem {
    std::string text;
    SampleKind kind;
};

} // namespace

int main() {
    std::mt19937 rng(12345);
    const std::set<std::string> brand_set(BRANDS.begin(), BRANDS.end());

    const int total = 20000;
    const int n_random = static_cast<int>(total * 0.85);
    const int n_exact  = static_cast<int>(total * 0.05);
    const int n_fuzzy  = total - n_random - n_exact;

    TypoShield engine(2, static_cast<std::size_t>(total), 0.005);
    engine.load_watchlist(BRANDS);

    std::vector<StreamItem> stream;
    stream.reserve(static_cast<std::size_t>(total));

    for (int i = 0; i < n_random; ++i) {
        std::string w = rand_word(rng);
        while (brand_set.count(w)) {
            w = rand_word(rng);
        }
        stream.push_back({w, SampleKind::RANDOM});
    }
    for (int i = 0; i < n_exact; ++i) {
        stream.push_back({BRANDS[rng() % BRANDS.size()], SampleKind::EXACT});
    }
    for (int i = 0; i < n_fuzzy; ++i) {
        const auto& brand = BRANDS[rng() % BRANDS.size()];
        stream.push_back({make_distinct_typo(rng, brand, brand_set), SampleKind::FUZZY});
    }

    std::shuffle(stream.begin(), stream.end(), rng);

    const auto start = std::chrono::high_resolution_clock::now();
    std::vector<ScanResult> results;
    results.reserve(stream.size());
    for (const auto& item : stream) {
        results.push_back(engine.scan(item.text));
    }
    const auto end = std::chrono::high_resolution_clock::now();
    const double elapsed_s = std::chrono::duration<double>(end - start).count();

    int exact_caught = 0, fuzzy_caught = 0, clean = 0;
    int fn_exact = 0, fn_fuzzy = 0, fp_random = 0;

    for (std::size_t i = 0; i < stream.size(); ++i) {
        const auto& r = results[i];
        switch (r.verdict) {
            case Verdict::EXACT_WATCHLIST_HIT: ++exact_caught; break;
            case Verdict::FUZZY_TYPOSQUAT_HIT: ++fuzzy_caught; break;
            case Verdict::CLEAN: ++clean; break;
        }
        if (stream[i].kind == SampleKind::EXACT &&
            r.verdict != Verdict::EXACT_WATCHLIST_HIT) {
            ++fn_exact;
        } else if (stream[i].kind == SampleKind::FUZZY &&
                   r.verdict != Verdict::FUZZY_TYPOSQUAT_HIT) {
            ++fn_fuzzy;
        } else if (stream[i].kind == SampleKind::RANDOM &&
                   r.verdict != Verdict::CLEAN) {
            ++fp_random;
        }
    }

    const auto stats = engine.get_stats();
    const double fp_rate = n_random ? static_cast<double>(fp_random) / n_random : 0.0;

    std::cout << "TypoShield Benchmark (N=" << total << ", watchlist=" << BRANDS.size() << ")\n\n"
              << "[Workload 1: Mixed unique stream]\n"
              << "  Exact hits:        " << exact_caught << " (FN: " << fn_exact << "/" << n_exact << ")\n"
              << "  Fuzzy hits:        " << fuzzy_caught << " (FN: " << fn_fuzzy << "/" << n_fuzzy << ")\n"
              << "  Clean verdicts:    " << clean << "\n"
              << "  Bloom skips / FPs: " << stats.bloom_skipped << " / " << stats.bloom_false_positives << "\n"
              << "  Random collisions: " << fp_random << "/" << n_random
              << " (" << std::fixed << std::setprecision(3) << fp_rate * 100 << "%)\n"
              << "  Elapsed / rate:    " << std::fixed << std::setprecision(4) << elapsed_s
              << "s (" << static_cast<int>(total / elapsed_s) << " scans/sec)\n\n";

    // Baseline BK-tree timing without Bloom cache
    const auto t0 = std::chrono::high_resolution_clock::now();
    for (int i = 0; i < 500; ++i) {
        engine.bktree().query_with_distances(rand_word(rng), 2);
    }
    const auto t1 = std::chrono::high_resolution_clock::now();
    const double avg_bk_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / 500.0;
    const double est_no_bloom = (avg_bk_us * total) / 1e6;

    // Workload 2: Repeated benign traffic (where Bloom pre-filter pays off)
    std::vector<std::string> hot_benign;
    for (int i = 0; i < 400; ++i) {
        hot_benign.push_back(rand_word(rng, 8, 15));
    }
    std::vector<std::string> repeat_stream;
    repeat_stream.reserve(static_cast<std::size_t>(total));
    for (int i = 0; i < total; ++i) {
        repeat_stream.push_back(hot_benign[rng() % hot_benign.size()]);
    }

    TypoShield repeat_engine(2, static_cast<std::size_t>(total), 0.005);
    repeat_engine.load_watchlist(BRANDS);

    const auto r0 = std::chrono::high_resolution_clock::now();
    for (const auto& cand : repeat_stream) {
        repeat_engine.scan(cand);
    }
    const auto r1 = std::chrono::high_resolution_clock::now();
    const double rep_elapsed_s = std::chrono::duration<double>(r1 - r0).count();
    const auto rep_stats = repeat_engine.get_stats();
    const double speedup = (rep_elapsed_s > 0) ? est_no_bloom / rep_elapsed_s : 0.0;

    std::cout << "[Workload 2: Repeated benign traffic (400 unique / " << total << " queries)]\n"
              << "  BK-tree calls avoided: " << rep_stats.bloom_skipped << " ("
              << std::fixed << std::setprecision(1)
              << (100.0 * rep_stats.bloom_skipped / total) << "%)\n"
              << "  With Bloom cache:      " << std::fixed << std::setprecision(4) << rep_elapsed_s << "s\n"
              << "  Est. BK-tree baseline: " << est_no_bloom << "s ("
              << std::fixed << std::setprecision(1) << speedup << "x speedup)\n";

    return (fn_exact == 0 && fn_fuzzy == 0) ? 0 : 1;
}
