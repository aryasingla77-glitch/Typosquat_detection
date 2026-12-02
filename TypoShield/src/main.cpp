#include "typoshield/engine.hpp"

#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<std::string> default_watchlist() {
    return {
        "paypal.com", "google.com", "facebook.com", "amazon.com",
        "microsoft.com", "apple.com", "netflix.com", "instagram.com",
        "twitter.com", "linkedin.com", "github.com", "wikipedia.org",
    };
}

bool load_domain_file(const std::string& path, std::vector<std::string>& out) {
    std::ifstream in(path);
    if (!in) return false;

    std::string line;
    while (std::getline(in, line)) {
        const auto comment_pos = line.find('#');
        if (comment_pos != std::string::npos) {
            line.erase(comment_pos);
        }
        const std::string norm = typoshield::normalize_domain(line);
        if (!norm.empty()) {
            out.push_back(norm);
        }
    }
    return true;
}

bool file_exists(const std::string& path) {
    std::ifstream in(path);
    return static_cast<bool>(in);
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

void print_usage(const char* prog) {
    std::cerr
        << "Usage:\n"
        << "  " << prog << " scan [options] <candidate...>\n"
        << "  " << prog << " batch [options] <input_file | ->\n\n"
        << "Options:\n"
        << "  --watchlist <file>   Newline-delimited protected brand/domain list\n"
        << "  --allowlist <file>   Newline-delimited known-safe allowlist\n"
        << "  --max-dist <n>       Max Levenshtein distance (default: 2)\n"
        << "  --top-k <k>          Print up to K closest watchlist matches\n"
        << "  --json               Emit JSON output\n"
        << "  --fail-on-hit        Exit with code 2 if any candidate is flagged\n";
}

struct Options {
    std::string command;
    std::string watchlist_path;
    std::string allowlist_path;
    int max_dist = 2;
    std::size_t top_k = 0;
    bool as_json = false;
    bool fail_on_hit = false;
    std::vector<std::string> positional;
};

bool parse_args(int argc, char** argv, Options& opts) {
    if (argc < 2) return false;
    opts.command = argv[1];
    if (opts.command != "scan" && opts.command != "batch") return false;

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--watchlist" && i + 1 < argc) {
            opts.watchlist_path = argv[++i];
        } else if (arg == "--allowlist" && i + 1 < argc) {
            opts.allowlist_path = argv[++i];
        } else if (arg == "--max-dist" && i + 1 < argc) {
            opts.max_dist = std::atoi(argv[++i]);
        } else if (arg == "--top-k" && i + 1 < argc) {
            const int k = std::atoi(argv[++i]);
            if (k < 0) return false;
            opts.top_k = static_cast<std::size_t>(k);
        } else if (arg == "--json") {
            opts.as_json = true;
        } else if (arg == "--fail-on-hit") {
            opts.fail_on_hit = true;
        } else if (!arg.empty() && arg[0] == '-' && arg != "-") {
            return false;
        } else {
            opts.positional.push_back(arg);
        }
    }

    if (opts.command == "scan" && opts.positional.empty()) return false;
    if (opts.command == "batch" && opts.positional.size() != 1) return false;
    return opts.max_dist >= 0;
}

} // namespace

int main(int argc, char** argv) {
    Options opts;
    if (!parse_args(argc, argv, opts)) {
        print_usage(argv[0]);
        return 1;
    }

    std::vector<std::string> watchlist;
    if (!opts.watchlist_path.empty()) {
        if (!load_domain_file(opts.watchlist_path, watchlist)) {
            std::cerr << "error: cannot open watchlist file: " << opts.watchlist_path << "\n";
            return 1;
        }
    } else if (file_exists("data/watchlist.txt")) {
        load_domain_file("data/watchlist.txt", watchlist);
    } else {
        watchlist = default_watchlist();
    }

    std::vector<std::string> allowlist;
    if (!opts.allowlist_path.empty()) {
        if (!load_domain_file(opts.allowlist_path, allowlist)) {
            std::cerr << "error: cannot open allowlist file: " << opts.allowlist_path << "\n";
            return 1;
        }
    } else if (file_exists("data/allowlist.txt")) {
        load_domain_file("data/allowlist.txt", allowlist);
    }

    std::vector<std::string> candidates;
    if (opts.command == "scan") {
        candidates = opts.positional;
    } else if (opts.positional[0] == "-") {
        std::string line;
        while (std::getline(std::cin, line)) {
            const std::string norm = typoshield::normalize_domain(line);
            if (!norm.empty()) candidates.push_back(norm);
        }
    } else {
        if (!load_domain_file(opts.positional[0], candidates)) {
            std::cerr << "error: cannot open input file: " << opts.positional[0] << "\n";
            return 1;
        }
    }

    typoshield::TypoShield engine(opts.max_dist);
    engine.load_watchlist(watchlist);
    engine.load_allowlist(allowlist);

    bool any_hit = false;
    if (opts.as_json) {
        std::cout << "{\"results\":[\n";
    }

    for (std::size_t i = 0; i < candidates.size(); ++i) {
        const auto& cand = candidates[i];
        const auto res = engine.scan(cand);
        if (res) any_hit = true;

        std::vector<std::pair<std::string, int>> top_k;
        if (opts.top_k > 0) {
            top_k = engine.scan_top_k(cand, opts.top_k);
        }

        if (opts.as_json) {
            std::cout << "  {\"candidate\":\"" << json_escape(cand)
                      << "\",\"verdict\":\"" << typoshield::to_string(res.verdict) << "\"";
            if (!res.matched_brand.empty()) {
                std::cout << ",\"matched_brand\":\"" << json_escape(res.matched_brand)
                          << "\",\"distance\":" << res.distance;
            }
            if (opts.top_k > 0) {
                std::cout << ",\"top_k\":[";
                for (std::size_t j = 0; j < top_k.size(); ++j) {
                    if (j > 0) std::cout << ",";
                    std::cout << "{\"brand\":\"" << json_escape(top_k[j].first)
                              << "\",\"distance\":" << top_k[j].second << "}";
                }
                std::cout << "]";
            }
            std::cout << "}" << (i + 1 < candidates.size() ? "," : "") << "\n";
        } else {
            std::cout << std::left << std::setw(30) << cand << " "
                      << typoshield::to_string(res.verdict);
            if (!res.matched_brand.empty()) {
                std::cout << "  brand=" << res.matched_brand << " distance=" << res.distance;
            }
            if (res.bloom_filtered) {
                std::cout << "  (bloom-cached)";
            }
            std::cout << "\n";
            if (!top_k.empty()) {
                std::cout << "  top-k:";
                for (std::size_t j = 0; j < top_k.size(); ++j) {
                    std::cout << (j > 0 ? ", " : " ") << top_k[j].first
                              << " (d=" << top_k[j].second << ")";
                }
                std::cout << "\n";
            }
        }
    }

    if (opts.as_json) {
        std::cout << "]}\n";
    }

    return (opts.fail_on_hit && any_hit) ? 2 : 0;
}
