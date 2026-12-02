# TypoShield

A header-only C++14 typosquatting and brand-impersonation detection engine with a CLI tool, zero external dependencies, and custom implementations of every core data structure.

## Detection Pipeline

Each candidate domain is normalized (`strip`, `tolower`, strip trailing `.`) and checked in three stages:

1. **Bloom Filter + Exact Cleared Cache** (`include/typoshield/bloom.hpp`): O(k) pre-check against previously cleared domains. Bloom hits are verified against an exact `unordered_set` so a Bloom false positive never suppresses a malicious match.
2. **Trie** (`include/typoshield/trie.hpp`): O(L) exact lookup against the allowlist and protected brand watchlist.
3. **BK-Tree** (`include/typoshield/bktree.hpp`): Triangle-inequality-pruned edit-distance search over the brand watchlist (`distance <= max_distance`, default `2`), with deterministic `(distance, brand)` tie-breaking and bounded max-heap top-k ranking.

## Project Layout

```text
include/typoshield/
  levenshtein.hpp   # 2-row DP edit distance with prefix/suffix trimming
  bktree.hpp        # BK-tree with triangle-inequality pruning and top-k heap
  trie.hpp          # Case-insensitive Trie (exact, prefix, enumeration)
  bloom.hpp         # 64-bit word bitset + FNV-1a/SplitMix64 double hashing
  engine.hpp        # 3-stage TypoShield pipeline and scan statistics
src/main.cpp        # CLI tool (scan / batch)
bench/simulation.cpp# 20,000-candidate benchmark and FN/FP audit
tests/              # Unit, integration, and randomized brute-force stress tests
data/               # Sample watchlist and allowlist files
```

## Build & Run

### Using Make (`make` on Linux/macOS, `mingw32-make` on Windows)

```bash
mingw32-make all
mingw32-make test
mingw32-make bench
```

### Using CMake

```bash
cmake -B build && cmake --build build
ctest --test-dir build --output-on-failure
```

### CLI Usage

```bash
# Scan domains directly (uses data/watchlist.txt and data/allowlist.txt if present)
./build/typoshield scan paypa1.com paypal.com wikipedia.org --top-k 3

# Batch scan from a file with JSON output
./build/typoshield batch candidates.txt --watchlist data/watchlist.txt --json

# Return exit code 2 if any candidate is flagged
./build/typoshield scan paypa1.com --fail-on-hit
```

## Design Notes & Known Limitations

- **Why plain Levenshtein instead of Damerau-Levenshtein?**
  BK-tree pruning requires the distance metric to satisfy the triangle inequality `d(x, z) <= d(x, y) + d(y, z)`. Plain Levenshtein is a true metric; unrestricted edit distance with adjacent transpositions can violate the triangle inequality (e.g., `"ca"`, `"abc"`, `"ac"`) and break pruning correctness.
- **Known Blind Spot (Embedded Brand Substrings):**
  The engine performs whole-string exact and fuzzy matching only. Longer domains containing a brand as a substring (e.g., `secure-paypal-login.net`) return `clean` and require multi-pattern substring matching (such as Aho-Corasick) or token splitting, which is outside this version's scope.
