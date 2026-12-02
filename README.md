# TypoShield — Typosquatting & Brand-Impersonation Detector

A **header-only C++14** typosquatting detection engine with a CLI tool, a benchmark/audit harness and a
full test suite — **zero external dependencies**, with every core data structure implemented from scratch.

Given a candidate domain, TypoShield decides whether it is a **clean** domain, an **exact copy** of a
protected brand, or a **fuzzy look-alike** (typosquat) within a bounded edit distance.

```
paypa1.com      → fuzzy-typosquat-hit  brand=paypal.com   distance=1
google.com      → exact-watchlist-hit  brand=google.com   distance=0
example.com     → clean
```

> Detection surface: whole-string domain matching (see [Known Limitations](#known-limitations)).

---

## Table of Contents

- [Features](#features)
- [Detection Pipeline](#detection-pipeline)
- [Repository Layout](#repository-layout)
- [Building](#building)
- [CLI Usage](#cli-usage)
- [Data Files](#data-files)
- [How Each Data Structure Works](#how-each-data-structure-works)
- [Complexity Summary](#complexity-summary)
- [Tests](#tests)
- [Benchmark & Audit](#benchmark--audit)
- [Design Notes](#design-notes)
- [Known Limitations](#known-limitations)
- [Roadmap Ideas](#roadmap-ideas)

---

## Features

- **3-stage pipeline** — Bloom filter → Trie → BK-tree — that short-circuits as early as possible.
- **Bloom filter with exact verification** — false positives can never suppress a malicious match.
- **BK-tree fuzzy search** with triangle-inequality pruning and deterministic tie-breaking.
- **Top-K ranking** using a bounded max-heap that tightens its search radius as it fills.
- **Custom Levenshtein** with common prefix/suffix trimming and a two-row DP (O(min(n,m)) memory).
- **JSON output** and **CI-friendly exit codes** (`--fail-on-hit` → exit `2`).
- **20,000-candidate benchmark** with false-negative / false-positive audit.
- **Unit, integration and randomized brute-force stress tests** across all modules.
- Builds with **Make** or **CMake**, on Windows (MinGW) and Linux/macOS.

---

## Detection Pipeline

Each candidate is normalised once — `strip whitespace`, `lowercase`, `drop trailing dots` — then run
through three stages in `include/typoshield/engine.hpp`:

### Stage 1 — Bloom filter + exact cleared set  ·  O(k)

Previously-cleared domains are remembered so repeat scans are nearly free.

- A **Bloom filter** (`bloom.hpp`) answers "definitely not seen" or "maybe seen".
- On a **maybe**, the string is checked against an exact `unordered_set`. A Bloom false positive
  therefore costs one hash lookup and **never** hides a real hit.
- Adding or replacing the watchlist/allowlist invalidates the cache.

### Stage 2 — Trie exact lookup  ·  O(L)

A case-insensitive **Trie** (`trie.hpp`) stores:

- the **allowlist** (known-safe domains → immediately `clean`), and
- the **watchlist** (protected brands → `exact-watchlist-hit`).

Lookup walks the string once, so it is linear in domain length.

### Stage 3 — BK-tree fuzzy search  ·  pruned metric search

If no exact match exists, a **BK-tree** (`bktree.hpp`) searches the watchlist for every brand within
`max_distance` (default `2`) Levenshtein edits.

- Nodes are keyed by edit distance; the **triangle inequality** prunes subtrees that cannot contain a
  match.
- Results are ordered by `(distance, brand)` for deterministic output.
- `--top-k` uses a **bounded max-heap** and shrinks the effective radius once `k` candidates are held.

### Verdicts

| Verdict | Meaning |
|---|---|
| `clean` | Not on the allowlist, no exact brand match, no fuzzy match within the radius |
| `exact-watchlist-hit` | The candidate *is* a protected brand domain |
| `fuzzy-typosquat-hit` | Within `max_distance` edits of a protected brand |

`ScanResult` also carries `matched_brand`, `distance` and a `bloom_filtered` flag, and converts to
`bool` (`true` = flagged) for convenient checks.

---

## Repository Layout

```
TypoShield/
├── include/typoshield/
│   ├── levenshtein.hpp   # 2-row DP edit distance + prefix/suffix trimming
│   ├── bktree.hpp        # BK-tree: insert, radius query, top-k max-heap
│   ├── trie.hpp          # Case-insensitive Trie: exact, prefix, enumeration
│   ├── bloom.hpp         # 64-bit word bitset + FNV-1a / SplitMix64 double hashing
│   └── engine.hpp        # 3-stage pipeline, normalisation, scan statistics
├── src/main.cpp          # CLI (scan / batch, text or JSON output)
├── bench/simulation.cpp  # 20k-candidate benchmark + FN/FP audit
├── tests/                # Per-module unit + randomized stress tests
├── data/
│   ├── watchlist.txt     # Protected brands / domains
│   └── allowlist.txt     # Known-safe domains
├── CMakeLists.txt
├── Makefile
└── README.md
```

---

## Building

### Make (Linux / macOS, or `mingw32-make` on Windows)

```bash
cd TypoShield
mingw32-make all      # build CLI, benchmark and all tests into ./build
mingw32-make test     # run every test suite
mingw32-make bench    # run the 20k-candidate simulation
mingw32-make clean
```

### CMake

```bash
cd TypoShield
cmake -B build && cmake --build build
ctest --test-dir build --output-on-failure
```

### Compiler requirements

- C++14 or newer (`g++ -std=c++14 -O2 -Wall -Wextra -Wpedantic -Iinclude`)
- No third-party libraries — just the standard library.

The engine is **header-only**: drop `include/typoshield` into any project and `#include
"typoshield/engine.hpp"`.

---

## CLI Usage

Two subcommands: `scan` (inline candidates) and `batch` (newline-delimited file, or `-` for stdin).

```bash
# Scan domains directly; uses data/watchlist.txt and data/allowlist.txt when present
./build/typoshield scan paypa1.com paypal.com wikipedia.org --top-k 3

# Batch scan a file, emit JSON
./build/typoshield batch candidates.txt --watchlist data/watchlist.txt --json

# Read candidates from stdin
cat domains.txt | ./build/typoshield batch - --json

# Exit with code 2 if anything is flagged (useful in CI)
./build/typoshield scan paypa1.com --fail-on-hit
```

### Options

| Flag | Description |
|---|---|
| `--watchlist <file>` | Newline-delimited protected brands/domains |
| `--allowlist <file>` | Newline-delimited known-safe domains |
| `--max-dist <n>` | Maximum Levenshtein distance (default `2`) |
| `--top-k <k>` | Print up to K closest watchlist matches |
| `--json` | Machine-readable output |
| `--fail-on-hit` | Exit code `2` when any candidate is flagged |

**Text output**

```
paypa1.com                     fuzzy-typosquat-hit  brand=paypal.com distance=1
  top-k: paypal.com (d=1), google.com (d=4)
```

**JSON output**

```json
{
  "results": [
    {
      "candidate": "paypa1.com",
      "verdict": "fuzzy-typosquat-hit",
      "matched_brand": "paypal.com",
      "distance": 1,
      "top_k": [{ "brand": "paypal.com", "distance": 1 }]
    }
  ]
}
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (no hits, or `--fail-on-hit` not set) |
| `1` | Usage / file error |
| `2` | `--fail-on-hit` set and at least one candidate was flagged |

---

## Data Files

Both files use one entry per line; `#` starts a comment and blank lines are ignored. Entries are
normalised on load.

**`data/watchlist.txt`**

```
# Protected brand watchlist (one domain or brand token per line)
paypal.com
google.com
github.com
stripe.com
```

**`data/allowlist.txt`**

```
# Known-safe allowlist (one domain or token per line)
mybank.com
example.org
localhost
```

Precedence per candidate: **Bloom cache → allowlist → watchlist exact → BK-tree fuzzy → clean**.

---

## How Each Data Structure Works

### Levenshtein distance (`levenshtein.hpp`)

Standard edit distance (insert / delete / substitute) computed with two rolling rows.

- **Prefix/suffix trimming** removes characters identical at both ends before the DP, which shrinks the
  matrix without changing the result.
- Memory is **O(min(n, m))**; time is **O(n·m)** on the trimmed strings.
- Deliberately **not** Damerau-Levenshtein — see [Design Notes](#design-notes).

### BK-tree (`bktree.hpp`)

A metric tree where each node stores a value and children keyed by their edit distance to that value.

- **Insert** walks down comparing distances until an empty edge is found.
- **Radius query** visits a node, records it if `d ≤ max_distance`, and recurses only into children
  whose edge `k` satisfies `d − max_distance ≤ k ≤ d + max_distance`.
- **Top-K query** keeps a max-heap of size `k` and narrows the radius to the current worst distance.

### Trie (`trie.hpp`)

Case-insensitive prefix tree. Each node holds an `unordered_map<char, node>` and a `terminal` flag
(with the canonical spelling stored for reporting).

- `insert` / `exact_match` / `find_exact` are **O(L)**.
- `prefix_match` / `words_with_prefix` walk to a node then enumerate its subtree in sorted order.

### Bloom filter (`bloom.hpp`)

- A `BitArray` packs bits into 64-bit words (`words = ceil(bits / 64)`).
- Sizing follows the standard formulas:
  `m = ceil(−n · ln p / (ln 2)²)` and `k = round((m / n) · ln 2)`.
- Double hashing: `h_i(x) = (h1(x) + i·h2(x) + i²) mod m`, where `h1`/`h2` are SplitMix64-mixed
  FNV-1a hashes and `h2` is forced odd.
- `theoretical_false_positive_rate()` reports the expected FP rate for the current load.

---

## Complexity Summary

| Operation | Structure | Time | Notes |
|---|---|---|---|
| Normalise | — | O(L) | trim, lowercase, strip trailing dot |
| Cache check | Bloom + set | O(k) | k hash probes |
| Exact lookup | Trie | O(L) | one pass per string |
| Insert brand | BK-tree | ~O(log n) avg | distance comparisons |
| Fuzzy query | BK-tree | sub-linear in practice | triangle-inequality pruning |
| Top-K query | BK-tree + heap | sub-linear + O(log k) per candidate | radius shrinks as heap fills |
| Edit distance | DP | O(n·m) | O(min(n,m)) memory, trimmed |

---

## Tests

Five independent suites live in `tests/`, sharing a tiny assertion harness (`test_runner.hpp`):

| Suite | Covers |
|---|---|
| `test_levenshtein` | Known distances, symmetry, empty strings, trimming edge cases |
| `test_bktree` | Insert, radius queries, top-k ordering, pruning vs. brute force |
| `test_trie` | Exact, prefix, enumeration, case-insensitivity |
| `test_bloom` | No false negatives, FP rate bounds, clear/add semantics |
| `test_engine` | End-to-end verdicts, allowlist precedence, statistics counters |

```bash
mingw32-make test     # Make
ctest --test-dir build --output-on-failure   # CMake
```

The BK-tree and engine suites cross-check results against brute-force Levenshtein over randomized
inputs, catching pruning errors that hand-picked cases would miss.

---

## Benchmark & Audit

`bench/simulation.cpp` builds an engine over ~100 well-known brands and streams **20,000 candidates**:

- **85%** random synthetic words (true negatives),
- **5%** exact brand names (true positives),
- **10%** single-edit typos generated by substitution, deletion or insertion (true positives).

It reports throughput/latency and audits **false negatives** and **false positives**, which is the
property that matters most for a security filter.

```bash
mingw32-make bench
# or
./build/simulation
```

---

## Design Notes

- **Why plain Levenshtein, not Damerau-Levenshtein?**
  BK-tree pruning is only correct for a true metric. Plain Levenshtein satisfies the triangle
  inequality `d(x, z) ≤ d(x, y) + d(y, z)`; unrestricted edit distance with adjacent transpositions can
  violate it, which would silently break pruning and lose matches.
- **Why verify Bloom hits exactly?**
  A Bloom filter has false positives but no false negatives. By checking a positive against an exact
  set, the cache only ever *skips* strings that were genuinely cleared earlier — security is preserved.
- **Why a max-heap for top-K?**
  It keeps memory at O(k) and lets the BK-tree shrink its search radius as soon as `k` results exist,
  instead of collecting every match and sorting at the end.
- **Why normalise once?**
  All structures are case-insensitive by construction; normalising at the pipeline boundary keeps
  lookups consistent and cheap.

---

## Known Limitations

- **Embedded brand substrings are not detected.** Matching is whole-string only, so domains such as
  `secure-paypal-login.net` return `clean`. Catching these needs multi-pattern substring matching
  (e.g. Aho–Corasick) or token splitting, which is outside this version's scope.
- **No public-suffix/TLD awareness.** The whole string is compared, so TLD-swaps are only caught when
  they fall within the edit-distance budget.
- **Watchlist quality bounds recall.** Detection is only as good as the brands listed.
- **Single-process, in-memory.** The index is rebuilt from the watchlist at startup; there is no
  persistence layer.

---

## Roadmap Ideas

- Aho–Corasick or token-based substring detection for embedded brands.
- Homoglyph / IDN-Punycode normalisation (`аpple.com` with a Cyrillic `а`).
- TLD-aware scoring weighted by registration risk.
- Optional persistence/serialisation of the BK-tree and Bloom filter.
- Streaming daemon mode with a small HTTP API.

---

