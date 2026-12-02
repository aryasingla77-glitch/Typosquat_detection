#ifndef TYPOSHIELD_BLOOM_HPP
#define TYPOSHIELD_BLOOM_HPP

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace typoshield {

inline std::uint64_t fnv1a_64(
    const std::uint8_t* data,
    std::size_t len,
    std::uint64_t seed = 0xCBF29CE484222325ull
) {
    std::uint64_t hash = seed;
    for (std::size_t i = 0; i < len; ++i) {
        hash ^= data[i];
        hash *= 0x100000001B3ull;
    }
    return hash;
}

inline std::uint64_t splitmix64(std::uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

class BitArray {
public:
    explicit BitArray(std::size_t bits)
        : nbits_(bits)
        , words_((bits + 63) / 64)
        , data_(words_, 0)
    {
        if (bits == 0) {
            throw std::invalid_argument("BitArray bits must be positive");
        }
    }

    void set(std::size_t pos) {
        data_[pos >> 6] |= (1ull << (pos & 63));
    }

    bool get(std::size_t pos) const {
        return ((data_[pos >> 6] >> (pos & 63)) & 1ull) != 0;
    }

    void clear() {
        std::fill(data_.begin(), data_.end(), 0ull);
    }

    std::size_t size() const { return nbits_; }

private:
    std::size_t nbits_;
    std::size_t words_;
    std::vector<std::uint64_t> data_;
};

// Bloom filter backed by a 64-bit word bitset and enhanced double hashing:
//     h_i(x) = (h1(x) + i * h2(x) + i * i) mod m
class BloomFilter {
public:
    BloomFilter(std::size_t capacity = 10000, double false_positive_rate = 0.01) {
        if (capacity == 0) {
            throw std::invalid_argument("BloomFilter capacity must be positive");
        }
        if (!(false_positive_rate > 0.0 && false_positive_rate < 1.0)) {
            throw std::invalid_argument("BloomFilter false_positive_rate must be in (0, 1)");
        }

        const double ln2 = std::log(2.0);
        std::size_t m = static_cast<std::size_t>(
            std::ceil(-static_cast<double>(capacity) * std::log(false_positive_rate) / (ln2 * ln2)));
        if (m < 1) m = 1;

        int k = static_cast<int>(
            std::llround((static_cast<double>(m) / static_cast<double>(capacity)) * ln2));
        if (k < 1) k = 1;

        bits_.reset(new BitArray(m));
        k_ = k;
        count_ = 0;
    }

    void add(const std::string& item) {
        const auto* data = reinterpret_cast<const std::uint8_t*>(item.data());
        const std::size_t len = item.size();
        const std::uint64_t h1 = splitmix64(fnv1a_64(data, len));
        // Force h2 odd so probes do not collapse when m is a power of two.
        const std::uint64_t h2 = splitmix64(fnv1a_64(data, len, 0x517CC1B727220A95ull)) | 1ull;

        const std::size_t m = bits_->size();
        for (int i = 0; i < k_; ++i) {
            const std::uint64_t ui = static_cast<std::uint64_t>(i);
            const std::size_t pos = static_cast<std::size_t>((h1 + ui * h2 + ui * ui) % m);
            bits_->set(pos);
        }
        ++count_;
    }

    bool contains(const std::string& item) const {
        const auto* data = reinterpret_cast<const std::uint8_t*>(item.data());
        const std::size_t len = item.size();
        const std::uint64_t h1 = splitmix64(fnv1a_64(data, len));
        const std::uint64_t h2 = splitmix64(fnv1a_64(data, len, 0x517CC1B727220A95ull)) | 1ull;

        const std::size_t m = bits_->size();
        for (int i = 0; i < k_; ++i) {
            const std::uint64_t ui = static_cast<std::uint64_t>(i);
            const std::size_t pos = static_cast<std::size_t>((h1 + ui * h2 + ui * ui) % m);
            if (!bits_->get(pos)) return false;
        }
        return true;
    }

    void clear() {
        bits_->clear();
        count_ = 0;
    }

    std::size_t count() const { return count_; }
    std::size_t bit_size() const { return bits_->size(); }
    int num_hashes() const { return k_; }

    double theoretical_false_positive_rate() const {
        if (count_ == 0) return 0.0;
        const double m = static_cast<double>(bits_->size());
        const double kn = static_cast<double>(k_) * static_cast<double>(count_);
        return std::pow(1.0 - std::pow(1.0 - 1.0 / m, kn), static_cast<double>(k_));
    }

private:
    std::unique_ptr<BitArray> bits_;
    int k_;
    std::size_t count_;
};

} // namespace typoshield

#endif // TYPOSHIELD_BLOOM_HPP
