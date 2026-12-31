// SPDX-License-Identifier: BSD-2-Clause-Patent
// Thread-safe bounded LRU in-memory cache for NativeAdrenoMetalV2 (MSL->MTLB, AIR->IR3, PSO templates).
// Eliminates repeated APFS+XTS disk reads, SHA-256 re-verification, and strict-Seatbelt recompiles
// while keeping memory strictly capped by both entry count and byte budget.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <list>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace nm::mem_cache {

struct Key32 {
    std::array<uint8_t, 32> bytes{};
    bool operator==(const Key32 &o) const noexcept { return bytes == o.bytes; }
};

struct Key32Hash {
    size_t operator()(const Key32 &k) const noexcept {
        uint64_t h0 = 0, h1 = 0;
        std::memcpy(&h0, k.bytes.data(), 8);
        std::memcpy(&h1, k.bytes.data() + 8, 8);
        return static_cast<size_t>(h0 ^ (h1 * 0x9e3779b97f4a7c15ULL));
    }
};

struct ChipKey32 {
    uint32_t chip_id = 0u;
    std::array<uint8_t, 32> bytes{};
    bool operator==(const ChipKey32 &o) const noexcept {
        return chip_id == o.chip_id && bytes == o.bytes;
    }
};

struct ChipKey32Hash {
    size_t operator()(const ChipKey32 &k) const noexcept {
        uint64_t h0 = 0, h1 = 0;
        std::memcpy(&h0, k.bytes.data(), 8);
        std::memcpy(&h1, k.bytes.data() + 8, 8);
        return static_cast<size_t>(h0 ^ (h1 * 0x9e3779b97f4a7c15ULL) ^
                                   (static_cast<uint64_t>(k.chip_id) * 0xbf58476d1ce4e5b9ULL));
    }
};

struct ShaderBinKey {
    std::array<uint8_t, 32> ir3_sha256{};
    uint64_t code_bytes = 0ULL;
    uint64_t imm_bytes = 0ULL;
    uint64_t imm_hash_lo = 0ULL;
    uint64_t imm_hash_hi = 0ULL;
    uint64_t epoch = 0ULL;
    bool operator==(const ShaderBinKey &o) const noexcept {
        return epoch == o.epoch &&
               code_bytes == o.code_bytes &&
               imm_bytes == o.imm_bytes &&
               imm_hash_lo == o.imm_hash_lo &&
               imm_hash_hi == o.imm_hash_hi &&
               ir3_sha256 == o.ir3_sha256;
    }
};

struct ShaderBinKeyHash {
    size_t operator()(const ShaderBinKey &k) const noexcept {
        uint64_t h0 = 0, h1 = 0;
        std::memcpy(&h0, k.ir3_sha256.data(), 8);
        std::memcpy(&h1, k.ir3_sha256.data() + 8, 8);
        uint64_t h = h0 ^ (h1 * 0x9e3779b97f4a7c15ULL);
        h ^= k.code_bytes * 0xbf58476d1ce4e5b9ULL;
        h ^= (k.imm_bytes ^ k.imm_hash_lo) * 0x94d049bb133111ebULL;
        h ^= (k.imm_hash_hi ^ k.epoch) * 0x517cc1b727220a95ULL;
        return static_cast<size_t>(h ^ (h >> 32u));
    }
};

template <typename Key, typename Value, typename Hash>
class ByteLru {
public:
    ByteLru(size_t max_entries, size_t max_bytes)
        : max_entries_(max_entries), max_bytes_(max_bytes) {}

    bool get(const Key &key, Value &out_val) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = map_.find(key);
        if (it == map_.end()) {
            return false;
        }
        order_.splice(order_.begin(), order_, it->second);
        out_val = it->second->val;
        return true;
    }

    void put(const Key &key, Value val, size_t cost_bytes) {
        if (max_entries_ == 0u || max_bytes_ == 0u || cost_bytes > max_bytes_) {
            return;
        }
        const size_t eff_cost = (cost_bytes > 0u) ? cost_bytes : 1u;
        // Release evicted values outside the lock in case destructors do work.
        std::list<Node> evicted;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = map_.find(key);
            if (it != map_.end()) {
                total_bytes_ -= it->second->cost;
                it->second->val = std::move(val);
                it->second->cost = eff_cost;
                total_bytes_ += eff_cost;
                order_.splice(order_.begin(), order_, it->second);
            } else {
                order_.push_front(Node{key, std::move(val), eff_cost});
                map_.emplace(order_.front().key, order_.begin());
                total_bytes_ += eff_cost;
            }
            while ((order_.size() > max_entries_ || total_bytes_ > max_bytes_) && !order_.empty()) {
                auto last = std::prev(order_.end());
                total_bytes_ -= last->cost;
                map_.erase(last->key);
                evicted.splice(evicted.end(), order_, last);
            }
        }
    }

    void trim_to(size_t keep_entries) {
        std::list<Node> evicted;
        {
            std::lock_guard<std::mutex> lk(mu_);
            while (order_.size() > keep_entries && !order_.empty()) {
                auto last = std::prev(order_.end());
                total_bytes_ -= last->cost;
                map_.erase(last->key);
                evicted.splice(evicted.end(), order_, last);
            }
        }
    }

    void clear() {
        std::list<Node> evicted;
        {
            std::lock_guard<std::mutex> lk(mu_);
            map_.clear();
            total_bytes_ = 0u;
            evicted.splice(evicted.end(), order_);
        }
    }

    template <class Fn>
    void for_each(Fn &&fn) const {
        std::vector<Value> snap;
        {
            std::lock_guard<std::mutex> lk(mu_);
            snap.reserve(order_.size());
            for (const auto &n : order_) snap.push_back(n.val);
        }
        for (const auto &v : snap) fn(v);
    }

    size_t size() const {
        std::lock_guard<std::mutex> lk(mu_);
        return order_.size();
    }

    size_t bytes() const {
        std::lock_guard<std::mutex> lk(mu_);
        return total_bytes_;
    }

private:
    struct Node {
        Key key;
        Value val;
        size_t cost = 0u;
    };

    size_t max_entries_ = 0u;
    size_t max_bytes_ = 0u;
    size_t total_bytes_ = 0u;
    mutable std::mutex mu_;
    std::list<Node> order_;
    std::unordered_map<Key, typename std::list<Node>::iterator, Hash> map_;
};

} // namespace nm::mem_cache
