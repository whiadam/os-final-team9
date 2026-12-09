// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <stdexcept>

template<typename Value, typename Key = uint32_t>
class HistoryCache {
    using Clock = std::chrono::steady_clock;

    struct Entry {
        Value value;
        Clock::time_point expires;
        typename std::list<Key>::iterator position;
    };

    std::size_t capacity_;
    std::chrono::milliseconds ttl_;

    std::list<Key> order_;

    std::unordered_map<
        Key, std::unique_ptr<Entry>
    > entries_;

    mutable std::mutex mutex_;

    std::atomic<std::size_t> hits_{0};
    std::atomic<std::size_t> misses_{0};
    std::atomic<std::size_t> evictions_{0};

public:
    HistoryCache(
        std::size_t capacity = 32,
        std::chrono::milliseconds ttl =
            std::chrono::seconds(30)
    ) : capacity_(capacity), ttl_(ttl) {
        if (capacity == 0)
            throw std::invalid_argument("Zero capacity");
    }

    std::optional<Value> get(const Key& key) {
        std::lock_guard<std::mutex> lock(mutex_);

        auto it = entries_.find(key);

        if (it == entries_.end()) {
            ++misses_;
            return std::nullopt;
        }

        if (Clock::now() >= it->second->expires) {
            order_.erase(it->second->position);
            entries_.erase(it);
            ++misses_;
            return std::nullopt;
        }

        order_.splice(
            order_.begin(),
            order_,
            it->second->position
        );

        ++hits_;
        return it->second->value;
    }

    void put(const Key& key, const Value& value) {
        std::lock_guard<std::mutex> lock(mutex_);

        auto it = entries_.find(key);

        if (it != entries_.end()) {
            it->second->value = value;
            it->second->expires = Clock::now() + ttl_;

            order_.splice(
                order_.begin(),
                order_,
                it->second->position
            );

            return;
        }

        if (entries_.size() >= capacity_) {
            Key oldest = order_.back();
            entries_.erase(oldest);
            order_.pop_back();
            ++evictions_;
        }

        order_.push_front(key);

        entries_[key] = std::make_unique<Entry>(
            Entry{
                value,
                Clock::now() + ttl_,
                order_.begin()
            }
        );
    }

    void invalidate(const Key& key) {
        std::lock_guard<std::mutex> lock(mutex_);

        auto it = entries_.find(key);

        if (it != entries_.end()) {
            order_.erase(it->second->position);
            entries_.erase(it);
        }
    }

    void printStats() const {
        std::lock_guard<std::mutex> lock(mutex_);

        std::cout << "\n=== Cache Statistics ===\n";
        std::cout << "Hits: " << hits_.load() << '\n';
        std::cout << "Misses: " << misses_.load() << '\n';
        std::cout << "Evictions: " << evictions_.load() << '\n';
        std::cout << "Cached entries: "
                  << entries_.size() << '\n';
    }
};
