// code project by isaiah heard and adam white
// person responsible: Adam White

// Token bucket rate limiting (design doc section 4).
//
// Picture a bucket that holds `capacity` tokens and refills at `rate` tokens
// per second. Each action takes one token. If the bucket is empty, the action
// is refused. Short bursts are fine (up to `capacity`), but the long-run
// average can't go over `rate`.
#pragma once

#include <algorithm>
#include <chrono>
#include <mutex>
#include <string>
#include <unordered_map>

namespace chat {

class TokenBucket {
public:
    TokenBucket(double capacity, double rate) : capacity_(capacity), rate_(rate), tokens_(capacity) {}

    bool take() {
        refill();
        if (tokens_ < 1.0) return false;
        tokens_ -= 1.0;
        return true;
    }

    // Seconds until one token is available again.
    double waitSeconds() {
        refill();
        return tokens_ >= 1.0 ? 0.0 : (1.0 - tokens_) / rate_;
    }

private:
    void refill() {
        auto now = std::chrono::steady_clock::now();
        double secs = std::chrono::duration<double>(now - last_).count();
        last_ = now;
        tokens_ = std::min(capacity_, tokens_ + secs * rate_);
    }

    double capacity_, rate_, tokens_;
    std::chrono::steady_clock::time_point last_ = std::chrono::steady_clock::now();
};

// One bucket per key (a username or an IP address). Thread safe.
class KeyedLimiter {
public:
    KeyedLimiter(double capacity, double rate) : capacity_(capacity), rate_(rate) {}

    bool allow(const std::string& key) {
        std::lock_guard<std::mutex> lk(mu_);  // leaf lock
        auto it = buckets_.find(key);
        if (it == buckets_.end()) it = buckets_.emplace(key, TokenBucket(capacity_, rate_)).first;
        return it->second.take();
    }

private:
    double capacity_, rate_;
    std::mutex mu_;
    std::unordered_map<std::string, TokenBucket> buckets_;
};

}  // namespace chat
