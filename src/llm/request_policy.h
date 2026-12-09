// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#pragma once

#include <algorithm>
#include <chrono>
#include <mutex>
#include <random>

namespace chat {

class TokenBucket {
public:
    TokenBucket(double capacity, double refill_per_sec)
        : capacity_(capacity),
          refill_(refill_per_sec),
          tokens_(capacity),
          last_(std::chrono::steady_clock::now()) {}

    bool allow() {
        std::lock_guard<std::mutex> lock(mu_);

        auto now = std::chrono::steady_clock::now();

        double elapsed =
            std::chrono::duration<double>(
                now - last_
            ).count();

        tokens_ = std::min(
            capacity_,
            tokens_ + elapsed * refill_
        );

        last_ = now;

        if (tokens_ < 1.0)
            return false;

        tokens_ -= 1.0;
        return true;
    }

private:
    double capacity_;
    double refill_;
    double tokens_;

    std::chrono::steady_clock::time_point last_;
    std::mutex mu_;
};

inline bool shouldRetry(long status) {
    return status == 429 ||
           (status >= 500 && status <= 599);
}

inline int retryDelayMs(unsigned attempt) {
    unsigned exponent = std::min(attempt, 4u);

    int base = 250 * (1 << exponent);

    thread_local std::mt19937 rng(
        std::random_device{}()
    );

    std::uniform_int_distribution<int> jitter(0, 100);

    return base + jitter(rng);
}

}
