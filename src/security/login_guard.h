// code project by isaiah heard and adam white
// person responsible: Adam White

// Brute force protection for logins (design doc section 4, attack 6).
//
// Two rules:
//   1. Per username: after 5 wrong passwords in a row, that account is locked
//      for 60 seconds. Even the RIGHT password is refused while locked, so a
//      guesser can't tell when they hit it.
//   2. Per IP address: at most 10 failed logins per minute (token bucket). This
//      stops one machine from guessing a little on many different accounts.
// Both are checked BEFORE the slow Argon2 check, so a flood of bad logins
// can't burn all our CPU either.
#pragma once

#include <chrono>
#include <mutex>
#include <string>
#include <unordered_map>

#include "security/rate_limit.h"

namespace chat {

class LoginGuard {
public:
    LoginGuard(int max_failures = 5, int lockout_sec = 60, double ip_failures_per_min = 10);

    // 0 if this login may be tried. Otherwise how many seconds to wait.
    int secondsBlocked(const std::string& username, const std::string& ip);

    void recordFailure(const std::string& username, const std::string& ip);
    void recordSuccess(const std::string& username);

private:
    using Clock = std::chrono::steady_clock;
    struct Account {
        int failures = 0;
        Clock::time_point locked_until{};
    };

    int max_failures_;
    std::chrono::seconds lockout_;
    double ip_capacity_, ip_rate_;

    std::mutex mu_;  // leaf lock
    std::unordered_map<std::string, Account> accounts_;
    std::unordered_map<std::string, TokenBucket> ip_failures_;
};

}  // namespace chat
