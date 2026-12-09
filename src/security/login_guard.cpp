// code project by isaiah heard and adam white
// person responsible: Adam White

#include "security/login_guard.h"

#include <cmath>

namespace chat {

LoginGuard::LoginGuard(int max_failures, int lockout_sec, double ip_failures_per_min)
    : max_failures_(max_failures),
      lockout_(lockout_sec),
      ip_capacity_(ip_failures_per_min),
      ip_rate_(ip_failures_per_min / 60.0) {}

int LoginGuard::secondsBlocked(const std::string& username, const std::string& ip) {
    std::lock_guard<std::mutex> lk(mu_);
    auto now = Clock::now();

    auto acc = accounts_.find(username);
    if (acc != accounts_.end() && acc->second.locked_until > now) {
        auto left = std::chrono::duration_cast<std::chrono::seconds>(acc->second.locked_until - now);
        return static_cast<int>(left.count()) + 1;
    }

    auto ipIt = ip_failures_.find(ip);
    if (ipIt != ip_failures_.end()) {
        double wait = ipIt->second.waitSeconds();
        if (wait > 0) return static_cast<int>(std::ceil(wait));
    }
    return 0;
}

void LoginGuard::recordFailure(const std::string& username, const std::string& ip) {
    std::lock_guard<std::mutex> lk(mu_);
    Account& a = accounts_[username];
    if (++a.failures >= max_failures_) {
        a.locked_until = Clock::now() + lockout_;
        a.failures = 0;
    }
    auto it = ip_failures_.find(ip);
    if (it == ip_failures_.end()) it = ip_failures_.emplace(ip, TokenBucket(ip_capacity_, ip_rate_)).first;
    it->second.take();  // each failure uses up one of this IP's tokens
}

void LoginGuard::recordSuccess(const std::string& username) {
    std::lock_guard<std::mutex> lk(mu_);
    accounts_.erase(username);
}

}  // namespace chat
