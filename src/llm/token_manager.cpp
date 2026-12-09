// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "token_manager.h"

#include <cstdio>
#include <utility>

namespace chat {

TokenManager::TokenManager(
    Provider provider,
    std::chrono::seconds lifetime
)
    : provider_(provider ? std::move(provider)
                         : loadGoogleToken),
      lifetime_(lifetime) {}

TokenManager::~TokenManager() {
    stop();
}

std::string TokenManager::loadGoogleToken() {
    FILE* pipe = popen(
        "timeout 15s gcloud auth application-default "
        "print-access-token 2>/dev/null",
        "r"
    );

    if (!pipe) return "";

    char buffer[512];
    std::string token;

    while (fgets(buffer, sizeof(buffer), pipe)) {
        token += buffer;

        if (token.size() > 16384) {
            pclose(pipe);
            return "";
        }
    }

    int status = pclose(pipe);

    if (status != 0) return "";

    while (!token.empty() &&
           (token.back() == '\n' ||
            token.back() == '\r' ||
            token.back() == ' ')) {
        token.pop_back();
    }

    if (token.find_first_of("\r\n\t ") !=
        std::string::npos) {
        return "";
    }

    return token;
}

bool TokenManager::refresh() {
    std::lock_guard<std::mutex> refreshLock(refresh_mu_);

    std::string fresh;

    try {
        fresh = provider_();
    } catch (...) {
        return false;
    }

    if (fresh.empty()) return false;

    std::unique_lock<std::shared_mutex> lock(token_mu_);

    token_ = std::move(fresh);

    expires_ =
        std::chrono::steady_clock::now() + lifetime_;

    return true;
}

std::string TokenManager::getToken() const {
    std::shared_lock<std::shared_mutex> lock(token_mu_);

    if (std::chrono::steady_clock::now() >= expires_)
        return "";

    return token_;
}

void TokenManager::start() {
    if (running_.exchange(true)) return;

    worker_ = std::thread([this]() {
        while (running_) {
            bool success = refresh();

            auto delay = success
                ? lifetime_ * 9 / 10
                : std::chrono::seconds(10);

            std::unique_lock<std::mutex> lock(wait_mu_);

            cv_.wait_for(lock, delay, [this]() {
                return !running_.load();
            });
        }
    });
}

void TokenManager::stop() {
    {
        std::lock_guard<std::mutex> lock(wait_mu_);
        running_ = false;
    }

    cv_.notify_all();

    if (worker_.joinable())
        worker_.join();
}

}
