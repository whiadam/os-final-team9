// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>

namespace chat {

class TokenManager {
public:
    using Provider = std::function<std::string()>;

    explicit TokenManager(
        Provider provider = {},
        std::chrono::seconds lifetime =
            std::chrono::seconds(3000)
    );

    ~TokenManager();

    void start();
    void stop();

    std::string getToken() const;
    bool refresh();

    static std::string loadGoogleToken();

private:
    Provider provider_;
    std::chrono::seconds lifetime_;

    mutable std::shared_mutex token_mu_;
    std::mutex refresh_mu_;
    std::string token_;

    std::chrono::steady_clock::time_point expires_{};

    std::atomic<bool> running_{false};
    std::thread worker_;
    std::mutex wait_mu_;
    std::condition_variable cv_;
};

}
