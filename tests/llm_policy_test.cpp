// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/llm/token_manager.h"
#include "../src/llm/request_policy.h"

#include <atomic>
#include <chrono>
#include <iostream>
#include <thread>

int main() {
    int failures = 0;

    auto check = [&](bool passed, const char* name) {
        std::cout << (passed ? "PASS: " : "FAIL: ")
                  << name << '\n';

        if (!passed) ++failures;
    };

    check(chat::shouldRetry(429), "Retry HTTP 429");
    check(chat::shouldRetry(500), "Retry HTTP 500");
    check(chat::shouldRetry(503), "Retry HTTP 503");

    check(!chat::shouldRetry(400), "No retry HTTP 400");
    check(!chat::shouldRetry(401), "No retry HTTP 401");
    check(!chat::shouldRetry(403), "No retry HTTP 403");

    int first = chat::retryDelayMs(0);
    int second = chat::retryDelayMs(1);
    int third = chat::retryDelayMs(2);

    check(first >= 250 && first <= 350,
          "Retry jitter within bounds");

    check(first < second && second < third,
          "Exponential backoff");

    chat::TokenBucket bucket(2.0, 10.0);

    check(bucket.allow(), "First request accepted");
    check(bucket.allow(), "Second request accepted");
    check(!bucket.allow(), "Rate limit enforced");

    std::this_thread::sleep_for(
        std::chrono::milliseconds(150)
    );

    check(bucket.allow(), "Token bucket refills");

    std::atomic<int> refreshes{0};

    chat::TokenManager manager(
        [&]() {
            ++refreshes;
            return std::string("mock-test-token");
        },
        std::chrono::seconds(2)
    );

    check(manager.refresh(), "Token refresh");
    check(!manager.getToken().empty(),
          "Thread-safe token retrieval");

    manager.start();

    auto deadline = std::chrono::steady_clock::now()
        + std::chrono::seconds(5);

    while (refreshes.load() < 3 &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(50)
        );
    }

    manager.stop();

    check(refreshes.load() >= 3,
          "Background token refresh");

    std::this_thread::sleep_for(
        std::chrono::milliseconds(2100)
    );

    check(manager.getToken().empty(),
          "Expired token rejected");

    std::cout << "\nTotal failures: "
              << failures << '\n';

    return failures == 0 ? 0 : 1;
}
