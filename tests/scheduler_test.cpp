// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/server/scheduler.h"

#include <cassert>
#include <chrono>
#include <thread>
#include <atomic>
#include <iostream>
#include <future>

int main() {
    Scheduler scheduler(4, 2);

    std::atomic<int> chatDone{0};
    std::atomic<int> botDone{0};

    std::promise<void> release;
    auto gate = release.get_future().share();

    for (int i = 0; i < 2; ++i) {
        bool accepted = scheduler.submit({
            TaskType::AskBot,
            1,
            {},
            500,
            [&] {
                gate.wait();
                ++botDone;
            }
        });

        assert(accepted);
    }

    bool third = scheduler.submit({
        TaskType::AskBot,
        1,
        {},
        500,
        [] {}
    });

    assert(!third);

    std::cout << "PASS: Per-user bot limit\n";

    for (int i = 0; i < 100; ++i) {
        bool accepted = scheduler.submit({
            TaskType::Send,
            static_cast<uint32_t>(i % 10),
            {},
            10,
            [&] {
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(10));
                ++chatDone;
            }
        });

        assert(accepted);
    }

    auto deadline = std::chrono::steady_clock::now()
                  + std::chrono::seconds(5);

    while (chatDone < 100 &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(10));
    }

    bool isolated = chatDone == 100 && botDone == 0;

    release.set_value();
    scheduler.stop();

    assert(isolated);
    assert(chatDone == 100);
    assert(botDone == 2);

    std::cout << "PASS: Separate worker pools\n";
    std::cout << "PASS: Chat tasks completed\n";
    std::cout << "PASS: Bot tasks completed\n";

    scheduler.printStats();

    std::cout << "\nAll scheduler tests passed!\n";
    return 0;
}
