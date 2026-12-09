// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/server/scheduler.h"

#include <cassert>
#include <atomic>
#include <future>
#include <iostream>

int main() {
    Scheduler scheduler(4, 2);

    std::atomic<int> chatDone{0};
    std::atomic<int> demotedDone{0};

    std::promise<void> release;
    auto gate = release.get_future().share();

    for (int i = 0; i < 2; ++i) {
        bool accepted = scheduler.submit({
            TaskType::Send,
            100,
            {},
            10,
            [&] {
                gate.wait();
                ++demotedDone;
            },
            true
        });

        assert(accepted);
    }

    bool third = scheduler.submit({
        TaskType::Send,
        100,
        {},
        10,
        [] {},
        true
    });

    assert(!third);

    std::cout << "PASS: Demoted task limit\n";
    std::cout << "PASS: BUSY backpressure\n";

    for (int i = 0; i < 20; ++i) {
        bool accepted = scheduler.submit({
            TaskType::Send,
            200,
            {},
            10,
            [&] { ++chatDone; },
            false
        });

        assert(accepted);
    }

    auto deadline = std::chrono::steady_clock::now()
                  + std::chrono::seconds(5);

    while (chatDone < 20 &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(10));
    }

    bool isolated =
        chatDone == 20 && demotedDone == 0;

    release.set_value();
    scheduler.stop();

    assert(isolated);
    assert(demotedDone == 2);

    std::cout << "PASS: Normal chat remains responsive\n";
    std::cout << "PASS: Demoted tasks completed\n";

    scheduler.printStats();

    std::cout << "\nAll demotion tests passed!\n";
    return 0;
}
