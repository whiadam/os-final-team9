// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/server/scheduler.h"

#include <cassert>
#include <future>
#include <vector>
#include <chrono>
#include <iostream>

int main() {
    Scheduler scheduler(1, 2);

    std::promise<void> started;
    std::promise<void> release;

    auto gate = release.get_future().share();

    std::vector<int> order;

    assert(scheduler.submit({
        TaskType::Send, 1, {}, 10,
        [&] {
            started.set_value();
            gate.wait();
        }
    }));

    started.get_future().wait();

    assert(scheduler.submit({
        TaskType::Send, 2, {}, 10,
        [&] { order.push_back(1); }
    }));

    assert(scheduler.submit({
        TaskType::Send, 2, {}, 10,
        [&] { order.push_back(2); }
    }));

    std::this_thread::sleep_for(
        std::chrono::milliseconds(550));

    assert(scheduler.submit({
        TaskType::Send, 3, {}, 10,
        [&] { order.push_back(3); }
    }));

    release.set_value();
    scheduler.stop();

    assert((order == std::vector<int>{1, 2, 3}));

    std::cout << "PASS: Aging prioritizes older tasks\n";
    std::cout << "PASS: All queued tasks completed\n";

    scheduler.printStats();

    std::cout << "All aging tests passed!\n";
}
