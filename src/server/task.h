// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#pragma once

#include <chrono>
#include <cstdint>
#include <functional>

enum class TaskType {
    Login,
    Join,
    Send,
    List,
    AskBot,
    Summarize
};

struct Task {
    TaskType type;
    uint32_t userId;

    std::chrono::steady_clock::time_point enqueueTime;

    unsigned estimatedCost;

    std::function<void()> fn;
    bool demoted = false;
};
