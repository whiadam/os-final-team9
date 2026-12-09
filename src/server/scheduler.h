// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include <algorithm>
#pragma once

#include "task.h"
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <thread>
#include <vector>
#include <atomic>
#include <iostream>
#include <stdexcept>

class Scheduler {
private:
    using Clock = std::chrono::steady_clock;

    std::map<uint32_t, std::deque<Task>> q0;
    std::deque<uint32_t> rotation;
    std::deque<Task> q1;

    std::mutex mu;
    std::condition_variable cv;

    std::vector<std::thread> workers;
    bool stopping = false;

    size_t chatQueued = 0;

    static constexpr size_t CHAT_LIMIT = 256;
    static constexpr size_t BOT_LIMIT = 32;
    static constexpr auto AGING_THRESHOLD =
        std::chrono::milliseconds(500);

    std::atomic<uint64_t> agedTasks{0};

    std::map<uint32_t, size_t> botOutstanding;

    std::atomic<uint64_t> completed{0};
    std::atomic<uint64_t> rejected{0};
    std::atomic<uint64_t> demotedTasks{0};
    std::atomic<uint64_t> waitUs{0};
    std::atomic<uint64_t> serviceUs{0};

    void worker(bool bot) {
        while (true) {
            Task task;

            {
                std::unique_lock<std::mutex> lock(mu);

                cv.wait(lock, [&] {
                    return stopping ||
                        (bot ? !q1.empty()
                             : !rotation.empty());
                });

                bool empty = bot ? q1.empty()
                                 : rotation.empty();

                if (stopping && empty)
                    return;

                if (bot) {
                    task = std::move(q1.front());
                    q1.pop_front();
                } else {
                    uint32_t id = rotation.front();

                    auto now = Clock::now();
                    auto oldest = now;
                    bool aged = false;

                    for (uint32_t candidate : rotation) {
                        auto queued =
                            q0.at(candidate).front().enqueueTime;

                        if (now - queued >= AGING_THRESHOLD &&
                            queued < oldest) {
                            oldest = queued;
                            id = candidate;
                            aged = true;
                        }
                    }

                    if (aged)
                        ++agedTasks;

                    auto pos = std::find(
                        rotation.begin(), rotation.end(), id);

                    rotation.erase(pos);

                    auto& queue = q0.at(id);

                    task = std::move(queue.front());
                    queue.pop_front();
                    --chatQueued;

                    if (!queue.empty())
                        rotation.push_back(id);
                    else
                        q0.erase(id);
                }
            }

            auto start = Clock::now();

            waitUs += std::chrono::duration_cast<
                std::chrono::microseconds>(
                    start - task.enqueueTime).count();

            try {
                task.fn();
            } catch (...) {
                std::cerr << "Task execution failed\n";
            }

            serviceUs += std::chrono::duration_cast<
                std::chrono::microseconds>(
                    Clock::now() - start).count();

            ++completed;

            if (bot) {
                std::lock_guard<std::mutex> lock(mu);

                auto it = botOutstanding.find(task.userId);

                if (it != botOutstanding.end() &&
                    --it->second == 0)
                    botOutstanding.erase(it);
            }
        }
    }

public:
    Scheduler(size_t chatWorkers = 4,
              size_t botWorkers = 2) {

        if (!chatWorkers || !botWorkers)
            throw std::invalid_argument("Zero workers");

        try {
            for (size_t i = 0; i < chatWorkers; ++i)
                workers.emplace_back([this] {
                    worker(false);
                });

            for (size_t i = 0; i < botWorkers; ++i)
                workers.emplace_back([this] {
                    worker(true);
                });
        } catch (...) {
            stop();
            throw;
        }
    }

    ~Scheduler() {
        stop();
    }

    bool submit(Task task) {
        std::lock_guard<std::mutex> lock(mu);

        if (stopping || !task.fn)
            return false;

        task.enqueueTime = Clock::now();

        bool bot = task.type == TaskType::AskBot ||
                   task.type == TaskType::Summarize ||
                   task.demoted;

        if (bot) {
            auto it = botOutstanding.find(task.userId);

            if (q1.size() >= BOT_LIMIT ||
                (it != botOutstanding.end() &&
                 it->second >= 2)) {
                ++rejected;
                return false;
            }

            ++botOutstanding[task.userId];
            if (task.demoted)
                ++demotedTasks;
            q1.push_back(std::move(task));
        } else {
            if (chatQueued >= CHAT_LIMIT) {
                ++rejected;
                return false;
            }

            uint32_t id = task.userId;

            if (q0.find(id) == q0.end())
                rotation.push_back(id);

            q0[id].push_back(std::move(task));
            ++chatQueued;
        }

        cv.notify_all();
        return true;
    }

    void stop() {
        {
            std::lock_guard<std::mutex> lock(mu);
            stopping = true;
        }

        cv.notify_all();

        for (auto& thread : workers)
            if (thread.joinable())
                thread.join();
    }

    void printStats() const {
        uint64_t n = completed.load();
        std::cout << "Demoted tasks: "
                  << demotedTasks.load() << '\n';
        std::cout << "Aged tasks: " << agedTasks.load() << '\n';

        std::cout << "\n=== Scheduler Statistics ===\n";
        std::cout << "Completed: " << n << '\n';
        std::cout << "Rejected: " << rejected.load() << '\n';

        std::cout << "Average wait (ms): "
                  << (n ? waitUs.load() / (1000.0 * n) : 0)
                  << '\n';

        std::cout << "Average service (ms): "
                  << (n ? serviceUs.load() / (1000.0 * n) : 0)
                  << '\n';
    }
};
