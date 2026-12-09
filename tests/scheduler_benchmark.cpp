// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/server/scheduler.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>

using Clock = std::chrono::steady_clock;

struct Result {
    bool bot;
    double wait;
    double service;
    double latency;
};

class SharedPool {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<std::function<void()>> queue;
    std::vector<std::thread> workers;
    bool stopping = false;

public:
    SharedPool() {
        for (int i = 0; i < 6; ++i) {
            workers.emplace_back([this] {
                while (true) {
                    std::function<void()> fn;

                    {
                        std::unique_lock<std::mutex> lock(mu);

                        cv.wait(lock, [&] {
                            return stopping || !queue.empty();
                        });

                        if (stopping && queue.empty())
                            return;

                        fn = std::move(queue.front());
                        queue.pop_front();
                    }

                    fn();
                }
            });
        }
    }

    void submit(std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lock(mu);
            queue.push_back(std::move(fn));
        }

        cv.notify_one();
    }

    void stop() {
        {
            std::lock_guard<std::mutex> lock(mu);
            stopping = true;
        }

        cv.notify_all();

        for (auto& t : workers)
            if (t.joinable())
                t.join();
    }

    ~SharedPool() {
        stop();
    }
};

double ms(Clock::duration d) {
    return std::chrono::duration<double, std::milli>(d).count();
}

void runExperiment(bool separate, std::ofstream& csv) {
    std::vector<Result> results;
    std::mutex resultsMu;

    int rejected = 0;

    SharedPool shared;
    Scheduler scheduler(4, 2);

    auto experimentStart = Clock::now();

    for (int i = 0; i < 200; ++i) {
        bool bot = i % 5 == 0;

        auto submitted = Clock::now();

        auto fn = [&, bot, submitted] {
            auto start = Clock::now();

            std::this_thread::sleep_for(
                std::chrono::milliseconds(bot ? 250 : 10));

            auto end = Clock::now();

            std::lock_guard<std::mutex> lock(resultsMu);

            results.push_back({
                bot,
                ms(start - submitted),
                ms(end - start),
                ms(end - submitted)
            });
        };

        if (separate) {
            bool accepted = scheduler.submit({
                bot ? TaskType::AskBot : TaskType::Send,
                static_cast<uint32_t>(i + 1),
                {},
                static_cast<unsigned>(bot ? 250 : 10),
                fn
            });

            if (!accepted)
                ++rejected;
        } else {
            shared.submit(fn);
        }

        std::this_thread::sleep_for(
            std::chrono::milliseconds(2));
    }

    if (separate)
        scheduler.stop();
    else
        shared.stop();

    double elapsed = ms(Clock::now() - experimentStart);

    std::string mode = separate ? "Separate" : "Shared";

    std::cout << "\n=== " << mode << " Queue ===\n";
    std::cout << "Submitted: 200\n";
    std::cout << "Completed: " << results.size() << '\n';
    std::cout << "Rejected: " << rejected << '\n';
    std::cout << "Total runtime (ms): " << elapsed << '\n';

    for (bool bot : {false, true}) {
        double wait = 0;
        double service = 0;
        double latency = 0;
        std::vector<double> latencies;

        for (const auto& r : results) {
            if (r.bot != bot)
                continue;

            wait += r.wait;
            service += r.service;
            latency += r.latency;
            latencies.push_back(r.latency);
        }

        size_t n = latencies.size();

        if (!n)
            continue;

        std::sort(latencies.begin(), latencies.end());

        size_t p95Index = (95 * n + 99) / 100 - 1;
        double p95 = latencies[p95Index];

        std::string type = bot ? "Bot" : "Chat";

        std::cout << type << " completed: " << n << '\n';
        std::cout << type << " average wait: "
                  << wait / n << " ms\n";
        std::cout << type << " average service: "
                  << service / n << " ms\n";
        std::cout << type << " average latency: "
                  << latency / n << " ms\n";
        std::cout << type << " p95 latency: "
                  << p95 << " ms\n";

        csv << mode << ',' << type << ',' << n << ','
            << wait / n << ',' << service / n << ','
            << latency / n << ',' << p95 << ','
            << (bot ? 40 - n : 160 - n) << '\n';
    }
}

int main() {
    std::ofstream csv("results/scheduler_results.csv");

    if (!csv) {
        std::cerr << "Cannot create results file\n";
        return 1;
    }

    csv << "mode,type,completed,avg_wait_ms,"
           "avg_service_ms,avg_latency_ms,"
           "p95_latency_ms,rejected\n";

    std::cout << std::fixed << std::setprecision(3);

    runExperiment(false, csv);
    runExperiment(true, csv);

    std::cout << "\nBenchmark complete.\n";
    std::cout << "Results saved to results/scheduler_results.csv\n";
}
