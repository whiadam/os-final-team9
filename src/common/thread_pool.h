// code project by isaiah heard and adam white
// person responsible: Adam White

// A simple fixed-size thread pool.
//
// Workers sleep on a condition variable until a job shows up in the queue.
// submit() adds a job and wakes one worker. stop() tells everyone to finish
// and joins the threads. In Week 2 the scheduler (Q0/Q1) replaces this plain
// FIFO queue.
#pragma once

#include <condition_variable>
#include <functional>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

namespace chat {

class ThreadPool {
public:
    explicit ThreadPool(size_t n) {
        for (size_t i = 0; i < n; i++) {
            workers_.emplace_back([this] { workerLoop(); });
        }
    }

    ~ThreadPool() { stop(); }

    void submit(std::function<void()> job) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stopping_) return;
            jobs_.push(std::move(job));
        }
        cv_.notify_one();
    }

    // Lets the jobs already queued finish, then joins every worker.
    void stop() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stopping_) return;
            stopping_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_) {
            if (t.joinable()) t.join();
        }
    }

private:
    void workerLoop() {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this] { return stopping_ || !jobs_.empty(); });
                if (jobs_.empty()) return;  // stopping and nothing left
                job = std::move(jobs_.front());
                jobs_.pop();
            }
            job();  // run the job WITHOUT holding the lock
        }
    }

    std::mutex mu_;
    std::condition_variable cv_;
    std::queue<std::function<void()>> jobs_;
    std::vector<std::thread> workers_;
    bool stopping_ = false;
};

}  // namespace chat
