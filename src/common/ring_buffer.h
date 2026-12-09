// code project by isaiah heard and adam white
// person responsible: Adam White

// Fixed-size circular buffer. Keeps only the newest N items: once it is full,
// adding a new item overwrites the oldest one. Used for per-group history.
// Not thread safe by itself. The group's lock protects it.
#pragma once

#include <array>
#include <cstddef>
#include <vector>

namespace chat {

template <class T, size_t N>
class RingBuffer {
public:
    void push(T item) {
        items_[head_] = std::move(item);
        head_ = (head_ + 1) % N;
        if (count_ < N) count_++;
    }

    // Oldest first.
    std::vector<T> toVector() const {
        std::vector<T> out;
        out.reserve(count_);
        size_t start = (head_ + N - count_) % N;
        for (size_t i = 0; i < count_; i++) out.push_back(items_[(start + i) % N]);
        return out;
    }

    size_t size() const { return count_; }

private:
    std::array<T, N> items_{};
    size_t head_ = 0;   // where the next item goes
    size_t count_ = 0;
};

}  // namespace chat
