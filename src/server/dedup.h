// code project by isaiah heard and adam white
// person responsible: Adam White

// Duplicate-request table (design doc section 3). This gives at-most-once.
//
// Problem: the client sends SendMessage, the server posts it, but the reply
// gets lost. The client times out and retries. Without this table the server
// would post the message a second time.
//
// Fix: remember each request by (connection, request_id).
//   - first time we see it   -> New: run the handler, then call finish()
//   - handler already done   -> Done: just resend the saved reply
//   - handler still running  -> InProgress: ignore the retry, the real reply
//                               is on its way
//
// The table is bounded: we keep the last kPerConn requests per connection and
// forget anything older than kTtl. That is way longer than the client's whole
// retry window (~5 s), so a real retry always finds its entry.
//
// Week 1: one connection = one session, so the key uses the connection id.
#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "common/protocol.h"

namespace chat {

struct CachedReply {
    MsgType type = MsgType::Response;
    uint16_t proc_id = 0;
    std::vector<uint8_t> payload;
    bool sign = true;  // false only for the Login reply (the client has no key yet)
};

class DedupTable {
public:
    enum class State { New, InProgress, Done };

    static constexpr size_t kPerConn = 64;
    static constexpr std::chrono::seconds kTtl{60};

    // Marks the request as in progress if it is new. If it is Done, copies
    // the saved reply into `out`.
    State begin(uint64_t conn_id, uint32_t request_id, CachedReply* out);

    // Saves the reply for a request that finished.
    void finish(uint64_t conn_id, uint32_t request_id, CachedReply reply);

    // Drops everything for a connection that closed.
    void forget(uint64_t conn_id);

private:
    using Clock = std::chrono::steady_clock;
    struct Entry {
        bool done = false;
        CachedReply reply;
        Clock::time_point when;
    };
    struct PerConn {
        std::unordered_map<uint32_t, Entry> entries;
        std::deque<uint32_t> order;  // oldest request id at the front
    };

    void trim(PerConn& pc);

    std::mutex mu_;  // leaf lock: we never take another lock while holding it
    std::unordered_map<uint64_t, PerConn> table_;
};

}  // namespace chat
