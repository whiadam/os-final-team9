// Client side of the RPC layer (design doc section 3).
//
// call() is what every stub uses:
//   1. pick a fresh request_id
//   2. send the request frame
//   3. sleep on a future until the receiver thread hands us the reply with
//      the same request_id, or until the timeout runs out
//   4. on timeout, wait a bit (backoff) and resend with the SAME request_id
//      but a NEW seq_num. The server's dedup table spots the repeat.
//
// A separate receiver thread reads every frame from the server. RESPONSE and
// ERROR frames go to whoever is waiting on that request_id. PUSH frames
// (new chat messages) go to the push callback.
#pragma once

#include <atomic>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "common/protocol.h"

namespace chat {

// Thrown by call() when the server answers with ERROR, or when every retry
// timed out (code = kErrTimeout).
struct RpcError : std::runtime_error {
    RpcError(uint16_t code, const std::string& msg)
        : std::runtime_error(std::string(errorName(code)) + ": " + msg), code(code) {}
    uint16_t code;
};

struct RpcOptions {
    int timeout_ms = 3000;   // how long to wait for each try
    int max_retries = 3;     // extra tries after the first one
    int backoff_ms = 250;    // first backoff; doubles every retry
};

class RpcClient {
public:
    using PushHandler = std::function<void(const Frame&)>;

    explicit RpcClient(RpcOptions opts = {}) : opts_(opts) {}
    ~RpcClient();

    bool connect(const std::string& host, int port);
    void close();
    bool connected() const { return fd_ >= 0 && !dead_; }

    void onPush(PushHandler h) { push_handler_ = std::move(h); }

    // Sends a request and waits for its reply payload. Throws RpcError.
    std::vector<uint8_t> call(uint16_t proc_id, const std::vector<uint8_t>& args);

    // Counters so tests and the demo can show retries happening.
    int retriesSent() const { return retries_sent_; }

private:
    void receiverLoop();
    bool sendRequest(uint32_t request_id, uint16_t proc_id, const std::vector<uint8_t>& args);

    RpcOptions opts_;
    int fd_ = -1;
    std::atomic<bool> dead_{false};
    std::thread receiver_;
    PushHandler push_handler_;

    std::mutex send_mu_;  // one frame at a time on the socket, seq_num in order
    uint32_t next_seq_ = 1;
    std::atomic<uint32_t> next_request_id_{1};

    std::mutex pending_mu_;
    std::map<uint32_t, std::promise<Frame>> pending_;  // request_id -> waiter

    std::atomic<int> retries_sent_{0};
};

}  // namespace chat
