// code project by isaiah heard and adam white
// person responsible: Adam White

// Client side of the RPC layer (design doc section 3).
//
// call() is what every stub uses:
//   1. pick a fresh request_id
//   2. send the request frame (signed with the session key after login)
//   3. sleep on a future until the receiver thread hands us the reply with
//      the same request_id, or until the timeout runs out
//   4. on timeout, wait a bit (backoff) and resend with the SAME request_id
//      but a NEW seq_num. The server's dedup table spots the repeat.
//
// A separate receiver thread reads every frame from the server, checks its
// MAC and seq_num, then routes it: RESPONSE and ERROR frames go to whoever is
// waiting on that request_id, PUSH frames (new chat messages) go to the push
// callback.
//
// OpenSSL doesn't allow two threads to use one connection at the same time,
// so every read or write on the transport happens while holding io_mu_. The
// receiver waits with poll() WITHOUT the lock, so senders aren't blocked.
#pragma once

#include <atomic>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "common/crypto.h"
#include "common/protocol.h"
#include "common/transport.h"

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
    bool tls = true;
    std::string ca_file = "certs/server.crt";  // the ONLY certificate we trust
    int connect_timeout_ms = 5000;
};

class RpcClient {
public:
    using PushHandler = std::function<void(const Frame&)>;

    explicit RpcClient(RpcOptions opts = {}) : opts_(opts) { initCrypto(); }
    ~RpcClient();

    // Connects and (if TLS) checks the server's certificate. On failure
    // returns false and puts the reason in *err.
    bool connect(const std::string& host, int port, std::string* err = nullptr);
    void close();
    bool connected() const { return transport_ && !dead_; }

    void onPush(PushHandler h) { push_handler_ = std::move(h); }

    // After login: sign every request and require signed replies.
    void setMacKey(const MacKey& key);

    // Sends a request and waits for its reply payload. Throws RpcError.
    std::vector<uint8_t> call(uint16_t proc_id, const std::vector<uint8_t>& args);

    // Counters so tests and the demo can show what happened.
    int retriesSent() const { return retries_sent_; }
    int framesRejected() const { return frames_rejected_; }

private:
    void receiverLoop();
    void handleIncoming(Frame& f);
    bool sendRequest(uint32_t request_id, uint16_t proc_id, const std::vector<uint8_t>& args);

    RpcOptions opts_;
    SSL_CTX* tls_ctx_ = nullptr;
    std::unique_ptr<Transport> transport_;
    std::atomic<bool> dead_{false};
    std::thread receiver_;
    PushHandler push_handler_;

    std::mutex io_mu_;  // guards every use of transport_, and next_seq_
    uint32_t next_seq_ = 1;

    FrameParser parser_;       // receiver thread only
    uint32_t last_seq_in_ = 0; // receiver thread only

    std::mutex key_mu_;
    bool has_key_ = false;
    MacKey key_{};

    std::atomic<uint32_t> next_request_id_{1};
    std::mutex pending_mu_;
    std::map<uint32_t, std::promise<Frame>> pending_;  // request_id -> waiter

    std::atomic<int> retries_sent_{0};
    std::atomic<int> frames_rejected_{0};
};

}  // namespace chat
