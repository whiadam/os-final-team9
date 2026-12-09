// code project by isaiah heard and adam white
// person responsible: Adam White

#include "client/rpc_client.h"

#include <chrono>
#include <openssl/ssl.h>
#include <poll.h>
#include <random>
#include <unistd.h>

#include "common/net.h"

namespace chat {

using Clock = std::chrono::steady_clock;

RpcClient::~RpcClient() {
    close();
    if (tls_ctx_) SSL_CTX_free(tls_ctx_);
}

bool RpcClient::connect(const std::string& host, int port, std::string* err) {
    std::string why;
    int fd = connectTcp(host, port);
    if (fd < 0) {
        if (err) *err = "can't reach " + host + ":" + std::to_string(port);
        return false;
    }
    if (opts_.tls) {
        if (!tls_ctx_) tls_ctx_ = makeClientTlsContext(opts_.ca_file, why);
        if (tls_ctx_) transport_ = tlsConnect(tls_ctx_, fd, host, opts_.connect_timeout_ms, why);
        if (!transport_) {
            ::close(fd);
            if (err) *err = why;
            return false;
        }
    } else {
        transport_ = plainTransport(fd);
    }
    dead_ = false;
    receiver_ = std::thread([this] { receiverLoop(); });
    return true;
}

void RpcClient::close() {
    if (!transport_) return;
    dead_ = true;
    if (receiver_.joinable()) receiver_.join();  // it checks dead_ every 100 ms
    std::lock_guard<std::mutex> lk(io_mu_);
    transport_->shutdown();
    ::close(transport_->fd());
    transport_.reset();
}

void RpcClient::setMacKey(const MacKey& key) {
    std::lock_guard<std::mutex> lk(key_mu_);
    key_ = key;
    has_key_ = true;
}

bool RpcClient::sendRequest(uint32_t request_id, uint16_t proc_id, const std::vector<uint8_t>& args) {
    MacKey key;
    bool has_key;
    {
        std::lock_guard<std::mutex> lk(key_mu_);
        has_key = has_key_;
        key = key_;
    }

    std::lock_guard<std::mutex> lk(io_mu_);
    if (!transport_) return false;
    Header h;
    h.type = MsgType::Request;
    h.request_id = request_id;
    h.proc_id = proc_id;
    h.seq_num = next_seq_++;  // every frame gets a new, bigger seq_num, retries too
    auto bytes = encodeFrameSigned(h, args, has_key ? &key : nullptr);

    // The socket is non-blocking, so write() may take only part of it.
    size_t off = 0;
    auto deadline = Clock::now() + std::chrono::milliseconds(opts_.timeout_ms);
    while (off < bytes.size()) {
        ssize_t n = transport_->write(bytes.data() + off, bytes.size() - off);
        if (n > 0) {
            off += static_cast<size_t>(n);
        } else if (n == kWouldBlock) {
            if (Clock::now() > deadline) return false;
            pollfd p{transport_->fd(), POLLOUT | POLLIN, 0};
            ::poll(&p, 1, 50);
        } else {
            dead_ = true;
            return false;
        }
    }
    return true;
}

std::vector<uint8_t> RpcClient::call(uint16_t proc_id, const std::vector<uint8_t>& args) {
    if (!connected()) throw RpcError(kErrInternal, "not connected");

    uint32_t id = next_request_id_++;
    std::future<Frame> reply;
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        reply = pending_[id].get_future();
    }

    static thread_local std::mt19937 rng{std::random_device{}()};
    int backoff = opts_.backoff_ms;

    for (int attempt = 0; attempt <= opts_.max_retries && !dead_; attempt++) {
        if (attempt > 0) {
            // Wait before retrying: backoff doubles each time, plus a little
            // random jitter so many clients don't all retry at the same moment.
            int jitter = std::uniform_int_distribution<int>(0, backoff / 4)(rng);
            std::this_thread::sleep_for(std::chrono::milliseconds(backoff + jitter));
            backoff *= 2;
            retries_sent_++;
        }
        if (!sendRequest(id, proc_id, args)) break;  // connection broke

        if (reply.wait_for(std::chrono::milliseconds(opts_.timeout_ms)) == std::future_status::ready) {
            Frame f;
            try {
                f = reply.get();
            } catch (const std::future_error&) {
                throw RpcError(kErrTimeout, "connection lost");  // receiver gave up on us
            }
            if (f.header.type == MsgType::Error) {
                Reader r(f.payload);
                uint16_t code = r.getU16();
                std::string msg = r.getString(kMaxPayload);
                throw RpcError(code, msg);
            }
            return f.payload;
        }
    }

    std::lock_guard<std::mutex> lk(pending_mu_);
    pending_.erase(id);
    throw RpcError(kErrTimeout, dead_ ? "connection lost" : "no reply after retries");
}

void RpcClient::handleIncoming(Frame& f) {
    // Same checks the server does: after login, every frame must be signed
    // with our session key, and seq_num must keep going up.
    {
        std::lock_guard<std::mutex> lk(key_mu_);
        bool ok = has_key_ ? verifyFrameMac(f, key_) : !(f.header.flags & kFlagHasMac);
        if (!ok) {
            frames_rejected_++;
            return;
        }
    }
    if (f.header.seq_num <= last_seq_in_) {
        frames_rejected_++;
        return;
    }
    last_seq_in_ = f.header.seq_num;

    if (f.header.type == MsgType::Push) {
        if (push_handler_) push_handler_(f);
        return;
    }
    std::lock_guard<std::mutex> lk(pending_mu_);
    auto it = pending_.find(f.header.request_id);
    if (it == pending_.end()) return;  // late duplicate reply; nobody waiting
    it->second.set_value(std::move(f));
    pending_.erase(it);
}

void RpcClient::receiverLoop() {
    uint8_t buf[16 * 1024];
    int fd = transport_->fd();
    bool broken = false;
    while (!dead_ && !broken) {
        bool buffered;
        {
            std::lock_guard<std::mutex> lk(io_mu_);
            buffered = transport_->hasBufferedData();
        }
        if (!buffered) {
            // Wait for bytes WITHOUT holding io_mu_, so call() can still send.
            pollfd p{fd, POLLIN, 0};
            if (::poll(&p, 1, 100) <= 0) continue;  // timeout: re-check dead_
        }

        {
            std::lock_guard<std::mutex> lk(io_mu_);
            for (;;) {
                ssize_t n = transport_->read(buf, sizeof(buf));
                if (n == kWouldBlock) break;
                if (n <= 0) {
                    broken = true;  // closed or error
                    break;
                }
                parser_.feed(buf, static_cast<size_t>(n));
            }
        }

        try {
            Frame f;
            while (parser_.next(f)) handleIncoming(f);
        } catch (const ProtocolError&) {
            broken = true;  // server sent garbage; give up on this connection
        }
    }
    dead_ = true;
    // Wake up anyone still waiting: their futures throw future_error
    // ("broken promise"), which call() turns into "connection lost".
    std::lock_guard<std::mutex> lk(pending_mu_);
    pending_.clear();
}

}  // namespace chat
