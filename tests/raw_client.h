// code project by isaiah heard and adam white
// person responsible: Adam White

// A "raw" client for attacks and tests. Unlike RpcClient it lets us build
// frames by hand: wrong seq_num, missing MAC, flipped bytes, lies in the
// header, and so on. Single threaded and simple on purpose.
#pragma once

#include <chrono>
#include <memory>
#include <openssl/ssl.h>
#include <poll.h>
#include <string>
#include <unistd.h>
#include <vector>

#include "common/crypto.h"
#include "common/net.h"
#include "common/protocol.h"
#include "common/transport.h"

namespace chat {

class RawConn {
public:
    enum class Got { Frame, Timeout, Closed };

    ~RawConn() {
        if (t_) ::close(t_->fd());
        t_.reset();
        if (ctx_) SSL_CTX_free(ctx_);
    }

    bool connect(const std::string& host, int port, bool tls, const std::string& ca, std::string* err = nullptr) {
        initCrypto();
        int fd = connectTcp(host, port);
        if (fd < 0) return false;
        std::string why;
        if (tls) {
            ctx_ = makeClientTlsContext(ca, why);
            if (ctx_) t_ = tlsConnect(ctx_, fd, host, 3000, why);
            if (!t_) {
                ::close(fd);
                if (err) *err = why;
                return false;
            }
        } else {
            t_ = plainTransport(fd);
        }
        return true;
    }

    // Builds a request frame. Uses the next seq_num and signs it (after
    // login) unless told otherwise.
    std::vector<uint8_t> build(uint16_t proc, const std::vector<uint8_t>& payload, uint32_t request_id,
                               bool sign = true) {
        Header h;
        h.type = MsgType::Request;
        h.request_id = request_id;
        h.proc_id = proc;
        h.seq_num = seq_++;
        return encodeFrameSigned(h, payload, (sign && has_key_) ? &key_ : nullptr);
    }

    bool sendBytes(const std::vector<uint8_t>& b) { return sendBytes(b.data(), b.size()); }

    bool sendBytes(const void* data, size_t n) {
        const uint8_t* p = static_cast<const uint8_t*>(data);
        size_t off = 0;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (off < n) {
            ssize_t r = t_->write(p + off, n - off);
            if (r > 0) off += static_cast<size_t>(r);
            else if (r == kWouldBlock && std::chrono::steady_clock::now() < deadline) {
                pollfd pf{t_->fd(), POLLOUT | POLLIN, 0};
                ::poll(&pf, 1, 50);
            } else {
                return false;
            }
        }
        return true;
    }

    // Waits up to `ms` for one frame from the server.
    Got recv(Frame& out, int ms = 2000) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        for (;;) {
            if (parser_.next(out)) return Got::Frame;
            uint8_t buf[16384];
            ssize_t n = t_->read(buf, sizeof(buf));
            if (n > 0) {
                parser_.feed(buf, static_cast<size_t>(n));
                continue;
            }
            if (n == 0 || n == kIoError) return Got::Closed;
            if (std::chrono::steady_clock::now() >= deadline) return Got::Timeout;
            pollfd pf{t_->fd(), POLLIN, 0};
            ::poll(&pf, 1, 50);
        }
    }

    // Send one request and wait for its reply.
    Got call(uint16_t proc, const std::vector<uint8_t>& payload, Frame& reply) {
        if (!sendBytes(build(proc, payload, next_req_++))) return Got::Closed;
        return recv(reply);
    }

    // Logs in. Returns 0 or the error code.
    uint16_t login(const std::string& user, const std::string& pass) {
        Writer w;
        w.putString(user);
        w.putString(pass);
        Frame f;
        if (call(kLogin, w.bytes(), f) != Got::Frame) return kErrTimeout;
        if (f.header.type == MsgType::Error) return errorCode(f);
        Reader r(f.payload);
        r.getU32();
        token_ = r.getString(kMaxToken);
        std::string k = r.getString(32);
        std::copy(k.begin(), k.end(), key_.begin());
        has_key_ = true;
        return 0;
    }

    // A request payload that starts with a token (ours unless given).
    Writer withToken(const std::string& token = "") {
        Writer w;
        w.putString(token.empty() ? token_ : token);
        return w;
    }

    // Calls a proc with our token; returns 0 or the error code.
    uint16_t rpc(uint16_t proc, Writer w, Frame* replyOut = nullptr) {
        Frame f;
        if (call(proc, w.bytes(), f) != Got::Frame) return kErrTimeout;
        if (replyOut) *replyOut = f;
        return f.header.type == MsgType::Error ? errorCode(f) : 0;
    }

    static uint16_t errorCode(const Frame& f) {
        if (f.header.type != MsgType::Error) return 0;
        Reader r(f.payload);
        return r.getU16();
    }

    const std::string& token() const { return token_; }
    uint32_t nextRequestId() { return next_req_++; }

private:
    SSL_CTX* ctx_ = nullptr;
    std::unique_ptr<Transport> t_;
    FrameParser parser_;
    uint32_t seq_ = 1;
    uint32_t next_req_ = 1;
    bool has_key_ = false;
    MacKey key_{};
    std::string token_;
};

}  // namespace chat
