#include "client/rpc_client.h"

#include <chrono>
#include <random>
#include <sys/socket.h>
#include <unistd.h>

#include "common/net.h"

namespace chat {

RpcClient::~RpcClient() { close(); }

bool RpcClient::connect(const std::string& host, int port) {
    fd_ = connectTcp(host, port);
    if (fd_ < 0) return false;
    dead_ = false;
    receiver_ = std::thread([this] { receiverLoop(); });
    return true;
}

void RpcClient::close() {
    if (fd_ >= 0) {
        dead_ = true;
        ::shutdown(fd_, SHUT_RDWR);  // wakes the receiver thread out of recv()
        if (receiver_.joinable()) receiver_.join();
        ::close(fd_);
        fd_ = -1;
    }
}

bool RpcClient::sendRequest(uint32_t request_id, uint16_t proc_id, const std::vector<uint8_t>& args) {
    std::lock_guard<std::mutex> lk(send_mu_);
    Header h;
    h.type = MsgType::Request;
    h.request_id = request_id;
    h.proc_id = proc_id;
    h.seq_num = next_seq_++;  // every frame gets a new, bigger seq_num, retries too
    auto bytes = encodeFrame(h, args);
    return sendAll(fd_, bytes.data(), bytes.size());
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

    for (int attempt = 0; attempt <= opts_.max_retries; attempt++) {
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
            Frame f = reply.get();
            if (f.header.type == MsgType::Error) {
                Reader r(f.payload);
                uint16_t code = r.getU16();
                std::string msg = r.getString(kMaxPayload);
                throw RpcError(code, msg);
            }
            return f.payload;
        }
        if (dead_) break;
    }

    std::lock_guard<std::mutex> lk(pending_mu_);
    pending_.erase(id);
    throw RpcError(kErrTimeout, dead_ ? "connection lost" : "no reply after retries");
}

void RpcClient::receiverLoop() {
    while (!dead_) {
        uint8_t hdr[kHeaderSize];
        if (!recvExact(fd_, hdr, kHeaderSize)) break;
        Frame f;
        f.header = decodeHeader(hdr);
        try {
            validateHeader(f.header);  // check before allocating the body
        } catch (const ProtocolError&) {
            break;  // server sent garbage; give up on this connection
        }
        f.payload.resize(f.header.payload_len);
        if (f.header.payload_len && !recvExact(fd_, f.payload.data(), f.payload.size())) break;
        if ((f.header.flags & kFlagHasMac) && !recvExact(fd_, f.mac.data(), kMacSize)) break;

        if (f.header.type == MsgType::Push) {
            if (push_handler_) push_handler_(f);
            continue;
        }

        std::lock_guard<std::mutex> lk(pending_mu_);
        auto it = pending_.find(f.header.request_id);
        if (it == pending_.end()) continue;  // late duplicate reply; nobody waiting
        it->second.set_value(std::move(f));
        pending_.erase(it);
    }
    dead_ = true;
}

}  // namespace chat
