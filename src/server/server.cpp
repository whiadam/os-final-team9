#include "server/server.h"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common/net.h"

namespace chat {

// If a client stops reading, its outbox would grow forever. Past this many
// bytes we give up on that client and close it.
constexpr size_t kMaxOutbox = 4 * 1024 * 1024;

Server::Server(ServerOptions opts) : opts_(opts), pool_(opts.workers) {
    drops_left_ = opts_.drop_proc >= 0 ? opts_.drop_count : 0;
    registerHandlers();
}

Server::~Server() { stop(); }

void Server::log(const char* fmt, ...) {
    if (!opts_.verbose) return;
    char ts[32];
    std::time_t t = std::time(nullptr);
    std::strftime(ts, sizeof(ts), "%H:%M:%S", std::localtime(&t));
    std::fprintf(stderr, "[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(stderr, fmt, ap);
    va_end(ap);
    std::fprintf(stderr, "\n");
}

bool Server::start() {
    listen_fd_ = listenTcp(opts_.port);
    if (listen_fd_ < 0) return false;
    setNonBlocking(listen_fd_);
    port_ = localPort(listen_fd_);

    epoll_fd_ = ::epoll_create1(0);
    event_fd_ = ::eventfd(0, EFD_NONBLOCK);

    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = listen_fd_;
    ::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, listen_fd_, &ev);
    ev.data.fd = event_fd_;
    ::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, event_fd_, &ev);

    running_ = true;
    io_thread_ = std::thread([this] { ioLoop(); });
    log("server listening on port %d with %zu workers", port_, opts_.workers);
    return true;
}

void Server::stop() {
    if (!running_.exchange(false)) return;
    log("shutting down");
    wakeIo();
    if (io_thread_.joinable()) io_thread_.join();  // I/O thread closes the sockets
    pool_.stop();                                   // let running handlers finish
    ::close(listen_fd_);
    ::close(epoll_fd_);
    ::close(event_fd_);
}

void Server::wakeIo() {
    uint64_t one = 1;
    ssize_t r = ::write(event_fd_, &one, sizeof(one));
    (void)r;
}

// ============================== I/O thread ================================

void Server::ioLoop() {
    epoll_event events[64];
    while (running_) {
        int n = ::epoll_wait(epoll_fd_, events, 64, 1000);
        for (int i = 0; i < n; i++) {
            int fd = events[i].data.fd;
            if (fd == listen_fd_) {
                acceptClients();
            } else if (fd == event_fd_) {
                uint64_t count;
                ssize_t r = ::read(event_fd_, &count, sizeof(count));
                (void)r;
                flushAll();
            } else {
                auto it = conns_.find(fd);
                if (it == conns_.end()) continue;
                auto conn = it->second;  // keep it alive during this event
                if (events[i].events & (EPOLLHUP | EPOLLERR)) {
                    closeConn(conn, "hangup");
                    continue;
                }
                if (events[i].events & EPOLLIN) readFrom(conn);
                if (!conn->closed && (events[i].events & EPOLLOUT)) flush(conn);
            }
        }
    }
    // Shutting down: close every client.
    auto all = conns_;
    for (auto& kv : all) closeConn(kv.second, "server shutdown");
}

void Server::acceptClients() {
    for (;;) {
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) return;  // EAGAIN: no more waiting clients
        setNonBlocking(fd);
        auto conn = std::make_shared<Connection>();
        conn->id = next_conn_id_++;
        conn->fd = fd;
        conns_[fd] = conn;

        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = fd;
        ::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev);
        log("conn %llu connected", (unsigned long long)conn->id);
    }
}

void Server::readFrom(const std::shared_ptr<Connection>& conn) {
    uint8_t buf[4096];
    ssize_t n = ::recv(conn->fd, buf, sizeof(buf), 0);
    if (n == 0) {
        closeConn(conn, "client closed");
        return;
    }
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
        closeConn(conn, "read error");
        return;
    }

    conn->parser.feed(buf, static_cast<size_t>(n));
    try {
        Frame frame;
        while (conn->parser.next(frame)) {
            const Header& h = frame.header;
            if (h.type != MsgType::Request) throw ProtocolError("clients may only send requests");

            // seq_num must always go up. An old or repeated number means the
            // frame was replayed, so we refuse to run it.
            if (h.seq_num <= conn->last_seq_in) {
                log("conn %llu: rejected frame with old seq_num %u (last %u)",
                    (unsigned long long)conn->id, h.seq_num, conn->last_seq_in);
                Writer w;
                w.putU16(kErrBadRequest);
                w.putString("stale seq_num");
                sendFrame(conn, MsgType::Error, h.request_id, h.proc_id, w.bytes());
                continue;
            }
            conn->last_seq_in = h.seq_num;

            // Hand the request to a worker. The I/O thread goes right back to
            // watching sockets, so one slow handler never blocks other clients.
            pool_.submit([this, conn, frame] { handleRequest(conn, frame); });
        }
    } catch (const ProtocolError& e) {
        closeConn(conn, e.what());
    }
}

void Server::flush(const std::shared_ptr<Connection>& conn) {
    bool overflow;
    bool pending;
    {
        std::lock_guard<std::mutex> lk(conn->out_mu);
        overflow = conn->overflow;
        while (!overflow && !conn->outbox.empty()) {
            ssize_t n = ::send(conn->fd, conn->outbox.data(), conn->outbox.size(),
                               MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;  // socket full, try later
                if (errno == EINTR) continue;
                overflow = true;  // broken connection, close it below
                break;
            }
            conn->outbox.erase(conn->outbox.begin(), conn->outbox.begin() + n);
        }
        pending = !conn->outbox.empty();
    }
    if (overflow) {
        closeConn(conn, "send failed or outbox overflow");
        return;
    }

    // Only ask epoll to tell us "socket is writable" while we have bytes waiting.
    if (pending != conn->want_write) {
        conn->want_write = pending;
        epoll_event ev{};
        ev.events = EPOLLIN | (pending ? uint32_t(EPOLLOUT) : 0u);
        ev.data.fd = conn->fd;
        ::epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, conn->fd, &ev);
    }
}

void Server::flushAll() {
    auto all = conns_;  // copy: flush() may close and erase connections
    for (auto& kv : all) {
        if (!kv.second->closed) flush(kv.second);
    }
}

void Server::closeConn(const std::shared_ptr<Connection>& conn, const char* why) {
    if (conn->closed.exchange(true)) return;
    log("conn %llu closed (%s)", (unsigned long long)conn->id, why);
    ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, conn->fd, nullptr);
    conns_.erase(conn->fd);
    ::close(conn->fd);
    cleanupSession(conn->id);
    dedup_.forget(conn->id);
}

void Server::sendFrame(const std::shared_ptr<Connection>& conn, MsgType type,
                       uint32_t request_id, uint16_t proc_id, const std::vector<uint8_t>& payload) {
    {
        std::lock_guard<std::mutex> lk(conn->out_mu);
        if (conn->closed) return;
        if (conn->outbox.size() > kMaxOutbox) {
            conn->overflow = true;
        } else {
            Header h;
            h.type = type;
            h.request_id = request_id;
            h.proc_id = proc_id;
            h.seq_num = ++conn->seq_out;  // assigned in the same order bytes go out
            auto bytes = encodeFrame(h, payload);
            conn->outbox.insert(conn->outbox.end(), bytes.begin(), bytes.end());
        }
    }
    wakeIo();
}

// ============================ Worker threads ==============================

void Server::handleRequest(const std::shared_ptr<Connection>& conn, const Frame& frame) {
    const Header& h = frame.header;

    // At-most-once: have we seen this request before?
    CachedReply cached;
    switch (dedup_.begin(conn->id, h.request_id, &cached)) {
        case DedupTable::State::Done:
            log("conn %llu: duplicate request %u, resending saved reply",
                (unsigned long long)conn->id, h.request_id);
            if (!testHookDrops(conn, h)) sendFrame(conn, cached.type, h.request_id, cached.proc_id, cached.payload);
            return;
        case DedupTable::State::InProgress:
            log("conn %llu: duplicate request %u still running, ignoring",
                (unsigned long long)conn->id, h.request_id);
            return;
        case DedupTable::State::New:
            break;
    }

    RequestCtx ctx;
    ctx.conn = conn;
    Reader r(frame.payload);
    Writer w;
    uint16_t err = 0;

    auto it = dispatch_.find(h.proc_id);
    if (it == dispatch_.end()) {
        err = kErrUnknownProc;
        ctx.error_msg = "unknown proc_id";
    } else {
        try {
            // Every procedure except Login must carry a valid session token.
            // Checking it HERE, in the dispatcher, means no handler can forget.
            if (h.proc_id != kLogin) err = authenticate(ctx, r);
            if (err == 0) err = it->second(ctx, r, w);
        } catch (const ProtocolError& e) {
            err = kErrBadRequest;
            ctx.error_msg = e.what();
        } catch (const std::exception& e) {
            err = kErrInternal;
            ctx.error_msg = "internal error";
            log("handler threw: %s", e.what());
        }
    }

    CachedReply reply;
    reply.proc_id = h.proc_id;
    if (err == 0) {
        reply.type = MsgType::Response;
        reply.payload = w.take();
    } else {
        reply.type = MsgType::Error;
        Writer ew;
        ew.putU16(err);
        ew.putString(ctx.error_msg);
        reply.payload = ew.take();
    }
    dedup_.finish(conn->id, h.request_id, reply);

    if (testHookDrops(conn, h)) return;
    sendFrame(conn, reply.type, h.request_id, reply.proc_id, reply.payload);
}

// Test hook: pretend the network lost this reply. Used by the dedup test and
// the demo (--drop-proc). Applies to saved replies resent for retries too.
bool Server::testHookDrops(const std::shared_ptr<Connection>& conn, const Header& h) {
    if (opts_.drop_proc != h.proc_id || drops_left_.fetch_sub(1) <= 0) return false;
    log("conn %llu: TEST HOOK dropping reply to request %u (proc %u)",
        (unsigned long long)conn->id, h.request_id, h.proc_id);
    return true;
}

uint16_t Server::authenticate(RequestCtx& ctx, Reader& r) {
    std::string token = r.getString(kMaxToken);
    std::lock_guard<std::mutex> lk(sessions_mu_);
    auto it = sessions_.find(ctx.conn->id);
    // Week 2: compare with sodium_memcmp so the check takes the same time
    // whether the first byte or the last byte is wrong.
    if (it == sessions_.end() || it->second.token != token) {
        ctx.error_msg = "not logged in or bad token";
        return kErrUnauthenticated;
    }
    ctx.user_id = it->second.user_id;
    ctx.username = it->second.username;
    return 0;
}

std::shared_ptr<Group> Server::findGroup(uint32_t id) {
    std::shared_lock<std::shared_mutex> lk(groups_mu_);
    auto it = groups_.find(id);
    return it == groups_.end() ? nullptr : it->second;
}

void Server::cleanupSession(uint64_t conn_id) {
    std::set<uint32_t> joined;
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);  // rank 1
        auto it = sessions_.find(conn_id);
        if (it == sessions_.end()) return;
        joined = it->second.groups;
        sessions_.erase(it);
    }  // released before we touch any group
    for (uint32_t gid : joined) {
        auto g = findGroup(gid);  // rank 2, released right away
        if (!g) continue;
        std::unique_lock<std::shared_mutex> glk(g->mu);  // rank 3
        g->members.erase(conn_id);
    }
}

void Server::broadcast(const std::vector<std::shared_ptr<Connection>>& to, const ChatMessage& msg) {
    Writer w;
    writeChatMessage(w, msg);
    for (auto& c : to) sendFrame(c, MsgType::Push, 0, kPushNewMessage, w.bytes());
}

}  // namespace chat
