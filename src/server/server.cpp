#include "server/server.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common/net.h"

namespace chat {

// If a client stops reading, its outbox would grow forever. Past this many
// bytes we give up on that client and close it.
constexpr size_t kMaxOutbox = 4 * 1024 * 1024;

Server::Server(ServerOptions opts)
    : opts_(opts),
      handshake_pool_(4),
      pool_(opts.workers),
      users_(opts.users_file, opts.fast_hashing),
      login_guard_(opts.login_max_failures, opts.login_lockout_sec, opts.ip_failed_logins_per_min),
      msg_limiter_(opts.msg_burst, opts.msg_rate) {
    initCrypto();
    drops_left_ = opts_.drop_proc >= 0 ? opts_.drop_count : 0;
    registerHandlers();
}

Server::~Server() {
    stop();
    if (tls_ctx_) SSL_CTX_free(tls_ctx_);
}

void Server::log(const char* fmt, ...) {
    if (!opts_.verbose) return;
    char ts[32];
    std::time_t t = std::time(nullptr);
    std::tm parts;
    ::localtime_r(&t, &parts);  // NOT localtime(): that one shares one buffer between all threads
    std::strftime(ts, sizeof(ts), "%H:%M:%S", &parts);
    std::fprintf(stderr, "[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(stderr, fmt, ap);
    va_end(ap);
    std::fprintf(stderr, "\n");
}

bool Server::start() {
    if (!users_.load()) {
        start_error_ = "can't read users file " + opts_.users_file;
        return false;
    }
    if (!opts_.tls_cert.empty()) {
        tls_ctx_ = makeServerTlsContext(opts_.tls_cert, opts_.tls_key, start_error_);
        if (!tls_ctx_) return false;
    }

    listen_fd_ = listenTcp(opts_.port);
    if (listen_fd_ < 0) {
        start_error_ = std::string("can't listen on port ") + std::to_string(opts_.port) + ": " + std::strerror(errno);
        return false;
    }
    port_ = localPort(listen_fd_);

    // A "self pipe": other threads write one byte to wake_w_ to wake the I/O
    // thread out of poll(). (Linux has eventfd for this, but a pipe works on
    // Mac too.)
    int fds[2];
    if (::pipe(fds) != 0) {
        start_error_ = "can't make wake pipe";
        return false;
    }
    wake_r_ = fds[0];
    wake_w_ = fds[1];
    setNonBlocking(wake_r_);
    setNonBlocking(wake_w_);

    running_ = true;
    io_thread_ = std::thread([this] { ioLoop(); });
    acceptor_ = std::thread([this] { acceptLoop(); });
    log("server listening on port %d (%s), %zu workers", port_,
        tls_ctx_ ? "TLS" : "PLAINTEXT, NO TLS", opts_.workers);
    return true;
}

void Server::stop() {
    if (!running_.exchange(false)) return;
    log("shutting down");
    if (acceptor_.joinable()) acceptor_.join();
    handshake_pool_.stop();
    wakeIo();
    if (io_thread_.joinable()) io_thread_.join();  // I/O thread closes the sockets
    pool_.stop();                                   // let running handlers finish

    // Anything that finished its handshake after the I/O thread stopped.
    std::lock_guard<std::mutex> lk(pending_mu_);
    for (auto& c : pending_) ::close(c->fd);
    pending_.clear();
    ::close(listen_fd_);
    ::close(wake_r_);
    ::close(wake_w_);
}

void Server::wakeIo() {
    char one = 1;
    ssize_t r = ::write(wake_w_, &one, 1);  // if the pipe is full, a wakeup is already pending
    (void)r;
}

// ========================= Acceptor + handshakes ==========================

void Server::acceptLoop() {
    while (running_) {
        // Wait up to 200 ms for a new client, then re-check running_. On Mac,
        // shutdown() on a listening socket doesn't wake a blocked accept().
        pollfd lp{listen_fd_, POLLIN, 0};
        if (::poll(&lp, 1, 200) <= 0) continue;
        sockaddr_in addr{};
        socklen_t len = sizeof(addr);
        int fd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len);
        if (fd < 0) {
            if (!running_) break;
            continue;  // EINTR, ECONNABORTED, out of fds...
        }
        char ipbuf[INET_ADDRSTRLEN] = "?";
        ::inet_ntop(AF_INET, &addr.sin_addr, ipbuf, sizeof(ipbuf));
        std::string ip = ipbuf;

        {
            std::lock_guard<std::mutex> lk(ip_mu_);
            int& n = conns_per_ip_[ip];
            if (n >= opts_.max_conns_per_ip) {
                log("SECURITY: refused connection from %s (already %d open)", ip.c_str(), n);
                ::close(fd);
                continue;
            }
            n++;
        }
        handshake_pool_.submit([this, fd, ip] { handshake(fd, ip); });
    }
}

void Server::releaseIp(const std::string& ip) {
    std::lock_guard<std::mutex> lk(ip_mu_);
    auto it = conns_per_ip_.find(ip);
    if (it != conns_per_ip_.end() && --it->second <= 0) conns_per_ip_.erase(it);
}

void Server::handshake(int fd, std::string ip) {
    // The handshake below is blocking with a time limit. On a Mac, a socket
    // from accept() can come out non-blocking, so set it back to be sure.
    setBlocking(fd);
    std::unique_ptr<Transport> t;
    if (tls_ctx_) {
        std::string err;
        t = tlsAccept(tls_ctx_, fd, opts_.handshake_timeout_ms, err);
        if (!t) {
            log("SECURITY: TLS handshake with %s failed (%s)", ip.c_str(), err.c_str());
            ::close(fd);
            releaseIp(ip);
            return;
        }
    } else {
        t = plainTransport(fd);
    }
    int yes = 1;  // send small chat frames right away
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));

    auto conn = std::make_shared<Connection>();
    conn->id = next_conn_id_++;
    conn->fd = fd;
    conn->ip = ip;
    conn->transport = std::move(t);
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_.push_back(conn);
    }
    wakeIo();
}

// ============================== I/O thread ================================

void Server::ioLoop() {
    // poll() watches a list of fds and tells us which are ready. Each loop we
    // rebuild the list: the wake pipe first, then every connection. We ask
    // for POLLOUT only while that connection has bytes waiting to be sent.
    std::vector<pollfd> fds;
    std::vector<std::shared_ptr<Connection>> who;  // who[i] goes with fds[i + 1]
    while (running_) {
        fds.clear();
        who.clear();
        fds.push_back({wake_r_, POLLIN, 0});
        for (auto& kv : conns_) {
            short ev = POLLIN;
            if (kv.second->want_write) ev |= POLLOUT;
            fds.push_back({kv.first, ev, 0});
            who.push_back(kv.second);
        }

        int n = ::poll(fds.data(), fds.size(), 1000);
        if (n > 0) {
            if (fds[0].revents & POLLIN) {
                char buf[256];
                while (::read(wake_r_, buf, sizeof(buf)) > 0) {
                }
                adoptPending();
                flushAll();
            }
            for (size_t i = 1; i < fds.size(); i++) {
                short re = fds[i].revents;
                auto& conn = who[i - 1];  // keeps it alive during this event
                if (!re || conn->closed) continue;
                if (re & (POLLIN | POLLHUP)) readFrom(conn);
                if (!conn->closed && (re & POLLOUT)) flush(conn);
                if (!conn->closed && (re & (POLLERR | POLLNVAL))) closeConn(conn, "socket error");
            }
        }
        closeIdle();
    }
    // Shutting down: close every client.
    auto all = conns_;
    for (auto& kv : all) closeConn(kv.second, "server shutdown");
}

void Server::adoptPending() {
    std::vector<std::shared_ptr<Connection>> fresh;
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        fresh.swap(pending_);
    }
    for (auto& conn : fresh) {
        conn->last_active = Connection::Clock::now();
        conns_[conn->fd] = conn;  // the next poll() round watches it
        log("conn %llu connected from %s", (unsigned long long)conn->id, conn->ip.c_str());
        // TLS may already hold application bytes from the handshake's last
        // packet. poll() won't report those, so read them now.
        if (conn->transport->hasBufferedData()) readFrom(conn);
    }
}

void Server::closeIdle() {
    auto now = Connection::Clock::now();
    if (now - last_idle_check_ < std::chrono::seconds(1)) return;
    last_idle_check_ = now;
    auto limit = std::chrono::seconds(opts_.idle_timeout_sec);
    auto all = conns_;
    for (auto& kv : all) {
        if (now - kv.second->last_active > limit) closeConn(kv.second, "idle timeout");
    }
}

void Server::rejectFrame(const std::shared_ptr<Connection>& conn, const Header& h, const char* why) {
    log("SECURITY: conn %llu (%s) rejected frame (request %u, seq %u): %s",
        (unsigned long long)conn->id, conn->ip.c_str(), h.request_id, h.seq_num, why);
    Writer w;
    w.putU16(kErrBadRequest);
    w.putString(why);
    sendFrame(conn, MsgType::Error, h.request_id, h.proc_id, w.bytes());
}

void Server::readFrom(const std::shared_ptr<Connection>& conn) {
    uint8_t buf[16 * 1024];
    // Read until the transport has nothing more for us. The cap stops one very
    // chatty client from hogging the I/O thread, but we always empty TLS's
    // internal buffer, because poll() would never wake us up for those bytes.
    for (int reads = 0; reads < 16 || conn->transport->hasBufferedData(); reads++) {
        ssize_t n = conn->transport->read(buf, sizeof(buf));
        if (n == kWouldBlock) break;
        if (n == 0) {
            closeConn(conn, "client closed");
            return;
        }
        if (n < 0) {
            closeConn(conn, "read error");
            return;
        }
        conn->last_active = Connection::Clock::now();
        conn->parser.feed(buf, static_cast<size_t>(n));

        try {
            Frame frame;
            while (conn->parser.next(frame)) {
                const Header& h = frame.header;
                if (h.type != MsgType::Request) throw ProtocolError("clients may only send requests");

                // 1. Integrity. After login, every frame must carry a correct
                //    HMAC. That proves it came from whoever got the session
                //    key, and that no byte (seq_num included) was changed.
                MacKey key;
                bool has_key;
                {
                    std::lock_guard<std::mutex> lk(conn->key_mu);
                    has_key = conn->has_key;
                    key = conn->key;
                }
                if (has_key && !verifyFrameMac(frame, key)) {
                    rejectFrame(conn, h, "bad or missing MAC");
                    continue;
                }
                if (!has_key && (h.flags & kFlagHasMac)) {
                    rejectFrame(conn, h, "MAC sent before login");
                    continue;
                }

                // 2. Replay. seq_num must always go up. Since the MAC covers
                //    seq_num, an attacker can't bump it on a captured frame.
                if (h.seq_num <= conn->last_seq_in) {
                    rejectFrame(conn, h, "stale seq_num (replay?)");
                    continue;
                }
                conn->last_seq_in = h.seq_num;

                // Hand the request to a worker. The I/O thread goes right back
                // to watching sockets, so one slow handler never blocks others.
                pool_.submit([this, conn, frame] { handleRequest(conn, frame); });
            }
        } catch (const ProtocolError& e) {
            log("SECURITY: conn %llu (%s) sent bad bytes: %s", (unsigned long long)conn->id,
                conn->ip.c_str(), e.what());
            closeConn(conn, e.what());
            return;
        }
    }
}

void Server::flush(const std::shared_ptr<Connection>& conn) {
    bool broken;
    bool pending;
    {
        std::lock_guard<std::mutex> lk(conn->out_mu);
        broken = conn->overflow;
        while (!broken && !conn->outbox.empty()) {
            ssize_t n = conn->transport->write(conn->outbox.data(), conn->outbox.size());
            if (n == kWouldBlock) break;  // socket full, try again when poll() says writable
            if (n < 0) {
                broken = true;
                break;
            }
            conn->outbox.erase(conn->outbox.begin(), conn->outbox.begin() + n);
        }
        pending = !conn->outbox.empty();
    }
    if (broken) {
        closeConn(conn, "send failed or outbox overflow");
        return;
    }

    // Only ask poll() to tell us "socket is writable" while we have bytes waiting.
    conn->want_write = pending;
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
    conns_.erase(conn->fd);
    conn->transport->shutdown();
    ::close(conn->fd);
    releaseIp(conn->ip);
    cleanupSession(conn->id);
    dedup_.forget(conn->id);
}

void Server::sendFrame(const std::shared_ptr<Connection>& conn, MsgType type, uint32_t request_id,
                       uint16_t proc_id, const std::vector<uint8_t>& payload, bool sign) {
    MacKey key;
    bool has_key = false;
    if (sign) {
        std::lock_guard<std::mutex> lk(conn->key_mu);  // leaf: released before out_mu
        has_key = conn->has_key;
        key = conn->key;
    }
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
            auto bytes = encodeFrameSigned(h, payload, has_key ? &key : nullptr);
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
            if (!testHookDrops(conn, h))
                sendFrame(conn, cached.type, h.request_id, cached.proc_id, cached.payload, cached.sign);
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
        const Route& route = it->second;
        try {
            // Every procedure except Login must carry a valid session token.
            if (h.proc_id != kLogin) err = authenticate(ctx, r);

            // Group procedures: check the caller's role in that group BEFORE
            // running the handler. We peek at the group id with a copy of the
            // Reader so the handler still reads its arguments from the start.
            if (err == 0 && route.group) {
                Reader peek(r);
                err = authorize(ctx, peek.getU32(), route.need);
            }
            if (err == 0) err = route.fn(ctx, r, w);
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

    // Successful login: from now on every frame both ways must be signed.
    // The key is installed BEFORE the reply is queued, so the client's very
    // next (signed) request is checked with it. The reply itself goes out
    // unsigned because the client doesn't have the key until it reads it.
    if (ctx.new_key) {
        std::lock_guard<std::mutex> lk(conn->key_mu);
        conn->key = ctx.key;
        conn->has_key = true;
        reply.sign = false;
    }
    dedup_.finish(conn->id, h.request_id, reply);

    if (testHookDrops(conn, h)) return;
    sendFrame(conn, reply.type, h.request_id, reply.proc_id, reply.payload, reply.sign);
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
    // constantTimeEquals takes the same time no matter which byte is wrong,
    // so timing can't be used to guess the token one byte at a time.
    if (it == sessions_.end() || !constantTimeEquals(it->second.token, token)) {
        ctx.error_msg = "not logged in or bad token";
        log("SECURITY: conn %llu (%s) used a bad token", (unsigned long long)ctx.conn->id, ctx.conn->ip.c_str());
        return kErrUnauthenticated;
    }
    if (std::chrono::steady_clock::now() > it->second.expires) {
        ctx.error_msg = "session expired, log in again";
        log("SECURITY: conn %llu used an expired token", (unsigned long long)ctx.conn->id);
        return kErrUnauthenticated;
    }
    ctx.user_id = it->second.user_id;
    ctx.username = it->second.username;
    return 0;
}

uint16_t Server::authorize(RequestCtx& ctx, uint32_t group_id, uint8_t need) {
    auto g = findGroup(group_id);  // rank 2, released right away
    if (!g) {
        ctx.error_msg = "no such group";
        return kErrNotFound;
    }
    Role role;
    {
        std::shared_lock<std::shared_mutex> glk(g->mu);  // rank 3 (read)
        role = g->roleOf(ctx.username);
    }
    bool ok = need == kNeedNotBanned ? role != Role::Banned : hasPerms(role, need);
    if (!ok) {
        ctx.error_msg = std::string("not allowed (your role in this group: ") + roleName(role) + ")";
        log("SECURITY: %s denied in group %u (role %s, needs 0x%02x)", ctx.username.c_str(), group_id,
            roleName(role), need);
        return kErrForbidden;
    }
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
        g->online.erase(conn_id);  // roles stay: a ban survives logging out
    }
}

void Server::broadcast(const std::vector<std::shared_ptr<Connection>>& to, const ChatMessage& msg) {
    Writer w;
    writeChatMessage(w, msg);
    for (auto& c : to) sendFrame(c, MsgType::Push, 0, kPushNewMessage, w.bytes());
}

}  // namespace chat
