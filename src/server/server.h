// code project by isaiah heard and adam white
// person responsible: Adam White

#include "server/scheduler.h"
// The chat server (design doc section 1).
//
// Threads:
//   - Acceptor: blocking accept(). Checks the per-IP connection limit, then
//     hands the new socket to the handshake pool.
//   - Handshake pool (4 threads): runs the TLS handshake with a 5 s limit, so
//     a client that connects and then says nothing can't freeze anything.
//   - I/O thread: one poll() loop that owns EVERY connected socket. It reads
//     bytes, cuts them into frames, checks the MAC and seq_num, and hands
//     each request to the worker pool. It is the only thread that reads or
//     writes sockets (OpenSSL objects aren't safe to share between threads).
//   - Worker pool (4 threads): runs the RPC handlers. Replies go into the
//     connection's outbox, then a byte on the wake pipe pokes the I/O thread.
//   - The main thread just waits for Ctrl-C (see main.cpp).
//
// Lock order (design doc section 5). Never take an earlier one while holding
// a later one:
//   1. sessions_mu_   2. groups_mu_   3. one Group::mu
//   Leaf locks (take nothing else while holding): DedupTable, Connection::out_mu,
//   Connection::key_mu, pending_mu_, ip_mu_, UserStore, LoginGuard, KeyedLimiter
#pragma once

#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "llm/vertex_client.h"
#include "llm/token_manager.h"
#include "common/crypto.h"
#include "common/messages.h"
#include "common/protocol.h"
#include "common/ring_buffer.h"
#include "common/thread_pool.h"
#include "common/transport.h"
#include "security/acl.h"
#include "security/login_guard.h"
#include "security/rate_limit.h"
#include "security/user_store.h"
#include "server/dedup.h"
#include "server/history_cache.h"
#include "server/bot_cache.h"

namespace chat {

struct ServerOptions {
    bool mock_llm = true;
    int port = 5555;
    size_t workers = 4;
    bool verbose = true;

    // TLS. Leave both empty to run without TLS (only for the Wireshark
    // "before" capture; main.cpp makes you ask for it with --plaintext).
    std::string tls_cert;
    std::string tls_key;
    int handshake_timeout_ms = 5000;

    std::string users_file = "data/users.db";
    bool fast_hashing = false;  // tests only: tiny Argon2 settings

    int token_ttl_sec = 3600;       // sessions expire after 1 hour
    int idle_timeout_sec = 300;     // close connections silent for 5 min
    int max_conns_per_ip = 8;
    double msg_rate = 5;            // messages per second per user...
    double msg_burst = 10;          // ...with bursts up to this many
    int login_max_failures = 5;
    int login_lockout_sec = 60;
    double ip_failed_logins_per_min = 10;

    // Test hook: drop the reply to the first `drop_count` requests with this
    // proc_id, to prove client retries don't cause duplicates. -1 = off.
    int drop_proc = -1;
    int drop_count = 1;
};

// One client connection.
struct Connection {
    using Clock = std::chrono::steady_clock;

    uint64_t id = 0;
    int fd = -1;
    std::string ip;

    // Only the I/O thread touches these, so they need no lock.
    std::unique_ptr<Transport> transport;
    FrameParser parser;
    uint32_t last_seq_in = 0;
    bool want_write = false;
    Clock::time_point last_active = Clock::now();

    // Workers and the I/O thread both touch these, so out_mu protects them.
    std::mutex out_mu;
    std::vector<uint8_t> outbox;  // bytes waiting to be sent
    uint32_t seq_out = 0;
    bool overflow = false;  // client isn't reading; I/O thread will close it

    // Session MAC key, set once at login.
    std::mutex key_mu;
    bool has_key = false;
    MacKey key{};

    std::atomic<bool> closed{false};
};

struct Session {
    uint32_t user_id = 0;
    std::string username;
    std::string token;
    std::chrono::steady_clock::time_point expires;
    std::set<uint32_t> groups;  // groups this session is online in
};

struct Member {
    std::string username;
    std::weak_ptr<Connection> conn;  // weak: the group doesn't keep sockets alive
};

struct Group {
    uint32_t id = 0;
    std::string name;
    std::shared_mutex mu;  // readers: list/authorize. writers: join/send/leave/setrole
    std::map<std::string, Role> roles;    // username -> role. Survives logouts. The ACL.
    std::map<uint64_t, Member> online;    // connection id -> who to push messages to
    RingBuffer<ChatMessage, kHistorySize> history;

    Role roleOf(const std::string& user) const {
        auto it = roles.find(user);
        return it == roles.end() ? Role::None : it->second;
    }
};

// What a handler knows about the request it is running.
struct RequestCtx {
    std::shared_ptr<Connection> conn;
    uint32_t user_id = 0;
    std::string username;
    std::string error_msg;  // set this when returning an error code
    bool new_key = false;   // Login sets this to start signing frames
    MacKey key{};
};

class Server {
public:
    explicit Server(ServerOptions opts);
    ~Server();

    bool start();  // load users, bind, start threads. false on error (see startError)
    void stop();   // clean shutdown
    int port() const { return port_; }
    const std::string& startError() const { return start_error_; }

    // Queue a frame for a connection. Safe to call from any thread. Frames are
    // signed with the session key once the connection has one.
    void sendFrame(const std::shared_ptr<Connection>& conn, MsgType type, uint32_t request_id,
                   uint16_t proc_id, const std::vector<uint8_t>& payload, bool sign = true);

private:
    // Returns 0 on success, or an ErrorCode.
    using Handler = std::function<uint16_t(RequestCtx&, Reader&, Writer&)>;

    // A dispatch table entry. For group procs, the dispatcher reads the group
    // id (always the first argument after the token) and checks `need`
    // BEFORE the handler runs. That's complete mediation: no handler can
    // forget the check.
    static constexpr uint8_t kNeedNotBanned = 0x80;  // special: JoinGroup
    struct Route {
        Handler fn;
        bool group = false;
        uint8_t need = 0;
    };

    // Acceptor + handshake threads
    void acceptLoop();
    void handshake(int fd, std::string ip);
    void releaseIp(const std::string& ip);

    // I/O thread
    void ioLoop();
    void adoptPending();
    void closeIdle();
    void readFrom(const std::shared_ptr<Connection>& conn);
    void rejectFrame(const std::shared_ptr<Connection>& conn, const Header& h, const char* why);
    void flush(const std::shared_ptr<Connection>& conn);
    void flushAll();
    void closeConn(const std::shared_ptr<Connection>& conn, const char* why);
    void wakeIo();

    // Worker threads
    void handleRequest(const std::shared_ptr<Connection>& conn, const Frame& frame);
    uint16_t authenticate(RequestCtx& ctx, Reader& r);
    uint16_t authorize(RequestCtx& ctx, uint32_t group_id, uint8_t need);
    bool testHookDrops(const std::shared_ptr<Connection>& conn, const Header& h);
    void cleanupSession(uint64_t conn_id);
    void broadcast(const std::vector<std::shared_ptr<Connection>>& to, const ChatMessage& msg);
    std::shared_ptr<Group> findGroup(uint32_t id);

    // Handlers (handlers.cpp)
    bool saveLiveHistory();
    bool loadLiveHistory();
    void registerHandlers();
    uint16_t onLogin(RequestCtx&, Reader&, Writer&);
    uint16_t onLogout(RequestCtx&, Reader&, Writer&);
    uint16_t onListGroups(RequestCtx&, Reader&, Writer&);
    uint16_t onCreateGroup(RequestCtx&, Reader&, Writer&);
    uint16_t onJoinGroup(RequestCtx&, Reader&, Writer&);
    uint16_t onSendMessage(RequestCtx&, Reader&, Writer&);
    uint16_t onAskBot(RequestCtx&, Reader&, Writer&);
    uint16_t onLeaveGroup(RequestCtx&, Reader&, Writer&);
    uint16_t onSetRole(RequestCtx&, Reader&, Writer&);

    void log(const char* fmt, ...);

    ServerOptions opts_;
    VertexClient vertex_client_;
    TokenManager token_manager_;
    std::string start_error_;
    int port_ = 0;
    int listen_fd_ = -1;
    int wake_r_ = -1;  // self pipe: read end (I/O thread polls it)
    int wake_w_ = -1;  // write end (wakeIo writes one byte)
    SSL_CTX* tls_ctx_ = nullptr;
    std::atomic<bool> running_{false};
    std::thread acceptor_;
    std::thread io_thread_;
    ThreadPool handshake_pool_;
    Scheduler pool_;
    std::atomic<int> drops_left_{0};

    std::unordered_map<uint16_t, Route> dispatch_;  // proc_id -> route

    // Handshaken connections waiting for the I/O thread to pick them up.
    std::mutex pending_mu_;
    std::vector<std::shared_ptr<Connection>> pending_;

    std::mutex ip_mu_;
    std::unordered_map<std::string, int> conns_per_ip_;

    // I/O thread only.
    std::unordered_map<int, std::shared_ptr<Connection>> conns_;
    std::atomic<uint64_t> next_conn_id_{1};
    Connection::Clock::time_point last_idle_check_ = Connection::Clock::now();

    // Lock rank 1
    std::mutex sessions_mu_;
    std::unordered_map<uint64_t, Session> sessions_;  // key = connection id
    std::unordered_map<std::string, uint32_t> user_ids_;
    uint32_t next_user_id_ = 1;

    // Lock rank 2
    std::shared_mutex groups_mu_;
    std::map<uint32_t, std::shared_ptr<Group>> groups_;
    uint32_t next_group_id_ = 1;

    HistoryCache<std::vector<ChatMessage>> history_cache_{32, std::chrono::seconds(30)};
    BotCache bot_cache_;
    DedupTable dedup_;
    UserStore users_;
    LoginGuard login_guard_;
    KeyedLimiter msg_limiter_;
    KeyedLimiter scheduler_limiter_;
    std::atomic<uint64_t> next_msg_id_{1};
};

}  // namespace chat
