// The chat server (design doc section 1).
//
// Threads:
//   - I/O thread: one epoll loop that owns EVERY socket. It accepts new
//     clients, reads bytes, cuts them into frames, and hands each request to
//     the worker pool. It is also the only thread that writes to sockets.
//   - Worker pool (4 threads): runs the RPC handlers. Workers never touch a
//     socket. They put replies in the connection's outbox and poke the I/O
//     thread through an eventfd so it sends them.
//   - The main thread just waits for Ctrl-C (see main.cpp).
//
// Lock order (design doc section 5). Never take an earlier one while holding
// a later one:
//   1. sessions_mu_   2. groups_mu_   3. one Group::mu   (4. caches, Week 2)
//   Leaf locks (take nothing else while holding): DedupTable, Connection::out_mu
#pragma once

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "common/messages.h"
#include "common/protocol.h"
#include "common/ring_buffer.h"
#include "common/thread_pool.h"
#include "server/dedup.h"

namespace chat {

struct ServerOptions {
    int port = 5555;
    size_t workers = 4;
    bool verbose = true;
    // Test hook: drop the reply to the first `drop_count` requests with this
    // proc_id, to prove client retries don't cause duplicates. -1 = off.
    int drop_proc = -1;
    int drop_count = 1;
};

// One client connection.
struct Connection {
    uint64_t id = 0;
    int fd = -1;

    // Only the I/O thread touches these two, so they need no lock.
    FrameParser parser;
    uint32_t last_seq_in = 0;
    bool want_write = false;

    // Workers and the I/O thread both touch these, so out_mu protects them.
    std::mutex out_mu;
    std::vector<uint8_t> outbox;  // bytes waiting to be sent
    uint32_t seq_out = 0;
    bool overflow = false;  // client isn't reading; I/O thread will close it

    std::atomic<bool> closed{false};
};

struct Session {
    uint32_t user_id = 0;
    std::string username;
    std::string token;
    std::set<uint32_t> groups;  // groups this session has joined
};

struct Member {
    std::string username;
    std::weak_ptr<Connection> conn;  // weak: the group doesn't keep sockets alive
};

struct Group {
    uint32_t id = 0;
    std::string name;
    std::shared_mutex mu;  // readers: list/history. writers: join/send/leave
    std::map<uint64_t, Member> members;  // key = connection id
    RingBuffer<ChatMessage, kHistorySize> history;
};

// What a handler knows about the request it is running.
struct RequestCtx {
    std::shared_ptr<Connection> conn;
    uint32_t user_id = 0;
    std::string username;
    std::string error_msg;  // set this when returning an error code
};

class Server {
public:
    explicit Server(ServerOptions opts);
    ~Server();

    bool start();  // bind + start threads. false if the port is taken
    void stop();   // clean shutdown
    int port() const { return port_; }

    // Queue a frame for a connection. Safe to call from any thread.
    void sendFrame(const std::shared_ptr<Connection>& conn, MsgType type,
                   uint32_t request_id, uint16_t proc_id, const std::vector<uint8_t>& payload);

private:
    // Returns 0 on success, or an ErrorCode.
    using Handler = std::function<uint16_t(RequestCtx&, Reader&, Writer&)>;

    // I/O thread
    void ioLoop();
    void acceptClients();
    void readFrom(const std::shared_ptr<Connection>& conn);
    void flush(const std::shared_ptr<Connection>& conn);
    void flushAll();
    void closeConn(const std::shared_ptr<Connection>& conn, const char* why);
    void wakeIo();

    // Worker threads
    void handleRequest(const std::shared_ptr<Connection>& conn, const Frame& frame);
    uint16_t authenticate(RequestCtx& ctx, Reader& r);
    bool testHookDrops(const std::shared_ptr<Connection>& conn, const Header& h);
    void cleanupSession(uint64_t conn_id);
    void broadcast(const std::vector<std::shared_ptr<Connection>>& to, const ChatMessage& msg);
    std::shared_ptr<Group> findGroup(uint32_t id);

    // Handlers (handlers.cpp)
    void registerHandlers();
    uint16_t onLogin(RequestCtx&, Reader&, Writer&);
    uint16_t onListGroups(RequestCtx&, Reader&, Writer&);
    uint16_t onCreateGroup(RequestCtx&, Reader&, Writer&);
    uint16_t onJoinGroup(RequestCtx&, Reader&, Writer&);
    uint16_t onSendMessage(RequestCtx&, Reader&, Writer&);
    uint16_t onLeaveGroup(RequestCtx&, Reader&, Writer&);

    void log(const char* fmt, ...);

    ServerOptions opts_;
    int port_ = 0;
    int listen_fd_ = -1;
    int epoll_fd_ = -1;
    int event_fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread io_thread_;
    ThreadPool pool_;
    std::atomic<int> drops_left_{0};

    std::unordered_map<uint16_t, Handler> dispatch_;  // proc_id -> handler

    // I/O thread only.
    std::unordered_map<int, std::shared_ptr<Connection>> conns_;
    std::atomic<uint64_t> next_conn_id_{1};

    // Lock rank 1
    std::mutex sessions_mu_;
    std::unordered_map<uint64_t, Session> sessions_;  // key = connection id
    std::unordered_map<std::string, uint32_t> user_ids_;
    uint32_t next_user_id_ = 1;

    // Lock rank 2
    std::shared_mutex groups_mu_;
    std::map<uint32_t, std::shared_ptr<Group>> groups_;
    uint32_t next_group_id_ = 1;

    DedupTable dedup_;
    std::atomic<uint64_t> next_msg_id_{1};
};

}  // namespace chat
