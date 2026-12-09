// code project by isaiah heard and adam white
// person responsible: Adam White

// End-to-end tests: a real server runs inside this test on a random port and
// real clients talk to it over TLS.
//
// Checkpoint 1: multi-client chat across groups over our RPC, retries and
// duplicate suppression (at-most-once).
// Checkpoint 2 (security): TLS certificate checks, passwords, ACL roles,
// token expiry, logout, rate limits, connection limits, idle timeout.
// The six handout attacks are in attacker.cpp (ctest runs them too).

#include <atomic>
#include <csignal>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#include "client/chat_api.h"
#include "common/net.h"
#include "raw_client.h"
#include "server/server.h"
#include "test_util.h"

using namespace chat;
using namespace std::chrono_literals;

static const std::string kCert = std::string(TEST_CERT_DIR) + "/server.crt";
static const std::string kKey = std::string(TEST_CERT_DIR) + "/server.key";
static const std::string kOtherCert = std::string(TEST_CERT_DIR) + "/other/server.crt";
static const char* kPw = "password123";

static RpcOptions testRpc() {
    RpcOptions o;
    o.ca_file = kCert;
    return o;
}

// A client plus a list of every message pushed to it.
struct TestClient {
    explicit TestClient(int port, RpcOptions opts = testRpc()) : rpc(opts), api(rpc) {
        rpc.onPush([this](const Frame& f) {
            Reader r(f.payload);
            ChatMessage m = readChatMessage(r);
            std::lock_guard<std::mutex> lk(mu);
            pushes.push_back(m);
            cv.notify_all();
        });
        connected = rpc.connect("127.0.0.1", port, &error);
    }

    // Stop the receiver thread FIRST. Members are destroyed in reverse order,
    // so without this `pushes` would be freed while the receiver thread could
    // still be adding to it (ThreadSanitizer and ASan both caught this).
    ~TestClient() { rpc.close(); }

    // Waits until at least n pushes have arrived (or 2 seconds pass).
    std::vector<ChatMessage> waitForPushes(size_t n) {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait_for(lk, 2s, [&] { return pushes.size() >= n; });
        return pushes;
    }

    std::vector<ChatMessage> pushesNow() {
        std::lock_guard<std::mutex> lk(mu);
        return pushes;
    }

    RpcClient rpc;
    ChatApi api;
    bool connected = false;
    std::string error;
    std::mutex mu;
    std::condition_variable cv;
    std::vector<ChatMessage> pushes;
};

// A server with TLS on, a fresh users file, fast password hashing, and the
// rate/connection limits turned way up (tests that check limits set their own).
static ServerOptions quietServer() {
    static int n = 0;
    ServerOptions o;
    o.port = 0;  // let the OS pick a free port
    o.verbose = false;
    o.tls_cert = kCert;
    o.tls_key = kKey;
    o.users_file = "/tmp/rpc_test_users_" + std::to_string(::getpid()) + "_" + std::to_string(n++);
    ::unlink(o.users_file.c_str());
    o.fast_hashing = true;
    o.msg_rate = o.msg_burst = 1e6;
    o.max_conns_per_ip = 1000;
    o.ip_failed_logins_per_min = 1000;
    return o;
}

static uint16_t errorCodeOf(const std::function<void()>& fn) {
    try {
        fn();
    } catch (const RpcError& e) {
        return e.code;
    }
    return 0;
}

static int countText(const std::vector<ChatMessage>& msgs, const std::string& text) {
    int n = 0;
    for (auto& m : msgs) n += (m.text == text);
    return n;
}

int main() {
    // OpenSSL writes with plain write(), so a closed peer would raise SIGPIPE
    // and kill us. Ignore it and handle the error return instead.
    std::signal(SIGPIPE, SIG_IGN);
    return test::runAll({
        // ===================== Checkpoint 1: chat + RPC =====================
        {"multi-client chat across two groups", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient alice(srv.port()), bob(srv.port()), carol(srv.port());
             CHECK(alice.connected && bob.connected && carol.connected);

             alice.api.login("alice", kPw);
             bob.api.login("bob", kPw);
             carol.api.login("carol", kPw);

             uint32_t os = alice.api.createGroup("os");
             uint32_t games = bob.api.createGroup("games");
             CHECK(os != games);
             bob.api.joinGroup(os);      // bob is in both groups
             carol.api.joinGroup(games); // carol is only in games

             auto groups = carol.api.listGroups();
             CHECK(groups.size() == 2);
             for (auto& g : groups) CHECK(g.member_count == 2);

             alice.api.sendMessage(os, "hello os");
             carol.api.sendMessage(games, "hello games");

             auto bobGot = bob.waitForPushes(2);
             CHECK(countText(bobGot, "hello os") == 1);
             CHECK(countText(bobGot, "hello games") == 1);

             std::this_thread::sleep_for(100ms);
             CHECK(countText(carol.pushesNow(), "hello os") == 0);   // not in os
             CHECK(countText(alice.pushesNow(), "hello games") == 0); // not in games
             CHECK(alice.pushesNow().empty());  // senders don't get their own push
             CHECK(alice.rpc.framesRejected() == 0 && bob.rpc.framesRejected() == 0);

             // Someone joining later gets the history replayed.
             TestClient dave(srv.port());
             dave.api.login("dave", kPw);
             auto history = dave.api.joinGroup(os);
             CHECK(history.size() == 1 && history[0].text == "hello os" && history[0].sender == "alice");
             srv.stop();
         }},

        {"history keeps only the newest 50", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient a(srv.port());
             a.api.login("a", kPw);
             uint32_t g = a.api.createGroup("busy");
             for (int i = 0; i < 60; i++) a.api.sendMessage(g, "m" + std::to_string(i));
             TestClient b(srv.port());
             b.api.login("b", kPw);
             auto h = b.api.joinGroup(g);
             CHECK(h.size() == 50);
             CHECK(h.front().text == "m10" && h.back().text == "m59");
             srv.stop();
         }},

        {"error codes: not logged in, not a member, no such group, unknown proc", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient a(srv.port()), b(srv.port());
             CHECK(errorCodeOf([&] { a.api.listGroups(); }) == kErrUnauthenticated);
             a.api.login("a", kPw);
             b.api.login("b", kPw);
             uint32_t g = a.api.createGroup("private");
             CHECK(errorCodeOf([&] { b.api.sendMessage(g, "let me in"); }) == kErrForbidden);
             CHECK(errorCodeOf([&] { b.api.joinGroup(9999); }) == kErrNotFound);
             CHECK(errorCodeOf([&] { a.rpc.call(999, {}); }) == kErrUnknownProc);
             TestClient c(srv.port());
             CHECK(errorCodeOf([&] { c.api.login("bad name!", kPw); }) == kErrBadRequest);
             srv.stop();
         }},

        {"LeaveGroup is idempotent", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient a(srv.port());
             a.api.login("a", kPw);
             uint32_t g = a.api.createGroup("g");
             CHECK(a.api.leaveGroup(g) == true);
             CHECK(a.api.leaveGroup(g) == false);  // second time: no error, same end state
             srv.stop();
         }},

        {"dropped reply: client retries, message is posted ONCE", [] {
             ServerOptions o = quietServer();
             o.drop_proc = kSendMessage;  // server "loses" its first SendMessage reply
             o.drop_count = 1;
             Server srv(o);
             CHECK(srv.start());

             RpcOptions fast = testRpc();
             fast.timeout_ms = 300;
             fast.backoff_ms = 50;
             TestClient sender(srv.port(), fast), watcher(srv.port());
             sender.api.login("sender", kPw);
             watcher.api.login("watcher", kPw);
             uint32_t g = sender.api.createGroup("dedup");
             watcher.api.joinGroup(g);

             auto ack = sender.api.sendMessage(g, "only once please");
             CHECK(sender.rpc.retriesSent() >= 1);  // it really did retry
             CHECK(ack.message_id > 0);

             std::this_thread::sleep_for(200ms);
             CHECK(countText(watcher.pushesNow(), "only once please") == 1);
             TestClient late(srv.port());
             late.api.login("late", kPw);
             CHECK(countText(late.api.joinGroup(g), "only once please") == 1);
             srv.stop();
         }},

        {"every reply lost: client gives up with TIMEOUT, still no duplicates", [] {
             ServerOptions o = quietServer();
             o.drop_proc = kSendMessage;
             o.drop_count = 1000;
             Server srv(o);
             CHECK(srv.start());
             RpcOptions fast = testRpc();
             fast.timeout_ms = 150;
             fast.backoff_ms = 20;
             TestClient a(srv.port(), fast);
             a.api.login("a", kPw);
             uint32_t g = a.api.createGroup("g");
             CHECK(errorCodeOf([&] { a.api.sendMessage(g, "lost"); }) == kErrTimeout);
             CHECK(a.rpc.retriesSent() == 3);  // 1 try + 3 retries

             TestClient b(srv.port());
             b.api.login("b", kPw);
             CHECK(countText(b.api.joinGroup(g), "lost") == 1);  // 4 sends, 1 post
             srv.stop();
         }},

        {"replayed frame is rejected", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             RawConn c;
             CHECK(c.connect("127.0.0.1", srv.port(), true, kCert));
             CHECK(c.login("replayer", kPw) == 0);
             auto bytes = c.build(kListGroups, c.withToken().bytes(), c.nextRequestId());
             Frame f;
             c.sendBytes(bytes);
             CHECK(c.recv(f) == RawConn::Got::Frame && f.header.type == MsgType::Response);
             c.sendBytes(bytes);  // exact same bytes again
             CHECK(c.recv(f) == RawConn::Got::Frame && RawConn::errorCode(f) == kErrBadRequest);
             srv.stop();
         }},

        {"garbage bytes close that connection, server keeps serving others", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             int fd = connectTcp("127.0.0.1", srv.port());
             const char junk[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";  // not TLS, not our protocol
             sendAll(fd, junk, sizeof(junk));
             char buf[16];
             CHECK(::recv(fd, buf, sizeof(buf), 0) <= 0);  // server hung up on us
             ::close(fd);

             TestClient ok(srv.port());
             CHECK(ok.api.login("still_works", kPw) > 0);
             srv.stop();
         }},

        {"many clients at once", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient owner(srv.port());
             owner.api.login("owner", kPw);
             uint32_t g = owner.api.createGroup("crowd");

             const int kClients = 20, kEach = 10;
             std::vector<std::thread> threads;
             std::atomic<int> errors{0};
             for (int i = 0; i < kClients; i++) {
                 threads.emplace_back([&, i] {
                     try {
                         TestClient c(srv.port());
                         c.api.login("bot" + std::to_string(i), kPw);
                         c.api.joinGroup(g);
                         for (int k = 0; k < kEach; k++) c.api.sendMessage(g, "msg");
                     } catch (...) {
                         errors++;
                     }
                 });
             }
             for (auto& t : threads) t.join();
             CHECK(errors == 0);
             auto got = owner.waitForPushes(kClients * kEach);
             CHECK(got.size() == size_t(kClients * kEach));
             srv.stop();
         }},

        // ======================= Checkpoint 2: security ======================
        {"TLS: client refuses a server whose certificate it doesn't trust", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             RpcOptions wrongCa = testRpc();
             wrongCa.ca_file = kOtherCert;  // like a man in the middle with his own cert
             TestClient c(srv.port(), wrongCa);
             CHECK(!c.connected);
             CHECK(c.error.find("certificate") != std::string::npos);

             RpcOptions plain = testRpc();
             plain.tls = false;  // talking plaintext to a TLS server gets nowhere
             plain.timeout_ms = 300;
             plain.max_retries = 0;
             TestClient p(srv.port(), plain);
             CHECK(errorCodeOf([&] { p.api.login("plain", kPw); }) == kErrTimeout);
             srv.stop();
         }},

        {"passwords: wrong one refused, new accounts need 8+ chars", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             {
                 TestClient a(srv.port());
                 CHECK(errorCodeOf([&] { a.api.login("pat", "short"); }) == kErrBadRequest);
                 CHECK(errorCodeOf([&] { a.api.login("pat", "good password"); }) == 0);
             }
             TestClient b(srv.port());
             CHECK(errorCodeOf([&] { b.api.login("pat", "bad password"); }) == kErrUnauthenticated);
             CHECK(errorCodeOf([&] { b.api.login("pat", "good password"); }) == 0);
             srv.stop();
         }},

        {"banned user gets FORBIDDEN from every group procedure", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient owner(srv.port()), bad(srv.port());
             owner.api.login("owner", kPw);
             bad.api.login("bad", kPw);
             uint32_t g = owner.api.createGroup("club");
             bad.api.joinGroup(g);
             owner.api.setRole(g, "bad", Role::Banned);

             CHECK(errorCodeOf([&] { bad.api.joinGroup(g); }) == kErrForbidden);
             CHECK(errorCodeOf([&] { bad.api.sendMessage(g, "x"); }) == kErrForbidden);
             CHECK(errorCodeOf([&] { bad.api.leaveGroup(g); }) == kErrForbidden);
             CHECK(errorCodeOf([&] { bad.api.setRole(g, "owner", Role::None); }) == kErrForbidden);

             // A banned user gets no more messages from the group.
             owner.api.sendMessage(g, "after the ban");
             std::this_thread::sleep_for(200ms);
             CHECK(countText(bad.pushesNow(), "after the ban") == 0);

             // The ban sticks across reconnecting.
             TestClient again(srv.port());
             again.api.login("bad", kPw);
             CHECK(errorCodeOf([&] { again.api.joinGroup(g); }) == kErrForbidden);
             srv.stop();
         }},

        {"muted user can read but not post, until unmuted", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient owner(srv.port()), quiet(srv.port());
             owner.api.login("owner", kPw);
             quiet.api.login("quiet", kPw);
             uint32_t g = owner.api.createGroup("room");
             quiet.api.joinGroup(g);
             owner.api.setRole(g, "quiet", Role::Muted);

             CHECK(errorCodeOf([&] { quiet.api.sendMessage(g, "hello?"); }) == kErrForbidden);
             owner.api.sendMessage(g, "you can still read this");
             CHECK(countText(quiet.waitForPushes(1), "you can still read this") == 1);

             owner.api.setRole(g, "quiet", Role::Member);
             CHECK(errorCodeOf([&] { quiet.api.sendMessage(g, "thanks"); }) == 0);
             srv.stop();
         }},

        {"role rules: who can change whose role", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient owner(srv.port()), mod(srv.port()), mem(srv.port());
             owner.api.login("owner", kPw);
             mod.api.login("mod", kPw);
             mem.api.login("mem", kPw);
             uint32_t g = owner.api.createGroup("team");
             mod.api.joinGroup(g);
             mem.api.joinGroup(g);

             CHECK(errorCodeOf([&] { mem.api.setRole(g, "mod", Role::Muted); }) == kErrForbidden);  // no KICK bit
             CHECK(errorCodeOf([&] { owner.api.setRole(g, "mod", Role::Moderator); }) == 0);       // owner has ADMIN
             CHECK(errorCodeOf([&] { mod.api.setRole(g, "mem", Role::Muted); }) == 0);             // mod outranks member
             CHECK(errorCodeOf([&] { mod.api.setRole(g, "owner", Role::Banned); }) == kErrForbidden); // can't touch owner
             CHECK(errorCodeOf([&] { mod.api.setRole(g, "mem", Role::Moderator); }) == kErrForbidden); // only owner makes mods
             CHECK(errorCodeOf([&] { owner.api.setRole(g, "owner", Role::Member); }) == kErrBadRequest); // not yourself
             CHECK(errorCodeOf([&] { owner.rpc.call(kSetRole, [&] {
                       Writer w;
                       w.putString(owner.api.token());
                       w.putU32(g);
                       w.putString("mem");
                       w.putU8(static_cast<uint8_t>(Role::Owner));  // nobody can make a second owner
                       return w.take();
                   }()); }) == kErrBadRequest);
             srv.stop();
         }},

        {"sessions expire", [] {
             ServerOptions o = quietServer();
             o.token_ttl_sec = 1;
             Server srv(o);
             CHECK(srv.start());
             TestClient a(srv.port());
             a.api.login("a", kPw);
             CHECK(errorCodeOf([&] { a.api.listGroups(); }) == 0);
             std::this_thread::sleep_for(1200ms);
             CHECK(errorCodeOf([&] { a.api.listGroups(); }) == kErrUnauthenticated);
             srv.stop();
         }},

        {"logout ends the session right away", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient a(srv.port());
             a.api.login("a", kPw);
             std::string old = a.api.token();
             a.api.logout();
             CHECK(errorCodeOf([&] {
                       Writer w;
                       w.putString(old);
                       a.rpc.call(kListGroups, w.bytes());
                   }) == kErrUnauthenticated);
             srv.stop();
         }},

        {"message rate limit: burst of 10, then RATE_LIMITED", [] {
             ServerOptions o = quietServer();
             o.msg_rate = 5;
             o.msg_burst = 10;
             Server srv(o);
             CHECK(srv.start());
             TestClient a(srv.port());
             a.api.login("spammer", kPw);
             uint32_t g = a.api.createGroup("g");
             int ok = 0;
             for (int i = 0; i < 10; i++) ok += errorCodeOf([&] { a.api.sendMessage(g, "spam"); }) == 0;
             CHECK(ok == 10);
             CHECK(errorCodeOf([&] { a.api.sendMessage(g, "one too many"); }) == kErrRateLimited);
             std::this_thread::sleep_for(300ms);  // refills about 1.5 tokens
             CHECK(errorCodeOf([&] { a.api.sendMessage(g, "after waiting"); }) == 0);
             srv.stop();
         }},

        {"connection limit per IP", [] {
             ServerOptions o = quietServer();
             o.max_conns_per_ip = 3;
             Server srv(o);
             CHECK(srv.start());
             auto a = std::make_unique<TestClient>(srv.port());
             TestClient b(srv.port()), c(srv.port());
             CHECK(a->connected && b.connected && c.connected);
             TestClient d(srv.port());
             CHECK(!d.connected);  // 4th from the same IP is refused
             a.reset();            // one leaves...
             std::this_thread::sleep_for(200ms);
             TestClient e(srv.port());
             CHECK(e.connected);   // ...so there's room again
             srv.stop();
         }},

        {"idle connections are closed", [] {
             ServerOptions o = quietServer();
             o.idle_timeout_sec = 1;
             Server srv(o);
             CHECK(srv.start());
             TestClient a(srv.port());
             a.api.login("sleepy", kPw);
             CHECK(a.rpc.connected());
             std::this_thread::sleep_for(2500ms);
             CHECK(!a.rpc.connected());
             srv.stop();
         }},
    });
}
