// End-to-end tests: a real server runs inside this test on a random port and
// real clients talk to it over TCP.
//
// Covers the Checkpoint 1 deliverable: multi-client chat across groups over
// our RPC, plus retries and duplicate suppression (at-most-once).

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <sys/socket.h>
#include <unistd.h>

#include "client/chat_api.h"
#include "common/net.h"
#include "server/server.h"
#include "test_util.h"

using namespace chat;
using namespace std::chrono_literals;

// A client plus a list of every message pushed to it.
struct TestClient {
    explicit TestClient(int port, RpcOptions opts = {}) : rpc(opts), api(rpc) {
        rpc.onPush([this](const Frame& f) {
            Reader r(f.payload);
            ChatMessage m = readChatMessage(r);
            std::lock_guard<std::mutex> lk(mu);
            pushes.push_back(m);
            cv.notify_all();
        });
        connected = rpc.connect("127.0.0.1", port);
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
    std::mutex mu;
    std::condition_variable cv;
    std::vector<ChatMessage> pushes;
};

static ServerOptions quietServer() {
    ServerOptions o;
    o.port = 0;  // let the OS pick a free port
    o.verbose = false;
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
    return test::runAll({
        {"multi-client chat across two groups", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient alice(srv.port()), bob(srv.port()), carol(srv.port());
             CHECK(alice.connected && bob.connected && carol.connected);

             alice.api.login("alice", "pw");
             bob.api.login("bob", "pw");
             carol.api.login("carol", "pw");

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

             // Someone joining later gets the history replayed.
             TestClient dave(srv.port());
             dave.api.login("dave", "");
             auto history = dave.api.joinGroup(os);
             CHECK(history.size() == 1 && history[0].text == "hello os" && history[0].sender == "alice");
             srv.stop();
         }},

        {"history keeps only the newest 50", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient a(srv.port());
             a.api.login("a", "");
             uint32_t g = a.api.createGroup("busy");
             for (int i = 0; i < 60; i++) a.api.sendMessage(g, "m" + std::to_string(i));
             TestClient b(srv.port());
             b.api.login("b", "");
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
             a.api.login("a", "");
             b.api.login("b", "");
             uint32_t g = a.api.createGroup("private");
             CHECK(errorCodeOf([&] { b.api.sendMessage(g, "let me in"); }) == kErrForbidden);
             CHECK(errorCodeOf([&] { b.api.joinGroup(9999); }) == kErrNotFound);
             CHECK(errorCodeOf([&] { a.rpc.call(999, {}); }) == kErrUnknownProc);
             CHECK(errorCodeOf([&] { a.api.login("bad name!", ""); }) == kErrBadRequest);
             srv.stop();
         }},

        {"LeaveGroup is idempotent", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient a(srv.port());
             a.api.login("a", "");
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

             RpcOptions fast;
             fast.timeout_ms = 300;
             fast.backoff_ms = 50;
             TestClient sender(srv.port(), fast), watcher(srv.port());
             sender.api.login("sender", "");
             watcher.api.login("watcher", "");
             uint32_t g = sender.api.createGroup("dedup");
             watcher.api.joinGroup(g);

             auto ack = sender.api.sendMessage(g, "only once please");
             CHECK(sender.rpc.retriesSent() >= 1);  // it really did retry
             CHECK(ack.message_id > 0);

             std::this_thread::sleep_for(200ms);
             CHECK(countText(watcher.pushesNow(), "only once please") == 1);
             TestClient late(srv.port());
             late.api.login("late", "");
             CHECK(countText(late.api.joinGroup(g), "only once please") == 1);
             srv.stop();
         }},

        {"every reply lost: client gives up with TIMEOUT, still no duplicates", [] {
             ServerOptions o = quietServer();
             o.drop_proc = kSendMessage;
             o.drop_count = 1000;
             Server srv(o);
             CHECK(srv.start());
             RpcOptions fast;
             fast.timeout_ms = 150;
             fast.backoff_ms = 20;
             TestClient a(srv.port(), fast);
             a.api.login("a", "");
             uint32_t g = a.api.createGroup("g");
             CHECK(errorCodeOf([&] { a.api.sendMessage(g, "lost"); }) == kErrTimeout);
             CHECK(a.rpc.retriesSent() == 3);  // 1 try + 3 retries

             TestClient b(srv.port());
             b.api.login("b", "");
             CHECK(countText(b.api.joinGroup(g), "lost") == 1);  // 4 sends, 1 post
             srv.stop();
         }},

        {"replayed seq_num is rejected", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             int fd = connectTcp("127.0.0.1", srv.port());
             CHECK(fd >= 0);

             auto sendWithSeq = [&](uint32_t req, uint32_t seq) {
                 Writer w;
                 w.putString("x");
                 w.putString("");
                 Header h;
                 h.request_id = req;
                 h.proc_id = kLogin;
                 h.seq_num = seq;
                 auto bytes = encodeFrame(h, w.bytes());
                 sendAll(fd, bytes.data(), bytes.size());
                 uint8_t hdr[kHeaderSize];
                 recvExact(fd, hdr, kHeaderSize);
                 Header back = decodeHeader(hdr);
                 std::vector<uint8_t> body(back.payload_len);
                 recvExact(fd, body.data(), body.size());
                 return back;
             };
             CHECK(sendWithSeq(1, 5).type == MsgType::Response);
             // Same bytes again (a replay): seq 5 is not bigger than 5.
             Header replay = sendWithSeq(2, 5);
             CHECK(replay.type == MsgType::Error);
             ::close(fd);
             srv.stop();
         }},

        {"garbage bytes close that connection, server keeps serving others", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             int fd = connectTcp("127.0.0.1", srv.port());
             const char junk[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";  // not our protocol
             sendAll(fd, junk, sizeof(junk));
             char buf[16];
             CHECK(::recv(fd, buf, sizeof(buf), 0) <= 0);  // server hung up on us
             ::close(fd);

             TestClient ok(srv.port());
             CHECK(ok.api.login("still_works", "") > 0);
             srv.stop();
         }},

        {"many clients at once", [] {
             Server srv(quietServer());
             CHECK(srv.start());
             TestClient owner(srv.port());
             owner.api.login("owner", "");
             uint32_t g = owner.api.createGroup("crowd");

             const int kClients = 20, kEach = 10;
             std::vector<std::thread> threads;
             std::atomic<int> errors{0};
             for (int i = 0; i < kClients; i++) {
                 threads.emplace_back([&, i] {
                     try {
                         TestClient c(srv.port());
                         c.api.login("bot" + std::to_string(i), "");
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
    });
}
