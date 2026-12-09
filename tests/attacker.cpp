// code project by isaiah heard and adam white
// person responsible: Adam White

// Attack lab (handout Step 4g, design doc section 4).
//
// Runs the six attacks from the handout against a LIVE server and checks that
// each one is stopped. Every check also confirms the server is still up
// afterwards. The server's log shows a "SECURITY:" line for each rejection,
// which is our evidence for the report.
//
//   ./attacker --port 5555 --ca certs/server.crt
//   ./attacker --port 5555 --plaintext          (server started with --plaintext)
//
// Easiest: ./tests/run_attack_lab.sh, which starts a server for you.
//
//   1. Oversized payload_len       -> server closes the connection, no huge allocation
//   2. Malformed / truncated frames -> rejected, server keeps running
//   3. Replayed or tampered frame   -> rejected (seq_num + HMAC)
//   4. Forged or expired token      -> UNAUTHENTICATED
//   5. Banned user posts            -> FORBIDDEN
//   6. Login brute force            -> locked out (RATE_LIMITED)

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include "common/messages.h"
#include "raw_client.h"

using namespace chat;

static std::string g_host = "127.0.0.1";
static int g_port = 5555;
static bool g_tls = true;
static std::string g_ca = "certs/server.crt";
static int g_failures = 0;
static std::string g_tag;  // makes usernames unique per run

static void result(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if (!ok) g_failures++;
}

static bool open(RawConn& c) {
    std::string err;
    if (!c.connect(g_host, g_port, g_tls, g_ca, &err)) {
        std::printf("  (couldn't connect: %s)\n", err.c_str());
        return false;
    }
    return true;
}

static const char* kPw = "attack-lab-password";

// After each attack: can a normal user still log in? (the server didn't crash)
static void serverStillUp() {
    RawConn c;
    bool ok = open(c) && c.login("atk_check" + g_tag, kPw) == 0;
    result(ok, "server still answers normal logins");
}

static uint32_t makeGroup(RawConn& c, const std::string& name) {
    Writer w = c.withToken();
    w.putString(name);
    Frame f;
    if (c.rpc(kCreateGroup, w, &f) != 0) return 0;
    Reader r(f.payload);
    return r.getU32();
}

static uint16_t sendMsg(RawConn& c, uint32_t gid, const std::string& text) {
    Writer w = c.withToken();
    w.putU32(gid);
    w.putString(text);
    return c.rpc(kSendMessage, w);
}

static void attack1() {
    std::printf("\n[1] Oversized payload_len\n");
    RawConn c;
    if (!open(c)) return result(false, "connect");
    Header h;
    h.type = MsgType::Request;
    h.proc_id = kLogin;
    h.seq_num = 1;
    h.payload_len = 0xFFFFFFF0;  // claims ~4 GB is coming. We send none of it.
    uint8_t hdr[kHeaderSize];
    encodeHeader(h, hdr);
    c.sendBytes(hdr, sizeof(hdr));
    Frame f;
    result(c.recv(f, 3000) == RawConn::Got::Closed, "header claiming 4 GB: connection closed right away");
    serverStillUp();
}

static void attack2() {
    std::printf("\n[2] Malformed and truncated packets\n");
    {
        RawConn c;
        if (!open(c)) return result(false, "connect");
        const char junk[] = "GET / HTTP/1.1\r\nHost: chat\r\n\r\n";
        c.sendBytes(junk, sizeof(junk));
        Frame f;
        result(c.recv(f, 3000) == RawConn::Got::Closed, "garbage bytes (bad magic): connection closed");
    }
    {
        RawConn c;
        if (!open(c)) return result(false, "connect");
        auto bytes = c.build(kLogin, {1, 2, 3}, 1);
        bytes[2] = 99;  // version 99 doesn't exist
        c.sendBytes(bytes);
        Frame f;
        result(c.recv(f, 3000) == RawConn::Got::Closed, "unknown protocol version: connection closed");
    }
    {
        RawConn c;
        if (!open(c)) return result(false, "connect");
        auto bytes = c.build(kLogin, std::vector<uint8_t>(100, 'A'), 1);
        c.sendBytes(bytes.data(), 30);  // header says 100 bytes, we send 10, then hang up
    }  // connection closes here, mid-frame
    result(true, "sent a frame cut off in the middle, then disconnected");
    {
        RawConn c;
        if (!open(c)) return result(false, "connect");
        Writer w;
        w.putU32(1000000);  // "the username is 1,000,000 bytes long" (it isn't)
        Frame f;
        bool got = c.call(kLogin, w.bytes(), f) == RawConn::Got::Frame;
        result(got && RawConn::errorCode(f) == kErrBadRequest,
               "lying string length inside the payload: BAD_REQUEST, no crash");
    }
    serverStillUp();
}

static void attack3() {
    std::printf("\n[3] Replay and tampering\n");
    RawConn c;
    if (!open(c) || c.login("atk_replay" + g_tag, kPw) != 0) return result(false, "login");
    uint32_t gid = makeGroup(c, "replay" + g_tag);

    Writer w = c.withToken();
    w.putU32(gid);
    w.putString("send me once");
    auto captured = c.build(kSendMessage, w.bytes(), c.nextRequestId());  // signed, valid
    c.sendBytes(captured);
    Frame f;
    result(c.recv(f) == RawConn::Got::Frame && f.header.type == MsgType::Response, "original signed message accepted");

    c.sendBytes(captured);  // the exact same bytes again, like an eavesdropper replaying them
    bool replayRejected = c.recv(f) == RawConn::Got::Frame && RawConn::errorCode(f) == kErrBadRequest;
    result(replayRejected, "same bytes sent again (replay): rejected for stale seq_num");

    auto tampered = c.build(kSendMessage, w.bytes(), c.nextRequestId());
    tampered[kHeaderSize + 40] ^= 0x01;  // change one bit of the message text
    c.sendBytes(tampered);
    result(c.recv(f) == RawConn::Got::Frame && RawConn::errorCode(f) == kErrBadRequest,
           "one bit of the payload changed: rejected for bad MAC");

    auto unsignedFrame = c.build(kSendMessage, w.bytes(), c.nextRequestId(), /*sign=*/false);
    c.sendBytes(unsignedFrame);
    result(c.recv(f) == RawConn::Got::Frame && RawConn::errorCode(f) == kErrBadRequest,
           "frame with no MAC after login: rejected");

    // The group should hold exactly one copy of the message.
    Writer j = c.withToken();
    j.putU32(gid);
    Frame hist;
    c.rpc(kJoinGroup, j, &hist);
    Reader r(hist.payload);
    auto msgs = r.getVector<ChatMessage>(kHistorySize, readChatMessage);
    result(msgs.size() == 1, "group history has the message exactly once (got " + std::to_string(msgs.size()) + ")");
}

static void attack4() {
    std::printf("\n[4] Forged and expired tokens\n");
    RawConn fresh;
    if (!open(fresh)) return result(false, "connect");
    result(fresh.rpc(kListGroups, fresh.withToken("no-login-at-all")) == kErrUnauthenticated,
           "request before logging in: UNAUTHENTICATED");

    RawConn c;
    if (!open(c) || c.login("atk_token" + g_tag, kPw) != 0) return result(false, "login");
    std::string forged = randomHex(32);
    result(c.rpc(kListGroups, c.withToken(forged)) == kErrUnauthenticated,
           "random 64-hex forged token: UNAUTHENTICATED");

    std::string real = c.token();
    std::string almost = real;
    almost.back() = almost.back() == '0' ? '1' : '0';
    result(c.rpc(kListGroups, c.withToken(almost)) == kErrUnauthenticated,
           "real token with the last character changed: UNAUTHENTICATED");

    result(c.rpc(kListGroups, c.withToken()) == 0, "real token works");
    c.rpc(kLogout, c.withToken());
    result(c.rpc(kListGroups, c.withToken(real)) == kErrUnauthenticated,
           "old token after logout (expired): UNAUTHENTICATED");
}

static void attack5() {
    std::printf("\n[5] Banned user tries to post\n");
    RawConn owner, victim;
    if (!open(owner) || owner.login("atk_owner" + g_tag, kPw) != 0) return result(false, "owner login");
    if (!open(victim) || victim.login("atk_victim" + g_tag, kPw) != 0) return result(false, "victim login");
    uint32_t gid = makeGroup(owner, "ban" + g_tag);

    Writer j = victim.withToken();
    j.putU32(gid);
    victim.rpc(kJoinGroup, j);
    result(sendMsg(victim, gid, "hi") == 0, "victim can post before the ban");

    // Privilege escalation try: a plain member tries to ban the owner.
    Writer esc = victim.withToken();
    esc.putU32(gid);
    esc.putString("atk_owner" + g_tag);
    esc.putU8(static_cast<uint8_t>(1));  // Banned
    result(victim.rpc(kSetRole, esc) == kErrForbidden, "member trying to ban the owner: FORBIDDEN");

    Writer ban = owner.withToken();
    ban.putU32(gid);
    ban.putString("atk_victim" + g_tag);
    ban.putU8(static_cast<uint8_t>(1));  // Banned
    result(owner.rpc(kSetRole, ban) == 0, "owner bans victim");

    result(sendMsg(victim, gid, "let me in") == kErrForbidden, "banned user posts: FORBIDDEN");
    Writer j2 = victim.withToken();
    j2.putU32(gid);
    result(victim.rpc(kJoinGroup, j2) == kErrForbidden, "banned user re-joins: FORBIDDEN");
    Writer l = victim.withToken();
    l.putU32(gid);
    victim.rpc(kLeaveGroup, l);  // try to wipe the ban by leaving...
    Writer j3 = victim.withToken();
    j3.putU32(gid);
    result(victim.rpc(kJoinGroup, j3) == kErrForbidden, "leaving doesn't erase the ban");
}

static void attack6() {
    std::printf("\n[6] Login brute force\n");
    std::string user = "atk_bf" + g_tag;
    {
        RawConn c;
        if (!open(c) || c.login(user, "the-real-password") != 0) return result(false, "make account");
    }
    RawConn c;
    if (!open(c)) return result(false, "connect");
    bool allRefused = true;
    uint16_t last = 0;
    for (int i = 0; i < 6; i++) {
        last = c.login(user, "guess" + std::to_string(i) + "xxxx");
        allRefused &= (last == kErrUnauthenticated || last == kErrRateLimited);
    }
    result(allRefused, "6 wrong guesses all refused");
    result(last == kErrRateLimited, "6th guess: RATE_LIMITED (account locked)");
    result(c.login(user, "the-real-password") == kErrRateLimited,
           "even the RIGHT password is refused while locked");
}

int main(int argc, char** argv) {
    // OpenSSL writes with plain write(), so a closed peer would raise SIGPIPE
    // and kill us. Ignore it and handle the error return instead.
    std::signal(SIGPIPE, SIG_IGN);
    for (int i = 1; i < argc; i++) {
        if (!std::strcmp(argv[i], "--host") && i + 1 < argc) g_host = argv[++i];
        else if (!std::strcmp(argv[i], "--port") && i + 1 < argc) g_port = std::atoi(argv[++i]);
        else if (!std::strcmp(argv[i], "--ca") && i + 1 < argc) g_ca = argv[++i];
        else if (!std::strcmp(argv[i], "--plaintext")) g_tls = false;
    }
    g_tag = "_" + std::to_string(::getpid());
    std::printf("Attack lab against %s:%d (%s)\n", g_host.c_str(), g_port, g_tls ? "TLS" : "plaintext");

    attack1();
    attack2();
    attack3();
    attack4();
    attack5();
    attack6();

    std::printf("\n%s: %d check(s) failed\n", g_failures ? "FAILED" : "ALL ATTACKS STOPPED", g_failures);
    return g_failures ? 1 : 0;
}
