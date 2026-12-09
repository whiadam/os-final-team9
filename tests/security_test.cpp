// code project by isaiah heard and adam white
// person responsible: Adam White

// Unit tests for the security building blocks: password store, login
// lockout, rate limiter, ACL bitmasks, HMAC and tokens.

#include <cstdlib>
#include <fstream>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#include "common/crypto.h"
#include "security/acl.h"
#include "security/login_guard.h"
#include "security/rate_limit.h"
#include "security/user_store.h"
#include "test_util.h"

using namespace chat;

static std::string tempFile() {
    char tmpl[] = "/tmp/chat_users_XXXXXX";
    int fd = ::mkstemp(tmpl);
    ::close(fd);
    ::unlink(tmpl);  // we only wanted a unique name
    return tmpl;
}

static std::string readAll(const std::string& path) {
    std::ifstream in(path);
    return std::string(std::istreambuf_iterator<char>(in), {});
}

int main() {
    initCrypto();
    return test::runAll({
        {"passwords are stored as Argon2id hashes, never plaintext", [] {
             std::string path = tempFile();
             UserStore s(path, true);
             CHECK(s.load());
             CHECK(s.loginOrRegister("alice", "correct horse") == UserStore::Result::Created);
             std::string file = readAll(path);
             CHECK(file.find("correct horse") == std::string::npos);
             CHECK(file.find("alice:$argon2id$") == 0);

             struct stat st;
             CHECK(::stat(path.c_str(), &st) == 0);
             CHECK((st.st_mode & 0777) == 0600);  // only our user can read it
             ::unlink(path.c_str());
         }},

        {"same password twice gives different hashes (random salt)", [] {
             std::string path = tempFile();
             UserStore s(path, true);
             s.loginOrRegister("a", "same password");
             s.loginOrRegister("b", "same password");
             std::string file = readAll(path);
             auto lineA = file.substr(2, file.find('\n') - 2);
             auto lineB = file.substr(file.find('\n') + 3);
             lineB.pop_back();
             CHECK(lineA != lineB);
             ::unlink(path.c_str());
         }},

        {"right password works, wrong one doesn't, even after a restart", [] {
             std::string path = tempFile();
             {
                 UserStore s(path, true);
                 s.loginOrRegister("bob", "hunter2hunter2");
             }
             UserStore again(path, true);  // like restarting the server
             CHECK(again.load());
             CHECK(again.loginOrRegister("bob", "hunter2hunter2") == UserStore::Result::Ok);
             CHECK(again.loginOrRegister("bob", "hunter3hunter3") == UserStore::Result::WrongPassword);
             CHECK(again.loginOrRegister("bob", "") == UserStore::Result::WrongPassword);
             ::unlink(path.c_str());
         }},

        {"new accounts need 8+ character passwords", [] {
             std::string path = tempFile();
             UserStore s(path, true);
             CHECK(s.loginOrRegister("carol", "short") == UserStore::Result::WeakPassword);
             CHECK(s.loginOrRegister("carol", "long enough") == UserStore::Result::Created);
             ::unlink(path.c_str());
         }},

        {"5 wrong passwords lock the account, even for the right password", [] {
             LoginGuard g(5, 1, 1000);  // 1 s lockout so the test is quick
             for (int i = 0; i < 4; i++) {
                 CHECK(g.secondsBlocked("dave", "1.2.3.4") == 0);
                 g.recordFailure("dave", "1.2.3.4");
             }
             CHECK(g.secondsBlocked("dave", "1.2.3.4") == 0);
             g.recordFailure("dave", "1.2.3.4");              // 5th failure
             CHECK(g.secondsBlocked("dave", "1.2.3.4") > 0);  // locked
             CHECK(g.secondsBlocked("dave", "5.6.7.8") > 0);  // from anywhere
             CHECK(g.secondsBlocked("erin", "1.2.3.4") == 0); // other accounts fine
             std::this_thread::sleep_for(std::chrono::milliseconds(1100));
             CHECK(g.secondsBlocked("dave", "1.2.3.4") == 0);  // lock expired
         }},

        {"one IP guessing across many accounts gets blocked", [] {
             LoginGuard g(5, 60, 3);  // 3 failures per minute per IP
             g.recordFailure("u1", "9.9.9.9");
             g.recordFailure("u2", "9.9.9.9");
             g.recordFailure("u3", "9.9.9.9");
             CHECK(g.secondsBlocked("u4", "9.9.9.9") > 0);
             CHECK(g.secondsBlocked("u4", "8.8.8.8") == 0);
         }},

        {"token bucket allows a burst, then refuses, then refills", [] {
             TokenBucket b(3, 20);  // burst 3, refill 20 per second
             CHECK(b.take() && b.take() && b.take());
             CHECK(!b.take());
             std::this_thread::sleep_for(std::chrono::milliseconds(60));
             CHECK(b.take());
         }},

        {"ACL bitmasks match the design doc table", [] {
             CHECK(permsOf(Role::Owner) == 31);
             CHECK(permsOf(Role::Moderator) == 15);
             CHECK(permsOf(Role::Member) == 3);
             CHECK(permsOf(Role::Muted) == 1);
             CHECK(permsOf(Role::Banned) == 0);
             CHECK(permsOf(Role::None) == 0);
             CHECK(hasPerms(Role::Member, kPermWrite));
             CHECK(!hasPerms(Role::Muted, kPermWrite));
             CHECK(hasPerms(Role::Muted, kPermRead));
             CHECK(!hasPerms(Role::Moderator, kPermAdmin));
             CHECK(hasPerms(Role::Moderator, kPermKick));
             CHECK(Role::Owner > Role::Moderator && Role::Moderator > Role::Member);
         }},

        {"HMAC: right key passes, any change or wrong key fails", [] {
             MacKey k = newMacKey(), other = newMacKey();
             Header h;
             h.request_id = 7;
             h.proc_id = kSendMessage;
             h.seq_num = 42;
             auto bytes = encodeFrameSigned(h, {1, 2, 3, 4}, &k);
             CHECK(bytes.size() == kHeaderSize + 4 + kMacSize);

             auto parse = [](const std::vector<uint8_t>& b) {
                 FrameParser p;
                 p.feed(b.data(), b.size());
                 Frame f;
                 p.next(f);
                 return f;
             };
             CHECK(verifyFrameMac(parse(bytes), k));
             CHECK(!verifyFrameMac(parse(bytes), other));

             auto tampered = bytes;
             tampered[kHeaderSize] ^= 1;  // flip one payload bit
             CHECK(!verifyFrameMac(parse(tampered), k));

             auto seqBumped = bytes;
             seqBumped[15] += 1;  // seq_num 42 -> 43, the replay trick
             CHECK(!verifyFrameMac(parse(seqBumped), k));

             auto unsignedBytes = encodeFrameSigned(h, {1, 2, 3, 4}, nullptr);
             CHECK(!verifyFrameMac(parse(unsignedBytes), k));
         }},

        {"tokens are 64 hex chars and never repeat", [] {
             std::set<std::string> seen;
             for (int i = 0; i < 1000; i++) {
                 auto t = randomHex(32);
                 CHECK(t.size() == 64);
                 CHECK(t.find_first_not_of("0123456789abcdef") == std::string::npos);
                 seen.insert(t);
             }
             CHECK(seen.size() == 1000);
             CHECK(constantTimeEquals("abc", "abc"));
             CHECK(!constantTimeEquals("abc", "abd"));
             CHECK(!constantTimeEquals("abc", "abcd"));
         }},
    });
}
