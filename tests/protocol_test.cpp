// code project by isaiah heard and adam white
// person responsible: Adam White

// Parser unit tests (handout Step 2): fragmented, truncated, oversized and
// malformed input, plus Writer/Reader round trips.

#include <cstring>

#include "common/messages.h"
#include "common/protocol.h"
#include "test_util.h"

using namespace chat;

static std::vector<uint8_t> sampleFrame(uint32_t request_id, const std::string& body) {
    Header h;
    h.type = MsgType::Request;
    h.request_id = request_id;
    h.proc_id = kSendMessage;
    h.seq_num = 7;
    return encodeFrame(h, std::vector<uint8_t>(body.begin(), body.end()));
}

int main() {
    return test::runAll({
        {"header is 20 bytes, big endian, field by field", [] {
             Header h;
             h.type = MsgType::Response;
             h.request_id = 0x01020304;
             h.proc_id = 0x0506;
             h.flags = kFlagHasMac;
             h.seq_num = 0x0A0B0C0D;
             h.payload_len = 0x11223344;
             uint8_t b[kHeaderSize];
             encodeHeader(h, b);
             CHECK(b[0] == 0xC4 && b[1] == 0xA7);  // magic, big end first
             CHECK(b[2] == 1);
             CHECK(b[3] == 1);
             CHECK(b[4] == 0x01 && b[7] == 0x04);
             CHECK(b[8] == 0x05 && b[9] == 0x06);
             CHECK(b[11] == kFlagHasMac);
             CHECK(b[12] == 0x0A && b[15] == 0x0D);
             CHECK(b[16] == 0x11 && b[19] == 0x44);
             Header back = decodeHeader(b);
             CHECK(back.request_id == h.request_id && back.seq_num == h.seq_num);
             CHECK(back.payload_len == h.payload_len && back.proc_id == h.proc_id);
         }},

        {"whole frame in one piece", [] {
             FrameParser p;
             auto bytes = sampleFrame(5, "hello");
             p.feed(bytes.data(), bytes.size());
             Frame f;
             CHECK(p.next(f));
             CHECK(f.header.request_id == 5);
             CHECK(std::string(f.payload.begin(), f.payload.end()) == "hello");
             CHECK(!p.next(f));  // nothing left
         }},

        {"fragmented: one byte at a time", [] {
             FrameParser p;
             auto bytes = sampleFrame(9, "split me up");
             Frame f;
             int ready = 0;
             for (size_t i = 0; i < bytes.size(); i++) {
                 p.feed(&bytes[i], 1);
                 if (p.next(f)) ready++;
                 if (i + 1 < bytes.size()) CHECK(ready == 0);  // not early
             }
             CHECK(ready == 1);
             CHECK(std::string(f.payload.begin(), f.payload.end()) == "split me up");
         }},

        {"two and a half frames glued together", [] {
             FrameParser p;
             auto a = sampleFrame(1, "first");
             auto b = sampleFrame(2, "second");
             auto c = sampleFrame(3, "third");
             std::vector<uint8_t> all = a;
             all.insert(all.end(), b.begin(), b.end());
             all.insert(all.end(), c.begin(), c.begin() + 10);  // half of c
             p.feed(all.data(), all.size());
             Frame f;
             CHECK(p.next(f) && f.header.request_id == 1);
             CHECK(p.next(f) && f.header.request_id == 2);
             CHECK(!p.next(f));  // c is incomplete
             p.feed(c.data() + 10, c.size() - 10);
             CHECK(p.next(f) && f.header.request_id == 3);
         }},

        {"truncated frame never comes out", [] {
             FrameParser p;
             auto bytes = sampleFrame(4, "cut off");
             p.feed(bytes.data(), bytes.size() - 3);
             Frame f;
             CHECK(!p.next(f));
         }},

        {"oversized payload_len rejected from the header alone", [] {
             Header h;
             h.payload_len = kMaxPayload + 1;
             uint8_t b[kHeaderSize];
             encodeHeader(h, b);
             FrameParser p;
             p.feed(b, kHeaderSize);  // only the header. no body ever sent
             Frame f;
             CHECK_THROWS(p.next(f), ProtocolError);
         }},

        {"4 GB payload_len rejected", [] {
             Header h;
             h.payload_len = 0xFFFFFFFF;
             uint8_t b[kHeaderSize];
             encodeHeader(h, b);
             FrameParser p;
             p.feed(b, kHeaderSize);
             Frame f;
             CHECK_THROWS(p.next(f), ProtocolError);
         }},

        {"bad magic, version and msg_type rejected", [] {
             Frame f;
             for (int which = 0; which < 3; which++) {
                 auto bytes = sampleFrame(1, "x");
                 if (which == 0) bytes[0] = 0xDE;
                 if (which == 1) bytes[2] = 99;
                 if (which == 2) bytes[3] = 42;
                 FrameParser p;
                 p.feed(bytes.data(), bytes.size());
                 CHECK_THROWS(p.next(f), ProtocolError);
             }
         }},

        {"MAC flag means 32 more bytes", [] {
             Header h;
             h.flags = kFlagHasMac;
             auto bytes = encodeFrame(h, {1, 2, 3});
             FrameParser p;
             p.feed(bytes.data(), bytes.size());
             Frame f;
             CHECK(!p.next(f));  // still waiting for the MAC
             std::vector<uint8_t> mac(kMacSize, 0xAB);
             p.feed(mac.data(), mac.size());
             CHECK(p.next(f));
             CHECK(f.payload.size() == 3 && f.mac[0] == 0xAB && f.mac[31] == 0xAB);
         }},

        {"Writer/Reader round trip", [] {
             Writer w;
             w.putU8(7);
             w.putU16(0xBEEF);
             w.putU32(123456789);
             w.putU64(0x0102030405060708ULL);
             w.putString("hi there");
             std::vector<GroupInfo> groups = {{1, "os", 3}, {2, "games", 0}};
             w.putVector(groups, writeGroupInfo);

             Reader r(w.bytes());
             CHECK(r.getU8() == 7);
             CHECK(r.getU16() == 0xBEEF);
             CHECK(r.getU32() == 123456789);
             CHECK(r.getU64() == 0x0102030405060708ULL);
             CHECK(r.getString(100) == "hi there");
             auto back = r.getVector<GroupInfo>(10, readGroupInfo);
             CHECK(back.size() == 2 && back[1].name == "games" && back[0].member_count == 3);
             CHECK(r.remaining() == 0);
         }},

        {"Reader throws on underrun instead of reading past the end", [] {
             std::vector<uint8_t> two = {0, 1};
             Reader r(two);
             CHECK_THROWS(r.getU32(), ProtocolError);

             Writer w;
             w.putU32(1000);  // says "1000 bytes of string follow" but none do
             Reader r2(w.bytes());
             CHECK_THROWS(r2.getString(5000), ProtocolError);
         }},

        {"Reader enforces length limits", [] {
             Writer w;
             w.putString(std::string(50, 'a'));
             Reader r(w.bytes());
             CHECK_THROWS(r.getString(kMaxUsername), ProtocolError);  // 50 > 32

             Writer w2;
             w2.putU32(1000000);  // claims a million groups
             Reader r2(w2.bytes());
             CHECK_THROWS(r2.getVector<GroupInfo>(kMaxGroupsListed, readGroupInfo), ProtocolError);
         }},
    });
}
