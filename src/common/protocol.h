// code project by isaiah heard and adam white
// person responsible: Adam White

// Binary Protocol v2 (design doc section 2).
//
// Every message on the wire looks like this:
//
//   offset size field
//   0      2    magic        0xC4A7
//   2      1    version      1
//   3      1    msg_type     REQUEST / RESPONSE / PUSH / ERROR
//   4      4    request_id   matches a reply to its request (0 for PUSH)
//   8      2    proc_id      which RPC (see Proc below)
//   10     2    flags        bit0 = encrypted (reserved), bit1 = has MAC
//   12     4    seq_num      per-connection counter, must always go up
//   16     4    payload_len  number of payload bytes, at most kMaxPayload
//   20     ...  payload
//   ...    32   mac          only if the has-MAC flag is set (Week 2)
//
// All numbers are big endian ("network byte order"). We write every field
// one by one. We never memcpy a struct onto the wire, because the compiler
// can add padding and different machines store numbers in different orders.
#pragma once

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace chat {

constexpr uint16_t kMagic = 0xC4A7;
constexpr uint8_t kVersion = 1;
constexpr size_t kHeaderSize = 20;
constexpr size_t kMacSize = 32;
constexpr uint32_t kMaxPayload = 64 * 1024;  // 64 KB

// Limits on strings inside payloads (design doc section 2).
constexpr uint32_t kMaxUsername = 32;
constexpr uint32_t kMaxPassword = 128;
constexpr uint32_t kMaxGroupName = 64;
constexpr uint32_t kMaxText = 2000;
constexpr uint32_t kMaxToken = 64;

enum class MsgType : uint8_t { Request = 0, Response = 1, Push = 2, Error = 3 };

enum Flags : uint16_t { kFlagEncrypted = 1 << 0, kFlagHasMac = 1 << 1 };

// RPC procedure ids (design doc section 3).
enum Proc : uint16_t {
    kLogin = 1,
    kListGroups = 2,
    kCreateGroup = 3,
    kJoinGroup = 4,
    kSendMessage = 5,
    kLeaveGroup = 6,
    kAskBot = 7,
    kSetRole = 8,
    kLogout = 9,
    // PUSH kinds (server -> client, not requests)
    kPushNewMessage = 100,
};

// Error codes carried in an ERROR message's payload.
enum ErrorCode : uint16_t {
    kErrBadRequest = 1,
    kErrUnknownProc = 2,
    kErrUnauthenticated = 3,
    kErrForbidden = 4,
    kErrNotFound = 5,
    kErrRateLimited = 6,
    kErrBusy = 7,
    kErrInternal = 8,
    kErrTimeout = 100,  // client side only: all retries ran out
};

const char* errorName(uint16_t code);

struct Header {
    uint16_t magic = kMagic;
    uint8_t version = kVersion;
    MsgType type = MsgType::Request;
    uint32_t request_id = 0;
    uint16_t proc_id = 0;
    uint16_t flags = 0;
    uint32_t seq_num = 0;
    uint32_t payload_len = 0;
};

struct Frame {
    Header header;
    std::vector<uint8_t> payload;
    std::array<uint8_t, kMacSize> mac{};  // only meaningful if kFlagHasMac
};

// Thrown when the bytes we got break the protocol (bad magic, too big, ...).
struct ProtocolError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Header <-> 20 bytes.
void encodeHeader(const Header& h, uint8_t out[kHeaderSize]);
Header decodeHeader(const uint8_t in[kHeaderSize]);

// Checks a decoded header BEFORE we allocate room for its payload.
// Throws ProtocolError if anything is wrong. This is what stops someone from
// sending payload_len = 4 GB and making us allocate 4 GB.
void validateHeader(const Header& h);

// Builds the full bytes for one message. Sets payload_len for you.
std::vector<uint8_t> encodeFrame(Header h, const std::vector<uint8_t>& payload);

// ---------------------------------------------------------------------------
// Writer / Reader: turn values into payload bytes and back (marshalling).
// Both the client and the server use these same classes, so they always agree
// on the format. We never send raw pointers: a pointer is just an address in
// OUR process's memory and means nothing in another process.
// ---------------------------------------------------------------------------
class Writer {
public:
    void putU8(uint8_t v);
    void putU16(uint16_t v);
    void putU32(uint32_t v);
    void putU64(uint64_t v);
    void putString(const std::string& s);  // u32 length, then the bytes

    // u32 count, then each item written by `put`.
    template <class T, class F>
    void putVector(const std::vector<T>& items, F put) {
        putU32(static_cast<uint32_t>(items.size()));
        for (const auto& it : items) put(*this, it);
    }

    const std::vector<uint8_t>& bytes() const { return buf_; }
    std::vector<uint8_t> take() { return std::move(buf_); }

private:
    std::vector<uint8_t> buf_;
};

class Reader {
public:
    explicit Reader(const std::vector<uint8_t>& buf) : buf_(buf) {}

    // Every getter throws ProtocolError if there aren't enough bytes left
    // ("buffer underrun") instead of reading past the end of the buffer.
    uint8_t getU8();
    uint16_t getU16();
    uint32_t getU32();
    uint64_t getU64();
    std::string getString(uint32_t maxLen);

    // Reads a u32 count and refuses anything bigger than maxCount.
    uint32_t getCount(uint32_t maxCount);

    template <class T, class F>
    std::vector<T> getVector(uint32_t maxCount, F get) {
        uint32_t n = getCount(maxCount);
        std::vector<T> out;
        out.reserve(n);
        for (uint32_t i = 0; i < n; i++) out.push_back(get(*this));
        return out;
    }

    size_t remaining() const { return buf_.size() - pos_; }

private:
    void need(size_t n);
    const std::vector<uint8_t>& buf_;
    size_t pos_ = 0;
};

// ---------------------------------------------------------------------------
// FrameParser: framing for non-blocking sockets.
//
// TCP is a byte stream. One recv() might give us half a message, or two and a
// half messages. The parser keeps a buffer and a small state machine:
//   WANT_HEADER -> (20 bytes in, validated) -> WANT_BODY -> (payload + mac in)
//   -> one Frame is ready -> back to WANT_HEADER
// ---------------------------------------------------------------------------
class FrameParser {
public:
    // Add bytes that just arrived from the socket.
    void feed(const uint8_t* data, size_t n);

    // If a full frame is ready, moves it into `out` and returns true.
    // Throws ProtocolError if the bytes are bad (the caller closes the socket).
    bool next(Frame& out);

private:
    enum class State { WantHeader, WantBody };
    State state_ = State::WantHeader;
    Header pending_;
    std::vector<uint8_t> buf_;
};

}  // namespace chat
