// code project by isaiah heard and adam white
// person responsible: Adam White

#include "common/protocol.h"

#include <cstring>

namespace chat {

const char* errorName(uint16_t code) {
    switch (code) {
        case kErrBadRequest: return "BAD_REQUEST";
        case kErrUnknownProc: return "UNKNOWN_PROC";
        case kErrUnauthenticated: return "UNAUTHENTICATED";
        case kErrForbidden: return "FORBIDDEN";
        case kErrNotFound: return "NOT_FOUND";
        case kErrRateLimited: return "RATE_LIMITED";
        case kErrBusy: return "BUSY";
        case kErrInternal: return "INTERNAL";
        case kErrTimeout: return "TIMEOUT";
        default: return "UNKNOWN_ERROR";
    }
}

// Big endian helpers. Writing byte by byte with shifts gives the same result
// on every machine, which is the same thing htons/htonl do.
static void put16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}
static void put32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}
static uint16_t get16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
static uint32_t get32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

void encodeHeader(const Header& h, uint8_t out[kHeaderSize]) {
    put16(out + 0, h.magic);
    out[2] = h.version;
    out[3] = static_cast<uint8_t>(h.type);
    put32(out + 4, h.request_id);
    put16(out + 8, h.proc_id);
    put16(out + 10, h.flags);
    put32(out + 12, h.seq_num);
    put32(out + 16, h.payload_len);
}

Header decodeHeader(const uint8_t in[kHeaderSize]) {
    Header h;
    h.magic = get16(in + 0);
    h.version = in[2];
    h.type = static_cast<MsgType>(in[3]);
    h.request_id = get32(in + 4);
    h.proc_id = get16(in + 8);
    h.flags = get16(in + 10);
    h.seq_num = get32(in + 12);
    h.payload_len = get32(in + 16);
    return h;
}

void validateHeader(const Header& h) {
    if (h.magic != kMagic) throw ProtocolError("bad magic");
    if (h.version != kVersion) throw ProtocolError("unknown version");
    if (static_cast<uint8_t>(h.type) > static_cast<uint8_t>(MsgType::Error))
        throw ProtocolError("bad msg_type");
    if (h.payload_len > kMaxPayload) throw ProtocolError("payload too big");
}

std::vector<uint8_t> encodeFrame(Header h, const std::vector<uint8_t>& payload) {
    if (payload.size() > kMaxPayload) throw ProtocolError("payload too big");
    h.payload_len = static_cast<uint32_t>(payload.size());
    std::vector<uint8_t> out(kHeaderSize + payload.size());
    encodeHeader(h, out.data());
    if (!payload.empty()) std::memcpy(out.data() + kHeaderSize, payload.data(), payload.size());
    return out;
}

// ----------------------------- Writer ------------------------------------

void Writer::putU8(uint8_t v) { buf_.push_back(v); }

void Writer::putU16(uint16_t v) {
    uint8_t b[2];
    put16(b, v);
    buf_.insert(buf_.end(), b, b + 2);
}

void Writer::putU32(uint32_t v) {
    uint8_t b[4];
    put32(b, v);
    buf_.insert(buf_.end(), b, b + 4);
}

void Writer::putU64(uint64_t v) {
    putU32(static_cast<uint32_t>(v >> 32));
    putU32(static_cast<uint32_t>(v));
}

void Writer::putString(const std::string& s) {
    putU32(static_cast<uint32_t>(s.size()));
    buf_.insert(buf_.end(), s.begin(), s.end());
}

// ----------------------------- Reader ------------------------------------

void Reader::need(size_t n) {
    if (remaining() < n) throw ProtocolError("buffer underrun");
}

uint8_t Reader::getU8() {
    need(1);
    return buf_[pos_++];
}

uint16_t Reader::getU16() {
    need(2);
    uint16_t v = get16(buf_.data() + pos_);
    pos_ += 2;
    return v;
}

uint32_t Reader::getU32() {
    need(4);
    uint32_t v = get32(buf_.data() + pos_);
    pos_ += 4;
    return v;
}

uint64_t Reader::getU64() {
    uint64_t hi = getU32();
    uint64_t lo = getU32();
    return (hi << 32) | lo;
}

std::string Reader::getString(uint32_t maxLen) {
    uint32_t len = getU32();
    if (len > maxLen) throw ProtocolError("string too long");
    need(len);
    std::string s(reinterpret_cast<const char*>(buf_.data() + pos_), len);
    pos_ += len;
    return s;
}

uint32_t Reader::getCount(uint32_t maxCount) {
    uint32_t n = getU32();
    if (n > maxCount) throw ProtocolError("count too big");
    return n;
}

// --------------------------- FrameParser ---------------------------------

void FrameParser::feed(const uint8_t* data, size_t n) {
    buf_.insert(buf_.end(), data, data + n);
}

bool FrameParser::next(Frame& out) {
    if (state_ == State::WantHeader) {
        if (buf_.size() < kHeaderSize) return false;  // wait for more bytes
        pending_ = decodeHeader(buf_.data());
        validateHeader(pending_);  // throws BEFORE we ever wait for the body
        state_ = State::WantBody;
    }

    size_t macLen = (pending_.flags & kFlagHasMac) ? kMacSize : 0;
    size_t total = kHeaderSize + pending_.payload_len + macLen;
    if (buf_.size() < total) return false;  // body not all here yet

    out.header = pending_;
    out.payload.assign(buf_.begin() + kHeaderSize, buf_.begin() + kHeaderSize + pending_.payload_len);
    if (macLen) {
        std::memcpy(out.mac.data(), buf_.data() + kHeaderSize + pending_.payload_len, kMacSize);
    }
    buf_.erase(buf_.begin(), buf_.begin() + total);
    state_ = State::WantHeader;
    return true;
}

}  // namespace chat
