// code project by isaiah heard and adam white
// person responsible: Adam White

#include "common/crypto.h"

#include <cstdlib>
#include <sodium.h>

namespace chat {

void initCrypto() {
    if (sodium_init() < 0) std::abort();  // can't run safely without it
}

MacKey newMacKey() {
    MacKey k;
    crypto_auth_hmacsha256_keygen(k.data());
    return k;
}

std::string randomHex(size_t bytes) {
    std::vector<uint8_t> raw(bytes);
    randombytes_buf(raw.data(), raw.size());
    std::string hex(bytes * 2 + 1, '\0');
    sodium_bin2hex(hex.data(), hex.size(), raw.data(), raw.size());
    hex.pop_back();  // drop the '\0' sodium writes at the end
    sodium_memzero(raw.data(), raw.size());
    return hex;
}

bool constantTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;  // token length isn't a secret
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

static std::array<uint8_t, kMacSize> macOf(const MacKey& key, const uint8_t* header, const std::vector<uint8_t>& payload) {
    std::array<uint8_t, kMacSize> out;
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key.data(), key.size());
    crypto_auth_hmacsha256_update(&st, header, kHeaderSize);
    crypto_auth_hmacsha256_update(&st, payload.data(), payload.size());
    crypto_auth_hmacsha256_final(&st, out.data());
    return out;
}

std::vector<uint8_t> encodeFrameSigned(Header h, const std::vector<uint8_t>& payload, const MacKey* key) {
    if (!key) {
        h.flags &= ~kFlagHasMac;
        return encodeFrame(h, payload);
    }
    h.flags |= kFlagHasMac;
    std::vector<uint8_t> out = encodeFrame(h, payload);  // header + payload
    auto mac = macOf(*key, out.data(), payload);
    out.insert(out.end(), mac.begin(), mac.end());
    return out;
}

bool verifyFrameMac(const Frame& f, const MacKey& key) {
    if (!(f.header.flags & kFlagHasMac)) return false;
    // Re-encode the header exactly as it came in. encodeHeader is
    // deterministic, so these are the same 20 bytes the sender signed.
    uint8_t header[kHeaderSize];
    encodeHeader(f.header, header);
    auto expected = macOf(key, header, f.payload);
    return crypto_verify_32(expected.data(), f.mac.data()) == 0;  // constant time
}

}  // namespace chat
