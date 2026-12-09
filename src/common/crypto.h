// code project by isaiah heard and adam white
// person responsible: Adam White

// Crypto helpers built on libsodium (design doc section 4).
//
// - HMAC-SHA256 over every frame after login. The MAC covers the header
//   (including seq_num) and the payload, so an attacker can't change a byte,
//   and can't change seq_num to sneak a replayed frame past our check.
// - Random tokens and keys from the OS's secure random source.
// - Constant-time compare, so checking a token doesn't leak how many of its
//   leading characters were right through how long the check took.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "common/protocol.h"

namespace chat {

using MacKey = std::array<uint8_t, 32>;

// Call once before using anything below. Safe to call many times.
void initCrypto();

MacKey newMacKey();

// `bytes` random bytes, written as hex (so 32 bytes -> 64 characters).
std::string randomHex(size_t bytes);

bool constantTimeEquals(const std::string& a, const std::string& b);

// Builds a frame. If key is not null, sets the has-MAC flag and appends
// HMAC-SHA256(key, header + payload).
std::vector<uint8_t> encodeFrameSigned(Header h, const std::vector<uint8_t>& payload, const MacKey* key);

// True only if the frame has the MAC flag AND its MAC is right for this key.
bool verifyFrameMac(const Frame& f, const MacKey& key);

}  // namespace chat
