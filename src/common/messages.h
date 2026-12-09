// code project by isaiah heard and adam white
// person responsible: Adam White

// Structs that travel inside payloads, plus how to write/read them.
// Shared by client and server so both sides use the exact same format.
#pragma once

#include <cstdint>
#include <string>

#include "common/protocol.h"

namespace chat {

constexpr uint32_t kHistorySize = 50;   // messages kept per group
constexpr uint32_t kMaxGroupsListed = 1000;

struct GroupInfo {
    uint32_t id = 0;
    std::string name;
    uint32_t member_count = 0;
};

struct ChatMessage {
    uint64_t id = 0;
    uint32_t group_id = 0;
    std::string sender;
    uint64_t timestamp_ms = 0;
    std::string text;
};

inline void writeGroupInfo(Writer& w, const GroupInfo& g) {
    w.putU32(g.id);
    w.putString(g.name);
    w.putU32(g.member_count);
}

inline GroupInfo readGroupInfo(Reader& r) {
    GroupInfo g;
    g.id = r.getU32();
    g.name = r.getString(kMaxGroupName);
    g.member_count = r.getU32();
    return g;
}

inline void writeChatMessage(Writer& w, const ChatMessage& m) {
    w.putU64(m.id);
    w.putU32(m.group_id);
    w.putString(m.sender);
    w.putU64(m.timestamp_ms);
    w.putString(m.text);
}

inline ChatMessage readChatMessage(Reader& r) {
    ChatMessage m;
    m.id = r.getU64();
    m.group_id = r.getU32();
    m.sender = r.getString(kMaxUsername);
    m.timestamp_ms = r.getU64();
    m.text = r.getString(kMaxText);
    return m;
}

}  // namespace chat
