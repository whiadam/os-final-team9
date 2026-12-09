// code project by isaiah heard and adam white
// written by Adam White, edits by Isaiah Heard

#include "client/chat_api.h"

#include <algorithm>

namespace chat {

Writer ChatApi::startRequest() {
    Writer w;
    w.putString(token_);
    return w;
}

uint32_t ChatApi::login(const std::string& username, const std::string& password) {
    Writer w;
    w.putString(username);
    w.putString(password);
    auto reply = rpc_.call(kLogin, w.bytes());
    Reader r(reply);
    uint32_t uid = r.getU32();
    token_ = r.getString(kMaxToken);
    std::string key = r.getString(32);
    if (key.size() != 32) throw ProtocolError("bad MAC key in login reply");
    MacKey k;
    std::copy(key.begin(), key.end(), k.begin());
    rpc_.setMacKey(k);  // every frame from now on is signed and checked
    username_ = username;
    return uid;
}

std::vector<GroupInfo> ChatApi::listGroups() {
    auto reply = rpc_.call(kListGroups, startRequest().bytes());
    Reader r(reply);
    return r.getVector<GroupInfo>(kMaxGroupsListed, readGroupInfo);
}

uint32_t ChatApi::createGroup(const std::string& name) {
    Writer w = startRequest();
    w.putString(name);
    auto reply = rpc_.call(kCreateGroup, w.bytes());
    Reader r(reply);
    return r.getU32();
}

std::vector<ChatMessage> ChatApi::joinGroup(uint32_t group_id) {
    Writer w = startRequest();
    w.putU32(group_id);
    auto reply = rpc_.call(kJoinGroup, w.bytes());
    Reader r(reply);
    return r.getVector<ChatMessage>(kHistorySize, readChatMessage);
}

MessageAck ChatApi::sendMessage(uint32_t group_id, const std::string& text) {
    Writer w = startRequest();
    w.putU32(group_id);
    w.putString(text);
    auto reply = rpc_.call(kSendMessage, w.bytes());
    Reader r(reply);
    MessageAck ack;
    ack.message_id = r.getU64();
    ack.timestamp_ms = r.getU64();
    return ack;
}

void ChatApi::setRole(uint32_t group_id, const std::string& username, Role role) {
    Writer w = startRequest();
    w.putU32(group_id);
    w.putString(username);
    w.putU8(static_cast<uint8_t>(role));
    rpc_.call(kSetRole, w.bytes());
}

void ChatApi::logout() {
    rpc_.call(kLogout, startRequest().bytes());
    token_.clear();
}

bool ChatApi::leaveGroup(uint32_t group_id) {
    Writer w = startRequest();
    w.putU32(group_id);
    auto reply = rpc_.call(kLeaveGroup, w.bytes());
    Reader r(reply);
    return r.getU8() == 1;
}


uint64_t ChatApi::askBot(
    uint32_t group_id,
    const std::string& prompt) {

    Writer w = startRequest();

    w.putU32(group_id);
    w.putString(prompt);

    auto reply = rpc_.call(kAskBot, w.bytes());

    Reader r(reply);

    return r.getU64();
}

}  // namespace chat
