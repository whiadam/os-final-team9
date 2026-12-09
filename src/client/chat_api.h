// code project by isaiah heard and adam white
// person responsible: Adam White

// Client stubs (design doc section 3c). These look like normal C++ functions:
//
//   auto groups = api.listGroups();
//   api.joinGroup(42);
//
// Inside, each one marshals its arguments with Writer, calls RpcClient::call,
// and unmarshals the reply with Reader. Errors come back as RpcError.
#pragma once

#include <string>
#include <vector>

#include "client/rpc_client.h"
#include "common/messages.h"
#include "security/acl.h"

namespace chat {

struct MessageAck {
    uint64_t message_id = 0;
    uint64_t timestamp_ms = 0;
};

class ChatApi {
public:
    explicit ChatApi(RpcClient& rpc) : rpc_(rpc) {}

    uint32_t login(const std::string& username, const std::string& password);
    std::vector<GroupInfo> listGroups();
    uint32_t createGroup(const std::string& name);
    std::vector<ChatMessage> joinGroup(uint32_t group_id);
    MessageAck sendMessage(uint32_t group_id, const std::string& text);
    uint64_t askBot(uint32_t group_id, const std::string& prompt);
    bool leaveGroup(uint32_t group_id);
    void setRole(uint32_t group_id, const std::string& username, Role role);
    void logout();

    const std::string& username() const { return username_; }
    const std::string& token() const { return token_; }  // tests use this

private:
    Writer startRequest();  // every request after Login starts with the token

    RpcClient& rpc_;
    std::string token_;
    std::string username_;
};

}  // namespace chat
