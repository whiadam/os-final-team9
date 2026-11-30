// RPC handlers (design doc section 3). Each one reads its arguments with the
// Reader, does the work, and writes its result with the Writer. It returns 0
// on success or an ErrorCode.
//
// The dispatcher in server.cpp has already checked the session token for
// every proc except Login, so ctx.username / ctx.user_id are trustworthy here.

#include <cctype>
#include <chrono>
#include <cstdio>
#include <random>

#include "server/server.h"

namespace chat {

void Server::registerHandlers() {
    // The dispatch table: proc_id -> handler. An unknown proc_id isn't in the
    // map, so handleRequest answers UNKNOWN_PROC.
    dispatch_[kLogin] = [this](RequestCtx& c, Reader& r, Writer& w) { return onLogin(c, r, w); };
    dispatch_[kListGroups] = [this](RequestCtx& c, Reader& r, Writer& w) { return onListGroups(c, r, w); };
    dispatch_[kCreateGroup] = [this](RequestCtx& c, Reader& r, Writer& w) { return onCreateGroup(c, r, w); };
    dispatch_[kJoinGroup] = [this](RequestCtx& c, Reader& r, Writer& w) { return onJoinGroup(c, r, w); };
    dispatch_[kSendMessage] = [this](RequestCtx& c, Reader& r, Writer& w) { return onSendMessage(c, r, w); };
    dispatch_[kLeaveGroup] = [this](RequestCtx& c, Reader& r, Writer& w) { return onLeaveGroup(c, r, w); };
}

static uint64_t nowMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

// Week 1 token: 32 random bytes as hex. std::random_device reads the OS's
// random source on Linux. Week 2 switches to libsodium's randombytes_buf.
static std::string makeToken() {
    std::random_device rd;
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 32; i++) {
        unsigned b = rd() & 0xFF;
        out += hex[b >> 4];
        out += hex[b & 0xF];
    }
    return out;
}

static bool validName(const std::string& s) {
    if (s.empty()) return false;
    for (char ch : s) {
        if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '_' && ch != '-') return false;
    }
    return true;
}

// Login(username, password) -> (user_id, token)
uint16_t Server::onLogin(RequestCtx& ctx, Reader& r, Writer& w) {
    std::string username = r.getString(kMaxUsername);
    std::string password = r.getString(kMaxPassword);
    (void)password;  // Week 2: check it against the Argon2id hash in the user file

    if (!validName(username)) {
        ctx.error_msg = "username must be letters, digits, _ or -";
        return kErrBadRequest;
    }

    uint32_t uid;
    std::string token = makeToken();
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        if (sessions_.count(ctx.conn->id)) {
            ctx.error_msg = "already logged in on this connection";
            return kErrBadRequest;
        }
        auto it = user_ids_.find(username);
        if (it == user_ids_.end()) it = user_ids_.emplace(username, next_user_id_++).first;
        uid = it->second;
        Session s;
        s.user_id = uid;
        s.username = username;
        s.token = token;
        sessions_[ctx.conn->id] = std::move(s);
    }
    // Never log the token.
    log("conn %llu logged in as %s", (unsigned long long)ctx.conn->id, username.c_str());
    w.putU32(uid);
    w.putString(token);
    return 0;
}

// ListGroups() -> [GroupInfo]
uint16_t Server::onListGroups(RequestCtx&, Reader&, Writer& w) {
    std::vector<GroupInfo> list;
    {
        std::shared_lock<std::shared_mutex> tlk(groups_mu_);  // rank 2 (read)
        for (auto& kv : groups_) {
            std::shared_lock<std::shared_mutex> glk(kv.second->mu);  // rank 3 (read)
            list.push_back({kv.second->id, kv.second->name,
                            static_cast<uint32_t>(kv.second->members.size())});
        }
    }
    w.putVector(list, writeGroupInfo);
    return 0;
}

// CreateGroup(name) -> group_id. The creator joins automatically.
uint16_t Server::onCreateGroup(RequestCtx& ctx, Reader& r, Writer& w) {
    std::string name = r.getString(kMaxGroupName);
    if (!validName(name)) {
        ctx.error_msg = "group name must be letters, digits, _ or -";
        return kErrBadRequest;
    }

    uint32_t gid;
    {
        std::unique_lock<std::shared_mutex> tlk(groups_mu_);  // rank 2 (write)
        gid = next_group_id_++;
        auto g = std::make_shared<Group>();
        g->id = gid;
        g->name = name;
        g->members[ctx.conn->id] = {ctx.username, ctx.conn};  // no one else can see g yet
        groups_[gid] = g;
    }
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);  // rank 1, taken with nothing else held
        auto it = sessions_.find(ctx.conn->id);
        if (it != sessions_.end()) it->second.groups.insert(gid);
    }
    log("%s created group %u (%s)", ctx.username.c_str(), gid, name.c_str());
    w.putU32(gid);
    return 0;
}

// JoinGroup(group_id) -> [recent history]
uint16_t Server::onJoinGroup(RequestCtx& ctx, Reader& r, Writer& w) {
    uint32_t gid = r.getU32();
    auto g = findGroup(gid);
    if (!g) {
        ctx.error_msg = "no such group";
        return kErrNotFound;
    }

    std::vector<ChatMessage> history;
    {
        std::unique_lock<std::shared_mutex> glk(g->mu);  // rank 3 (write)
        g->members[ctx.conn->id] = {ctx.username, ctx.conn};  // joining twice is harmless
        history = g->history.toVector();
    }
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        auto it = sessions_.find(ctx.conn->id);
        if (it != sessions_.end()) it->second.groups.insert(gid);
    }
    w.putVector(history, writeChatMessage);
    return 0;
}

// SendMessage(group_id, text) -> (message_id, timestamp)
uint16_t Server::onSendMessage(RequestCtx& ctx, Reader& r, Writer& w) {
    uint32_t gid = r.getU32();
    std::string text = r.getString(kMaxText);
    if (text.empty()) {
        ctx.error_msg = "empty message";
        return kErrBadRequest;
    }
    auto g = findGroup(gid);
    if (!g) {
        ctx.error_msg = "no such group";
        return kErrNotFound;
    }

    ChatMessage msg;
    std::vector<std::shared_ptr<Connection>> others;
    {
        std::unique_lock<std::shared_mutex> glk(g->mu);  // rank 3 (write)
        if (!g->members.count(ctx.conn->id)) {
            // Week 2: this becomes authorize(session, group, WRITE).
            ctx.error_msg = "join the group first";
            return kErrForbidden;
        }
        msg.id = next_msg_id_++;
        msg.group_id = gid;
        msg.sender = ctx.username;
        msg.timestamp_ms = nowMs();
        msg.text = text;
        g->history.push(msg);

        // Copy who to send to, then let go of the lock BEFORE sending.
        for (auto& kv : g->members) {
            if (kv.first == ctx.conn->id) continue;
            if (auto c = kv.second.conn.lock()) others.push_back(c);
        }
    }
    broadcast(others, msg);

    w.putU64(msg.id);
    w.putU64(msg.timestamp_ms);
    return 0;
}

// LeaveGroup(group_id) -> status (1 = left, 0 = wasn't a member)
uint16_t Server::onLeaveGroup(RequestCtx& ctx, Reader& r, Writer& w) {
    uint32_t gid = r.getU32();
    auto g = findGroup(gid);
    if (!g) {
        ctx.error_msg = "no such group";
        return kErrNotFound;
    }
    bool was;
    {
        std::unique_lock<std::shared_mutex> glk(g->mu);
        was = g->members.erase(ctx.conn->id) > 0;
    }
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        auto it = sessions_.find(ctx.conn->id);
        if (it != sessions_.end()) it->second.groups.erase(gid);
    }
    w.putU8(was ? 1 : 0);
    return 0;
}

}  // namespace chat
