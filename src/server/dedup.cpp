// code project by isaiah heard and adam white
// person responsible: Adam White

#include "server/dedup.h"

namespace chat {

void DedupTable::trim(PerConn& pc) {
    auto now = Clock::now();
    while (!pc.order.empty()) {
        uint32_t oldest = pc.order.front();
        auto it = pc.entries.find(oldest);
        bool tooMany = pc.order.size() > kPerConn;
        bool expired = it == pc.entries.end() || (it->second.done && now - it->second.when > kTtl);
        if (!tooMany && !expired) break;
        if (it != pc.entries.end()) pc.entries.erase(it);
        pc.order.pop_front();
    }
}

DedupTable::State DedupTable::begin(uint64_t conn_id, uint32_t request_id, CachedReply* out) {
    std::lock_guard<std::mutex> lk(mu_);
    PerConn& pc = table_[conn_id];
    trim(pc);

    auto it = pc.entries.find(request_id);
    if (it != pc.entries.end()) {
        if (!it->second.done) return State::InProgress;
        *out = it->second.reply;
        return State::Done;
    }

    Entry e;
    e.when = Clock::now();
    pc.entries.emplace(request_id, std::move(e));
    pc.order.push_back(request_id);
    trim(pc);
    return State::New;
}

void DedupTable::finish(uint64_t conn_id, uint32_t request_id, CachedReply reply) {
    std::lock_guard<std::mutex> lk(mu_);
    auto pcIt = table_.find(conn_id);
    if (pcIt == table_.end()) return;  // connection already closed
    auto it = pcIt->second.entries.find(request_id);
    if (it == pcIt->second.entries.end()) return;  // already trimmed
    it->second.done = true;
    it->second.reply = std::move(reply);
    it->second.when = Clock::now();
}

void DedupTable::forget(uint64_t conn_id) {
    std::lock_guard<std::mutex> lk(mu_);
    table_.erase(conn_id);
}

}  // namespace chat
