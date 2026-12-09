// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#pragma once

#include <string>
#include <vector>
#include <cstdint>

struct SavedMessage {
    uint64_t timestamp;
    uint32_t senderId;
    std::string text;
};

struct SavedGroup {
    uint32_t id;
    std::string name;
    std::vector<SavedMessage> history;
};

bool save_history(
    const std::vector<SavedGroup>& groups,
    const std::string& filename
);

bool load_history(
    std::vector<SavedGroup>& groups,
    const std::string& filename
);
