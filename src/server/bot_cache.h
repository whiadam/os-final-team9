// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#pragma once

#include "history_cache.h"
#include <string>
#include <cctype>

class BotCache {
    HistoryCache<std::string, std::string> cache_{
        256, std::chrono::seconds(600)
    };

    static std::string cleanPrompt(
        const std::string& prompt
    ) {
        std::string result;
        bool space = false;

        for (unsigned char c : prompt) {
            if (std::isspace(c)) {
                if (!result.empty())
                    space = true;
            } else {
                if (space)
                    result += ' ';

                result += static_cast<char>(c);
                space = false;
            }
        }

        return result;
    }

    static std::string makeKey(
        uint32_t groupId,
        const std::string& prompt
    ) {
        return std::to_string(groupId)
            + ":" + cleanPrompt(prompt);
    }

public:
    std::optional<std::string> get(
        uint32_t groupId,
        const std::string& prompt
    ) {
        return cache_.get(makeKey(groupId, prompt));
    }

    void put(
        uint32_t groupId,
        const std::string& prompt,
        const std::string& answer
    ) {
        cache_.put(makeKey(groupId, prompt), answer);
    }

    void printStats() const {
        cache_.printStats();
    }
};
