// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "persistence.h"

#include <fstream>
#include <iomanip>
#include <filesystem>
#include <utility>
#include <sys/stat.h>
#include <unistd.h>

bool save_history(
    const std::vector<SavedGroup>& groups,
    const std::string& filename
) {
    std::string tempFile = filename + ".tmp";

    std::ofstream out(tempFile, std::ios::trunc);

    if (!out)
        return false;

    if (chmod(tempFile.c_str(), 0600) != 0)
        return false;

    out << "CHAT_HISTORY_V1\n";
    out << groups.size() << '\n';

    for (const auto& group : groups) {
        out << group.id << ' '
            << std::quoted(group.name) << ' '
            << group.history.size() << '\n';

        for (const auto& message : group.history) {
            out << message.timestamp << ' '
                << message.senderId << ' '
                << std::quoted(message.text) << '\n';
        }
    }

    out.flush();
    bool success = out.good();
    out.close();

    if (!success || out.fail())
        return false;

    std::error_code error;
    std::filesystem::rename(tempFile, filename, error);

    return !error;
}

bool load_history(
    std::vector<SavedGroup>& groups,
    const std::string& filename
) {
    std::ifstream in(filename);

    if (!in)
        return false;

    std::string version;
    size_t groupCount;

    if (!(in >> version >> groupCount))
        return false;

    if (version != "CHAT_HISTORY_V1" ||
        groupCount > 10000)
        return false;

    std::vector<SavedGroup> loaded;

    for (size_t i = 0; i < groupCount; ++i) {
        SavedGroup group{};
        size_t messageCount;

        if (!(in >> group.id
                 >> std::quoted(group.name)
                 >> messageCount))
            return false;

        if (messageCount > 50)
            return false;

        for (size_t j = 0; j < messageCount; ++j) {
            SavedMessage message{};

            if (!(in >> message.timestamp
                     >> message.senderId
                     >> std::quoted(message.text)))
                return false;

            group.history.push_back(message);
        }

        loaded.push_back(group);
    }

    groups = std::move(loaded);
    return true;
}
