// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/server/persistence.h"
#include <iostream>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>

int main() {
    umask(0077);
    std::filesystem::create_directories("data");

    std::vector<SavedGroup> groups = {
        {1, "OS Team 9", {
            {1001, 1, "Hello everyone"},
            {1002, 2, "History persistence test"}
        }},
        {2, "Gaming", {
            {1003, 3, "Welcome to the group"}
        }}
    };

    assert(save_history(
        groups, "data/test_history.dat"));

    std::cout << "PASS: History saved\n";

    groups.clear();
    assert(groups.empty());

    std::cout << "PASS: Memory cleared\n";

    assert(load_history(
        groups, "data/test_history.dat"));

    assert(groups.size() == 2);
    std::cout << "PASS: Groups restored\n";

    assert(groups[0].history.size() == 2);
    assert(groups[0].history[0].text ==
        "Hello everyone");

    std::cout << "PASS: Messages restored\n";

    std::ofstream bad("data/bad_history.dat");
    bad << "INVALID_FILE";
    bad.close();

    assert(!load_history(
        groups, "data/bad_history.dat"));

    std::cout << "PASS: Corrupted file rejected\n";

    for (const auto& group : groups) {
        std::cout << "\nGroup: " << group.name << '\n';

        for (const auto& message : group.history) {
            std::cout << "User " << message.senderId
                      << ": " << message.text << '\n';
        }
    }

    std::cout << "\nPersistence tests passed!\n";
}
