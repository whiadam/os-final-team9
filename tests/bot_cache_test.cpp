// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/server/bot_cache.h"
#include <cassert>
#include <iostream>

int main() {
    BotCache cache;

    assert(!cache.get(1, "Hello"));
    std::cout << "PASS: Bot cache miss\n";

    cache.put(1, "Hello", "Hello user!");

    assert(cache.get(1, "Hello").value()
        == "Hello user!");

    std::cout << "PASS: Bot cache hit\n";

    assert(!cache.get(2, "Hello"));
    std::cout << "PASS: Group isolation\n";

    cache.put(1, "What is Linux?", "An OS");

    assert(cache.get(1, "  What   is Linux?  ")
        .value() == "An OS");

    std::cout << "PASS: Prompt normalization\n";

    for (int i = 0; i < 256; ++i) {
        cache.put(
            1,
            "Prompt " + std::to_string(i),
            "Answer"
        );
    }

    assert(!cache.get(1, "Hello"));
    std::cout << "PASS: LRU eviction\n";

    cache.printStats();

    std::cout << "\nAll bot cache tests passed!\n";
}
