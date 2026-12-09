// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/server/history_cache.h"
#include <cassert>
#include <string>
#include <thread>

int main() {
    using namespace std::chrono_literals;

    HistoryCache<std::string> cache(2, 100ms);

    assert(!cache.get(1));
    std::cout << "PASS: Cache miss\n";

    cache.put(1, "Group one");
    assert(cache.get(1).value() == "Group one");
    std::cout << "PASS: Cache hit\n";

    cache.put(2, "Group two");
    assert(cache.get(1));

    cache.put(3, "Group three");
    assert(!cache.get(2));
    std::cout << "PASS: LRU eviction\n";

    std::this_thread::sleep_for(150ms);
    assert(!cache.get(1));
    std::cout << "PASS: TTL expiration\n";

    cache.put(4, "Group four");
    cache.invalidate(4);
    assert(!cache.get(4));
    std::cout << "PASS: Cache invalidation\n";

    cache.printStats();

    std::cout << "\nAll cache tests passed!\n";
}
