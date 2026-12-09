// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/server/log_client.h"
#include <cassert>
#include <iostream>

int main(int argc, char** argv) {
    if (argc > 1) {
        std::cout << logger_request(argv[1]) << '\n';
        return 0;
    }

    assert(logger_request("CREATE") == "OK");
    std::cout << "PASS: Log creation\n";

    assert(log_event(1, "127.0.0.1", "SEND", "group=1"));
    std::cout << "PASS: RPC event logging\n";

    assert(logger_request("READ").find("action=SEND")
        != std::string::npos);

    std::cout << "PASS: Log reading\n";

    for (unsigned i = 0; i < 150; ++i) {
        assert(log_event(
            i, "127.0.0.1", "SEND", "group=1"));
    }

    std::cout << "PASS: Rotation workload\n";

    assert(logger_request("INVALID") == "ERROR");
    std::cout << "PASS: Invalid action rejected\n";

    assert(log_event(
        1, "127.0.0.1", "SEND",
        "First line\nFake log entry"));

    assert(logger_request("READ").find(
        "First line Fake log entry")
        != std::string::npos);

    std::cout << "PASS: Log injection protection\n";

    std::cout << "Logger tests passed!\n";
}
