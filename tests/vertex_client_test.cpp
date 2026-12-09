// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "../src/llm/vertex_client.h"

#include <iostream>

int main() {
    chat::VertexConfig config;
    config.mock = true;

    chat::VertexClient client(config);

    int failures = 0;

    auto check = [&](bool passed, const char* name) {
        std::cout << (passed ? "PASS: " : "FAIL: ")
                  << name << '\n';

        if (!passed) ++failures;
    };

    auto answer = client.generate(
        "What is an operating system?"
    );

    check(answer.success, "Mock AI request");
    check(!answer.text.empty(), "AI response received");
    check(answer.latency_ms >= 90, "Simulated latency");

    std::cout << "Response: " << answer.text << '\n';
    std::cout << "Latency: "
              << answer.latency_ms << " ms\n";

    auto summary = client.generate(
        "Summarize the group conversation"
    );

    check(summary.success, "Mock summarization");
    check(summary.text.find("summary") !=
          std::string::npos, "Summary response");

    auto empty = client.generate("");

    check(!empty.success, "Empty prompt rejected");

    auto oversized = client.generate(
        std::string(17000, 'X')
    );

    check(!oversized.success, "Oversized prompt rejected");

    config.mock = false;

    chat::VertexClient invalid(config);

    auto live = invalid.generate("Test");

    check(!live.success,
          "Unconfigured live request rejected");

    std::cout << "\nTotal failures: "
              << failures << '\n';

    return failures == 0 ? 0 : 1;
}
