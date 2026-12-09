// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#pragma once

#include <string>

namespace chat {

struct VertexConfig {
    std::string project;
    std::string location;
    std::string model;
    bool mock = true;
    long timeout_ms = 15000;
};

struct VertexResult {
    bool success = false;
    int retries = 0;
    std::string text;
    std::string error;
    long http_status = 0;
    double latency_ms = 0;
    int input_tokens = 0;
    int output_tokens = 0;
};

class VertexClient {
public:
    explicit VertexClient(VertexConfig config);

    VertexResult generate(
        const std::string& prompt,
        const std::string& access_token = ""
    ) const;

    static VertexConfig fromEnvironment();

private:
    VertexResult generateOnce(
        const std::string& prompt,
        const std::string& access_token
    ) const;

    VertexConfig config_;
};

}
