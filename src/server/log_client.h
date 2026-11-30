#pragma once

#include <string>

std::string logger_request(
    const std::string& request
);

bool log_event(
    unsigned userId,
    const std::string& ip,
    const std::string& action,
    const std::string& detail
);
