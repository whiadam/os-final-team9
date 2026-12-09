// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include "log_client.h"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstdlib>
#include <cstring>

std::string logger_request(
    const std::string& request
) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if (fd < 0)
        return "ERROR";

    sockaddr_un address{};
    address.sun_family = AF_UNIX;

    const char* path = std::getenv("CHAT_LOG_SOCKET");

    if (!path)
        path = "logs/logger.sock";

    if (std::strlen(path) >= sizeof(address.sun_path)) {
        close(fd);
        return "ERROR";
    }

    std::strcpy(address.sun_path, path);

    if (connect(fd,
        reinterpret_cast<sockaddr*>(&address),
        sizeof(address)) < 0) {
        close(fd);
        return "ERROR";
    }

    size_t sent = 0;

    while (sent < request.size()) {
        ssize_t n = send(
            fd, request.data() + sent,
            request.size() - sent, MSG_NOSIGNAL);

        if (n <= 0) {
            close(fd);
            return "ERROR";
        }

        sent += n;
    }

    shutdown(fd, SHUT_WR);

    std::string result;
    char buffer[4096];
    ssize_t n;

    while ((n = read(fd, buffer, sizeof(buffer))) > 0)
        result.append(buffer, n);

    close(fd);
    return result;
}

static std::string sanitize(std::string text) {
    for (char& c : text) {
        if (c == '\n' || c == '\r' || c == '\0')
            c = ' ';
    }
    return text;
}

bool log_event(
    unsigned userId,
    const std::string& ip,
    const std::string& action,
    const std::string& detail
) {
    return logger_request(
        "EVENT user=" + std::to_string(userId)
        + " ip=" + sanitize(ip)
        + " action=" + sanitize(action)
        + " detail=" + sanitize(detail)
    ) == "OK";
}
