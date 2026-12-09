// code project by isaiah heard and adam white
// person responsible: Isaiah Heard

#include <fcntl.h>
#include <cstdlib>
#include <cstdlib>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <cstring>
#include <csignal>

namespace fs = std::filesystem;

const std::string LOG = "logs/server.log";
const char* SOCKET_PATH = std::getenv("CHAT_LOG_SOCKET")
    ? std::getenv("CHAT_LOG_SOCKET")
    : "logs/logger.sock";
constexpr size_t MAX_SIZE = 4096;

void createLog() {
    std::ofstream out(LOG, std::ios::app);
    chmod(LOG.c_str(), 0600);
}

void rotateLog() {
    fs::remove(LOG + ".3");

    for (int i = 2; i >= 1; --i) {
        std::string old = LOG + "." + std::to_string(i);
        std::string next = LOG + "." + std::to_string(i + 1);

        if (fs::exists(old))
            fs::rename(old, next);
    }

    if (fs::exists(LOG))
        fs::rename(LOG, LOG + ".1");

    createLog();
    std::cout << "Log rotation completed\n";
}

std::string timestamp() {
    std::time_t now = std::time(nullptr);
    std::tm tm{};
    localtime_r(&now, &tm);

    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return out.str();
}

int main() {
    umask(0077);
    signal(SIGPIPE, SIG_IGN);

    fs::create_directories("logs");
    chmod("logs", 0700);

    createLog();

    int server = socket(AF_UNIX, SOCK_STREAM, 0);

    if (server < 0)
        return 1;

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (std::strlen(SOCKET_PATH) >= sizeof(address.sun_path)) {
        close(server);
        return 1;
    }
    std::strcpy(address.sun_path, SOCKET_PATH);

    unlink(SOCKET_PATH);

    if (bind(server,
        reinterpret_cast<sockaddr*>(&address),
        sizeof(address)) < 0) {
        perror("bind");
        close(server);
        return 1;
    }

    chmod(SOCKET_PATH,
        std::getenv("CHAT_LOG_SHARED") ? 0660 : 0600);
    listen(server, 16);

    std::cout << "Logging service running\n";
    std::cout << "Socket: " << SOCKET_PATH << '\n';

    bool running = true;

    while (running) {
        int client = accept(server, nullptr, nullptr);

        if (client < 0)
            continue;

        struct ucred peer{};
        socklen_t peer_len = sizeof(peer);

        if (getsockopt(client, SOL_SOCKET, SO_PEERCRED,
                       &peer, &peer_len) != 0) {
            close(client);
            continue;
        }

        bool administrator =
            peer.uid == geteuid() || peer.uid == 0;

        std::string request;
        char buffer[4096];
        ssize_t n;

        while ((n = read(client, buffer,
                         sizeof(buffer))) > 0) {
            request.append(buffer, n);

            if (request.size() > 16384)
                break;
        }

        std::string response = "OK";

        try {
            if (!administrator &&
                request.rfind("EVENT ", 0) != 0) {
                response = "ERROR";
            } else if (request == "CREATE") {
                createLog();

            } else if (request == "READ") {
                std::ifstream in(LOG);
                std::ostringstream content;
                content << in.rdbuf();
                response = content.str();

            } else if (request == "ROTATE") {
                rotateLog();

            } else if (request == "DELETE_OLD") {
                for (int i = 1; i <= 3; ++i)
                    fs::remove(LOG + "." + std::to_string(i));

            } else if (request == "SHUTDOWN") {
                running = false;

            } else if (request.rfind("EVENT ", 0) == 0
                       && request.size() <= 16384) {

                for (char& c : request) {
                    if (c == '\n' || c == '\r' || c == '\0')
                        c = ' ';
                }

                std::string line =
                    timestamp() + " " + request.substr(6) + "\n";

                if (fs::file_size(LOG) + line.size() > MAX_SIZE)
                    rotateLog();

                std::ofstream out(LOG, std::ios::app);
                out << line;
                out.flush();

                if (!out) {
                    response = "ERROR";
                } else if (std::getenv("CHAT_LOG_FSYNC")) {
                    int fd = open(LOG.c_str(), O_WRONLY);

                    if (fd < 0) {
                        response = "ERROR";
                    } else {
                        if (fsync(fd) != 0)
                            response = "ERROR";
                        close(fd);
                    }
                }

            } else {
                response = "ERROR";
            }
        } catch (...) {
            response = "ERROR";
        }

        size_t sent = 0;

        while (sent < response.size()) {
            ssize_t count = send(
                client, response.data() + sent,
                response.size() - sent, MSG_NOSIGNAL);

            if (count <= 0)
                break;

            sent += count;
        }

        close(client);
    }

    close(server);
    unlink(SOCKET_PATH);

    return 0;
}
