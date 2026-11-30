// chat_server entry point.
//
//   ./chat_server [--port 5555] [--workers 4] [--quiet] [--drop-proc N [--drop-count K]]
//
// --drop-proc 5 makes the server "lose" its first reply to SendMessage, so you
// can watch the client retry and see the message is still only posted once.

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <pthread.h>

#include "server/server.h"

int main(int argc, char** argv) {
    chat::ServerOptions opts;
    for (int i = 1; i < argc; i++) {
        auto is = [&](const char* s) { return std::strcmp(argv[i], s) == 0; };
        if (is("--port") && i + 1 < argc) opts.port = std::atoi(argv[++i]);
        else if (is("--workers") && i + 1 < argc) opts.workers = std::atoi(argv[++i]);
        else if (is("--drop-proc") && i + 1 < argc) opts.drop_proc = std::atoi(argv[++i]);
        else if (is("--drop-count") && i + 1 < argc) opts.drop_count = std::atoi(argv[++i]);
        else if (is("--quiet")) opts.verbose = false;
        else {
            std::fprintf(stderr, "usage: %s [--port N] [--workers N] [--quiet] [--drop-proc N] [--drop-count K]\n", argv[0]);
            return 2;
        }
    }

    // Writing to a socket the client already closed sends SIGPIPE, which
    // kills the process by default. Ignore it and handle the error instead.
    std::signal(SIGPIPE, SIG_IGN);

    // When a script starts us in the background, the shell sets SIGINT to
    // "ignore", and an ignored signal is thrown away before sigwait can see
    // it. Giving it a do-nothing handler makes sure it gets delivered.
    std::signal(SIGINT, [](int) {});
    std::signal(SIGTERM, [](int) {});

    // Block SIGINT/SIGTERM BEFORE starting any threads. New threads copy this
    // mask, so only the main thread (in sigwait below) ever gets Ctrl-C.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);

    chat::Server server(opts);
    if (!server.start()) {
        std::perror("could not start server");
        return 1;
    }

    int sig = 0;
    sigwait(&set, &sig);  // sleep here until Ctrl-C
    std::fprintf(stderr, "\ngot signal %d\n", sig);
    server.stop();  // close sockets, finish running jobs, join threads
    return 0;
}
