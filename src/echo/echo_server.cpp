// code project by isaiah heard and adam white
// person responsible: Adam White

// Step 0: thread-pool echo server. Just proves the build and thread pool work.
//
// Each connection is handed to the pool. The job reads one chunk, sends it
// back, and closes. (That is the handout's sample behavior. The real chat
// server does NOT do this, because a chat client stays connected, and a job
// that blocks forever on read() would take a pool thread forever.)
//
// Try it:  ./echo_server 6000   then in another terminal:  echo hi | nc localhost 6000

#include <arpa/inet.h>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common/net.h"
#include "common/thread_pool.h"

int main(int argc, char** argv) {
    int port = argc > 1 ? std::atoi(argv[1]) : 6000;
    std::signal(SIGPIPE, SIG_IGN);

    int lfd = chat::listenTcp(port);
    if (lfd < 0) {
        std::perror("listen");
        return 1;
    }
    std::printf("echo server on port %d\n", port);

    chat::ThreadPool pool(4);
    for (;;) {
        int cfd = ::accept(lfd, nullptr, nullptr);
        if (cfd < 0) continue;
        pool.submit([cfd] {
            char buf[1024];
            ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
            if (n > 0) chat::sendAll(cfd, buf, static_cast<size_t>(n));
            ::close(cfd);
        });
    }
}
