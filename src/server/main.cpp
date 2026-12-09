// code project by isaiah heard and adam white
// written by Adam White, edits by Isaiah Heard

// chat_server entry point.
//
//   ./chat_server [--port 5555] [--workers 4] [--cert certs/server.crt] [--key certs/server.key]
//                 [--users data/users.db] [--plaintext] [--run-as USER] [--quiet]
//                 [--drop-proc N [--drop-count K]]
//
// TLS is on by default. Make a certificate first with ./scripts/make_certs.sh.
// --plaintext turns TLS off. Only use it for the Wireshark "before" capture.
// --drop-proc 5 makes the server "lose" its first reply to SendMessage, so you
// can watch the client retry and see the message is still only posted once.

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "server/server.h"

// Least privilege: the server never needs root (our port is above 1024).
// If someone starts it as root anyway, it must be told which normal user to
// become with --run-as, and it switches BEFORE opening any files or sockets.
static bool dropRootIfNeeded(const char* run_as) {
    if (::geteuid() != 0) return true;
    if (!run_as) {
        std::fprintf(stderr, "refusing to run as root. Run as a normal user, or pass --run-as <user>\n");
        return false;
    }
    passwd* pw = ::getpwnam(run_as);
    if (!pw) {
        std::fprintf(stderr, "no such user %s\n", run_as);
        return false;
    }
    // Order matters: groups first, then gid, then uid (after setuid we
    // wouldn't be allowed to change groups anymore).
    if (::initgroups(pw->pw_name, pw->pw_gid) != 0 || ::setgid(pw->pw_gid) != 0 || ::setuid(pw->pw_uid) != 0) {
        std::perror("dropping privileges");
        return false;
    }
    if (::setuid(0) == 0) {  // make sure there's no way back
        std::fprintf(stderr, "privilege drop didn't stick\n");
        return false;
    }
    std::fprintf(stderr, "dropped root, now running as %s\n", run_as);
    return true;
}

int main(int argc, char** argv) {
    chat::ServerOptions opts;
    // Student B: Select the LLM operating mode.
    for (int llm_i = 1; llm_i < argc; ++llm_i) {
        std::string flag = argv[llm_i];

        if (flag == "--mock-llm" ||
            flag == "--live-llm") {

            opts.mock_llm = (flag == "--mock-llm");

            for (int j = llm_i; j < argc - 1; ++j)
                argv[j] = argv[j + 1];

            --argc;
            argv[argc] = nullptr;
            --llm_i;
        }
    }

    opts.tls_cert = "certs/server.crt";
    opts.tls_key = "certs/server.key";
    const char* run_as = nullptr;
    bool plaintext = false;

    for (int i = 1; i < argc; i++) {
        auto is = [&](const char* s) { return std::strcmp(argv[i], s) == 0; };
        bool more = i + 1 < argc;
        if (is("--port") && more) opts.port = std::atoi(argv[++i]);
        else if (is("--workers") && more) opts.workers = std::atoi(argv[++i]);
        else if (is("--cert") && more) opts.tls_cert = argv[++i];
        else if (is("--key") && more) opts.tls_key = argv[++i];
        else if (is("--users") && more) opts.users_file = argv[++i];
        else if (is("--run-as") && more) run_as = argv[++i];
        else if (is("--drop-proc") && more) opts.drop_proc = std::atoi(argv[++i]);
        else if (is("--drop-count") && more) opts.drop_count = std::atoi(argv[++i]);
        else if (is("--plaintext")) plaintext = true;
        else if (is("--quiet")) opts.verbose = false;
        else {
            std::fprintf(stderr,
                         "usage: %s [--port N] [--workers N] [--cert FILE] [--key FILE] [--users FILE]\n"
                         "          [--plaintext] [--run-as USER] [--quiet] [--drop-proc N] [--drop-count K]\n",
                         argv[0]);
            return 2;
        }
    }
    if (plaintext) {
        opts.tls_cert.clear();
        opts.tls_key.clear();
        std::fprintf(stderr, "WARNING: --plaintext, traffic is NOT encrypted\n");
    }
    if (!dropRootIfNeeded(run_as)) return 1;

    // The users file holds password hashes: keep its folder private (0700).
    std::string dir = opts.users_file.substr(0, opts.users_file.find_last_of('/'));
    if (dir != opts.users_file) ::mkdir(dir.c_str(), 0700);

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
        std::fprintf(stderr, "could not start server: %s\n", server.startError().c_str());
        if (!plaintext) std::fprintf(stderr, "(no certificate? run ./scripts/make_certs.sh)\n");
        return 1;
    }

    int sig = 0;
    sigwait(&set, &sig);  // sleep here until Ctrl-C
    std::fprintf(stderr, "\ngot signal %d\n", sig);
    server.stop();  // close sockets, finish running jobs, join threads
    return 0;
}
