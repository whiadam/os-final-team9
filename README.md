# OS Final Project, Team 9: Secure Multi-Group Chat Server

Adam (Student A: protocol, RPC, security) and Isaiah (Student B: server core, cache, logging, scheduler, Vertex AI).

Design doc: see the link in our shared notes. Section numbers in code comments refer to it.

## Setup

Works on macOS and Linux (or WSL2). Run everything from the repo folder.

**Mac** (`apt` doesn't exist on a Mac, use Homebrew from https://brew.sh):

```bash
xcode-select --install                                  # the C++ compiler, once
brew install cmake pkg-config libsodium openssl@3       # once
```

**Linux / WSL2:**

```bash
sudo apt install g++ cmake pkg-config libssl-dev libsodium-dev
```

**Then on either one:**

```bash
cmake -S . -B build
cmake --build build -j
./scripts/make_certs.sh          # makes certs/server.crt + certs/server.key (the key never goes in git)
```

## VS Code

Open the repo folder in VS Code and install the recommended extensions when it asks (C/C++, CMake Tools, CodeLLDB).

- **Build:** Cmd+Shift+B (Ctrl+Shift+B on Linux)
- **Tasks** (Cmd+Shift+P, "Tasks: Run Task"): Make certificates, Run all tests, Attack lab, Start server (demo), Start client, Reset accounts
- **Debug** (F5, Run and Debug panel): Debug server, Debug client, Debug end-to-end tests
- Or just use the built-in terminal (Ctrl+`) and type the commands below.

There's also a dev container (`.devcontainer/`) if you'd rather run it inside Linux with Docker: install the Dev Containers extension and pick "Reopen in Container".

## Run the tests

```bash
cd build && ctest --output-on-failure
```

- `protocol_test`: the parser with split, glued, cut-off, oversized and garbage input, plus Writer/Reader round trips.
- `security_test`: Argon2id password file (hashed, salted, mode 0600), login lockout, rate limiter, ACL bitmasks, HMAC, tokens.
- `rpc_test`: starts a real TLS server inside the test and connects real clients. Chat across groups, history, error codes, retries + dedup, replay rejected, wrong TLS certificate refused, passwords, ban/mute/role rules, session expiry, logout, message rate limit, per-IP connection limit, idle timeout.
- `attack_lab`: runs `tests/run_attack_lab.sh` (below).

Check for threading and memory bugs:

```bash
cmake -S . -B build-tsan -DSANITIZE=thread  && cmake --build build-tsan -j && ./build-tsan/rpc_test
cmake -S . -B build-asan -DSANITIZE=address && cmake --build build-asan -j && ./build-asan/rpc_test
```

## Attack lab (Step 4g)

```bash
./tests/run_attack_lab.sh build
```

Starts a fresh server, runs `tests/attacker.cpp` against it, and prints the server's `SECURITY:` log lines as evidence. The six attacks:

| # | Attack | What stops it |
|---|---|---|
| 1 | Header with payload_len = 4 GB | Header checked before allocating, connection closed |
| 2 | Garbage, bad version, cut-off frames, lying string lengths | Framing state machine + Reader bounds checks |
| 3 | Replay a captured message, flip a bit, drop the MAC | HMAC-SHA256 per session + seq_num must go up |
| 4 | Forged token, token after logout | Random 32-byte tokens, constant-time compare, server-side expiry |
| 5 | Banned user posts / rejoins, member tries to ban owner | ACL roles checked in the dispatcher before every group handler |
| 6 | Password guessing | 5 fails = 60 s lockout (even for the right password), 10 fails/min per IP |

You can also point it at a server you started: `./build/attacker --port 5555 --ca certs/server.crt`.

## Try it by hand

Terminal 1:
```bash
./build/chat_server --port 5555
```
Terminal 2 and 3 (a new username creates the account; passwords need 8+ characters):
```bash
./build/chat_client --port 5555
/login alice
password: ********
/create os
hi everyone
```
```bash
./build/chat_client --port 5555
/login bob
/list
/join 1
hi alice
```

Client commands: `/login <name> [password]`, `/logout`, `/list`, `/create <name>`, `/join <id>`, `/switch <id>`, `/leave <id>`, `/quit`. In your current group: `/mute <user>`, `/unmute <user>`, `/ban <user>`, `/kick <user>`, `/mod <user>`. Anything else is sent to your current group.

**Wireshark before/after TLS:** run both programs with `--plaintext` and capture on the loopback interface: you can read the messages. Run them normally: it's all TLS records.

**Retry demo:** start the server with `--drop-proc 5`. It "loses" its first reply to SendMessage. The client waits 3 s, retries with the same request_id, and the server answers from its dedup table instead of posting again.

**Many clients:** `./tests/run_bots.sh 10` starts a server and 10 bots chatting in two groups.

**Echo server (Step 0):** `./build/echo_server 6000`, then `echo hi | nc localhost 6000`.

## Security (design doc section 4)

- **TLS** (OpenSSL, 1.2 minimum). Handshakes run on a small handshake pool with a 5 s limit. The client trusts only our certificate (`--ca`), so a man in the middle with another cert is refused.
- **Passwords:** Argon2id (`crypto_pwhash_str`) in `data/users.db`, file mode 0600, folder 0700. Never stored or logged in plaintext.
- **Sessions:** 32 random bytes from libsodium, compared in constant time, 1 hour expiry, `Logout` kills it right away.
- **Integrity + replay:** at login each session gets a random MAC key (sent inside TLS). Every frame after that, both ways, carries HMAC-SHA256 over header + payload. seq_num must always go up, and since it's covered by the MAC it can't be bumped.
- **ACLs:** per-group roles (owner 31, moderator 15, member 3, muted 1, banned 0). The dispatch table says what each proc needs, and the dispatcher checks it before the handler runs, so no handler can skip it.
- **Limits:** 5 messages/s per user (burst 10), 8 connections per IP, 5 min idle timeout, login lockout, 4 MB outbox cap per client.
- **Least privilege:** refuses to run as root (`--run-as <user>` to drop privileges), built with `-fstack-protector-strong -D_FORTIFY_SOURCE=2`.
- **Logs:** `SECURITY:` lines for every rejection. Passwords, tokens and keys are never logged.

## Layout

```
src/common/   protocol.h/.cpp  header, framing, Writer/Reader   (Step 2)
              crypto.h/.cpp    HMAC frames, random tokens, constant-time compare
              transport.h/.cpp plain TCP or TLS, non-blocking
              net.h/.cpp       socket helpers
              thread_pool.h    worker pool
              ring_buffer.h    last-50-messages history buffer
              messages.h       GroupInfo / ChatMessage on the wire
src/security/ user_store       Argon2id password file
              login_guard      brute force lockout
              rate_limit.h     token buckets
              acl.h            roles and permission bits
src/server/   server.h/.cpp    acceptor, handshake pool, poll() I/O thread, dispatcher
              handlers.cpp     one function per RPC
              dedup.h/.cpp     duplicate-request table (at-most-once)
              main.cpp         flags, root check, SIGINT handling
src/client/   rpc_client       request ids, timeouts, retries, MAC, receiver thread
              chat_api         the stubs: login(), joinGroup(), setRole() ...
              main.cpp         the command line client
src/echo/     echo_server.cpp  Step 0 thread-pool echo server
scripts/      make_certs.sh
tests/        protocol_test, security_test, rpc_test, attacker, raw_client.h,
              run_attack_lab.sh, run_bots.sh
```

## Threads (design doc section 1)

- **Acceptor:** waits with `poll()` (200 ms at a time so shutdown is quick), then `accept()`, per-IP limit, hands the socket to the handshake pool.
- **Handshake pool (4):** TLS handshake with a 5 s limit, then passes the connection to the I/O thread.
- **I/O thread:** one `poll()` loop owns every connected socket (poll works on both Linux and Mac; epoll is Linux only). Reads bytes, cuts frames, checks MAC + seq_num, hands requests to the worker pool. The only thread that reads or writes sockets (OpenSSL objects can't be shared between threads).
- **Worker pool (4):** runs handlers. Replies go into the connection's outbox, then one byte on a "self pipe" wakes the I/O thread to send them.
- **Main thread:** waits for Ctrl-C with `sigwait`, then shuts down cleanly.
- **Client:** main thread runs the stubs. The receiver thread polls without a lock, then reads under `io_mu_`, so sending and receiving never touch OpenSSL at the same time.

## Lock order (design doc section 5)

`sessions_mu_` → `groups_mu_` → one `Group::mu`. Never take an earlier lock while holding a later one. Leaf locks (nothing else is taken while holding them): dedup table, each connection's `out_mu` and `key_mu`, `pending_mu_`, `ip_mu_`, the user store, login guard and rate limiter. No lock is held while sending, hashing a password, or doing network I/O.

## Status

- Week 1 (Checkpoint 1): done. Still need a Wireshark capture of one message.
- Week 2, Student A (security + attack lab): done.
- Week 2, Student B: history cache (LRU+TTL), log service over a Unix socket, scheduler (Q0/Q1, aging, demotion), bot in mock mode. Hooks for that:
  - `Server::log()` in `server.cpp` is where log lines go; swap it for the LogEvent RPC.
  - `RATE_LIMITED` from SendMessage (`handlers.cpp`) is where a flooder could be demoted instead of refused.
  - `pool_.submit(...)` in `readFrom()` is where Q0/Q1 picking goes.

## AI use

Parts of this code were written with Claude (Anthropic). This will be listed in the AI Use Disclosure section of our final report.
