# OS Final Project, Team 9: Secure Multi-Group Chat Server

Adam (Student A: protocol, RPC, security) and Isaiah (Student B: server core, cache, logging, scheduler, Vertex AI).

Design doc: see the link in our shared notes. Section numbers in code comments refer to it.

## Build (Linux or WSL2)

```bash
sudo apt install g++ cmake          # Week 2 adds: libssl-dev libsodium-dev libcurl4-openssl-dev nlohmann-json3-dev
cmake -S . -B build
cmake --build build -j
```

## Run the tests

```bash
cd build && ctest --output-on-failure
```

- `protocol_test`: the parser with split, glued, cut-off, oversized and garbage input, plus Writer/Reader round trips.
- `rpc_test`: starts a real server inside the test and connects real clients. Chat across two groups, history replay, error codes, a dropped reply that gets retried and still only posts once, replayed seq_num rejected, garbage input, 20 clients at once.

Check for threading and memory bugs:

```bash
cmake -S . -B build-tsan -DSANITIZE=thread  && cmake --build build-tsan -j && ./build-tsan/rpc_test
cmake -S . -B build-asan -DSANITIZE=address && cmake --build build-asan -j && ./build-asan/rpc_test
```

## Try it by hand

Terminal 1:
```bash
./build/chat_server --port 5555
```
Terminal 2 and 3:
```bash
./build/chat_client --port 5555
/login alice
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

Client commands: `/login <name>`, `/list`, `/create <name>`, `/join <id>`, `/switch <id>`, `/leave <id>`, `/quit`. Anything else is sent to your current group.

**Retry demo:** start the server with `--drop-proc 5`. It "loses" its first reply to SendMessage. The client waits 3 s, retries with the same request_id, and the server answers from its dedup table instead of posting again. The client prints `(sent as message N after retry)` and everyone else sees the message once.

**Many clients:** `./tests/run_bots.sh 10` starts the server and 10 bots chatting in two groups.

**Echo server (Step 0):** `./build/echo_server 6000`, then `echo hi | nc localhost 6000`.

## Layout

```
src/common/   protocol.h/.cpp  header, framing, Writer/Reader   (Step 2)
              net.h/.cpp       socket helpers, recvExact/sendAll
              thread_pool.h    worker pool
              ring_buffer.h    last-50-messages history buffer
              messages.h       GroupInfo / ChatMessage on the wire
src/server/   server.h/.cpp    epoll I/O thread, dispatcher, outboxes  (Steps 1, 3)
              handlers.cpp     one function per RPC
              dedup.h/.cpp     duplicate-request table (at-most-once)
              main.cpp         flags, SIGINT handling
src/client/   rpc_client       request ids, timeouts, retries, receiver thread
              chat_api         the stubs: login(), listGroups(), joinGroup() ...
              main.cpp         the command line client
src/echo/     echo_server.cpp  Step 0 thread-pool echo server
tests/        protocol_test, rpc_test, run_bots.sh
```

## Threads (design doc section 1)

- **I/O thread:** one epoll loop owns every socket. It reads bytes, cuts them into frames, checks the header and seq_num, and hands requests to the pool. It is the only thread that writes to sockets.
- **Worker pool (4):** runs handlers. Replies go into the connection's outbox, then an eventfd wakes the I/O thread to send them.
- **Main thread:** waits for Ctrl-C with `sigwait`, then shuts down cleanly.
- **Client:** main thread runs the stubs, a receiver thread routes replies by request_id and prints pushes.

## Lock order (design doc section 5)

`sessions_mu_` → `groups_mu_` → one `Group::mu`. Never take an earlier lock while holding a later one. The dedup table and each connection's `out_mu` are leaf locks. No lock is held while sending.

## Status

Week 1 (Checkpoint 1) done: echo server, epoll chat server, protocol v2, RPC with stubs, dispatch table, retries and dedup, tests.

Still to do: Wireshark capture of one message (Step 2), local RPC over a Unix socket for the log service (Step 3f), and all of Week 2 (security, cache, log service, scheduler, bot in mock mode).

## AI use

Parts of this code were written with Claude (Anthropic). This will be listed in the AI Use Disclosure section of our final report.
