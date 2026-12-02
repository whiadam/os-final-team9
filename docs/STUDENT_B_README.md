# Operating Systems Final Project - Team 9

## Student B Contributions

### Project Overview

For this project, my main responsibility was working
on the chat server, caching, logging, CPU scheduling,
AI integration, and performance testing.

The goal was to make sure the server could handle
multiple users at the same time without slowing down
or having problems when processing different requests.

## Step 1 - Concurrent Chat Server

For Step 1, I worked on the server's ability to handle
multiple users and chat groups at the same time.

Features include:

- Multiple client connections
- Creating and joining groups
- Leaving and switching groups
- Sending and receiving messages
- Group message history
- Thread synchronization
- Graceful server shutdown

Using threads and locks helps prevent users from
interfering with each other when accessing shared data.

## Step 5 - Caching, Logging, and Persistence

For this step, I worked on storing information more
efficiently and keeping track of server activity.

Features include:

- LRU history cache
- Cache expiration using TTL
- Cache hits, misses, and evictions
- Separate logging process
- Local RPC communication
- Log rotation
- Saving group history
- Loading saved history when the server restarts

The cache helps the server retrieve information faster.
The logging system helps keep track of what happens
on the server, which makes debugging easier.

Persistence helps prevent message history from being
lost every time the server shuts down.

## Step 6 - CPU Scheduling

For scheduling, I used two separate queues so normal
chat requests would not have to wait behind slower
AI requests.

Q0 handles normal chat requests with four workers.

Q1 handles AI requests with two workers.

Other features include:

- Task aging
- Starvation prevention
- Per-user request limits
- Queue limits
- BUSY responses
- Wait time and service time measurements

During the 200-request scheduler test, average chat
latency dropped from about 692 ms to 10 ms when
using separate queues.

This was one of the biggest improvements I noticed
during the project.

## Step 7 - AI Integration

For the AI portion, I worked on adding a bot that
users could interact with inside their chat groups.

Features include:

- Asking questions using @bot
- Group summarization using /summarize
- Mock AI responses
- LLM response caching
- Retry and timeout handling
- Request rate limiting
- Group context separation
- Prompt injection protection measures
- Vertex AI client integration

I used mock mode to test the bot without having
to pay for Google Cloud API requests.

Mock mode allowed me to test how the bot worked
with the chat server and scheduler.

Live Vertex AI performance still needs to be verified.

## Step 9 - Performance Testing

For performance testing, I checked how different
parts of the server performed under controlled tests.

### Scheduler Results

| Metric | Shared Queue | Separate Queues |
|---|---:|---:|
| Chat requests completed | 160 | 160 |
| Bot requests completed | 40 | 36 |
| Average chat latency | 692.434 ms | 10.090 ms |
| Chat P95 latency | 1369.860 ms | 10.101 ms |
| Rejected requests | 0 | 4 |

Using separate queues reduced average chat latency
by approximately 98.54 percent.

### Cache Results

| Cache | Hits | Misses | Evictions | Hit Rate |
|---|---:|---:|---:|---:|
| History | 2 | 4 | 1 | 33.33% |
| LLM | 2 | 3 | 2 | 40.00% |

These numbers came from controlled tests, so actual
results may change depending on server usage.

## How to Build the Project

Run the following commands from the project directory:

    cmake -S . -B build
    cmake --build build -j2

## How to Run the Server

Start the server in mock AI mode:

    ./build/chat_server --mock-llm --port 5555

Open another terminal and start the client:

    ./build/chat_client --port 5555

Users can log in, create groups, send messages,
and interact with the AI bot.

## How to Run the Tests

    ctest --test-dir build --output-on-failure

## Performance Results

Benchmark results, graphs, and test output are
stored in the results directory.

The detailed performance report is located at:

    docs/student_b_performance.md

## Remaining Verification

The following measurements still need final verification:

- Local and network RPC latency comparison
- Throughput with 1, 2, 4, and 8 workers
- TLS and MAC performance overhead
- Live Vertex AI performance
- Final full regression test results

## Reflection

This project helped me understand how different
operating system concepts work together in a real
application.

The biggest thing I learned was how scheduling,
caching, and multithreading can make a difference
in how fast and reliable a server is.

Separating normal chat requests from AI requests
showed me why managing resources is important,
especially when multiple users are connected
at the same time.

Overall, I gained more experience working with C++,
Linux, GitHub, threads, RPC communication, and
server performance testing.
