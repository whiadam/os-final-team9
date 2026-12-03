# Student B - Performance Evaluation

## Step 9: Performance and Benchmarking

### Scheduler Performance

For this part, I checked how the server handled things
when I sent 200 requests with a shared queue
and then tried it again with two separate queues.

With the shared queue, all 200 requests went through.
With separate queues, 196 worked and 4 bot requests
got rejected because the queue was full.

The biggest thing I noticed was how much faster
normal chat messages got when I used separate queues.
The average chat delay dropped from about 692 ms
to 10 ms, which is a 98.54% decrease.

So, splitting up chat and AI requests really helps.
People can keep chatting without waiting for the AI
to finish. The only downside is that some AI requests
take longer or get dropped if the queue is full.

### Cache Performance

I tried out both the history cache and the LLM
response cache to see how they handled repeated
requests and saved stuff.

The history cache had:

- 2 hits
- 4 misses
- 1 eviction
- 33.33% hit rate

The LLM response cache had:

- 2 hits
- 3 misses
- 2 evictions
- 40% hit rate

Both caches worked fine in my tests. These numbers
are from controlled tests, so they might change
if people use the server differently.

The history cache lets the server grab old messages
fast without having to rebuild the whole thing
every time. The LLM cache stops the bot from making
a new answer if it already answered the same question
and the cached answer is still valid.

### Scheduler Testing

I also checked out the scheduler's aging system,
worker pools, request limits, and BUSY responses.

All three scheduler tests worked. The aging system
helps make sure old tasks don't get ignored.
Request limits also stop one person from spamming
the server with too many AI requests.

### AI Bot Performance

For the AI part, I used mock mode so I didn't
have to pay for Google Cloud API requests.

I sent questions to the bot and got mock answers back.
I also tried sending the same question a few times
to test response caching and group summarization.

The results folder is where the latency, cache stats,
errors, and retries are being collected.

Since I used mock mode, these tests don't show
how Google Vertex AI really performs.

### Remaining Testing

There are still a few things I need to check
before I'm done:

- Comparing local and network RPC performance.
- Testing throughput with 1, 2, 4, and 8 workers.
- Measuring the performance impact of TLS and MAC.
- Testing live Vertex AI responses and token usage.
- Running the final regression tests.

### Reflection

Working on this project helped me see how different
operating system concepts work together in a real app.

Before this, I knew about things like scheduling,
caching, multithreading, and synchronization on
their own. But actually building them into a chat
server showed me why they're important when a bunch
of people use the app at the same time.

The main thing I learned from testing was how much
scheduling matters. Splitting up AI and normal chat
requests kept the server fast even when the AI
took longer.

Overall, this project helped me understand how
operating system concepts can make real apps work
better and more reliably.
