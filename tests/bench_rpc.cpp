// code project by isaiah heard and adam white
// person responsible: Adam White

// Step 9 benchmarks for the chat RPCs (Adam's part).
//
// Starts a real server inside this program (same as rpc_test) and runs a
// bunch of client threads against it. Each client logs in as its own user,
// joins a group, and sends messages as fast as it can for a few seconds.
// Every call is timed on the client side with std::chrono.
//
// What it measures:
//   1. messages/sec with 1, 2, 4, 8 server workers (TLS on)
//   2. RPC latency p50 / p95 / p99 for each run
//   3. TLS on vs off (same workload, 4 workers)
//   4. HMAC cost per frame (encode + verify, no network)
//
// Rate limits are turned way up here on purpose, otherwise the 5 msg/sec
// token bucket would be the only thing we measure.
//
//   ./bench_rpc [seconds_per_run] [clients]    (defaults: 5 and 16)
// Writes results/bench_rpc.csv and prints a summary.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "client/chat_api.h"
#include "common/crypto.h"
#include "server/server.h"

using namespace chat;
using Clock = std::chrono::steady_clock;

static const std::string kCert = std::string(TEST_CERT_DIR) + "/server.crt";
static const std::string kKey = std::string(TEST_CERT_DIR) + "/server.key";

struct RunResult {
    std::string name;
    size_t workers = 0;
    bool tls = true;
    double msgs_per_sec = 0;
    double p50 = 0, p95 = 0, p99 = 0, avg = 0;
    size_t ok = 0, errors = 0;
};

static double pct(std::vector<double>& v, double p) {
    if (v.empty()) return 0;
    size_t i = static_cast<size_t>(p * (v.size() - 1));
    return v[i];
}

static RunResult runOnce(const std::string& name, size_t workers, bool tls, int seconds, int clients) {
    static int n = 0;
    ServerOptions o;
    o.port = 0;
    o.verbose = false;
    o.workers = workers;
    if (tls) {
        o.tls_cert = kCert;
        o.tls_key = kKey;
    }
    o.users_file = "/tmp/bench_users_" + std::to_string(::getpid()) + "_" + std::to_string(n++);
    ::unlink(o.users_file.c_str());
    o.fast_hashing = true;
    o.msg_rate = o.msg_burst = 1e9;
    o.max_conns_per_ip = 1000;
    o.ip_failed_logins_per_min = 1000;

    Server srv(o);
    if (!srv.start()) {
        std::fprintf(stderr, "server did not start\n");
        std::exit(1);
    }

    RpcOptions ro;
    ro.ca_file = kCert;
    ro.tls = tls;
    ro.timeout_ms = 5000;

    // Set up: everyone connects and logs in. 4 people per group, so every
    // SendMessage also does a real broadcast to 3 other people.
    const int per_group = 4;
    std::vector<std::unique_ptr<RpcClient>> rpcs;
    std::vector<std::unique_ptr<ChatApi>> apis;
    std::vector<uint32_t> group_of(clients);
    std::vector<uint32_t> group_ids;
    for (int i = 0; i < clients; i++) {
        rpcs.push_back(std::make_unique<RpcClient>(ro));
        rpcs.back()->onPush([](const Frame&) {});  // just drop pushes
        std::string err;
        if (!rpcs.back()->connect("127.0.0.1", srv.port(), &err)) {
            std::fprintf(stderr, "connect failed: %s\n", err.c_str());
            std::exit(1);
        }
        apis.push_back(std::make_unique<ChatApi>(*rpcs.back()));
        apis.back()->login("bench" + std::to_string(i), "benchpassword");
        if (i % per_group == 0) group_ids.push_back(apis.back()->createGroup("g" + std::to_string(i / per_group)));
        group_of[i] = group_ids.back();
        if (i % per_group != 0) apis.back()->joinGroup(group_of[i]);
    }

    std::atomic<bool> go{false}, stop{false};
    std::vector<std::vector<double>> lat(clients);
    std::vector<size_t> errs(clients, 0);
    std::vector<std::thread> threads;
    for (int i = 0; i < clients; i++) {
        threads.emplace_back([&, i] {
            while (!go) std::this_thread::yield();
            int k = 0;
            while (!stop) {
                auto t0 = Clock::now();
                try {
                    apis[i]->sendMessage(group_of[i], "bench message " + std::to_string(k++));
                    auto t1 = Clock::now();
                    lat[i].push_back(std::chrono::duration<double, std::milli>(t1 - t0).count());
                } catch (const std::exception&) {
                    errs[i]++;
                }
            }
        });
    }

    auto start = Clock::now();
    go = true;
    std::this_thread::sleep_for(std::chrono::seconds(seconds));
    stop = true;
    for (auto& t : threads) t.join();
    double elapsed = std::chrono::duration<double>(Clock::now() - start).count();

    std::vector<double> all;
    RunResult r;
    r.name = name;
    r.workers = workers;
    r.tls = tls;
    for (int i = 0; i < clients; i++) {
        all.insert(all.end(), lat[i].begin(), lat[i].end());
        r.errors += errs[i];
    }
    std::sort(all.begin(), all.end());
    r.ok = all.size();
    r.msgs_per_sec = r.ok / elapsed;
    r.p50 = pct(all, 0.50);
    r.p95 = pct(all, 0.95);
    r.p99 = pct(all, 0.99);
    double sum = 0;
    for (double x : all) sum += x;
    r.avg = all.empty() ? 0 : sum / all.size();

    for (auto& rpc : rpcs) rpc->close();
    srv.stop();
    ::unlink(o.users_file.c_str());
    return r;
}

// HMAC-SHA256 cost on a normal-sized frame, no network involved.
static void macCost(std::FILE* out) {
    initCrypto();
    MacKey key = newMacKey();
    std::vector<uint8_t> payload(200, 'x');  // about one chat message
    Header h;
    h.proc_id = 5;
    const int N = 200000;

    auto t0 = Clock::now();
    size_t sink = 0;
    for (int i = 0; i < N; i++) {
        h.seq_num = i;
        sink += encodeFrameSigned(h, payload, nullptr).size();
    }
    auto t1 = Clock::now();
    for (int i = 0; i < N; i++) {
        h.seq_num = i;
        sink += encodeFrameSigned(h, payload, &key).size();
    }
    auto t2 = Clock::now();

    // verify side: parse one signed frame and check it N times
    auto bytes = encodeFrameSigned(h, payload, &key);
    FrameParser p;
    p.feed(bytes.data(), bytes.size());
    Frame f;
    p.next(f);
    int good = 0;
    auto t3 = Clock::now();
    for (int i = 0; i < N; i++) good += verifyFrameMac(f, key);
    auto t4 = Clock::now();

    double plain_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / N;
    double signed_us = std::chrono::duration<double, std::micro>(t2 - t1).count() / N;
    double verify_us = std::chrono::duration<double, std::micro>(t4 - t3).count() / N;
    std::printf("\nHMAC cost per 200-byte frame (%d frames, sink=%zu, good=%d)\n", N, sink, good);
    std::printf("  encode, no MAC   : %.3f us\n", plain_us);
    std::printf("  encode, with MAC : %.3f us  (MAC adds %.3f us)\n", signed_us, signed_us - plain_us);
    std::printf("  verify MAC       : %.3f us\n", verify_us);
    std::fprintf(out, "mac,encode_no_mac_us,%.4f\nmac,encode_with_mac_us,%.4f\nmac,verify_us,%.4f\n",
                 plain_us, signed_us, verify_us);
}

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    int seconds = argc > 1 ? std::atoi(argv[1]) : 5;
    int clients = argc > 2 ? std::atoi(argv[2]) : 16;
    std::printf("bench_rpc: %d clients, %d s per run, %u CPU cores\n", clients, seconds,
                std::thread::hardware_concurrency());

    std::vector<RunResult> results;
    for (size_t w : {1, 2, 4, 8}) results.push_back(runOnce("workers", w, true, seconds, clients));
    results.push_back(runOnce("no_tls", 4, false, seconds, clients));

    ::mkdir("results", 0755);
    std::FILE* out = std::fopen("results/bench_rpc.csv", "w");
    std::fprintf(out, "run,workers,tls,msgs_per_sec,avg_ms,p50_ms,p95_ms,p99_ms,ok,errors\n");
    std::printf("\n%-8s %7s %4s %10s %8s %8s %8s %8s %7s\n", "run", "workers", "tls", "msgs/sec", "avg ms",
                "p50 ms", "p95 ms", "p99 ms", "errors");
    for (auto& r : results) {
        std::printf("%-8s %7zu %4s %10.0f %8.3f %8.3f %8.3f %8.3f %7zu\n", r.name.c_str(), r.workers,
                    r.tls ? "on" : "off", r.msgs_per_sec, r.avg, r.p50, r.p95, r.p99, r.errors);
        std::fprintf(out, "%s,%zu,%d,%.1f,%.4f,%.4f,%.4f,%.4f,%zu,%zu\n", r.name.c_str(), r.workers, r.tls,
                     r.msgs_per_sec, r.avg, r.p50, r.p95, r.p99, r.ok, r.errors);
    }
    macCost(out);
    std::fclose(out);
    std::printf("\nsaved results/bench_rpc.csv\n");
    return 0;
}
