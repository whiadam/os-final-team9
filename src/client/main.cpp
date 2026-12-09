// code project by isaiah heard and adam white
// written by Adam White, edits by Isaiah Heard

// chat_client: the program people type into.
//
//   ./chat_client [--host 127.0.0.1] [--port 5555] [--ca certs/server.crt] [--plaintext]
//
// TLS is on by default and only trusts the certificate in --ca.
//
// Commands:
//   /login <name> [password]   log in (a new name creates the account).
//                              Leave the password off to type it hidden.
//   /logout                    end the session (reconnect to log in again)
//   /list                      list groups
//   /create <name>             make a group (you join it automatically)
//   /join <id>                 join a group and see its recent history
//   /switch <id>               choose which joined group your messages go to
//   /leave <id>                leave a group
//   /mute <user>  /unmute <user>  /ban <user>  /kick <user>  /mod <user>
//                              change someone's role in your current group
//   /sleep <ms>                pause (handy in scripts)
//   /quit                      exit
//   anything else              sends a message to your current group
//
// The main thread reads what you type and calls the stubs. The RpcClient's
// receiver thread prints incoming messages through the push callback.

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <termios.h>
#include <thread>
#include <unistd.h>

#include "client/chat_api.h"

using namespace chat;

static std::mutex g_print_mu;  // two threads print, so take turns

static void say(const std::string& s) {
    std::lock_guard<std::mutex> lk(g_print_mu);
    std::cout << s << std::endl;
}

static std::string timeOfDay(uint64_t ms) {
    std::time_t t = static_cast<std::time_t>(ms / 1000);
    char buf[16];
    std::tm parts;
    ::localtime_r(&t, &parts);  // thread safe: two threads print times
    std::strftime(buf, sizeof(buf), "%H:%M:%S", &parts);
    return buf;
}

static std::string show(const ChatMessage& m) {
    return "[group " + std::to_string(m.group_id) + "] " + m.sender + " (" + timeOfDay(m.timestamp_ms) + "): " + m.text;
}

// Reads a line with echo turned off, so the password isn't shown on screen.
static std::string readHidden(const std::string& prompt) {
    std::cout << prompt << std::flush;
    termios old{};
    bool tty = ::tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) {
        termios quiet = old;
        quiet.c_lflag &= ~ECHO;
        ::tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
    }
    std::string pw;
    std::getline(std::cin, pw);
    if (tty) {
        ::tcsetattr(STDIN_FILENO, TCSANOW, &old);
        std::cout << std::endl;
    }
    return pw;
}

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    int port = 5555;
    RpcOptions opts;
    for (int i = 1; i < argc; i++) {
        if (!std::strcmp(argv[i], "--host") && i + 1 < argc) host = argv[++i];
        else if (!std::strcmp(argv[i], "--port") && i + 1 < argc) port = std::atoi(argv[++i]);
        else if (!std::strcmp(argv[i], "--ca") && i + 1 < argc) opts.ca_file = argv[++i];
        else if (!std::strcmp(argv[i], "--plaintext")) opts.tls = false;
    }

    // OpenSSL writes with plain write(), so if the server hangs up we'd get
    // SIGPIPE, which kills the program by default. Ignore it; the write just
    // fails and we print "connection lost" instead.
    std::signal(SIGPIPE, SIG_IGN);

    RpcClient rpc(opts);
    rpc.onPush([](const Frame& f) {
        if (f.header.proc_id != kPushNewMessage) return;
        try {
            Reader r(f.payload);
            say(show(readChatMessage(r)));
        } catch (const ProtocolError&) {
            say("(got a broken push message)");
        }
    });
    std::string err;
    if (!rpc.connect(host, port, &err)) {
        std::cerr << "connect failed: " << err << std::endl;
        return 1;
    }
    ChatApi api(rpc);
    say("connected to " + host + ":" + std::to_string(port) + (opts.tls ? " over TLS" : " WITHOUT TLS") +
        ". Type /login <name> to start.");

    uint32_t current = 0;  // 0 = no group picked
    std::set<uint32_t> joined;
    std::string line;

    while (rpc.connected() && std::getline(std::cin, line)) {
        if (line.empty()) continue;
        std::istringstream in(line);
        std::string cmd;
        in >> cmd;
        try {
            if (cmd == "/quit") {
                break;
            } else if (cmd == "/login") {
                std::string name, pass;
                in >> name >> pass;
                if (pass.empty()) pass = readHidden("password: ");
                uint32_t uid = api.login(name, pass);
                say("logged in as " + name + " (user id " + std::to_string(uid) + ")");
            } else if (cmd == "/logout") {
                api.logout();
                say("logged out. Reconnect to log in again.");
                break;
            } else if (cmd == "/list") {
                auto groups = api.listGroups();
                if (groups.empty()) say("no groups yet. /create one");
                for (auto& g : groups)
                    say("  " + std::to_string(g.id) + "  " + g.name + "  (" + std::to_string(g.member_count) + " members)");
            } else if (cmd == "/create") {
                std::string name;
                in >> name;
                uint32_t id = api.createGroup(name);
                joined.insert(id);
                current = id;
                say("created group " + std::to_string(id) + " (" + name + "), now talking there");
            } else if (cmd == "/join") {
                uint32_t id = 0;
                in >> id;
                auto history = api.joinGroup(id);
                joined.insert(id);
                current = id;
                say("joined group " + std::to_string(id) + ", last " + std::to_string(history.size()) + " messages:");
                for (auto& m : history) say("  " + show(m));
            } else if (cmd == "/switch") {
                uint32_t id = 0;
                in >> id;
                if (!joined.count(id)) {
                    say("you haven't joined group " + std::to_string(id));
                } else {
                    current = id;
                    say("now talking in group " + std::to_string(id));
                }
            } else if (cmd == "/leave") {
                uint32_t id = 0;
                in >> id;
                api.leaveGroup(id);
                joined.erase(id);
                if (current == id) current = 0;
                say("left group " + std::to_string(id));
            } else if (cmd == "/mute" || cmd == "/unmute" || cmd == "/ban" || cmd == "/kick" || cmd == "/mod") {
                std::string who;
                in >> who;
                if (current == 0) {
                    say("pick a group first");
                    continue;
                }
                Role role = cmd == "/mute" ? Role::Muted : cmd == "/ban" ? Role::Banned
                          : cmd == "/kick" ? Role::None : cmd == "/mod" ? Role::Moderator : Role::Member;
                api.setRole(current, who, role);
                say(who + " is now " + roleName(role) + " in group " + std::to_string(current));
            } else if (cmd == "@bot" ||
                       cmd == "/askbot" ||
                       cmd == "/summarize") {

                if (current == 0) {
                    say("pick a group first");
                    continue;
                }

                std::string prompt;

                if (cmd == "/summarize") {
                    prompt = "/summarize";
                } else {
                    std::getline(in >> std::ws, prompt);

                    if (prompt.empty()) {
                        say("Usage: @bot <question>");
                        continue;
                    }
                }

                uint64_t id = api.askBot(current, prompt);

                say("AI request accepted - message ID " +
                    std::to_string(id));

            } else if (cmd == "/help") {

                say("@bot <question> - Ask the AI");
                say("/askbot <question> - Ask the AI");
                say("/summarize - Summarize group history");
                say("/create <name> - Create group");
                say("/join <id> - Join group");
                say("/switch <id> - Switch group");
                say("/list - List groups");
                say("/quit - Exit");

            } else if (cmd == "/sleep") {
                int ms = 0;
                in >> ms;
                std::this_thread::sleep_for(std::chrono::milliseconds(ms));
            } else if (cmd[0] == '/') {
                say("unknown command " + cmd);
            } else {
                if (current == 0) {
                    say("pick a group first (/create, /join or /switch)");
                    continue;
                }
                int before = rpc.retriesSent();
                auto ack = api.sendMessage(current, line);
                std::string note = rpc.retriesSent() > before ? " after retry" : "";
                say("  (sent as message " + std::to_string(ack.message_id) + note + ")");
            }
        } catch (const RpcError& e) {
            say(std::string("error: ") + e.what());
        } catch (const std::exception& e) {
            say(std::string("error: ") + e.what());
        }
    }
    rpc.close();
    return 0;
}
