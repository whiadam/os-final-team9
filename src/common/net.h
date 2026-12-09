// code project by isaiah heard and adam white
// person responsible: Adam White

// Small socket helpers shared by the server, client and echo server.
#pragma once

#include <cstddef>
#include <string>

namespace chat {

// Makes a listening TCP socket on all interfaces. port 0 = let the OS pick.
// Returns the fd, or -1 on error.
int listenTcp(int port);

// Which port a socket is bound to (useful when we asked for port 0).
int localPort(int fd);

// Connects to host:port. Returns the fd, or -1 on error.
int connectTcp(const std::string& host, int port);

// Loops until exactly n bytes have been read.
// TCP is a byte stream, so one recv() can return less than we asked for.
// Returns false if the connection closed or broke first.
bool recvExact(int fd, void* buf, size_t n);

// Loops until all n bytes are sent (send() can also send only part).
bool sendAll(int fd, const void* buf, size_t n);

bool setNonBlocking(int fd);
bool setBlocking(int fd);

}  // namespace chat
