// code project by isaiah heard and adam white
// person responsible: Adam White

// Transport: "a connection we can read and write bytes on", either plain TCP
// or TLS (design doc section 4). The server and client code above this layer
// don't care which one they have.
//
// Both kinds are used on NON-BLOCKING sockets:
//   read/write return > 0  bytes moved
//                     0    the other side closed (read only)
//                     kWouldBlock  nothing to do right now, try again later
//                     kIoError     connection is broken
//
// TLS gotcha: OpenSSL decrypts whole records, so it can be holding decrypted
// bytes even when the socket itself has nothing new. poll() only knows about
// the socket. So after poll() says "readable" we keep calling read() until it
// says kWouldBlock, which also empties OpenSSL's buffer.
#pragma once

#include <memory>
#include <string>
#include <sys/types.h>

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;

namespace chat {

constexpr ssize_t kWouldBlock = -1;
constexpr ssize_t kIoError = -2;

class Transport {
public:
    explicit Transport(int fd) : fd_(fd) {}
    virtual ~Transport() = default;
    virtual ssize_t read(void* buf, size_t n) = 0;
    virtual ssize_t write(const void* buf, size_t n) = 0;
    virtual bool hasBufferedData() const { return false; }  // bytes waiting inside TLS
    virtual void shutdown() {}                               // polite goodbye (TLS close_notify)
    virtual bool isTls() const { return false; }
    int fd() const { return fd_; }

protected:
    int fd_;
};

class PlainTransport : public Transport {
public:
    using Transport::Transport;
    ssize_t read(void* buf, size_t n) override;
    ssize_t write(const void* buf, size_t n) override;
};

class TlsTransport : public Transport {
public:
    TlsTransport(int fd, SSL* ssl) : Transport(fd), ssl_(ssl) {}
    ~TlsTransport() override;
    ssize_t read(void* buf, size_t n) override;
    ssize_t write(const void* buf, size_t n) override;
    bool hasBufferedData() const override;
    void shutdown() override;
    bool isTls() const override { return true; }

private:
    SSL* ssl_;
};

// Server: loads our certificate and private key. TLS 1.2 is the minimum.
SSL_CTX* makeServerTlsContext(const std::string& cert_file, const std::string& key_file, std::string& err);

// Client: trusts ONLY the certificate in ca_file (our self-signed server cert),
// so a man in the middle with any other certificate is refused. This is
// "pinning" the server's certificate.
SSL_CTX* makeClientTlsContext(const std::string& ca_file, std::string& err);

// Runs the TLS handshake on a connected socket, giving up after timeout_ms.
// Returns a non-blocking Transport, or nullptr (with err set) on failure.
std::unique_ptr<Transport> tlsAccept(SSL_CTX* ctx, int fd, int timeout_ms, std::string& err);
std::unique_ptr<Transport> tlsConnect(SSL_CTX* ctx, int fd, const std::string& host, int timeout_ms, std::string& err);

// Wraps a plain socket (and makes it non-blocking).
std::unique_ptr<Transport> plainTransport(int fd);

}  // namespace chat
