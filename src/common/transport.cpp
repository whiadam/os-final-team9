// code project by isaiah heard and adam white
// person responsible: Adam White

#include "common/transport.h"

#include <arpa/inet.h>
#include <cerrno>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// Mac has no MSG_NOSIGNAL. Our programs ignore SIGPIPE anyway, so 0 is fine there.
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#include "common/net.h"

namespace chat {

// ------------------------------ plain TCP --------------------------------

ssize_t PlainTransport::read(void* buf, size_t n) {
    for (;;) {
        ssize_t r = ::recv(fd_, buf, n, 0);
        if (r >= 0) return r;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return kWouldBlock;
        return kIoError;
    }
}

ssize_t PlainTransport::write(const void* buf, size_t n) {
    for (;;) {
        ssize_t r = ::send(fd_, buf, n, MSG_NOSIGNAL);
        if (r >= 0) return r;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return kWouldBlock;
        return kIoError;
    }
}

std::unique_ptr<Transport> plainTransport(int fd) {
    setNonBlocking(fd);
    return std::make_unique<PlainTransport>(fd);
}

// --------------------------------- TLS -----------------------------------

static std::string sslErrors() {
    std::string out;
    unsigned long e;
    char buf[256];
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        if (!out.empty()) out += "; ";
        out += buf;
    }
    return out.empty() ? "unknown TLS error" : out;
}

TlsTransport::~TlsTransport() { SSL_free(ssl_); }

ssize_t TlsTransport::read(void* buf, size_t n) {
    ERR_clear_error();
    errno = 0;
    int r = SSL_read(ssl_, buf, static_cast<int>(n));
    if (r > 0) return r;
    switch (SSL_get_error(ssl_, r)) {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
            return kWouldBlock;
        case SSL_ERROR_ZERO_RETURN:
            return 0;  // clean TLS close
        case SSL_ERROR_SYSCALL:
            return errno == 0 ? 0 : kIoError;  // peer just dropped the TCP connection
        default:
            return kIoError;
    }
}

ssize_t TlsTransport::write(const void* buf, size_t n) {
    ERR_clear_error();
    int r = SSL_write(ssl_, buf, static_cast<int>(n));
    if (r > 0) return r;
    switch (SSL_get_error(ssl_, r)) {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
            return kWouldBlock;  // retry later with the same bytes (still at the front of the outbox)
        default:
            return kIoError;
    }
}

bool TlsTransport::hasBufferedData() const { return SSL_pending(ssl_) > 0; }

void TlsTransport::shutdown() {
    ERR_clear_error();
    SSL_shutdown(ssl_);  // non-blocking best effort
}

static void commonContextSetup(SSL_CTX* ctx) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    // Non-blocking writes: allow partial writes, and allow the retry to come
    // from a different address (our outbox vector can move when it grows).
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
}

SSL_CTX* makeServerTlsContext(const std::string& cert_file, const std::string& key_file, std::string& err) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        err = sslErrors();
        return nullptr;
    }
    commonContextSetup(ctx);
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        err = "loading " + cert_file + " / " + key_file + ": " + sslErrors();
        SSL_CTX_free(ctx);
        return nullptr;
    }
    return ctx;
}

SSL_CTX* makeClientTlsContext(const std::string& ca_file, std::string& err) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        err = sslErrors();
        return nullptr;
    }
    commonContextSetup(ctx);
    if (SSL_CTX_load_verify_locations(ctx, ca_file.c_str(), nullptr) != 1) {
        err = "loading " + ca_file + ": " + sslErrors();
        SSL_CTX_free(ctx);
        return nullptr;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);  // never turn this off
    return ctx;
}

// Blocking handshake with a time limit, then switch to non-blocking.
static void setTimeouts(int fd, int ms) {
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static std::unique_ptr<Transport> finishHandshake(SSL* ssl, int fd, int r, std::string& err) {
    if (r != 1) {
        long verify = SSL_get_verify_result(ssl);
        err = verify != X509_V_OK ? std::string("certificate check failed: ") + X509_verify_cert_error_string(verify)
                                  : "handshake failed: " + sslErrors();
        SSL_free(ssl);
        return nullptr;
    }
    setTimeouts(fd, 0);  // 0 = no timeout
    setNonBlocking(fd);
    return std::make_unique<TlsTransport>(fd, ssl);
}

std::unique_ptr<Transport> tlsAccept(SSL_CTX* ctx, int fd, int timeout_ms, std::string& err) {
    ERR_clear_error();
    setTimeouts(fd, timeout_ms);
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    return finishHandshake(ssl, fd, SSL_accept(ssl), err);
}

std::unique_ptr<Transport> tlsConnect(SSL_CTX* ctx, int fd, const std::string& host, int timeout_ms, std::string& err) {
    ERR_clear_error();
    setTimeouts(fd, timeout_ms);
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);

    // Check the certificate is for the host we meant to reach.
    in_addr tmp;
    if (::inet_pton(AF_INET, host.c_str(), &tmp) == 1) {
        X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host.c_str());
    } else {
        SSL_set_tlsext_host_name(ssl, host.c_str());
        SSL_set1_host(ssl, host.c_str());
    }
    return finishHandshake(ssl, fd, SSL_connect(ssl), err);
}

}  // namespace chat
