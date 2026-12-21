//go:build ignore

// Independent Diameter peer for the Linux OpenSSL 3.5.10 SCTP BIO.
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <netinet/sctp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef OPENSSL_NO_SCTP
#error "OpenSSL must be configured with enable-sctp"
#endif

enum { CAP = 16384, CE = 257, DW = 280, CC = 272, SUCCESS = 2001 };
enum { USER = 1, CLASS = 25, IP = 257, APP = 258, SESSION = 263, HOST = 264,
       VENDOR = 266, RESULT = 268, PRODUCT = 269, DEST = 283, REALM = 296,
       SECURITY = 299, NUMBER = 415, TYPE = 416, SERVICE = 461 };
static const char server_name[] = "server.example.net";
static const char client_name[] = "client.example.net";
static const char realm[] = "example.net";

static void require(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "failed: %s\n", what);
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
}

static void check(int rc, const char *what) {
    if (rc < 0) {
        perror(what);
        exit(EXIT_FAILURE);
    }
}

static int association(int server, const char *host, uint16_t port) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port)};
    require(inet_pton(AF_INET, host, &addr.sin_addr) == 1, "IPv4 address");
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    check(fd, "socket");
    int size = 256 * 1024;
    check(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)), "SO_RCVBUF");
    check(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)), "SO_SNDBUF");
    struct sctp_initmsg init = {.sinit_num_ostreams = 4, .sinit_max_instreams = 4};
    check(setsockopt(fd, IPPROTO_SCTP, SCTP_INITMSG, &init, sizeof(init)), "SCTP_INITMSG");

    // RFC 4895 §3.2, RFC 6458 §8.1.17 and RFC 6083 §4.5.
    const struct { uint32_t count; uint16_t ids[2]; } hmac =
        {2, {SCTP_AUTH_HMAC_ID_SHA256, SCTP_AUTH_HMAC_ID_SHA1}};
    check(setsockopt(fd, IPPROTO_SCTP, SCTP_HMAC_IDENT, &hmac, sizeof(hmac)), "SCTP_HMAC_IDENT");
    const unsigned char types[] = {0, 0xc0};
    for (size_t i = 0; i < sizeof(types); ++i) {
        struct sctp_authchunk chunk = {.sauth_chunk = types[i]};
        check(setsockopt(fd, IPPROTO_SCTP, SCTP_AUTH_CHUNK, &chunk, sizeof(chunk)), "SCTP_AUTH_CHUNK");
    }
    if (server) {
        check(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), "bind");
        check(listen(fd, 1), "listen");
        puts("listening");
        fflush(stdout);
        int peer = accept(fd, NULL, NULL);
        check(peer, "accept");
        close(fd);
        fd = peer;
    } else {
        check(connect(fd, (struct sockaddr *)&addr, sizeof(addr)), "connect");
    }
    int enabled = 1;
    check(setsockopt(fd, IPPROTO_SCTP, SCTP_RECVRCVINFO, &enabled, sizeof(enabled)), "SCTP_RECVRCVINFO");
    return fd;
}

// RFC 6733 §§3, 4.1. No unaligned loads. AVP length excludes alignment bytes.
typedef struct { unsigned char data[CAP]; size_t len; } frame;
typedef struct { const unsigned char *data; size_t len; } span;

static uint32_t get32(const unsigned char *p) {
    uint32_t x;
    memcpy(&x, p, sizeof(x));
    return ntohl(x);
}

static void put32(unsigned char *p, uint32_t x) {
    x = htonl(x);
    memcpy(p, &x, sizeof(x));
}

static size_t padded(size_t n) { return (n + 3) & ~(size_t)3; }

static void header(frame *m, unsigned cmd, const frame *request, unsigned seq) {
    m->len = 20;
    unsigned flags = (request ? 0 : 0x80) | (cmd == CC ? 0x40 : 0);
    put32(m->data, 0x01000014);
    put32(m->data + 4, (flags << 24) | cmd);
    put32(m->data + 8, cmd == CC ? 4 : 0);
    if (request) {
        memcpy(m->data + 12, request->data + 12, 8);
    } else {
        put32(m->data + 12, 0x13000000 + seq);
        put32(m->data + 16, 0x14000000 + seq);
    }
}

static void add(frame *m, unsigned code, const void *value, size_t n) {
    require(n <= CAP - 8 && m->len <= CAP - 8 - padded(n), "AVP capacity");
    unsigned char *a = m->data + m->len;
    put32(a, code);
    put32(a + 4, (code == PRODUCT ? 0 : 0x40000000u) | (uint32_t)(8 + n));
    memcpy(a + 8, value, n);
    memset(a + 8 + n, 0, padded(n) - n);
    m->len += 8 + padded(n);
    put32(m->data, 0x01000000u | (uint32_t)m->len);
}

static void number(frame *m, unsigned code, uint32_t n) {
    n = htonl(n);
    add(m, code, &n, sizeof(n));
}

static void string_avp(frame *m, unsigned code, const char *s) {
    add(m, code, s, strlen(s));
}

static span find(const frame *m, unsigned code) {
    span found = {NULL, 0};
    for (size_t pos = 20; pos < m->len;) {
        const unsigned char *a = m->data + pos;
        size_t left = m->len - pos;
        require(left >= 8, "short AVP");
        size_t len = get32(a + 4) & 0xffffff;
        size_t prefix = (a[4] & 0x80) ? 12 : 8;
        require(len >= prefix && padded(len) <= left, "AVP length");
        for (size_t i = len; i < padded(len); ++i)
            require(a[i] == 0, "AVP padding");
        if (prefix == 8 && get32(a) == code) {
            require(!found.data || code == IP, "duplicate AVP");
            found = (span){a + 8, len - 8};
        }
        pos += padded(len);
    }
    require(found.data != NULL, "missing AVP");
    return found;
}

static void expect_number(const frame *m, unsigned code, uint32_t n) {
    span a = find(m, code);
    require(a.len == 4 && get32(a.data) == n, "integer AVP");
}

static void expect_bytes(const frame *m, unsigned code, const void *data, size_t len) {
    span a = find(m, code);
    require(a.len == len && !memcmp(a.data, data, len), "AVP content");
}

static void copy_avp(frame *m, const frame *from, unsigned code) {
    span a = find(from, code);
    add(m, code, a.data, a.len);
}

static void validate(const frame *m, unsigned cmd, const frame *request) {
    unsigned flags = (request ? 0 : 0x80) | (cmd == CC ? 0x40 : 0);
    require(m->len >= 20 && m->len <= CAP && m->len % 4 == 0 &&
            get32(m->data) == (0x01000000u | (uint32_t)m->len) &&
            get32(m->data + 4) == ((flags << 24) | cmd) &&
            get32(m->data + 8) == (cmd == CC ? 4u : 0u), "Diameter header");
    if (request) {
        require(!memcmp(m->data + 12, request->data + 12, 8), "hop/end identifiers");
        expect_number(m, RESULT, SUCCESS);
    }
    const char *sender = request ? server_name : client_name;
    expect_bytes(m, HOST, sender, strlen(sender));
    expect_bytes(m, REALM, realm, strlen(realm));
    if (cmd == CE) {
        expect_number(m, SECURITY, 1);
        expect_number(m, APP, 4);
        expect_number(m, VENDOR, 0);
        span ip = find(m, IP);
        require(ip.len == 6 && ip.data[0] == 0 && ip.data[1] == 1 && find(m, PRODUCT).len, "capabilities");
    } else if (cmd == CC) {
        expect_number(m, APP, 4);
        expect_number(m, TYPE, 4);
        expect_number(m, NUMBER, 0);
        require(find(m, SESSION).len && find(m, USER).len, "empty credit field");
        if (request) {
            span id = find(request, SESSION), user = find(request, USER);
            expect_bytes(m, SESSION, id.data, id.len);
            expect_bytes(m, USER, user.data, user.len);
            require(m->len == request->len, "CCA size");
        } else {
            expect_bytes(m, DEST, realm, strlen(realm));
            require(find(m, SERVICE).len > 0, "service context");
        }
    }
}

// RFC 6733 §§5.3, 5.5, 6.10 and RFC 8506 §§3.1–3.2.
static void build(frame *m, unsigned cmd, const frame *request, unsigned seq,
                  struct in_addr local, size_t target) {
    header(m, cmd, request, seq);
    if (cmd == CC) {
        if (request) copy_avp(m, request, SESSION);
        else string_avp(m, SESSION, seq == 3 ? "client.example.net;1;3" : "client.example.net;1;4");
    }
    if (request) number(m, RESULT, SUCCESS);
    string_avp(m, HOST, request ? server_name : client_name);
    string_avp(m, REALM, realm);
    if (cmd == CE) {
        unsigned char address[6] = {0, 1};
        memcpy(address + 2, &local.s_addr, 4);
        add(m, IP, address, sizeof(address));
        number(m, VENDOR, 0);
        string_avp(m, PRODUCT, "openssl-wire");
        number(m, SECURITY, 1);
        number(m, APP, 4);
    } else if (cmd == CC) {
        if (!request) string_avp(m, DEST, realm);
        number(m, APP, 4);
        if (!request) string_avp(m, SERVICE, "wire@example.net");
        number(m, TYPE, 4);
        number(m, NUMBER, 0);
        if (request) {
            // Balance the request-only realm and service AVPs minus Result-Code.
            const unsigned char pad[24] = {0};
            add(m, CLASS, pad, sizeof(pad));
            copy_avp(m, request, USER);
        } else {
            unsigned char payload[CAP];
            require(target <= CAP && target > m->len + 8, "CCR target");
            size_t n = target - m->len - 8;
            memset(payload, 'A' + seq, n);
            add(m, USER, payload, n);
        }
        require(m->len == target, "credit frame size");
    }
}

static int retry(int err) {
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
        return 0;
    usleep(1000);
    return 1;
}

static void send_frame(SSL *ssl, const frame *m, unsigned stream) {
    struct bio_dgram_sctp_sndinfo snd = {
        .snd_sid = stream, .snd_ppid = htonl(47),
        .snd_flags = stream == 2 ? SCTP_UNORDERED : 0
    };
    require(BIO_ctrl(SSL_get_wbio(ssl), BIO_CTRL_DGRAM_SCTP_SET_SNDINFO,
                     sizeof(snd), &snd) > 0, "SET_SNDINFO");
    size_t written = 0;
    int rc;
    do {
        ERR_clear_error();
        rc = SSL_write_ex(ssl, m->data, m->len, &written);
    } while (rc != 1 && retry(SSL_get_error(ssl, rc)));
    require(rc == 1 && written == m->len, "SSL_write_ex");
}

static int receive(SSL *ssl, frame *m, unsigned *stream) {
    for (;;) {
        ERR_clear_error();
        int rc = SSL_read_ex(ssl, m->data, sizeof(m->data), &m->len);
        if (rc == 1) break;
        int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        require(retry(err), "SSL_read_ex");
    }
    struct bio_dgram_sctp_rcvinfo rcv = {0};
    require(BIO_ctrl(SSL_get_rbio(ssl), BIO_CTRL_DGRAM_SCTP_GET_RCVINFO,
                     sizeof(rcv), &rcv) == (long)sizeof(rcv), "GET_RCVINFO");
    *stream = rcv.rcv_sid;
    require(ntohl(rcv.rcv_ppid) == 47 && *stream <= 2 &&
            !!(rcv.rcv_flags & SCTP_UNORDERED) == (*stream == 2), "SCTP metadata");
    printf("stream=%u ppid=47 unordered=%d bytes=%zu\n", *stream, *stream == 2, m->len);
    return 1;
}

static void serve(SSL *ssl, struct in_addr local) {
    frame request, answer;
    unsigned stream, count = 0;
    int maximum = 0, unordered = 0;
    while (receive(ssl, &request, &stream)) {
        unsigned cmd = count == 0 ? CE : count == 1 ? DW : CC;
        validate(&request, cmd, NULL);
        if (cmd == CC) {
            require(stream == 1 || stream == 2, "credit stream");
            if (stream == 1 && request.len == CAP) maximum = 1;
            if (stream == 2) unordered = 1;
        } else {
            require(stream == 0, "control stream");
        }
        build(&answer, cmd, &request, 0, local, request.len);
        validate(&answer, cmd, &request);
        send_frame(ssl, &answer, stream);
        ++count;
    }
    require(maximum && unordered, "close_notify before both credit probes");
}

static void dial(SSL *ssl, struct in_addr local) {
    const struct { unsigned cmd, stream; size_t size; } steps[] = {
        {CE, 0, 0}, {DW, 0, 0}, {CC, 1, CAP}, {CC, 2, 1024}
    };
    frame request, answer;
    for (unsigned i = 0; i < sizeof(steps) / sizeof(steps[0]); ++i) {
        unsigned cmd = steps[i].cmd, stream;
        build(&request, cmd, NULL, i + 1, local, steps[i].size);
        validate(&request, cmd, NULL);
        send_frame(ssl, &request, steps[i].stream);
        require(receive(ssl, &answer, &stream) && stream == steps[i].stream, "answer stream");
        validate(&answer, cmd, &request);
    }
}

int main(int argc, char **argv) {
    const char *role = "", *host = "127.0.0.1";
    uint16_t port = 5868;
    require(argc % 2 == 1, "missing argument");
    for (int i = 1; i < argc; i += 2) {
        const char *v = argv[i + 1];
        if (!strcmp(argv[i], "--role")) role = v;
        else if (!strcmp(argv[i], "--host")) host = v;
        else if (!strcmp(argv[i], "--port")) {
            char *end;
            unsigned long n = strtoul(v, &end, 10);
            require(!*end && n && n <= 65535, "port");
            port = (uint16_t)n;
        } else require(0, "unknown option");
    }
    int server = !strcmp(role, "server");
    require(server || !strcmp(role, "client"), "--role client or server");
    require(signal(SIGPIPE, SIG_IGN) != SIG_ERR, "signal");
    alarm(45);
    require(!strcmp(OpenSSL_version(OPENSSL_VERSION_STRING), "3.5.10"), "OpenSSL runtime version");
    SSL_CTX *ctx = SSL_CTX_new(DTLS_method());
    const char *suite = "ECDHE-ECDSA-AES128-GCM-SHA256";
    require(ctx && SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION) &&
            SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION) &&
            SSL_CTX_set_cipher_list(ctx, suite) &&
            SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384") &&
            SSL_CTX_load_verify_locations(ctx, "ca.pem", NULL) &&
            SSL_CTX_use_certificate_chain_file(ctx, server ? "server.pem" : "client.pem") &&
            SSL_CTX_use_PrivateKey_file(ctx, server ? "server.key" : "client.key", SSL_FILETYPE_PEM) &&
            SSL_CTX_check_private_key(ctx), "SSL_CTX setup");
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    int fd = association(server, host, port);
    struct sockaddr_in local;
    socklen_t len = sizeof(local);
    check(getsockname(fd, (struct sockaddr *)&local, &len), "getsockname");
    SSL *ssl = SSL_new(ctx);
    BIO *bio = BIO_new_dgram_sctp(fd, BIO_CLOSE);
    require(ssl && bio, "BIO_new_dgram_sctp");
    SSL_set_bio(ssl, bio, bio);
    require(SSL_set1_host(ssl, server ? client_name : server_name), "peer DNS identity");
    if (!server) require(SSL_set_tlsext_host_name(ssl, server_name), "SNI");
    int rc;
    do {
        ERR_clear_error();
        rc = server ? SSL_accept(ssl) : SSL_connect(ssl);
    } while (rc != 1 && retry(SSL_get_error(ssl, rc)));
    require(rc == 1 && SSL_get_verify_result(ssl) == X509_V_OK &&
            SSL_get0_peer_certificate(ssl) && SSL_get_extms_support(ssl) == 1 &&
            !strcmp(SSL_get_cipher_name(ssl), suite), "mutual DTLS/EMS");
    if (server) serve(ssl, local.sin_addr);
    else dial(ssl, local.sin_addr);
    do {
        ERR_clear_error();
        rc = SSL_shutdown(ssl);
    } while (rc == 0 || (rc < 0 && retry(SSL_get_error(ssl, rc))));
    require(rc == 1, "SSL_shutdown");
    puts("mutual DTLS 1.2 EMS close_notify");
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 0;
}
