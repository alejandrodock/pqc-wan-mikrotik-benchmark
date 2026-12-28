/*
 * Minimal OpenSSL 3.5 LTS TLS 1.3 Benchmark Server (Idea 1 — IEEE ComMag 2027)
 * Compiles with: gcc -O2 tls_bench_server.c -o tls_bench_server -lssl -lcrypto
 * Usage: ./tls_bench_server <bind_ip> <port> <cert_chain_pem> <key_pem> <groups>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

static volatile sig_atomic_t keep_running = 1;
static void handle_sig(int sig) { (void)sig; keep_running = 0; }

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "Usage: %s <bind_ip> <port> <chain.pem> <key.pem> <groups>\n", argv[0]);
        return 1;
    }
    const char *bind_ip = argv[1];
    int port = atoi(argv[2]);
    const char *chain_file = argv[3];
    const char *key_file = argv[4];
    const char *groups = argv[5];

    signal(SIGINT, handle_sig);
    signal(SIGTERM, handle_sig);
    signal(SIGPIPE, SIG_IGN);

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { ERR_print_errors_fp(stderr); return 1; }

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_num_tickets(ctx, 1);

    if (SSL_CTX_set1_groups_list(ctx, groups) != 1) {
        fprintf(stderr, "Failed to set groups: %s\n", groups);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, chain_file) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    int srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    setsockopt(srv_fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, bind_ip, &addr.sin_addr);

    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(srv_fd, 128) < 0) {
        perror("bind/listen");
        return 1;
    }
    fprintf(stdout, "READY %s:%d groups=%s cert=%s\n", bind_ip, port, groups, chain_file);
    fflush(stdout);

    while (keep_running) {
        int cli_fd = accept(srv_fd, NULL, NULL);
        if (cli_fd < 0) continue;
        setsockopt(cli_fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
        struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
        setsockopt(cli_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cli_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, cli_fd);
        if (SSL_accept(ssl) == 1) {
            /* Send 1-byte ack and read 1-byte ack to ensure TLS 1.3 NewSessionTicket flushes */
            char buf[8];
            SSL_write(ssl, "K", 1);
            SSL_read(ssl, buf, sizeof(buf));
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        close(cli_fd);
    }
    close(srv_fd);
    SSL_CTX_free(ctx);
    return 0;
}
