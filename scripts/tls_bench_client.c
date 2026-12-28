/*
 * Minimal OpenSSL 3.5 LTS TLS 1.3 Benchmark Client (Idea 1 — IEEE ComMag 2027)
 * Measures pure TCP connect + TLS 1.3 handshake + 1B confirmation with CLOCK_MONOTONIC.
 * Compiles with: gcc -O2 tls_bench_client.c -o tls_bench_client -lssl -lcrypto
 * Usage: ./tls_bench_client <host> <port> <ca_pem> <groups> <runs> <resume:0|1> <csv_out>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static SSL_SESSION *saved_sess = NULL;
static int new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    (void)ssl;
    if (saved_sess) SSL_SESSION_free(saved_sess);
    saved_sess = sess;
    return 1; /* keep ownership */
}

static int do_one_handshake(SSL_CTX *ctx, const char *host, int port, int use_resume,
                            double *tcp_ms, double *hs_ms, double *total_ms, double *appdata_ms,
                            int *reused, char *neg_group, size_t neg_len) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, host, &addr.sin_addr);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    double t0 = now_ms();
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -2;
    }
    double t1 = now_ms();

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, "noc-server.pqc.lab");
    if (use_resume && saved_sess) {
        SSL_set_session(ssl, saved_sess);
    }

    int rc = SSL_connect(ssl);
    double t2 = now_ms();
    if (rc != 1) {
        SSL_free(ssl);
        close(fd);
        return -3;
    }

    /* Read 1B server ack (also receives TLS 1.3 NewSessionTicket) & reply 1B */
    char b = 0;
    int r = SSL_read(ssl, &b, 1);
    double t3 = now_ms();
    if (r <= 0) {
        SSL_free(ssl);
        close(fd);
        return -4;
    }
    SSL_write(ssl, "O", 1);

    *tcp_ms = t1 - t0;
    *hs_ms = t2 - t1;
    *total_ms = t2 - t0;   /* TCP SYN -> SSL_connect() complete */
    *appdata_ms = t3 - t0; /* TCP SYN -> 1st Server Application Data byte (exact C5 match vs tshark) */
    *reused = SSL_session_reused(ssl);

    int gid = SSL_get_negotiated_group(ssl);
    const char *gname = (gid != NID_undef) ? SSL_group_to_name(ssl, gid) : "none";
    snprintf(neg_group, neg_len, "%s", gname ? gname : "unknown");

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 8) {
        fprintf(stderr, "Usage: %s <host> <port> <ca.pem> <groups> <runs> <resume:0|1> <csv_out>\n", argv[0]);
        return 1;
    }
    const char *host = argv[1];
    int port = atoi(argv[2]);
    const char *ca_file = argv[3];
    const char *groups = argv[4];
    int runs = atoi(argv[5]);
    int use_resume = atoi(argv[6]);
    const char *csv_out = argv[7];

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1 ||
        SSL_CTX_set1_groups_list(ctx, groups) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (use_resume) {
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_new_cb(ctx, new_session_cb);
    }

    /* Warmup handshake (also obtains PSK ticket when use_resume=1) */
    double w_tcp, w_hs, w_tot, w_app;
    int w_reused = 0;
    char w_grp[64] = {0};
    int wrc = do_one_handshake(ctx, host, port, 0, &w_tcp, &w_hs, &w_tot, &w_app, &w_reused, w_grp, sizeof(w_grp));
    if (wrc != 0) {
        fprintf(stderr, "Warmup handshake failed rc=%d\n", wrc);
        return 2;
    }
    if (use_resume && !saved_sess) {
        fprintf(stderr, "Warning: resume requested but no TLS 1.3 ticket received in warmup!\n");
    }

    FILE *fp = fopen(csv_out, "w");
    if (!fp) { perror("fopen"); return 1; }
    fprintf(fp, "run_id,status,tcp_ms,tls_hs_ms,total_ms,appdata_ms,reused,negotiated_group\n");

    int ok = 0, fail = 0;
    for (int i = 1; i <= runs; i++) {
        double tcp_ms = -1, hs_ms = -1, tot_ms = -1, app_ms = -1;
        int reused = 0;
        char grp[64] = "fail";
        int rc = do_one_handshake(ctx, host, port, use_resume, &tcp_ms, &hs_ms, &tot_ms, &app_ms, &reused, grp, sizeof(grp));
        if (rc == 0) ok++; else fail++;
        fprintf(fp, "%d,%d,%.4f,%.4f,%.4f,%.4f,%d,%s\n", i, rc, tcp_ms, hs_ms, tot_ms, app_ms, reused, grp);
        /* Brief 10ms gap to keep TIME_WAIT & netem state clean */
        usleep(10000);
    }
    fclose(fp);
    if (saved_sess) SSL_SESSION_free(saved_sess);
    SSL_CTX_free(ctx);
    fprintf(stdout, "DONE ok=%d fail=%d warmup_group=%s\n", ok, fail, w_grp);
    return 0;
}
