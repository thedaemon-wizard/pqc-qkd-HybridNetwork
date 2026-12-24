/*
 * A TLS 1.3 server and a TLS 1.3 client made with wolfSSL 5.9.6, for the page's TLS code to meet both ways (the CI job
 * wolfssl, checklist rows 4.4g.30 and 4.4g.31). wolfSSL is GPL-3.0-or-later; this file is this repository's own code,
 * built and run in that job only, against the wolfSSL the job builds from its release archive (tools/wolfssl/build.sh).
 * Nothing of it is shipped.
 *
 *   wolfssl_keylog server PORT KEYLOG CHAIN_PEM KEY_PEM
 *   wolfssl_keylog client PORT KEYLOG ROOT_PEM GROUP
 *
 * Both speak TLS 1.3 only, with RFC 10024's three hybrids (X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024,
 * wolfSSL's WOLFSSL_X25519MLKEM768, WOLFSSL_SECP256R1MLKEM768 and WOLFSSL_SECP384R1MLKEM1024) and no other group, and
 * write each handshake's secrets to KEYLOG in the NSS key log format, the hex in lower case: wolfSSL's TLS 1.3 secret
 * callback (wolfSSL_set_tls13_secret_cb, which HAVE_SECRET_CALLBACK provides) gives each secret as it derives it, and
 * the client random of the connection names it. wolfSSL derives the exporter secret only in a build with the keying
 * material exporter (HAVE_KEYING_MATERIAL) and for a connection that keeps its handshake arrays (wolfSSL_KeepArrays),
 * which both ends ask for, so that it is logged beside the four traffic secrets.
 *
 * The server listens on port PORT of the IPv4 loopback address and serves one connection at a time until it is stopped.
 * It authenticates with the certificates of CHAIN_PEM, its end entity first (wolfSSL_CTX_use_certificate_chain_file),
 * and the private key of KEY_PEM, a PKCS #8 ML-DSA key in RFC 9881's form, and refuses to start if the key is not the
 * end entity's. It asks for no client certificate. Once a handshake is done it reads one line and sends it back after
 * "wolfSSL heard: ", under the application traffic keys, then closes the connection; a connection that ends before that
 * (a client that reads the ServerHello and goes) is noted, and the next one is served. It prints wolfSSL's version,
 * then "listening" once it accepts connections.
 *
 * The client connects to port PORT of the IPv4 loopback address, offering GROUP alone, with a key share for it, and
 * checks the server's certificate chain against ROOT_PEM, the one certificate it trusts; it checks no host name (the
 * lab's end entities carry none). Once the handshake is done it sends one line, prints the line it reads back, and
 * closes the connection with a close_notify. It prints the group and the cipher suite wolfSSL names, and exits 0; if
 * the handshake fails it prints wolfSSL's error and exits 1, after wolfSSL has sent the server its alert.
 *
 * Built with LAB_WOLFSSL_MASTER defined to the commit of wolfSSL's master it is built against (the CI job
 * mlkem1024x448, checklist rows 4.4g.44 to 4.4g.47), it also knows MLKEM1024X448 (4591,
 * draft-preussmattsson-tls-mlkem1024-x448), which wolfSSL has from wolfSSL/wolfssl#12420 on, 5.9.6 its first release
 * with it, in a build with X448 (the job wolfssl's has none): the server offers it after the three and says which
 * commit it is, and the client takes it as a GROUP. There GROUP may also be "default": the client then sets no group
 * and no key share, so its ClientHello carries wolfSSL's own supported_groups and key_share, which the job reads with
 * the page's ClientHello reader.
 */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef HAVE_SECRET_CALLBACK
#error "wolfSSL must be built with HAVE_SECRET_CALLBACK"
#endif

static const char *keylog_path;

static const struct { const char *name; int id; } GROUPS[] = {
    {"X25519MLKEM768", WOLFSSL_X25519MLKEM768},
    {"SecP256r1MLKEM768", WOLFSSL_SECP256R1MLKEM768},
    {"SecP384r1MLKEM1024", WOLFSSL_SECP384R1MLKEM1024},
#ifdef LAB_WOLFSSL_MASTER
    {"MLKEM1024X448", WOLFSSL_MLKEM1024X448},
#endif
};
#define GROUP_COUNT ((int)(sizeof GROUPS / sizeof GROUPS[0]))

/* The label of the NSS key log format for each secret wolfSSL gives its TLS 1.3 secret callback. */
static const char *label_of(int id)
{
    switch (id) {
        case CLIENT_EARLY_TRAFFIC_SECRET: return "CLIENT_EARLY_TRAFFIC_SECRET";
        case CLIENT_HANDSHAKE_TRAFFIC_SECRET: return "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
        case SERVER_HANDSHAKE_TRAFFIC_SECRET: return "SERVER_HANDSHAKE_TRAFFIC_SECRET";
        case CLIENT_TRAFFIC_SECRET: return "CLIENT_TRAFFIC_SECRET_0";
        case SERVER_TRAFFIC_SECRET: return "SERVER_TRAFFIC_SECRET_0";
        case EARLY_EXPORTER_SECRET: return "EARLY_EXPORTER_SECRET";
        case EXPORTER_SECRET: return "EXPORTER_SECRET";
        default: return NULL;
    }
}

/* One key log line per secret, appended and flushed at once: the page's tests read the file while the peer runs. */
static int log_secret(WOLFSSL *ssl, int id, const unsigned char *secret, int secret_len, void *ctx)
{
    unsigned char client_random[32];
    const char *label = label_of(id);
    FILE *f;
    int i;
    (void)ctx;
    if (label == NULL || wolfSSL_get_client_random(ssl, client_random, sizeof client_random) != sizeof client_random) {
        fprintf(stderr, "a secret (%d) that cannot be logged\n", id);
        return 0;
    }
    f = fopen(keylog_path, "a");
    if (f == NULL) {
        perror(keylog_path);
        return 0;
    }
    fprintf(f, "%s ", label);
    for (i = 0; i < (int)sizeof client_random; i++) fprintf(f, "%02x", client_random[i]);
    fputc(' ', f);
    for (i = 0; i < secret_len; i++) fprintf(f, "%02x", secret[i]);
    fputc('\n', f);
    fclose(f);
    return 0;
}

static void fail_with(const char *what, int err)
{
    char text[WOLFSSL_MAX_ERROR_SZ];
    wolfSSL_ERR_error_string_n((unsigned long)err, text, sizeof text);
    printf("%s: error %d, %s\n", what, err, text);
    fflush(stdout);
}

static int group_id(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof GROUPS / sizeof GROUPS[0]; i++) {
        if (strcmp(GROUPS[i].name, name) == 0) return GROUPS[i].id;
    }
    return 0;
}

/* Reads up to a newline, which is kept; the length, or -1 if the connection ended first. */
static int read_line(WOLFSSL *ssl, char *out, int cap)
{
    int n = 0;
    while (n < cap - 1) {
        int got = wolfSSL_read(ssl, out + n, 1);
        if (got <= 0) return -1;
        n += got;
        if (out[n - 1] == '\n') break;
    }
    out[n] = '\0';
    return n;
}

static WOLFSSL_CTX *context(WOLFSSL_METHOD *method, int *groups, int count)
{
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(method);
    int rc;
    if (ctx == NULL) {
        printf("wolfSSL_CTX_new failed\n");
        exit(1);
    }
    rc = wolfSSL_CTX_set_groups(ctx, groups, count);
    if (rc != WOLFSSL_SUCCESS) {
        fail_with("wolfSSL_CTX_set_groups", rc);
        exit(1);
    }
    return ctx;
}

static int serve(int port, const char *chain, const char *key)
{
    int groups[GROUP_COUNT];
    WOLFSSL_CTX *ctx;
    struct sockaddr_in addr;
    int one = 1;
    int listener;
    int rc;
    int i;

    for (i = 0; i < GROUP_COUNT; i++) groups[i] = GROUPS[i].id;
    ctx = context(wolfTLSv1_3_server_method(), groups, GROUP_COUNT);

    if ((rc = wolfSSL_CTX_use_certificate_chain_file(ctx, chain)) != WOLFSSL_SUCCESS) {
        fail_with("the certificate chain", rc);
        return 1;
    }
    if ((rc = wolfSSL_CTX_use_PrivateKey_file(ctx, key, WOLFSSL_FILETYPE_PEM)) != WOLFSSL_SUCCESS) {
        fail_with("the private key", rc);
        return 1;
    }
    if ((rc = wolfSSL_CTX_check_private_key(ctx)) != WOLFSSL_SUCCESS) {
        fail_with("the private key is not the end entity's", rc);
        return 1;
    }
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);

    listener = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(listener, 8) != 0) {
        perror("bind or listen");
        return 1;
    }
#ifdef LAB_WOLFSSL_MASTER
    printf("wolfSSL %s, master at %s, listening\n", wolfSSL_lib_version(), LAB_WOLFSSL_MASTER);
#else
    printf("wolfSSL %s, listening\n", wolfSSL_lib_version());
#endif
    fflush(stdout);

    for (;;) {
        char line[512];
        char answer[600];
        WOLFSSL *ssl;
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) continue;
        ssl = wolfSSL_new(ctx);
        wolfSSL_set_fd(ssl, fd);
        wolfSSL_KeepArrays(ssl);
        wolfSSL_set_tls13_secret_cb(ssl, log_secret, NULL);
        if ((rc = wolfSSL_accept(ssl)) != WOLFSSL_SUCCESS) {
            fail_with("a handshake that did not finish", wolfSSL_get_error(ssl, rc));
        } else {
            printf("handshake done: %s, %s\n", wolfSSL_get_curve_name(ssl), wolfSSL_get_cipher_name(ssl));
            if (read_line(ssl, line, sizeof line) > 0) {
                int n = snprintf(answer, sizeof answer, "wolfSSL heard: %s", line);
                wolfSSL_write(ssl, answer, n);
            }
            wolfSSL_shutdown(ssl);
        }
        fflush(stdout);
        wolfSSL_free(ssl);
        close(fd);
    }
}

static int connect_to(int port, const char *root, const char *group_name)
{
    int group = group_id(group_name);
    /* wolfSSL's own groups and key share, with nothing set: what its ClientHello carries by default. */
    int defaults = 0;
    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;
    struct sockaddr_in addr;
    const char *line = "a line from wolfSSL's client\n";
    char answer[600];
    int fd;
    int rc;

#ifdef LAB_WOLFSSL_MASTER
    defaults = strcmp(group_name, "default") == 0;
#endif
    if (group == 0 && !defaults) {
        printf("%s is not one of the groups here\n", group_name);
        return 2;
    }
    if (defaults) {
        ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
        if (ctx == NULL) {
            printf("wolfSSL_CTX_new failed\n");
            return 1;
        }
    } else {
        ctx = context(wolfTLSv1_3_client_method(), &group, 1);
    }
    if ((rc = wolfSSL_CTX_load_verify_locations(ctx, root, NULL)) != WOLFSSL_SUCCESS) {
        fail_with("the root", rc);
        return 1;
    }
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    ssl = wolfSSL_new(ctx);
    if (!defaults && (rc = wolfSSL_UseKeyShare(ssl, (word16)group)) != WOLFSSL_SUCCESS) {
        fail_with("wolfSSL_UseKeyShare", rc);
        return 1;
    }
    wolfSSL_KeepArrays(ssl);
    wolfSSL_set_tls13_secret_cb(ssl, log_secret, NULL);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        perror("connect");
        return 1;
    }
    wolfSSL_set_fd(ssl, fd);
    if ((rc = wolfSSL_connect(ssl)) != WOLFSSL_SUCCESS) {
        fail_with("the handshake failed", wolfSSL_get_error(ssl, rc));
        wolfSSL_free(ssl);
        close(fd);
        return 1;
    }
    printf("handshake done: %s, %s\n", wolfSSL_get_curve_name(ssl), wolfSSL_get_cipher_name(ssl));
    wolfSSL_write(ssl, line, (int)strlen(line));
    if (read_line(ssl, answer, sizeof answer) < 0) {
        printf("no answer\n");
        return 1;
    }
    printf("read: %s", answer);
    wolfSSL_shutdown(ssl);
    wolfSSL_free(ssl);
    close(fd);
    wolfSSL_CTX_free(ctx);
    return 0;
}

int main(int argc, char **argv)
{
    int rc;
    if (argc != 6 || (strcmp(argv[1], "server") != 0 && strcmp(argv[1], "client") != 0)) {
        fprintf(stderr, "usage: wolfssl_keylog server PORT KEYLOG CHAIN_PEM KEY_PEM\n"
                        "       wolfssl_keylog client PORT KEYLOG ROOT_PEM GROUP\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    keylog_path = argv[3];
    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("wolfSSL_Init failed\n");
        return 1;
    }
    if (strcmp(argv[1], "server") == 0) {
        rc = serve(atoi(argv[2]), argv[4], argv[5]);
    } else {
        rc = connect_to(atoi(argv[2]), argv[4], argv[5]);
    }
    wolfSSL_Cleanup();
    return rc;
}
