/*
 * A TLS 1.3 server made with OpenSSL 3.5.10's libssl whose every algorithm is SymCrypt's, through the SymCrypt provider
 * for OpenSSL (SymCrypt-OpenSSL 1.11.3), for the page's TLS code to meet (the CI job symcrypt, checklist rows 4.4g.41
 * and 4.4g.42). This file is this repository's own code, built and run in that job only, against the OpenSSL and the
 * provider the job builds (tools/symcrypt/build.sh). Nothing of it is shipped.
 *
 *   symcrypt_tls_server PROVIDER_SO PORT KEYLOG CHAIN_PEM KEY_PEM GROUPS
 *
 * Its library context loads two providers and no other: OpenSSL's base provider, which has encoders and decoders for
 * PEM and DER but no algorithm, and the SymCrypt provider at PROVIDER_SO; it refuses to start if the default or the
 * FIPS provider is available in it. So every key exchange group, signature, cipher, digest and KDF of the handshake is
 * the SymCrypt provider's: libssl reads the groups and signature schemes a provider offers from its capabilities.
 *
 * It listens on port PORT of the IPv4 loopback address and serves one connection at a time until it is stopped, TLS 1.3
 * only, with GROUPS as SSL_CTX_set1_groups_list(3) reads them (OpenSSL 3.5's tuples), and writes each handshake's
 * secrets to KEYLOG through SSL_CTX_set_keylog_callback, appending and flushing each line. It authenticates with the
 * certificates of CHAIN_PEM, its end entity first, and the private key of KEY_PEM, decoded by the SymCrypt provider,
 * and refuses to start if the key is not the end entity's. It asks for no client certificate. Once a handshake is done
 * it prints the group and the cipher suite libssl names, reads one line and sends it back after
 * "SymCrypt-OpenSSL heard: ", then closes the connection; a connection that ends before that (a client that reads the
 * ServerHello or a HelloRetryRequest and goes, or one the server aborts) is noted with libssl's reason, and the next one
 * is served. It prints OpenSSL's version and the SymCrypt provider's, then "listening" once it accepts connections.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *keylog_path;

static void keylog(const SSL *ssl, const char *line)
{
    FILE *f = fopen(keylog_path, "a");
    (void)ssl;
    if (f == NULL) {
        perror(keylog_path);
        return;
    }
    fprintf(f, "%s\n", line);
    fclose(f);
}

static void die(const char *what)
{
    printf("%s failed\n", what);
    ERR_print_errors_fp(stdout);
    fflush(stdout);
    exit(1);
}

/* The provider's own version, as it gives it (OSSL_PROV_PARAM_VERSION). */
static const char *provider_version(OSSL_PROVIDER *prov)
{
    static char version[64];
    char *v = version;
    OSSL_PARAM params[] = {OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, &v, 0), OSSL_PARAM_END};
    if (!OSSL_PROVIDER_get_params(prov, params) || v == NULL) return "(unknown)";
    return v;
}

/* Reads up to a newline, which is kept; the length, or -1 if the connection ended first. */
static int read_line(SSL *ssl, char *out, int cap)
{
    int n = 0;
    while (n < cap - 1) {
        int got = SSL_read(ssl, out + n, 1);
        if (got <= 0) return -1;
        n += got;
        if (out[n - 1] == '\n') break;
    }
    out[n] = '\0';
    return n;
}

static void reason(const char *what)
{
    unsigned long e = ERR_get_error();
    printf("%s: %s\n", what, e ? ERR_reason_error_string(e) ? ERR_reason_error_string(e) : "(no reason)" : "the peer went");
    ERR_clear_error();
    fflush(stdout);
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *base, *symcrypt;
    SSL_CTX *ctx;
    struct sockaddr_in addr;
    int listener, one = 1;

    if (argc != 7) {
        fprintf(stderr, "usage: symcrypt_tls_server PROVIDER_SO PORT KEYLOG CHAIN_PEM KEY_PEM GROUPS\n");
        return 2;
    }
    keylog_path = argv[3];
    signal(SIGPIPE, SIG_IGN);

    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL) die("OSSL_LIB_CTX_new");
    base = OSSL_PROVIDER_load(libctx, "base");
    if (base == NULL) die("loading the base provider");
    symcrypt = OSSL_PROVIDER_load(libctx, argv[1]);
    if (symcrypt == NULL) die("loading the SymCrypt provider");
    if (OSSL_PROVIDER_available(libctx, "default") || OSSL_PROVIDER_available(libctx, "fips")) {
        printf("the default or the FIPS provider is available in the server's library context\n");
        return 1;
    }

    ctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    if (ctx == NULL) die("SSL_CTX_new_ex");
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION))
        die("setting TLS 1.3 only");
    if (!SSL_CTX_set1_groups_list(ctx, argv[6])) die("SSL_CTX_set1_groups_list");
    SSL_CTX_set_keylog_callback(ctx, keylog);
    if (SSL_CTX_use_certificate_chain_file(ctx, argv[4]) != 1) die("SSL_CTX_use_certificate_chain_file");
    if (SSL_CTX_use_PrivateKey_file(ctx, argv[5], SSL_FILETYPE_PEM) != 1) die("SSL_CTX_use_PrivateKey_file");
    if (SSL_CTX_check_private_key(ctx) != 1) die("SSL_CTX_check_private_key");

    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) die("socket");
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)atoi(argv[2]));
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(listener, 8) != 0) die("bind or listen");

    printf("OpenSSL %s with the SymCrypt provider %s and the base provider alone, listening\n",
           OpenSSL_version(OPENSSL_VERSION_STRING), provider_version(symcrypt));
    fflush(stdout);

    for (;;) {
        char line[1024], answer[1100];
        int fd = accept(listener, NULL, NULL);
        SSL *ssl;
        if (fd < 0) continue;
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) != 1) {
            reason("no handshake");
        } else {
            printf("handshake done: %s, %s\n", SSL_get0_group_name(ssl), SSL_get_cipher_name(ssl));
            fflush(stdout);
            if (read_line(ssl, line, sizeof line) < 0) {
                reason("no line");
            } else {
                int n = snprintf(answer, sizeof answer, "SymCrypt-OpenSSL heard: %s", line);
                if (SSL_write(ssl, answer, n) != n) reason("no answer");
                SSL_shutdown(ssl);
            }
        }
        SSL_free(ssl);
        close(fd);
    }
}
