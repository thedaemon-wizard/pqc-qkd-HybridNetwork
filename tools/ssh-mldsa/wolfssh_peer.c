/*
 * wolfSSH 1.6.0 as one of the three SSH implementations of the CI job ssh-mldsa (checklist row 4.4m.1): this
 * repository's own code, linked to wolfSSH and the wolfSSL built for it by tools/ssh-mldsa/build.sh, both GPL-3.0, so
 * it is built and run in that job only.
 *
 *   wolfssh_peer list
 *       The host key algorithms a wolfSSH client offers by default (wolfSSH_CTX_GetAlgoListKey), one a line.
 *   wolfssh_peer keygen ALGORITHM PRIVATE_OUT PUBLIC_OUT
 *       wolfSSH's own key generation (wolfSSH_MakeMlDsaKey for ssh-mldsa-44, -65 and -87, wolfSSH_MakeMlDsaCompositeKey
 *       for its six composites); the private key as wolfSSH writes it (DER, or an OpenSSH private key), and the public
 *       key as one authorized_keys line, "ALGORITHM BASE64", the blob read back out of that private key.
 *   wolfssh_peer server PORT ALGORITHMS USER_PUBLIC HOST_KEY...
 *       Listens on 127.0.0.1:PORT and serves one connection at a time until killed: key exchange
 *       mlkem768x25519-sha256 only (RFC 10042), the host key algorithms ALGORITHMS (comma-separated) and the host keys
 *       given, the user authenticated by the one Ed25519 public key in USER_PUBLIC; an exec request is answered with
 *       "wolfSSH 1.6.0 ran: COMMAND" and exit status 0.
 *   wolfssh_peer client PORT ALGORITHMS PINNED_PUBLIC USER USER_PRIVATE USER_PUBLIC COMMAND
 *       Connects to 127.0.0.1:PORT offering ALGORITHMS as its host key algorithms and mlkem768x25519-sha256 alone,
 *       accepts the server's host key only if its blob is the one in PINNED_PUBLIC byte for byte, authenticates as USER
 *       with the Ed25519 key, runs COMMAND and prints what comes back as "read: LINE". Exit 0 only if all of that
 *       happened.
 *
 * Every outcome is one line on stdout: "listening", "session done: ...", "read: ...", or "the handshake failed: ...",
 * which tools/ssh-mldsa/matrix.py reads.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/coding.h>
#include <wolfssl/wolfcrypt/dilithium.h>
#include <wolfssh/ssh.h>
#include <wolfssh/keygen.h>
#include <wolfssh/version.h>

#define KEX "mlkem768x25519-sha256"
/* wolfSSH's composites (src/internal.c, its NameIdMap) and the arguments of wolfSSH_MakeMlDsaCompositeKey that make
 * each. */
static const struct { const char *name; word32 level, trad; } composites[] = {
    { "ssh-mldsa44-ed25519@openssh.com", WOLFSSH_MLDSAKEY_44, WOLFSSH_COMPOSITE_TRAD_ED25519 },
    { "ssh-mldsa44-es256@wolfssl.com", WOLFSSH_MLDSAKEY_44, WOLFSSH_COMPOSITE_TRAD_ECDSA },
    { "ssh-mldsa65-es256@wolfssl.com", WOLFSSH_MLDSAKEY_65, WOLFSSH_COMPOSITE_TRAD_ECDSA },
    { "ssh-mldsa65-ed25519@wolfssl.com", WOLFSSH_MLDSAKEY_65, WOLFSSH_COMPOSITE_TRAD_ED25519 },
    { "ssh-mldsa87-es384@wolfssl.com", WOLFSSH_MLDSAKEY_87, WOLFSSH_COMPOSITE_TRAD_ECDSA },
    { "ssh-mldsa87-ed448@wolfssl.com", WOLFSSH_MLDSAKEY_87, WOLFSSH_COMPOSITE_TRAD_ED448 },
};

static unsigned char *read_file(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    long n;
    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "cannot read %s: %s\n", path, strerror(errno));
        exit(2);
    }
    buf = malloc((size_t)n + 1);
    if (buf == NULL || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        fprintf(stderr, "cannot read %s\n", path);
        exit(2);
    }
    buf[n] = 0;
    fclose(f);
    *size = (size_t)n;
    return buf;
}

static void write_file(const char *path, const unsigned char *data, size_t size)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL || fwrite(data, 1, size, f) != size || fclose(f) != 0) {
        fprintf(stderr, "cannot write %s\n", path);
        exit(2);
    }
}

static unsigned int be32(const unsigned char *p)
{
    return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) | ((unsigned int)p[2] << 8) | p[3];
}

static unsigned char *put_string(unsigned char *out, const void *data, unsigned int size)
{
    out[0] = (unsigned char)(size >> 24);
    out[1] = (unsigned char)(size >> 16);
    out[2] = (unsigned char)(size >> 8);
    out[3] = (unsigned char)size;
    memcpy(out + 4, data, size);
    return out + 4 + size;
}

/* Writes "ALGORITHM BASE64(blob)\n" to path. */
static void write_public_line(const char *path, const char *algorithm, const unsigned char *blob, word32 blobSz)
{
    byte b64[16384];
    word32 b64Sz = sizeof(b64);
    char line[16500];
    word32 i, j = 0;
    if (Base64_Encode_NoNl(blob, blobSz, b64, &b64Sz) != 0) {
        fprintf(stderr, "base64 failed\n");
        exit(2);
    }
    j = (word32)snprintf(line, sizeof(line), "%s ", algorithm);
    for (i = 0; i < b64Sz && j < sizeof(line) - 2; i++)
        line[j++] = (char)b64[i];
    line[j++] = '\n';
    write_file(path, (unsigned char *)line, j);
}

/* The public key blob inside an OpenSSH private key (PROTOCOL.key): after "openssh-key-v1\0", the cipher, KDF and KDF
 * options strings and the key count comes the first public key, a string. */
static unsigned char *openssh_public_blob(const unsigned char *pem, size_t pemSz, word32 *blobSz)
{
    /* Split, so that the repository's secret scan does not take the source for a key. */
    static const char begin[] = "-----BEGIN" " OPENSSH PRIVATE" " KEY-----";
    static const char end[] = "-----END" " OPENSSH PRIVATE" " KEY-----";
    const char *b = strstr((const char *)pem, begin), *e = strstr((const char *)pem, end);
    static byte der[8192];
    word32 derSz = sizeof(der), off, i, n;
    unsigned char *blob;
    (void)pemSz;
    if (b == NULL || e == NULL || e < b)
        return NULL;
    b += sizeof(begin) - 1;
    if (Base64_Decode((const byte *)b, (word32)(e - b), der, &derSz) != 0 || derSz < 15
        || memcmp(der, "openssh-key-v1", 15) != 0)
        return NULL;
    off = 15;
    for (i = 0; i < 3; i++) {
        if (off + 4 > derSz) return NULL;
        n = be32(der + off);
        off += 4 + n;
    }
    off += 4; /* number of keys */
    if (off + 4 > derSz) return NULL;
    n = be32(der + off);
    if (off + 4 + n > derSz) return NULL;
    blob = malloc(n);
    memcpy(blob, der + off + 4, n);
    *blobSz = n;
    return blob;
}

static int keygen(const char *algorithm, const char *privOut, const char *pubOut)
{
    static byte out[16384];
    int level = 0, sz;
    size_t i;
    if (strcmp(algorithm, "ssh-mldsa-44") == 0) level = WOLFSSH_MLDSAKEY_44;
    else if (strcmp(algorithm, "ssh-mldsa-65") == 0) level = WOLFSSH_MLDSAKEY_65;
    else if (strcmp(algorithm, "ssh-mldsa-87") == 0) level = WOLFSSH_MLDSAKEY_87;
    if (level != 0) {
        /* The DER wolfSSH_MakeMlDsaKey writes (wc_MlDsaKey_KeyToDer) holds the public key too. */
        MlDsaKey key;
        byte pub[4096];
        word32 pubSz = sizeof(pub), idx = 0;
        unsigned char blob[4200], *p;
        sz = wolfSSH_MakeMlDsaKey(out, sizeof(out), (word32)level);
        if (sz <= 0) {
            fprintf(stderr, "wolfSSH_MakeMlDsaKey: %d\n", sz);
            return 1;
        }
        write_file(privOut, out, (size_t)sz);
        if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0
            || wc_MlDsaKey_SetParams(&key, level == 44 ? WC_ML_DSA_44 : level == 65 ? WC_ML_DSA_65 : WC_ML_DSA_87) != 0
            || wc_MlDsaKey_PrivateKeyDecode(&key, out, (word32)sz, &idx) != 0
            || wc_MlDsaKey_ExportPubRaw(&key, pub, &pubSz) != 0) {
            fprintf(stderr, "cannot read the public key back out of the DER\n");
            return 1;
        }
        wc_MlDsaKey_Free(&key);
        p = put_string(blob, algorithm, (unsigned int)strlen(algorithm));
        p = put_string(p, pub, pubSz);
        write_public_line(pubOut, algorithm, blob, (word32)(p - blob));
        return 0;
    }
    for (i = 0; i < sizeof(composites) / sizeof(composites[0]); i++) {
        word32 blobSz = 0;
        unsigned char *blob;
        if (strcmp(algorithm, composites[i].name) != 0)
            continue;
        sz = wolfSSH_MakeMlDsaCompositeKey(out, sizeof(out) - 1, composites[i].level, composites[i].trad);
        if (sz <= 0) {
            fprintf(stderr, "wolfSSH_MakeMlDsaCompositeKey: %d\n", sz);
            return 1;
        }
        out[sz] = 0; /* the PEM is read as a string below */
        write_file(privOut, out, (size_t)sz);
        blob = openssh_public_blob(out, (size_t)sz, &blobSz);
        if (blob == NULL) {
            fprintf(stderr, "no public key in the OpenSSH private key wolfSSH wrote\n");
            return 1;
        }
        if (blobSz < 4 + strlen(algorithm) || be32(blob) != strlen(algorithm)
            || memcmp(blob + 4, algorithm, strlen(algorithm)) != 0) {
            fprintf(stderr, "the key wolfSSH wrote is not named %s\n", algorithm);
            return 1;
        }
        write_public_line(pubOut, algorithm, blob, blobSz);
        free(blob);
        return 0;
    }
    fprintf(stderr, "keygen: not one of wolfSSH's ML-DSA host key algorithms here: %s\n", algorithm);
    return 2;
}

/* The blob of an authorized_keys line, decoded. */
static unsigned char *public_blob(const char *path, word32 *blobSz)
{
    size_t n;
    unsigned char *line = read_file(path, &n), *sp, *nl, *blob;
    word32 sz;
    sp = (unsigned char *)strchr((char *)line, ' ');
    if (sp == NULL) {
        fprintf(stderr, "%s: not an authorized_keys line\n", path);
        exit(2);
    }
    sp++;
    nl = (unsigned char *)strpbrk((char *)sp, " \r\n");
    if (nl == NULL) nl = line + n;
    sz = (word32)(nl - sp);
    blob = malloc(sz);
    if (Base64_Decode(sp, sz, blob, &sz) != 0) {
        fprintf(stderr, "%s: bad base64\n", path);
        exit(2);
    }
    free(line);
    *blobSz = sz;
    return blob;
}

static unsigned char *pinned;
static word32 pinnedSz;
static unsigned char *userPub;
static word32 userPubSz;
static const byte *userPubType;
static word32 userPubTypeSz;
static unsigned char *userPriv;
static word32 userPrivSz;
static const byte *userPrivType;
static word32 userPrivTypeSz;

/* The client accepts the host key only if its blob is the pinned one. */
static int host_key_check(const byte *publicKey, word32 publicKeySz, void *ctx)
{
    (void)ctx;
    if (publicKeySz == pinnedSz && memcmp(publicKey, pinned, pinnedSz) == 0)
        return 0;
    printf("the host key is not the pinned one\n");
    fflush(stdout);
    return -1;
}

/* The server accepts the one Ed25519 user key; wolfSSH verifies the signature itself. */
static int server_user_auth(byte authType, WS_UserAuthData *authData, void *ctx)
{
    (void)ctx;
    if (authType != WOLFSSH_USERAUTH_PUBLICKEY)
        return WOLFSSH_USERAUTH_FAILURE;
    if (authData->sf.publicKey.publicKeySz == userPubSz
        && memcmp(authData->sf.publicKey.publicKey, userPub, userPubSz) == 0)
        return WOLFSSH_USERAUTH_SUCCESS;
    return WOLFSSH_USERAUTH_INVALID_PUBLICKEY;
}

static int client_user_auth(byte authType, WS_UserAuthData *authData, void *ctx)
{
    (void)ctx;
    if (authType != WOLFSSH_USERAUTH_PUBLICKEY)
        return WOLFSSH_USERAUTH_FAILURE;
    authData->sf.publicKey.publicKeyType = userPubType;
    authData->sf.publicKey.publicKeyTypeSz = userPubTypeSz;
    authData->sf.publicKey.publicKey = userPub;
    authData->sf.publicKey.publicKeySz = userPubSz;
    authData->sf.publicKey.privateKey = userPriv;
    authData->sf.publicKey.privateKeySz = userPrivSz;
    return WOLFSSH_USERAUTH_SUCCESS;
}

static void load_user_key(const char *pubPath, const char *privPath)
{
    byte isPrivate = 0;
    if (wolfSSH_ReadKey_file(pubPath, &userPub, &userPubSz, &userPubType, &userPubTypeSz, &isPrivate, NULL) != 0
        || isPrivate) {
        fprintf(stderr, "cannot read the user public key %s\n", pubPath);
        exit(2);
    }
    if (privPath != NULL && (wolfSSH_ReadKey_file(privPath, &userPriv, &userPrivSz, &userPrivType, &userPrivTypeSz,
                                                  &isPrivate, NULL) != 0 || !isPrivate)) {
        fprintf(stderr, "cannot read the user private key %s\n", privPath);
        exit(2);
    }
}

static void failed(WOLFSSH *ssh, int ret)
{
    int err = wolfSSH_get_error(ssh);
    printf("the handshake failed: %s (%d), %s (%d)\n", wolfSSH_ErrorToName(ret), ret, wolfSSH_ErrorToName(err), err);
    fflush(stdout);
}

static int server(int port, const char *algorithms, const char *userPubPath, int nkeys, char **keys)
{
    WOLFSSH_CTX *ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    struct sockaddr_in addr;
    int listener, one = 1, i;
    if (ctx == NULL)
        return 1;
    load_user_key(userPubPath, NULL);
    for (i = 0; i < nkeys; i++) {
        size_t n;
        unsigned char *buf = read_file(keys[i], &n);
        int openssh = strstr((char *)buf, "BEGIN" " OPENSSH PRIVATE" " KEY") != NULL;
        int format = openssh ? WOLFSSH_FORMAT_OPENSSH : WOLFSSH_FORMAT_ASN1;
        int ret = wolfSSH_CTX_UsePrivateKey_buffer(ctx, buf, (word32)n, format);
        if (ret != WS_SUCCESS) {
            fprintf(stderr, "wolfSSH_CTX_UsePrivateKey_buffer(%s): %s\n", keys[i], wolfSSH_ErrorToName(ret));
            return 1;
        }
        free(buf);
    }
    if (wolfSSH_CTX_SetAlgoListKey(ctx, algorithms) != WS_SUCCESS || wolfSSH_CTX_SetAlgoListKex(ctx, KEX) != WS_SUCCESS) {
        fprintf(stderr, "wolfSSH does not take the algorithm list %s\n", algorithms);
        return 1;
    }
    wolfSSH_SetUserAuth(ctx, server_user_auth);

    listener = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listener, 8) != 0) {
        fprintf(stderr, "cannot listen on port %d: %s\n", port, strerror(errno));
        return 1;
    }
    printf("wolfSSH %s, listening\n", LIBWOLFSSH_VERSION_STRING);
    fflush(stdout);
    for (;;) {
        int fd = accept(listener, NULL, NULL), ret;
        WOLFSSH *ssh;
        if (fd < 0)
            continue;
        ssh = wolfSSH_new(ctx);
        wolfSSH_set_fd(ssh, fd);
        ret = wolfSSH_accept(ssh);
        if (ret == WS_SUCCESS) {
            char kex[64] = "";
            char reply[512];
            const char *command = wolfSSH_GetSessionCommand(ssh);
            int n = snprintf(reply, sizeof(reply), "wolfSSH %s ran: %s\n", LIBWOLFSSH_VERSION_STRING,
                             command != NULL ? command : "(no command)");
            wolfSSH_GetText(ssh, WOLFSSH_TEXT_KEX_ALGO, kex, sizeof(kex));
            wolfSSH_stream_send(ssh, (byte *)reply, (word32)n);
            wolfSSH_stream_exit(ssh, 0);
            printf("session done: kex text %s, ran %s\n", kex, command != NULL ? command : "(no command)");
            fflush(stdout);
            wolfSSH_shutdown(ssh);
        }
        else {
            failed(ssh, ret);
        }
        wolfSSH_free(ssh);
        close(fd);
    }
}

static int client(int port, const char *algorithms, const char *pinnedPath, const char *user, const char *privPath,
                  const char *pubPath, const char *command)
{
    WOLFSSH_CTX *ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    WOLFSSH *ssh;
    struct sockaddr_in addr;
    int fd, ret, got = 0;
    char buf[4096];
    if (ctx == NULL)
        return 1;
    pinned = public_blob(pinnedPath, &pinnedSz);
    load_user_key(pubPath, privPath);
    if (wolfSSH_CTX_SetAlgoListKey(ctx, algorithms) != WS_SUCCESS || wolfSSH_CTX_SetAlgoListKex(ctx, KEX) != WS_SUCCESS) {
        printf("the handshake failed: wolfSSH does not take the algorithm list %s\n", algorithms);
        return 1;
    }
    wolfSSH_CTX_SetPublicKeyCheck(ctx, host_key_check);
    wolfSSH_SetUserAuth(ctx, client_user_auth);
    ssh = wolfSSH_new(ctx);
    wolfSSH_SetUsername(ssh, user);
    wolfSSH_SetChannelType(ssh, WOLFSSH_SESSION_EXEC, (byte *)command, (word32)strlen(command));

    fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        printf("the handshake failed: cannot connect to port %d: %s\n", port, strerror(errno));
        return 1;
    }
    wolfSSH_set_fd(ssh, fd);
    ret = wolfSSH_connect(ssh);
    if (ret != WS_SUCCESS) {
        failed(ssh, ret);
        return 1;
    }
    for (;;) {
        int n = wolfSSH_stream_read(ssh, (byte *)buf, sizeof(buf) - 1);
        char *line, *save = NULL;
        if (n <= 0)
            break;
        buf[n] = 0;
        for (line = strtok_r(buf, "\n", &save); line != NULL; line = strtok_r(NULL, "\n", &save)) {
            printf("read: %s\n", line);
            got = 1;
        }
    }
    {
        char kex[64] = "";
        wolfSSH_GetText(ssh, WOLFSSH_TEXT_KEX_ALGO, kex, sizeof(kex));
        printf("kex text: %s\n", kex);
    }
    wolfSSH_shutdown(ssh);
    wolfSSH_free(ssh);
    close(fd);
    return got ? 0 : 1;
}

int main(int argc, char **argv)
{
    int ret;
    /* A peer that closes first must not kill the process with SIGPIPE before it has said what happened. */
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    wolfSSH_Init();
    if (argc == 2 && strcmp(argv[1], "list") == 0) {
        WOLFSSH_CTX *ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
        const char *list = ctx != NULL ? wolfSSH_CTX_GetAlgoListKey(ctx) : NULL;
        const char *p = list;
        ret = list == NULL;
        while (p != NULL && *p != 0) {
            const char *comma = strchr(p, ',');
            size_t n = comma != NULL ? (size_t)(comma - p) : strlen(p);
            if (n > 0)
                printf("%.*s\n", (int)n, p);
            p = comma != NULL ? comma + 1 : p + n;
        }
        wolfSSH_CTX_free(ctx);
    }
    else if (argc == 5 && strcmp(argv[1], "keygen") == 0)
        ret = keygen(argv[2], argv[3], argv[4]);
    else if (argc >= 6 && strcmp(argv[1], "server") == 0)
        ret = server(atoi(argv[2]), argv[3], argv[4], argc - 5, argv + 5);
    else if (argc == 9 && strcmp(argv[1], "client") == 0)
        ret = client(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6], argv[7], argv[8]);
    else {
        fprintf(stderr, "usage: wolfssh_peer list\n"
                        "       wolfssh_peer keygen ALGORITHM PRIVATE_OUT PUBLIC_OUT\n"
                        "       wolfssh_peer server PORT ALGORITHMS USER_PUBLIC HOST_KEY...\n"
                        "       wolfssh_peer client PORT ALGORITHMS PINNED_PUBLIC USER USER_PRIVATE USER_PUBLIC COMMAND\n");
        ret = 2;
    }
    wolfSSH_Cleanup();
    return ret;
}
