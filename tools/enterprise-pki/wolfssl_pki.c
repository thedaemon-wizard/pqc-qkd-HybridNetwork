/*
 * wolfSSL 5.9.4's PKCS #7 / CMS against /pki's, for the CI job wolfssl (checklist row 4.4f.27). wolfSSL is
 * GPL-3.0-or-later; this file is this repository's own code, built and run in that job only, against the wolfSSL the
 * job builds from its release archive (tools/wolfssl/build.sh). Nothing of it is shipped.
 *
 *   wolfssl_pki cms-verify DIR     each line of DIR/cases.tsv: FILE CONTENT CERT EXPECTED
 *   wolfssl_pki cms-sign DIR       each line of DIR/sign.tsv: OUT CERT KEY MODE
 *
 * cms-verify reads a ContentInfo holding a SignedData that /pki made (src/lib/pki/cmsMlDsaExport.test.ts), with the
 * signer's certificate given (wc_PKCS7_InitWithCert) and, where CONTENT is not "-", the content of a detached
 * signature given beside it, and asks wolfSSL's wc_PKCS7_VerifySignedData whether it verifies. EXPECTED is "verifies"
 * or "refused"; a line that gets the other prints FAIL, with wolfSSL's error.
 *
 * cms-sign makes a SignedData over DIR/content.txt with wc_PKCS7_EncodeSignedData: the certificate CERT, the private
 * key KEY (PKCS #8 in RFC 9881's seed form), id-data, the certificate carried, and MODE:
 *   sha512          wolfSSL's default signed attributes (content-type, signing-time, message-digest), SHA-512
 *   sha512-absent   the same, with the digest's parameters omitted (pkcs7->hashParamsAbsent), as RFC 9882 asks
 *   shake256        the default signed attributes, SHAKE256
 *   detached        as sha512-absent, without the content (wc_PKCS7_SetDetached)
 *   direct          no signed attributes (wc_PKCS7_NoDefaultSignedAttribs), SHA-512 named, parameters omitted
 *   ski             as sha512-absent, the signer named by its subjectKeyIdentifier (CMS_SKID)
 * and writes it, in DER, to DIR/OUT. wolfSSL signs with ML-DSA in pure mode with the empty context, as RFC 9882
 * section 3.2 says.
 *
 * Each command prints one line per case and a summary line, and exits 1 if any case is not as expected.
 */
#include <wolfssl/options.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/pkcs7.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/types.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef HAVE_PKCS7
#error "wolfSSL must be built with PKCS #7"
#endif

#define MAX_FILE (1 << 20)
#define MAX_FIELDS 6

/* A whole file, or NULL if it cannot be read; its length in *len. */
static byte *slurp(const char *dir, const char *name, word32 *len)
{
    char path[1024];
    FILE *f;
    byte *buf;
    size_t n;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "rb");
    if (f == NULL) return NULL;
    buf = (byte *)malloc(MAX_FILE);
    n = fread(buf, 1, MAX_FILE, f);
    fclose(f);
    *len = (word32)n;
    return buf;
}

static int spill(const char *dir, const char *name, const byte *data, word32 len)
{
    char path[1024];
    FILE *f;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "wb");
    if (f == NULL) return -1;
    fwrite(data, 1, len, f);
    fclose(f);
    return 0;
}

/* A PEM file's first block, in DER: a certificate, or a private key. */
static byte *pem_file(const char *dir, const char *name, int type, word32 *len)
{
    word32 pemLen = 0;
    byte *pem = slurp(dir, name, &pemLen);
    byte *der;
    int n;
    if (pem == NULL) return NULL;
    der = (byte *)malloc(MAX_FILE);
    n = type == CERT_TYPE ? wc_CertPemToDer(pem, (int)pemLen, der, MAX_FILE, CERT_TYPE)
                          : wc_KeyPemToDer(pem, (int)pemLen, der, MAX_FILE, NULL);
    free(pem);
    if (n <= 0) {
        free(der);
        return NULL;
    }
    *len = (word32)n;
    return der;
}

/* Splits a tab-separated line in place; the number of fields. */
static int fields(char *line, char **out)
{
    int n = 0;
    char *p = strtok(line, "\t\r\n");
    while (p != NULL && n < MAX_FIELDS) {
        out[n++] = p;
        p = strtok(NULL, "\t\r\n");
    }
    return n;
}

static const char *error_text(int err)
{
    return wc_GetErrorString(err);
}

static int cms_verify(const char *dir)
{
    char path[1024];
    char line[1024];
    FILE *cases;
    int total = 0, verified = 0, refused = 0, wrong = 0;
    snprintf(path, sizeof path, "%s/cases.tsv", dir);
    cases = fopen(path, "r");
    if (cases == NULL) {
        printf("no %s\n", path);
        return 2;
    }
    while (fgets(line, sizeof line, cases) != NULL) {
        char *f[MAX_FIELDS];
        word32 msgLen = 0, certLen = 0, contentLen = 0;
        byte *msg, *cert, *content = NULL;
        wc_PKCS7 *pkcs7;
        int rc, ok;
        if (fields(line, f) != 4) continue;
        total++;
        msg = slurp(dir, f[0], &msgLen);
        cert = pem_file(dir, f[2], CERT_TYPE, &certLen);
        if (strcmp(f[1], "-") != 0) content = slurp(dir, f[1], &contentLen);
        if (msg == NULL || cert == NULL || (strcmp(f[1], "-") != 0 && content == NULL)) {
            printf("FAIL %s: a file of the case cannot be read\n", f[0]);
            wrong++;
            continue;
        }
        pkcs7 = wc_PKCS7_New(NULL, INVALID_DEVID);
        rc = wc_PKCS7_InitWithCert(pkcs7, cert, certLen);
        if (rc == 0 && content != NULL) {
            /* A detached signature: the content is given beside the SignedData. */
            pkcs7->content = content;
            pkcs7->contentSz = contentLen;
        }
        if (rc == 0) rc = wc_PKCS7_VerifySignedData(pkcs7, msg, msgLen);
        ok = rc == 0;
        if (ok) verified++;
        else refused++;
        if ((strcmp(f[3], "verifies") == 0) == ok) {
            printf("ok   %s: %s%s%s\n", f[0], ok ? "verifies" : "refused (", ok ? "" : error_text(rc), ok ? "" : ")");
        } else {
            printf("FAIL %s: wolfSSL %s, the case says %s%s%s%s\n", f[0], ok ? "verifies it" : "refuses it", f[3],
                   ok ? "" : " (", ok ? "" : error_text(rc), ok ? "" : ")");
            wrong++;
        }
        wc_PKCS7_Free(pkcs7);
        free(msg);
        free(cert);
        free(content);
    }
    fclose(cases);
    printf("wolfSSL %s reads /pki's ML-DSA SignedData: %d verified, %d refused, of %d; %d not as the cases say\n",
           LIBWOLFSSL_VERSION_STRING, verified, refused, total, wrong);
    return wrong || total == 0 ? 1 : 0;
}

static int cms_sign(const char *dir)
{
    char path[1024];
    char line[1024];
    FILE *list;
    WC_RNG rng;
    word32 contentLen = 0;
    byte *content = slurp(dir, "content.txt", &contentLen);
    int total = 0, made = 0;
    snprintf(path, sizeof path, "%s/sign.tsv", dir);
    list = fopen(path, "r");
    if (list == NULL || content == NULL || wc_InitRng(&rng) != 0) {
        printf("no %s, no content.txt, or no random number generator\n", path);
        return 2;
    }
    while (fgets(line, sizeof line, list) != NULL) {
        char *f[MAX_FIELDS];
        word32 certLen = 0, keyLen = 0;
        byte *cert, *key, *out;
        wc_PKCS7 *pkcs7;
        const char *mode;
        int rc;
        if (fields(line, f) != 4) continue;
        total++;
        mode = f[3];
        cert = pem_file(dir, f[1], CERT_TYPE, &certLen);
        key = pem_file(dir, f[2], PRIVATEKEY_TYPE, &keyLen);
        if (cert == NULL || key == NULL) {
            printf("FAIL %s: the certificate or the key cannot be read\n", f[0]);
            continue;
        }
        pkcs7 = wc_PKCS7_New(NULL, INVALID_DEVID);
        rc = wc_PKCS7_InitWithCert(pkcs7, cert, certLen);
        if (rc == 0) {
            pkcs7->rng = &rng;
            pkcs7->content = content;
            pkcs7->contentSz = contentLen;
            pkcs7->contentOID = DATA;
            pkcs7->privateKey = key;
            pkcs7->privateKeySz = keyLen;
            pkcs7->hashOID = strcmp(mode, "shake256") == 0 ? SHAKE256h : SHA512h;
            /* wolfSSL writes NULL digest parameters unless told to omit them; RFC 9882 section 3.3 says omit. */
            pkcs7->hashParamsAbsent = strcmp(mode, "sha512") != 0;
            if (strcmp(mode, "detached") == 0) rc = wc_PKCS7_SetDetached(pkcs7, 1);
            if (rc == 0 && strcmp(mode, "direct") == 0) rc = wc_PKCS7_NoDefaultSignedAttribs(pkcs7);
            if (rc == 0 && strcmp(mode, "ski") == 0) rc = wc_PKCS7_SetSignerIdentifierType(pkcs7, CMS_SKID);
        }
        out = (byte *)malloc(MAX_FILE);
        if (rc == 0) rc = wc_PKCS7_EncodeSignedData(pkcs7, out, MAX_FILE);
        if (rc > 0 && spill(dir, f[0], out, (word32)rc) == 0) {
            printf("made %s: %d bytes (%s)\n", f[0], rc, mode);
            made++;
        } else {
            printf("FAIL %s: wc_PKCS7_EncodeSignedData: %d, %s\n", f[0], rc, error_text(rc));
        }
        wc_PKCS7_Free(pkcs7);
        free(out);
        free(cert);
        free(key);
    }
    fclose(list);
    wc_FreeRng(&rng);
    free(content);
    printf("wolfSSL %s made %d of %d ML-DSA SignedData\n", LIBWOLFSSL_VERSION_STRING, made, total);
    return made == total && total > 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    int rc;
    if (argc != 3) {
        fprintf(stderr, "usage: wolfssl_pki cms-verify DIR | cms-sign DIR\n");
        return 2;
    }
    wolfCrypt_Init();
    if (strcmp(argv[1], "cms-verify") == 0) rc = cms_verify(argv[2]);
    else if (strcmp(argv[1], "cms-sign") == 0) rc = cms_sign(argv[2]);
    else {
        fprintf(stderr, "unknown command %s\n", argv[1]);
        rc = 2;
    }
    wolfCrypt_Cleanup();
    return rc;
}
