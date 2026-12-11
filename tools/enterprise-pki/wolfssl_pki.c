/*
 * wolfSSL 5.9.4's PKCS #7 / CMS against /pki's and its CRL generation against /ca's CRL checks, for the CI job wolfssl
 * (checklist rows 4.4f.27 and 4.4h.93). wolfSSL is GPL-3.0-or-later; this file is this repository's own code, built
 * and run in that job only, against the wolfSSL the job builds from its release archive (tools/wolfssl/build.sh).
 * Nothing of it is shipped.
 *
 *   wolfssl_pki cms-verify DIR     each line of DIR/cases.tsv: FILE CONTENT CERT EXPECTED
 *   wolfssl_pki cms-sign DIR       each line of DIR/sign.tsv: OUT CERT KEY MODE
 *   wolfssl_pki crl DIR            the issuing CA's CRLs, from DIR/2-issuing.pem, 2-issuing.key and 3-end-entity.pem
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
 * crl makes two CRLs of /ca's issuing CA (src/lib/pki/crlSignerExport.test.ts writes its hierarchy and the issuing CA's
 * ML-DSA key in RFC 9881's seed form): wolfSSL's wc_MakeCRL_ex writes each TBSCertList, version 2, its issuer the
 * issuing CA's subject as wolfSSL's wc_ParseCert reads it, thisUpdate a minute ago and nextUpdate in seven days, both
 * UTCTime, and a cRLNumber, and wc_SignCRL_ex2 signs it with the issuing CA's key, the signature type the key's ML-DSA
 * set. crl-empty.pem lists nothing (cRLNumber 1); crl-revoked.pem lists the end entity, revoked an hour ago (cRLNumber
 * 2), its RevokedCert given reasonCode 1, keyCompromise. DecodedCert's subjectRaw is the Name's contents after its
 * SEQUENCE header, so the tool puts the header back to give wc_MakeCRL_ex the Name in DER, as it asks.
 *
 * Each command prints one line per case and a summary line, and exits 1 if any case is not as expected.
 */
#include <wolfssl/options.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/pkcs7.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef HAVE_PKCS7
#error "wolfSSL must be built with PKCS #7"
#endif
#if !defined(HAVE_CRL) || !defined(WOLFSSL_CERT_GEN)
#error "wolfSSL must be built with CRLs and certificate generation"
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

/* A DER tag and length, for a length below 65536; the number of bytes written. */
static word32 der_header(byte tag, word32 len, byte *out)
{
    out[0] = tag;
    if (len < 0x80) {
        out[1] = (byte)len;
        return 2;
    }
    if (len < 0x100) {
        out[1] = 0x81;
        out[2] = (byte)len;
        return 3;
    }
    out[1] = 0x82;
    out[2] = (byte)(len >> 8);
    out[3] = (byte)len;
    return 4;
}

/* A time as UTCTime's YYMMDDHHMMSSZ. */
static void utc_time(time_t t, byte out[MAX_DATE_SIZE])
{
    struct tm tm;
    gmtime_r(&t, &tm);
    memset(out, 0, MAX_DATE_SIZE);
    strftime((char *)out, MAX_DATE_SIZE, "%y%m%d%H%M%SZ", &tm);
}

/* One CRL of the issuing CA, signed with its key, written as PEM to DIR/NAME; 0 on success. */
static int one_crl(const char *dir, const char *name, const byte *issuer, word32 issuerLen, RevokedCert *revoked,
                   byte number, int sigType, int keyType, wc_MlDsaKey *key, WC_RNG *rng)
{
    byte thisUpdate[MAX_DATE_SIZE], nextUpdate[MAX_DATE_SIZE];
    byte *der = (byte *)malloc(MAX_FILE);
    byte *pem = (byte *)malloc(MAX_FILE);
    time_t now = time(NULL);
    int tbsLen, crlLen, pemLen;
    utc_time(now - 60, thisUpdate);
    utc_time(now + 7 * 86400, nextUpdate);
    tbsLen = wc_MakeCRL_ex(issuer, issuerLen, thisUpdate, ASN_UTC_TIME, nextUpdate, ASN_UTC_TIME, revoked, &number, 1,
                           sigType, 2, der, MAX_FILE);
    if (tbsLen <= 0) {
        printf("FAIL %s: wc_MakeCRL_ex: %d, %s\n", name, tbsLen, error_text(tbsLen));
        free(der); free(pem);
        return 1;
    }
    crlLen = wc_SignCRL_ex2(der, tbsLen, sigType, der, MAX_FILE, keyType, key, rng);
    if (crlLen <= 0) {
        printf("FAIL %s: wc_SignCRL_ex2: %d, %s\n", name, crlLen, error_text(crlLen));
        free(der); free(pem);
        return 1;
    }
    pemLen = wc_DerToPem(der, (word32)crlLen, pem, MAX_FILE, CRL_TYPE);
    if (pemLen <= 0 || spill(dir, name, pem, (word32)pemLen) != 0) {
        printf("FAIL %s: the CRL cannot be written\n", name);
        free(der); free(pem);
        return 1;
    }
    printf("made %s: %d bytes, cRLNumber %d, %s\n", name, crlLen, number,
           revoked ? "the end entity revoked" : "no entry");
    free(der);
    free(pem);
    return 0;
}

static int crl_make(const char *dir)
{
    word32 caLen = 0, keyLen = 0, eeLen = 0;
    byte *ca = pem_file(dir, "2-issuing.pem", CERT_TYPE, &caLen);
    byte *keyDer = pem_file(dir, "2-issuing.key", PRIVATEKEY_TYPE, &keyLen);
    byte *ee = pem_file(dir, "3-end-entity.pem", CERT_TYPE, &eeLen);
    struct DecodedCert caCert, eeCert;
    wc_MlDsaKey key;
    WC_RNG rng;
    RevokedCert entry;
    byte issuer[1024];
    word32 issuerLen, idx = 0;
    int sigType, keyType, rc, failed = 0;
    byte level = 0;
    if (ca == NULL || keyDer == NULL || ee == NULL) {
        printf("the issuing CA's certificate or key, or the end entity's certificate, cannot be read\n");
        return 2;
    }
    wc_InitDecodedCert(&caCert, ca, caLen, NULL);
    wc_InitDecodedCert(&eeCert, ee, eeLen, NULL);
    if ((rc = wc_ParseCert(&caCert, CERT_TYPE, NO_VERIFY, NULL)) != 0 ||
        (rc = wc_ParseCert(&eeCert, CERT_TYPE, NO_VERIFY, NULL)) != 0) {
        printf("wc_ParseCert: %d, %s\n", rc, error_text(rc));
        return 1;
    }
    /* The Name in DER: its SEQUENCE header, then the contents wc_ParseCert keeps in subjectRaw. */
    issuerLen = der_header(0x30, (word32)caCert.subjectRawLen, issuer);
    memcpy(issuer + issuerLen, caCert.subjectRaw, (size_t)caCert.subjectRawLen);
    issuerLen += (word32)caCert.subjectRawLen;

    rc = wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID);
    if (rc == 0) rc = wc_MlDsaKey_PrivateKeyDecode(&key, keyDer, keyLen, &idx);
    if (rc != 0) {
        printf("the issuing CA's key: %d, %s\n", rc, error_text(rc));
        return 1;
    }
    wc_MlDsaKey_GetParams(&key, &level);
    sigType = level == WC_ML_DSA_44 ? CTC_ML_DSA_44 : level == WC_ML_DSA_65 ? CTC_ML_DSA_65 : CTC_ML_DSA_87;
    keyType = level == WC_ML_DSA_44 ? ML_DSA_44_TYPE : level == WC_ML_DSA_65 ? ML_DSA_65_TYPE : ML_DSA_87_TYPE;
    printf("the issuing CA's key: ML-DSA-%s, from RFC 9881's seed form\n",
           level == WC_ML_DSA_44 ? "44" : level == WC_ML_DSA_65 ? "65" : "87");
    if (wc_InitRng(&rng) != 0) return 1;

    memset(&entry, 0, sizeof entry);
    memcpy(entry.serialNumber, eeCert.serial, (size_t)eeCert.serialSz);
    entry.serialSz = eeCert.serialSz;
    utc_time(time(NULL) - 3600, entry.revDate);
    entry.revDateFormat = ASN_UTC_TIME;
    entry.reasonCode = 1;
    entry.next = NULL;

    failed += one_crl(dir, "crl-empty.pem", issuer, issuerLen, NULL, 1, sigType, keyType, &key, &rng);
    failed += one_crl(dir, "crl-revoked.pem", issuer, issuerLen, &entry, 2, sigType, keyType, &key, &rng);
    printf("wolfSSL %s signed %d of 2 CRLs of the issuing CA with ML-DSA\n", LIBWOLFSSL_VERSION_STRING, 2 - failed);
    wc_FreeRng(&rng);
    wc_MlDsaKey_Free(&key);
    wc_FreeDecodedCert(&caCert);
    wc_FreeDecodedCert(&eeCert);
    free(ca);
    free(keyDer);
    free(ee);
    return failed ? 1 : 0;
}

int main(int argc, char **argv)
{
    int rc;
    if (argc != 3) {
        fprintf(stderr, "usage: wolfssl_pki cms-verify DIR | cms-sign DIR | crl DIR\n");
        return 2;
    }
    wolfCrypt_Init();
    if (strcmp(argv[1], "cms-verify") == 0) rc = cms_verify(argv[2]);
    else if (strcmp(argv[1], "cms-sign") == 0) rc = cms_sign(argv[2]);
    else if (strcmp(argv[1], "crl") == 0) rc = crl_make(argv[2]);
    else {
        fprintf(stderr, "unknown command %s\n", argv[1]);
        rc = 2;
    }
    wolfCrypt_Cleanup();
    return rc;
}
