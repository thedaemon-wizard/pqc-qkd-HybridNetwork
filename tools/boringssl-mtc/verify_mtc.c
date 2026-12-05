/*
 * BoringSSL's X509_verify_cert on /ca's Merkle Tree certificates (checklist row 4.4h.69).
 *
 * Usage: verify_mtc <dir>, where <dir> is what src/lib/pki/mtcExport.test.ts writes under enterprise-pki/mtc:
 * ca.der, cases.tsv and one <case>.der for each row of it, and now.txt, the POSIX time the certificates were made at.
 * Each certificate is verified as BoringSSL's own X509VerifyMTCTest does: the CA certificate is the one trusted
 * certificate, configured as a trust anchor for server authentication, with X509_TRUST_SSL_SERVER and the time set.
 * One line is printed for each case: its label, "ok" or "refused", and for a refusal the verify error and its text
 * and the first error on BoringSSL's error queue. The comparison with /ca's verdicts is verify_agrees.py beside it.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/obj.h>
#include <openssl/x509.h>

static X509 *read_der(const char *dir, const char *name) {
  char path[4096];
  snprintf(path, sizeof(path), "%s/%s", dir, name);
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    fprintf(stderr, "cannot open %s\n", path);
    exit(2);
  }
  static uint8_t buf[1 << 20];
  size_t n = fread(buf, 1, sizeof(buf), f);
  fclose(f);
  const uint8_t *p = buf;
  X509 *x = d2i_X509(NULL, &p, (long)n);
  if (x == NULL || p != buf + n) {
    fprintf(stderr, "%s is not one DER certificate\n", path);
    exit(2);
  }
  return x;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <dir>\n", argv[0]);
    return 2;
  }
  const char *dir = argv[1];
  char path[4096];
  snprintf(path, sizeof(path), "%s/now.txt", dir);
  FILE *nf = fopen(path, "r");
  int64_t now = 0;
  if (nf == NULL || fscanf(nf, "%" SCNd64, &now) != 1) {
    fprintf(stderr, "cannot read %s\n", path);
    return 2;
  }
  fclose(nf);

  X509 *ca = read_der(dir, "ca.der");
  if (!X509_add1_trust_object(ca, OBJ_nid2obj(NID_server_auth))) {
    fprintf(stderr, "X509_add1_trust_object failed\n");
    return 2;
  }
  X509_STORE *store = X509_STORE_new();
  if (store == NULL || !X509_STORE_add_cert(store, ca)) {
    fprintf(stderr, "X509_STORE_add_cert failed\n");
    return 2;
  }

  snprintf(path, sizeof(path), "%s/cases.tsv", dir);
  FILE *cases = fopen(path, "r");
  if (cases == NULL) {
    fprintf(stderr, "cannot open %s\n", path);
    return 2;
  }
  char line[65536];
  while (fgets(line, sizeof(line), cases) != NULL) {
    char *tab = strchr(line, '\t');
    if (tab == NULL) continue;
    *tab = '\0';
    char name[1024];
    snprintf(name, sizeof(name), "%s.der", line);
    X509 *leaf = read_der(dir, name);
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    if (ctx == NULL || !X509_STORE_CTX_init(ctx, store, leaf, NULL) ||
        !X509_STORE_CTX_set_trust(ctx, X509_TRUST_SSL_SERVER)) {
      fprintf(stderr, "cannot set up the verification of %s\n", line);
      return 2;
    }
    X509_STORE_CTX_set_time_posix(ctx, 0, now);
    ERR_clear_error();
    if (X509_verify_cert(ctx) == 1) {
      printf("%s\tok\n", line);
    } else {
      int err = X509_STORE_CTX_get_error(ctx);
      uint32_t e = ERR_peek_error();
      printf("%s\trefused\t%d\t%s\t%s\n", line, err, X509_verify_cert_error_string(err),
             e == 0 ? "-" : ERR_reason_error_string(e) == NULL ? "-" : ERR_reason_error_string(e));
    }
    X509_STORE_CTX_free(ctx);
    X509_free(leaf);
  }
  fclose(cases);
  X509_STORE_free(store);
  X509_free(ca);
  return 0;
}
