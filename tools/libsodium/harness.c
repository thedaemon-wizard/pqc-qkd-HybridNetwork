/*
 * A line protocol over libsodium's ML-KEM-768 (crypto_kem_mlkem768_*, new in libsodium 1.0.22), so that the WebUI's
 * tests can hold /tls's ML-KEM-768 to it: src/lib/tls/libsodiumMlKem.test.ts, checklist row 4.4g.40; and over its
 * ML-DSA-44 and SLH-DSA-SHA2-128s (crypto_pqsign_*, new in 1.0.23), for /pki's verifiers:
 * src/lib/pki/libsodiumSignatures.test.ts, checklist row 4.4f.34. Built by tools/libsodium/build.sh against the static
 * library made from the release tarball the CI job libsodium checks.
 * Each line on stdin is one request; each answer is one line on stdout, "ok ..." or "err <code>", the code being what
 * the libsodium function returned.
 *
 *   ver                                   -> ok <sodium_version_string()>
 *   kg  <seed, d || z, 64 bytes hex>      -> ok <pk hex> <sk hex>       (crypto_kem_mlkem768_seed_keypair)
 *   kgr                                   -> ok <pk hex> <sk hex>       (crypto_kem_mlkem768_keypair, libsodium's RNG)
 *   enc <pk hex> <m, 32 bytes hex>        -> ok <ct hex> <ss hex>       (crypto_kem_mlkem768_enc_deterministic)
 *   encr <pk hex>                         -> ok <ct hex> <ss hex>       (crypto_kem_mlkem768_enc, libsodium's RNG)
 *   dec <sk hex> <ct hex>                 -> ok <ss hex>                (crypto_kem_mlkem768_dec)
 *
 * and, SET being mldsa44 or slhdsa_sha2128s, and "-" an empty message or context:
 *
 *   skg <SET> <seed hex>                  -> ok <pk hex> <sk hex>       (crypto_pqsign_SET_seed_keypair)
 *   sig <SET> <sk hex> <msg> <ctx>        -> ok <sig hex>               (crypto_pqsign_SET_detached_ctx, hedged)
 *   vfy <SET> <pk hex> <msg> <ctx> <sig>  -> ok                         (crypto_pqsign_SET_verify_detached_ctx)
 *
 * X-Wing (crypto_kem_*) is not called.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#define LINE_MAX_BYTES 24000 /* an SLH-DSA-SHA2-128s signature is 7856 bytes */
#define PK crypto_kem_mlkem768_PUBLICKEYBYTES
#define SK crypto_kem_mlkem768_SECRETKEYBYTES
#define CT crypto_kem_mlkem768_CIPHERTEXTBYTES
#define SS crypto_kem_mlkem768_SHAREDSECRETBYTES
#define SEED crypto_kem_mlkem768_SEEDBYTES

static int unhex(const char *s, unsigned char *out, size_t want)
{
  size_t i;
  if (strlen(s) != 2 * want)
  {
    return -1;
  }
  for (i = 0; i < want; i++)
  {
    unsigned int b;
    if (sscanf(s + 2 * i, "%2x", &b) != 1)
    {
      return -1;
    }
    out[i] = (unsigned char)b;
  }
  return 0;
}

static void puthex(const unsigned char *b, size_t n)
{
  size_t i;
  for (i = 0; i < n; i++)
  {
    printf("%02x", b[i]);
  }
}

static void keys(const unsigned char *pk, const unsigned char *sk)
{
  printf("ok ");
  puthex(pk, PK);
  printf(" ");
  puthex(sk, SK);
  printf("\n");
}

static void sealed(const unsigned char *ct, const unsigned char *ss)
{
  printf("ok ");
  puthex(ct, CT);
  printf(" ");
  puthex(ss, SS);
  printf("\n");
}

/* The two signature algorithms: the same functions under two prefixes. */
#define SIG_MAX crypto_pqsign_slhdsa_sha2128s_BYTES
#define ALG(set)                                                                                    \
  {                                                                                                 \
    #set, crypto_pqsign_##set##_PUBLICKEYBYTES, crypto_pqsign_##set##_SECRETKEYBYTES,               \
        crypto_pqsign_##set##_SEEDBYTES, crypto_pqsign_##set##_BYTES,                               \
        crypto_pqsign_##set##_seed_keypair, crypto_pqsign_##set##_detached_ctx,                     \
        crypto_pqsign_##set##_verify_detached_ctx                                                   \
  }
static const struct
{
  const char *name;
  size_t pk, sk, seed, sig;
  int (*keypair)(unsigned char *, unsigned char *, const unsigned char *);
  int (*sign)(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *,
              size_t, const unsigned char *);
  int (*verify)(const unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, size_t,
                const unsigned char *);
} ALGS[] = {ALG(mldsa44), ALG(slhdsa_sha2128s)};

/* A word of any length up to max bytes, "-" for none; its length, or -1. */
static int unhexany(const char *s, unsigned char *out, size_t max)
{
  size_t n = strcmp(s, "-") == 0 ? 0 : strlen(s) / 2;
  return n > max || (n > 0 && unhex(s, out, n) != 0) ? -1 : (int)n;
}

/* skg, sig and vfy: line is split here, as they take up to six words. */
static void pqsign(char *line)
{
  static unsigned char pk[crypto_pqsign_mldsa44_PUBLICKEYBYTES], sk[crypto_pqsign_mldsa44_SECRETKEYBYTES];
  static unsigned char seed[crypto_pqsign_slhdsa_sha2128s_SEEDBYTES], sig[SIG_MAX], msg[1024], ctx[256];
  char *w[6];
  int n = 0, a, mlen, clen, rc;
  char *p = strtok(line, " \n");
  while (p && n < 6)
  {
    w[n++] = p;
    p = strtok(NULL, " \n");
  }
  for (a = 0; n > 2 && a < 2 && strcmp(w[1], ALGS[a].name) != 0; a++)
  {
  }
  if (n < 3 || a == 2)
  {
    printf("err parse\n");
  }
  else if (strcmp(w[0], "skg") == 0)
  {
    if (unhex(w[2], seed, ALGS[a].seed) != 0)
    {
      printf("err hex\n");
    }
    else if ((rc = ALGS[a].keypair(pk, sk, seed)) != 0)
    {
      printf("err %d\n", rc);
    }
    else
    {
      printf("ok ");
      puthex(pk, ALGS[a].pk);
      printf(" ");
      puthex(sk, ALGS[a].sk);
      printf("\n");
    }
  }
  else if (n < 5 || (mlen = unhexany(w[3], msg, sizeof msg)) < 0 || (clen = unhexany(w[4], ctx, sizeof ctx)) < 0)
  {
    printf("err hex\n");
  }
  else if (strcmp(w[0], "sig") == 0)
  {
    if (unhex(w[2], sk, ALGS[a].sk) != 0)
    {
      printf("err hex\n");
    }
    else if ((rc = ALGS[a].sign(sig, NULL, msg, (unsigned long long)mlen, ctx, (size_t)clen, sk)) != 0)
    {
      printf("err %d\n", rc);
    }
    else
    {
      printf("ok ");
      puthex(sig, ALGS[a].sig);
      printf("\n");
    }
  }
  else if (n < 6 || unhex(w[2], pk, ALGS[a].pk) != 0 || unhex(w[5], sig, ALGS[a].sig) != 0)
  {
    printf("err hex\n");
  }
  else if ((rc = ALGS[a].verify(sig, msg, (unsigned long long)mlen, ctx, (size_t)clen, pk)) != 0)
  {
    printf("err %d\n", rc);
  }
  else
  {
    printf("ok\n");
  }
}

int main(void)
{
  static char line[LINE_MAX_BYTES], arg1[LINE_MAX_BYTES], arg2[LINE_MAX_BYTES];
  static unsigned char pk[PK], sk[SK], ct[CT], ss[SS], seed[SEED], m[32];
  if (sodium_init() < 0)
  {
    printf("err init\n");
    return 1;
  }
  while (fgets(line, sizeof line, stdin))
  {
    char op[8];
    int n, rc;
    arg1[0] = arg2[0] = '\0';
    n = sscanf(line, "%7s %11999s %11999s", op, arg1, arg2);
    if (n < 1)
    {
      printf("err parse\n");
    }
    else if (strcmp(op, "ver") == 0)
    {
      printf("ok %s\n", sodium_version_string());
    }
    else if (strcmp(op, "kg") == 0)
    {
      if (n < 2 || unhex(arg1, seed, SEED) != 0)
      {
        printf("err hex\n");
      }
      else if ((rc = crypto_kem_mlkem768_seed_keypair(pk, sk, seed)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        keys(pk, sk);
      }
    }
    else if (strcmp(op, "kgr") == 0)
    {
      if ((rc = crypto_kem_mlkem768_keypair(pk, sk)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        keys(pk, sk);
      }
    }
    else if (strcmp(op, "enc") == 0)
    {
      if (n < 3 || unhex(arg1, pk, PK) != 0 || unhex(arg2, m, 32) != 0)
      {
        printf("err hex\n");
      }
      else if ((rc = crypto_kem_mlkem768_enc_deterministic(ct, ss, pk, m)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        sealed(ct, ss);
      }
    }
    else if (strcmp(op, "encr") == 0)
    {
      if (n < 2 || unhex(arg1, pk, PK) != 0)
      {
        printf("err hex\n");
      }
      else if ((rc = crypto_kem_mlkem768_enc(ct, ss, pk)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        sealed(ct, ss);
      }
    }
    else if (strcmp(op, "dec") == 0)
    {
      if (n < 3 || unhex(arg1, sk, SK) != 0 || unhex(arg2, ct, CT) != 0)
      {
        printf("err hex\n");
      }
      else if ((rc = crypto_kem_mlkem768_dec(ss, ct, sk)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        printf("ok ");
        puthex(ss, SS);
        printf("\n");
      }
    }
    else if (strcmp(op, "skg") == 0 || strcmp(op, "sig") == 0 || strcmp(op, "vfy") == 0)
    {
      pqsign(line);
    }
    else
    {
      printf("err op\n");
    }
    fflush(stdout);
  }
  return 0;
}
