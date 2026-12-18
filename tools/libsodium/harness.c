/*
 * A line protocol over libsodium's ML-KEM-768 (crypto_kem_mlkem768_*, new in libsodium 1.0.22), so that the WebUI's
 * tests can hold /tls's ML-KEM-768 to it: src/lib/tls/libsodiumMlKem.test.ts, checklist row 4.4g.40. Built by
 * tools/libsodium/build.sh against the static library made from the release tarball the CI job libsodium checks.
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
 * X-Wing (crypto_kem_*) is not called.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#define LINE_MAX_BYTES 12000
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
    else
    {
      printf("err op\n");
    }
    fflush(stdout);
  }
  return 0;
}
