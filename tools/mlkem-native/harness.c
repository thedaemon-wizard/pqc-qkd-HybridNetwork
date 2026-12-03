/*
 * A line protocol over mlkem-native's ML-KEM (submodules/mlkem-native, built by tools/mlkem-native/build.sh), so
 * that the WebUI's tests can hold the pages' ML-KEM to it: src/lib/pki/mlkemNative.test.ts, checklist row 4.4g.13.
 * Each line on stdin is one request; each answer is one line on stdout, "ok ..." or "err <code>", the code being
 * mlkem-native's (mlkem/mlkem_native.h: MLK_ERR_INVALID_PK is -4, MLK_ERR_INVALID_SK -5).
 *
 *   kg  <512|768|1024> <d||z, 64 bytes hex>        -> ok <ek hex> <dk hex>      (keypair_derand)
 *   enc <512|768|1024> <ek hex> <m, 32 bytes hex>  -> ok <ct hex> <ss hex>      (enc_derand)
 *   dec <512|768|1024> <dk hex> <ct hex>           -> ok <ss hex>               (dec)
 *   cpk <512|768|1024> <ek hex>                    -> ok                        (check_pk)
 *
 * Only the deterministic functions are called: the build compiles mlkem-native's randomized API out and links no
 * random number generator.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mlkem_native_all.h"

#define LINE_MAX_BYTES 20000
#define MAX_BYTES 3200

static int unhex(const char *s, uint8_t *out, size_t want)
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
    out[i] = (uint8_t)b;
  }
  return 0;
}

static void puthex(const uint8_t *b, size_t n)
{
  size_t i;
  for (i = 0; i < n; i++)
  {
    printf("%02x", b[i]);
  }
}

struct set
{
  int name;
  size_t pk, sk, ct;
  int (*kg)(uint8_t *, uint8_t *, const uint8_t *);
  int (*enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
  int (*dec)(uint8_t *, const uint8_t *, const uint8_t *);
  int (*cpk)(const uint8_t *);
};

static int kg512(uint8_t *pk, uint8_t *sk, const uint8_t *c) { return mlkem512_keypair_derand(pk, sk, c); }
static int kg768(uint8_t *pk, uint8_t *sk, const uint8_t *c) { return mlkem768_keypair_derand(pk, sk, c); }
static int kg1024(uint8_t *pk, uint8_t *sk, const uint8_t *c) { return mlkem1024_keypair_derand(pk, sk, c); }
static int enc512(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m) { return mlkem512_enc_derand(ct, ss, pk, m); }
static int enc768(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m) { return mlkem768_enc_derand(ct, ss, pk, m); }
static int enc1024(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m) { return mlkem1024_enc_derand(ct, ss, pk, m); }
static int dec512(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { return mlkem512_dec(ss, ct, sk); }
static int dec768(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { return mlkem768_dec(ss, ct, sk); }
static int dec1024(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { return mlkem1024_dec(ss, ct, sk); }
static int cpk512(const uint8_t *pk) { return mlkem512_check_pk(pk); }
static int cpk768(const uint8_t *pk) { return mlkem768_check_pk(pk); }
static int cpk1024(const uint8_t *pk) { return mlkem1024_check_pk(pk); }

static const struct set SETS[] = {
    {512, MLKEM512_PUBLICKEYBYTES, MLKEM512_SECRETKEYBYTES, MLKEM512_CIPHERTEXTBYTES, kg512, enc512, dec512, cpk512},
    {768, MLKEM768_PUBLICKEYBYTES, MLKEM768_SECRETKEYBYTES, MLKEM768_CIPHERTEXTBYTES, kg768, enc768, dec768, cpk768},
    {1024, MLKEM1024_PUBLICKEYBYTES, MLKEM1024_SECRETKEYBYTES, MLKEM1024_CIPHERTEXTBYTES, kg1024, enc1024, dec1024, cpk1024},
};

int main(void)
{
  static char line[LINE_MAX_BYTES];
  static uint8_t a[MAX_BYTES], b[MAX_BYTES], c[MAX_BYTES], d[MAX_BYTES];
  while (fgets(line, sizeof line, stdin))
  {
    char op[8], arg1[LINE_MAX_BYTES], arg2[LINE_MAX_BYTES];
    int name, n, rc = -1;
    const struct set *s = NULL;
    size_t i;
    arg1[0] = arg2[0] = '\0';
    n = sscanf(line, "%7s %d %19999s %19999s", op, &name, arg1, arg2);
    for (i = 0; i < sizeof SETS / sizeof SETS[0]; i++)
    {
      if (SETS[i].name == name)
      {
        s = &SETS[i];
      }
    }
    if (n < 3 || s == NULL)
    {
      printf("err parse\n");
    }
    else if (strcmp(op, "kg") == 0)
    {
      if (unhex(arg1, c, 64) != 0)
      {
        printf("err hex\n");
      }
      else if ((rc = s->kg(a, b, c)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        printf("ok "); puthex(a, s->pk); printf(" "); puthex(b, s->sk); printf("\n");
      }
    }
    else if (strcmp(op, "enc") == 0)
    {
      if (n < 4 || unhex(arg1, a, s->pk) != 0 || unhex(arg2, c, 32) != 0)
      {
        printf("err hex\n");
      }
      else if ((rc = s->enc(b, d, a, c)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        printf("ok "); puthex(b, s->ct); printf(" "); puthex(d, 32); printf("\n");
      }
    }
    else if (strcmp(op, "dec") == 0)
    {
      if (n < 4 || unhex(arg1, a, s->sk) != 0 || unhex(arg2, b, s->ct) != 0)
      {
        printf("err hex\n");
      }
      else if ((rc = s->dec(d, b, a)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        printf("ok "); puthex(d, 32); printf("\n");
      }
    }
    else if (strcmp(op, "cpk") == 0)
    {
      if (unhex(arg1, a, s->pk) != 0)
      {
        printf("err hex\n");
      }
      else if ((rc = s->cpk(a)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        printf("ok\n");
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
