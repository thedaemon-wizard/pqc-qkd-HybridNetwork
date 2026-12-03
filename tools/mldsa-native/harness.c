/*
 * A line protocol over mldsa-native's ML-DSA (submodules/mldsa-native, built by tools/mldsa-native/build.sh), so that
 * the WebUI's tests can hold the pages' ML-DSA to it: src/lib/pki/mldsaNative.test.ts, checklist row 4.4f.17.
 * Each line on stdin is one request; each answer is one line on stdout, "ok ..." or "err <code>", the code being
 * mldsa-native's (mldsa/mldsa_native.h: MLD_ERR_INVALID_SIGNATURE is -6, MLD_ERR_INVALID_KEY -7). "-" stands for an
 * empty context or message.
 *
 *   kg       <44|65|87> <seed, 32 bytes hex>                    -> ok <pk hex> <sk hex>   (keypair_internal)
 *   sign     <44|65|87> <sk> <rnd, 32 bytes> <ctx|-> <msg|->      -> ok <sig hex>          (signature_internal, pure)
 *   signmu   <44|65|87> <sk> <rnd, 32 bytes> <mu, 64 bytes>       -> ok <sig hex>          (signature_internal, external mu)
 *   vfy      <44|65|87> <pk> <sig> <ctx|-> <msg|->                 -> ok                    (verify_internal, pure)
 *   vfymu    <44|65|87> <pk> <sig> <mu, 64 bytes>                  -> ok                    (verify_internal, external mu)
 *   pkfromsk <44|65|87> <sk>                                       -> ok <pk hex>           (pk_from_sk)
 *
 * The pure forms build FIPS 204 Algorithm 2's prefix, a zero octet, the context's length and the context, and pass it
 * as the domain-separation prefix. Only the deterministic functions are called: the build compiles mldsa-native's
 * randomized API out and links no random number generator.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mldsa_native_all.h"

#define LINE_BYTES 65536
#define MAX_BYTES 8192

static int unhex(const char *s, uint8_t *out, size_t max, size_t *len)
{
  size_t n, i;
  if (strcmp(s, "-") == 0)
  {
    *len = 0;
    return 0;
  }
  n = strlen(s);
  if (n % 2 != 0 || n / 2 > max)
  {
    return -1;
  }
  for (i = 0; i < n / 2; i++)
  {
    unsigned int b;
    if (sscanf(s + 2 * i, "%2x", &b) != 1)
    {
      return -1;
    }
    out[i] = (uint8_t)b;
  }
  *len = n / 2;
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
  size_t pk, sk, sig;
  int (*kg)(uint8_t *, uint8_t *, const uint8_t *);
  int (*sign)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, const uint8_t *, int);
  int (*verify)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, int);
  int (*pkfromsk)(uint8_t *, const uint8_t *);
};

#define WRAP(L)                                                                                              \
  static int kg##L(uint8_t *pk, uint8_t *sk, const uint8_t *seed) { return mldsa##L##_keypair_internal(pk, sk, seed); } \
  static int sign##L(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pre, size_t prelen,          \
                     const uint8_t *rnd, const uint8_t *sk, int mu)                                         \
  {                                                                                                          \
    return mldsa##L##_signature_internal(sig, m, mlen, pre, prelen, rnd, sk, mu);                            \
  }                                                                                                          \
  static int verify##L(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pre, size_t prelen,   \
                       const uint8_t *pk, int mu)                                                           \
  {                                                                                                          \
    return mldsa##L##_verify_internal(sig, m, mlen, pre, prelen, pk, mu);                                    \
  }                                                                                                          \
  static int pkfromsk##L(uint8_t *pk, const uint8_t *sk) { return mldsa##L##_pk_from_sk(pk, sk); }

WRAP(44)
WRAP(65)
WRAP(87)

static const struct set SETS[] = {
    {44, MLDSA44_PUBLICKEYBYTES, MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES, kg44, sign44, verify44, pkfromsk44},
    {65, MLDSA65_PUBLICKEYBYTES, MLDSA65_SECRETKEYBYTES, MLDSA65_BYTES, kg65, sign65, verify65, pkfromsk65},
    {87, MLDSA87_PUBLICKEYBYTES, MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES, kg87, sign87, verify87, pkfromsk87},
};

int main(void)
{
  static char line[LINE_BYTES];
  static uint8_t key[MAX_BYTES], sig[MAX_BYTES], msg[MAX_BYTES], ctx[MAX_BYTES], rnd[MAX_BYTES], out[MAX_BYTES];
  static uint8_t pre[2 + 255];
  while (fgets(line, sizeof line, stdin))
  {
    char *op = strtok(line, " \r\n"), *name = strtok(NULL, " \r\n");
    char *a = strtok(NULL, " \r\n"), *b = strtok(NULL, " \r\n"), *c = strtok(NULL, " \r\n"), *d = strtok(NULL, " \r\n");
    const struct set *s = NULL;
    size_t i, klen = 0, slen = 0, mlen = 0, clen = 0, rlen = 0;
    int rc;
    for (i = 0; name && i < sizeof SETS / sizeof SETS[0]; i++)
    {
      if (SETS[i].name == atoi(name))
      {
        s = &SETS[i];
      }
    }
    if (!op || !s || !a)
    {
      printf("err parse\n");
    }
    else if (strcmp(op, "kg") == 0)
    {
      if (unhex(a, rnd, MAX_BYTES, &rlen) != 0 || rlen != 32)
      {
        printf("err hex\n");
      }
      else if ((rc = s->kg(key, out, rnd)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        printf("ok "); puthex(key, s->pk); printf(" "); puthex(out, s->sk); printf("\n");
      }
    }
    else if (strcmp(op, "sign") == 0 || strcmp(op, "signmu") == 0)
    {
      int mu = strcmp(op, "signmu") == 0;
      if (!b || !c || (!mu && !d) || unhex(a, key, MAX_BYTES, &klen) != 0 || klen != s->sk ||
          unhex(b, rnd, MAX_BYTES, &rlen) != 0 || rlen != 32 ||
          (mu ? unhex(c, msg, MAX_BYTES, &mlen) : (unhex(c, ctx, 255, &clen) || unhex(d, msg, MAX_BYTES, &mlen))) != 0 ||
          (mu && mlen != 64))
      {
        printf("err hex\n");
      }
      else
      {
        pre[0] = 0;
        pre[1] = (uint8_t)clen;
        memcpy(pre + 2, ctx, clen);
        if ((rc = s->sign(sig, msg, mlen, mu ? NULL : pre, mu ? 0 : clen + 2, rnd, key, mu)) != 0)
        {
          printf("err %d\n", rc);
        }
        else
        {
          printf("ok "); puthex(sig, s->sig); printf("\n");
        }
      }
    }
    else if (strcmp(op, "vfy") == 0 || strcmp(op, "vfymu") == 0)
    {
      int mu = strcmp(op, "vfymu") == 0;
      if (!b || !c || (!mu && !d) || unhex(a, key, MAX_BYTES, &klen) != 0 || klen != s->pk ||
          unhex(b, sig, MAX_BYTES, &slen) != 0 || slen != s->sig ||
          (mu ? unhex(c, msg, MAX_BYTES, &mlen) : (unhex(c, ctx, 255, &clen) || unhex(d, msg, MAX_BYTES, &mlen))) != 0 ||
          (mu && mlen != 64))
      {
        printf("err hex\n");
      }
      else
      {
        pre[0] = 0;
        pre[1] = (uint8_t)clen;
        memcpy(pre + 2, ctx, clen);
        rc = s->verify(sig, msg, mlen, mu ? NULL : pre, mu ? 0 : clen + 2, key, mu);
        if (rc != 0)
        {
          printf("err %d\n", rc);
        }
        else
        {
          printf("ok\n");
        }
      }
    }
    else if (strcmp(op, "pkfromsk") == 0)
    {
      if (unhex(a, key, MAX_BYTES, &klen) != 0 || klen != s->sk)
      {
        printf("err hex\n");
      }
      else if ((rc = s->pkfromsk(out, key)) != 0)
      {
        printf("err %d\n", rc);
      }
      else
      {
        printf("ok "); puthex(out, s->pk); printf("\n");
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
