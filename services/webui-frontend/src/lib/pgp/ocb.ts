/**
 * OCB authenticated encryption (RFC 7253) with AES, as OpenPGP's v2 SEIPD and v6 SKESK packets use it
 * (RFC 9580 section 5.13.2 and section 9.6, AEAD mode 2). @noble/ciphers, the page's AES, has GCM and no
 * OCB, so this builds OCB on its AES block cipher (ECB of one block, no padding), as RFC 7253 section 4
 * defines it:
 *
 * - the L values: L_* = ENCIPHER(K, zeros(128)), L_$ = double(L_*), L_0 = double(L_$), L_i = double(L_{i-1});
 * - the nonce: num2str(TAGLEN mod 128, 7) || zeros(120 - bitlen(N)) || 1 || N, its last six bits `bottom`,
 *   Ktop = ENCIPHER(K, the nonce with those six bits zeroed), Stretch = Ktop || (Ktop[1..64] xor Ktop[9..72])
 *   and Offset_0 = Stretch[1+bottom..128+bottom];
 * - each full block i: Offset_i = Offset_{i-1} xor L_{ntz(i)}, C_i = Offset_i xor ENCIPHER(K, P_i xor Offset_i);
 *   a final partial block: Offset_* = Offset_m xor L_*, C_* = P_* xor the start of ENCIPHER(K, Offset_*);
 * - the tag: ENCIPHER(K, Checksum xor Offset xor L_$) xor HASH(K, A), its first TAGLEN bits.
 *
 * The nonce is 1 to 15 octets (RFC 7253 allows up to 120 bits; OpenPGP's is 15 octets) and the tag 8, 12
 * or 16 octets (TAGLEN 64, 96 or 128). Decryption checks the tag in constant time over its octets and
 * returns null, not a partial plaintext, when it does not match.
 */
import { ecb } from "@noble/ciphers/aes.js";

const BLOCK = 16;

function xor16(a: Uint8Array, b: Uint8Array): Uint8Array {
  const o = new Uint8Array(BLOCK);
  for (let i = 0; i < BLOCK; i++) o[i] = a[i] ^ b[i];
  return o;
}

/** RFC 7253 section 2: double(S) = S << 1, xor 0x87 into the last octet when the first bit of S was 1. */
function double(s: Uint8Array): Uint8Array {
  const o = new Uint8Array(BLOCK);
  for (let i = 0; i < BLOCK - 1; i++) o[i] = ((s[i] << 1) | (s[i + 1] >>> 7)) & 0xff;
  o[BLOCK - 1] = (s[BLOCK - 1] << 1) & 0xff;
  if (s[0] & 0x80) o[BLOCK - 1] ^= 0x87;
  return o;
}

/** The number of trailing zero bits of i (i >= 1). */
function ntz(i: number): number {
  let n = 0;
  while ((i & 1) === 0) {
    i >>>= 1;
    n++;
  }
  return n;
}

/** A partial block padded as RFC 7253 pads one: its octets, then the bit 1, then zeros. */
function padded(part: Uint8Array): Uint8Array {
  const o = new Uint8Array(BLOCK);
  o.set(part);
  o[part.length] = 0x80;
  return o;
}

class Ocb {
  private readonly lStar: Uint8Array;
  private readonly lDollar: Uint8Array;
  private readonly l: Uint8Array[];

  constructor(private readonly key: Uint8Array, private readonly tagLength: number) {
    if (![16, 24, 32].includes(key.length)) throw new Error(`an AES key is 16, 24 or 32 octets, not ${key.length}`);
    if (![8, 12, 16].includes(tagLength)) throw new Error(`the OCB tag is 8, 12 or 16 octets here, not ${tagLength}`);
    this.lStar = this.encipher(new Uint8Array(BLOCK));
    this.lDollar = double(this.lStar);
    this.l = [double(this.lDollar)];
  }

  // One AES block each: @noble/ciphers lets one ECB instance encrypt only once, so each block has its own.
  private encipher(block: Uint8Array): Uint8Array {
    return ecb(this.key, { disablePadding: true }).encrypt(block);
  }

  private decipher(block: Uint8Array): Uint8Array {
    return ecb(this.key, { disablePadding: true }).decrypt(block);
  }

  private L(i: number): Uint8Array {
    while (this.l.length <= i) this.l.push(double(this.l[this.l.length - 1]));
    return this.l[i];
  }

  /** RFC 7253 section 4.1: HASH(K, A). */
  private hash(ad: Uint8Array): Uint8Array {
    let sum: Uint8Array = new Uint8Array(BLOCK);
    let offset: Uint8Array = new Uint8Array(BLOCK);
    const m = Math.floor(ad.length / BLOCK);
    for (let i = 1; i <= m; i++) {
      offset = xor16(offset, this.L(ntz(i)));
      sum = xor16(sum, this.encipher(xor16(ad.subarray((i - 1) * BLOCK, i * BLOCK), offset)));
    }
    const rest = ad.length % BLOCK;
    if (rest) {
      offset = xor16(offset, this.lStar);
      sum = xor16(sum, this.encipher(xor16(padded(ad.subarray(m * BLOCK)), offset)));
    }
    return sum;
  }

  /** RFC 7253 section 4.2, the nonce-dependent and per-encryption values: Offset_0. */
  private offset0(nonce: Uint8Array): Uint8Array {
    if (nonce.length < 1 || nonce.length > 15) throw new Error(`the OCB nonce is 1 to 15 octets here, not ${nonce.length}`);
    const n = new Uint8Array(BLOCK);
    n[0] = ((this.tagLength * 8) % 128) << 1;
    n[BLOCK - 1 - nonce.length] |= 1;
    n.set(nonce, BLOCK - nonce.length);
    const bottom = n[BLOCK - 1] & 0x3f;
    const top = Uint8Array.from(n);
    top[BLOCK - 1] &= 0xc0;
    const ktop = this.encipher(top);
    const stretch = new Uint8Array(BLOCK + 8);
    stretch.set(ktop);
    for (let i = 0; i < 8; i++) stretch[BLOCK + i] = ktop[i] ^ ktop[i + 1];
    const byte = bottom >>> 3;
    const bit = bottom & 7;
    const offset = new Uint8Array(BLOCK);
    for (let i = 0; i < BLOCK; i++) offset[i] = ((stretch[i + byte] << bit) | (bit ? stretch[i + byte + 1] >>> (8 - bit) : 0)) & 0xff;
    return offset;
  }

  private tag(checksum: Uint8Array, offset: Uint8Array, ad: Uint8Array): Uint8Array {
    return xor16(this.encipher(xor16(xor16(checksum, offset), this.lDollar)), this.hash(ad)).subarray(0, this.tagLength);
  }

  /** RFC 7253 section 4.2: OCB-ENCRYPT(K, N, A, P), the ciphertext followed by the tag. */
  encrypt(nonce: Uint8Array, ad: Uint8Array, plaintext: Uint8Array): Uint8Array {
    let offset = this.offset0(nonce);
    let checksum: Uint8Array = new Uint8Array(BLOCK);
    const m = Math.floor(plaintext.length / BLOCK);
    const out = new Uint8Array(plaintext.length + this.tagLength);
    for (let i = 1; i <= m; i++) {
      const p = plaintext.subarray((i - 1) * BLOCK, i * BLOCK);
      offset = xor16(offset, this.L(ntz(i)));
      out.set(xor16(offset, this.encipher(xor16(p, offset))), (i - 1) * BLOCK);
      checksum = xor16(checksum, p);
    }
    const rest = plaintext.length % BLOCK;
    if (rest) {
      const p = plaintext.subarray(m * BLOCK);
      offset = xor16(offset, this.lStar);
      const pad = this.encipher(offset);
      for (let j = 0; j < rest; j++) out[m * BLOCK + j] = p[j] ^ pad[j];
      checksum = xor16(checksum, padded(p));
    }
    out.set(this.tag(checksum, offset, ad), plaintext.length);
    return out;
  }

  /** RFC 7253 section 4.3: OCB-DECRYPT(K, N, A, C), or null when the tag does not match. */
  decrypt(nonce: Uint8Array, ad: Uint8Array, sealed: Uint8Array): Uint8Array | null {
    if (sealed.length < this.tagLength) return null;
    const ciphertext = sealed.subarray(0, sealed.length - this.tagLength);
    const tag = sealed.subarray(sealed.length - this.tagLength);
    let offset = this.offset0(nonce);
    let checksum: Uint8Array = new Uint8Array(BLOCK);
    const m = Math.floor(ciphertext.length / BLOCK);
    const plaintext = new Uint8Array(ciphertext.length);
    for (let i = 1; i <= m; i++) {
      offset = xor16(offset, this.L(ntz(i)));
      const p = xor16(offset, this.decipher(xor16(ciphertext.subarray((i - 1) * BLOCK, i * BLOCK), offset)));
      plaintext.set(p, (i - 1) * BLOCK);
      checksum = xor16(checksum, p);
    }
    const rest = ciphertext.length % BLOCK;
    if (rest) {
      offset = xor16(offset, this.lStar);
      const pad = this.encipher(offset);
      for (let j = 0; j < rest; j++) plaintext[m * BLOCK + j] = ciphertext[m * BLOCK + j] ^ pad[j];
      checksum = xor16(checksum, padded(plaintext.subarray(m * BLOCK)));
    }
    const want = this.tag(checksum, offset, ad);
    let diff = 0;
    for (let i = 0; i < this.tagLength; i++) diff |= want[i] ^ tag[i];
    return diff === 0 ? plaintext : null;
  }
}

/** OCB-ENCRYPT with AES: the ciphertext, then a tag of `tagLength` octets (16 by default, as OpenPGP's). */
export function ocbEncrypt(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, plaintext: Uint8Array, tagLength = 16): Uint8Array {
  return new Ocb(key, tagLength).encrypt(nonce, ad, plaintext);
}

/** OCB-DECRYPT with AES: the plaintext, or null when the tag does not authenticate the nonce, data and ciphertext. */
export function ocbDecrypt(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, sealed: Uint8Array, tagLength = 16): Uint8Array | null {
  return new Ocb(key, tagLength).decrypt(nonce, ad, sealed);
}
