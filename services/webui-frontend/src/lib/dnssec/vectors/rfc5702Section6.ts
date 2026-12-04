/*
 * A known answer from RFC 5702, "Use of SHA-2 Algorithms with RSA in DNSKEY and
 * RRSIG Resource Records for DNSSEC" (October 2009), section 6.1: an RSA/SHA-256
 * key (algorithm 8) of 512 bits, its DNSKEY and key tag, and the RRSIG it makes over
 * www.example.net.'s A record, copied unchanged by a script from the RFC's text,
 * the base64 joined where the RFC wraps it. RSASSA-PKCS1-v1_5 is deterministic, so
 * the signature can be made again. The A record's address is written here as its
 * four octets. This code was derived from IETF RFC 5702. Please reproduce this note
 * if possible.
 *
 * Copyright (c) 2009 IETF Trust and the persons identified as authors of the code.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * - Redistributions of source code must retain the above copyright notice, this
 *   list of conditions and the following disclaimer.
 * - Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation
 *   and/or other materials provided with the distribution.
 * - Neither the name of Internet Society, IETF or IETF Trust, nor the names of
 *   specific contributors, may be used to endorse or promote products derived
 *   from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The licence is the IETF Trust's Revised BSD License of the Trust Legal
 * Provisions 5.0, section 4.c, which section 4.e lets a Code Component carry in
 * full. RFC 5702's own copyright notice reads:
 *
 *   Copyright (c) 2009 IETF Trust and the persons identified as the document
 *   authors. All rights reserved.
 *
 * and calls the licence the Simplified BSD License, a name the Trust corrected in
 * 2021. Only tests import this file; it is not part of the page.
 */

/** Section 6.1: the private key's values (base64, as the RFC prints them), the DNSKEY, the record and its RRSIG. */
export const RFC5702_RSASHA256 = {
  n: "wVwaxrHF2CK64aYKRUibLiH30KpPuPBjel7E8ZydQW1HYWHfoGmidzC2RnhwCC293hCzw+TFR2nqn8OVSY5t2Q==",
  e: "AQAB",
  d: "UR44xX6zB3eaeyvTRzmskHADrPCmPWnr8dxsNwiDGHzrMKLN+i/HAam+97HxIKVWNDH2ba9Mf1SA8xu9dcHZAQ==",
  p: "4c8IvFu1AVXGWeFLLFh5vs7fbdzdC6U82fduE6KkSWk=",
  q: "2zZpBE8ZXVnL74QjG4zINlDfH+EOEtjJJ3RtaYDugvE=",
  dp: "G2xAPFfK0KGxGANDVNxd1K1c9wOmmJ51mGbzKFFNMFk=",
  dq: "GYxP1Pa7CAwtHm8SAGX594qZVofOMhgd6YFCNyeVpKE=",
  qi: "icQdNRjlZGPmuJm2TIadubcO8X7V4y07aVhX464tx8Q=",
  zone: "example.net.",
  dnskey: { flags: 256, protocol: 3, algorithm: 8, pub: "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=" },
  keyTag: 9033,
  modulusBits: 512,
  owner: "www.example.net.",
  ttl: 3600,
  address: [192, 0, 2, 91],
  rrsig: { typeCovered: "A", algorithm: 8, labels: 3, originalTtl: 3600, expiration: "20300101000000",
    inception: "20000101000000", keyTag: 9033, signer: "example.net.",
    sig: "kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==" },
} as const;
