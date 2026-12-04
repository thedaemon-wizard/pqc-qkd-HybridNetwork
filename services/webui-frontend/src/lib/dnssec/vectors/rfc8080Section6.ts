/*
 * Known answers from RFC 8080, "Edwards-Curve Digital Security Algorithm (EdDSA) for
 * DNSSEC" (February 2017), section 6.1, as its Verified Erratum 4935 (reported and
 * verified 2017-02-16) corrects it: two ED25519 keys (algorithm 15), each with its
 * DNSKEY and DS and the RRSIG it makes over example.com.'s MX record, copied
 * unchanged by a script from the erratum's text, the base64 joined where it wraps.
 * The RFC's text left each RRSIG's algorithm field out and gave its Labels field as
 * 3, counting the root, and its signatures, also kept here, were made over that 3;
 * the erratum puts the algorithm in, gives the Labels field as 2 and signs again.
 * Ed25519 is deterministic, so each corrected signature can be made again. This code
 * was derived from IETF RFC 8080. Please reproduce this note if possible.
 *
 * Copyright (c) 2017 IETF Trust and the persons identified as authors of the code.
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
 * full. RFC 8080's own copyright notice reads:
 *
 *   Copyright (c) 2017 IETF Trust and the persons identified as the document
 *   authors. All rights reserved.
 *
 * and calls the licence the Simplified BSD License, a name the Trust corrected in
 * 2021. Only tests import this file; it is not part of the page.
 */

/** Section 6.1 as Erratum 4935 corrects it: the 32-octet seed (base64), the DNSKEY, the DS, the MX record and its RRSIG. */
export const RFC8080_ED25519 = [
  {
    seed: "ODIyNjAzODQ2MjgwODAxMjI2NDUxOTAyMDQxNDIyNjI=",
    pub: "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
    ds: { keyTag: 3613, algorithm: 15, digestType: 2, digest: "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b" },
    mx: { owner: "example.com.", ttl: 3600, preference: 10, exchange: "mail.example.com." },
    rrsig: { typeCovered: "MX", algorithm: 15, labels: 2, originalTtl: 3600, expiration: 1440021600, inception: 1438207200,
      keyTag: 3613, signer: "example.com.", sig: "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==" },
    /** The signature the RFC printed before the erratum, made over a Labels field of 3. */
    sigAsPublished: "Edk+IB9KNNWg0HAjm7FazXyrd5m3Rk8zNZbvNpAcM+eysqcUOMIjWoevFkjH5GaMWeG96GUVZu6ECKOQmemHDg==",
  },
  {
    seed: "DSSF3o0s0f+ElWzj9E/Osxw8hLpk55chkmx0LYN5WiY=",
    pub: "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
    ds: { keyTag: 35217, algorithm: 15, digestType: 2, digest: "401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c" },
    mx: { owner: "example.com.", ttl: 3600, preference: 10, exchange: "mail.example.com." },
    rrsig: { typeCovered: "MX", algorithm: 15, labels: 2, originalTtl: 3600, expiration: 1440021600, inception: 1438207200,
      keyTag: 35217, signer: "example.com.", sig: "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==" },
    /** The signature the RFC printed before the erratum, made over a Labels field of 3. */
    sigAsPublished: "5LL2obmzdqjWI+Xto5eP5adXt/T5tMhasWvwcyW4L3SzfcRawOle9bodhC+oip9ayUGjY9T/rL4rN3bOuESGDA==",
  },
] as const;
