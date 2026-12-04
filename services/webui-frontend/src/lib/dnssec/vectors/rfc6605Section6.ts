/*
 * A known answer from RFC 6605, "Elliptic Curve Digital Signature Algorithm (DSA)
 * for DNSSEC" (April 2012), section 6.1: an ECDSAP256SHA256 key (algorithm 13), its
 * DNSKEY and DS, and the RRSIG it makes over www.example.net.'s A record, copied
 * unchanged by a script from the RFC's text, the base64 joined where the RFC wraps
 * it. ECDSA signs with a fresh random value, so the signature can be checked but not
 * made again. The A record's address is written here as its four octets. This code
 * was derived from IETF RFC 6605. Please reproduce this note if possible.
 *
 * Copyright (c) 2012 IETF Trust and the persons identified as authors of the code.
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
 * full. RFC 6605's own copyright notice reads:
 *
 *   Copyright (c) 2012 IETF Trust and the persons identified as the document
 *   authors. All rights reserved.
 *
 * and calls the licence the Simplified BSD License, a name the Trust corrected in
 * 2021. Only tests import this file; it is not part of the page.
 */

/** Section 6.1: the private scalar (base64), the DNSKEY, the DS, the record and its RRSIG. */
export const RFC6605_P256 = {
  d: "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=",
  zone: "example.net.",
  dnskey: { ttl: 3600, flags: 257, protocol: 3, algorithm: 13,
    pub: "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==" },
  ds: { keyTag: 55648, algorithm: 13, digestType: 2, digest: "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17" },
  owner: "www.example.net.",
  ttl: 3600,
  address: [192, 0, 2, 1],
  rrsig: { typeCovered: "A", algorithm: 13, labels: 3, originalTtl: 3600, expiration: "20100909100439",
    inception: "20100812100439", keyTag: 55648, signer: "example.net.",
    sig: "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==" },
} as const;
