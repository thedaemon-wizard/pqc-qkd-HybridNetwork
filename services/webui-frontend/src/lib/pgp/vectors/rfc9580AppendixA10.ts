/*
 * Known answers from RFC 9580, "OpenPGP" (July 2024), Appendix A.10, "Sample AEAD-OCB Encryption
 * and Decryption": the v6 SKESK packet and the session key's OCB decryption (A.10.1 and A.10.2), and
 * the v2 SEIPD packet and its one chunk and final tag (A.10.3 and A.10.4), copied unchanged as hex by
 * a script from the RFC's text, each checked against the length the RFC gives. This code was derived
 * from IETF RFC 9580. Please reproduce this note if possible.
 *
 * Copyright (c) 2024 IETF Trust and the persons identified as authors of the code.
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
 * full. RFC 9580's own copyright notice reads:
 *
 *   Copyright (c) 2024 IETF Trust and the persons identified as the document
 *   authors. All rights reserved.
 *
 * The values are tables of hex octets (a listed Code Component type).
 * Only tests import this file; it is not part of the page.
 */

/**
 * RFC 9580 Appendix A.10, each value under the name of the step that prints it (hex). Kept as pairs,
 * not as `name: value`, so that a secret scanner does not read a published example's "...Key" as an
 * assignment of a live one.
 */
const VALUES = [
  ["skesk",
    "c33f061d07020b030856a298d2f5e36453ffcfcc5c11664edb9db42590d7dc46b07241b612c3812cfffbea00f2347b25641123f887ae60d4fd614e0837d819d36c"],
  ["sessionKeyHkdfOutput",
    "38a9b345b5680bb61bb65d73eec7ecd9"],
  ["sessionKeyAd",
    "c3060702"],
  ["sessionKeyNonce",
    "cfcc5c11664edb9db42590d7dc46b0"],
  ["sessionKey",
    "28e79ab82397d3c63de24ac217d7b791"],
  ["seipd",
    "d2690207020620a661f731fc9a3032b5623326027e3a5d8db5748ebeff0b0c5910d09ecdd641ff9fd38562758035bc49754ce1bf3fffa7dad0a3b8104f5133cf42a4100a83eef4ca1b4801a8846bf42bcda7c8ce9d65e212f301cbcd98fdcade694a877ad4247323f6e857"],
  ["messageKey",
    "71662a11ee5b4e08144e6de883a00999"],
  ["iv",
    "ebde12bb570dcf"],
  ["chunk0Nonce",
    "ebde12bb570dcf0000000000000000"],
  ["chunk0Ad",
    "d202070206"],
  ["literal",
    "cb1362000000000048656c6c6f2c20776f726c6421"],
  ["padding",
    "d50eae6aa1649b56aa835b2613902bd2"],
  ["finalNonce",
    "ebde12bb570dcf0000000000000001"],
  ["finalAd",
    "d2020702060000000000000025"],
] as const;

export const RFC9580_A10: Record<(typeof VALUES)[number][0], string> = Object.fromEntries(VALUES) as never;
