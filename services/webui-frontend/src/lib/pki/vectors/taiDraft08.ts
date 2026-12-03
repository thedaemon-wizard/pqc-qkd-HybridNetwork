/*
 * Known answers from draft-ietf-tls-trust-anchor-ids-08, "TLS Trust Anchor Identifiers" (an Internet-Draft of
 * 2 December 2026, work in progress): the example ID of section 4, its distinguished name in section 4.1, the
 * pattern example of section 5.3.1, the certificate properties of section 7.3's example (the CERTIFICATE PROPERTIES
 * block only; the example's two certificates are not copied) and of its empty list, and the test vectors of
 * Appendix B and B.1, copied unchanged from the draft's text, Appendix B by a script. Appendix B and B.1 are line for
 * line the same as -07's; the section 7.3 example is not, as -08 drops the property -07 numbered 2. This code was
 * derived from IETF Internet-Draft draft-ietf-tls-trust-anchor-ids-08. Please reproduce this note if possible.
 *
 * Copyright (c) 2026 IETF Trust and the persons identified as authors of the code.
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
 * full. The draft's own copyright notice reads:
 *
 *   Copyright (c) 2026 IETF Trust and the persons identified as the document
 *   authors. All rights reserved.
 *
 * Only tests import this file; it is not part of the page.
 */

/** Section 4: the example ID in its three representations. */
export const EXAMPLE_ID = { dotted: "32473.1", der: "0d0481fd5901", binary: "81fd5901" } as const;

/** Section 4.1: the distinguished name of that ID, in the syntax of RFC 4514. */
export const EXAMPLE_NAME = "1.3.6.1.5.5.7.25.3=#0d0481fd5901";

/** Section 5.3.1: the example pattern, its byte string, and the IDs it does and does not contain. */
export const PATTERN_EXAMPLE = {
  text: "32473.{123-456}.{789-}",
  bytes: "81fd5981fd597b8348861580",
  contains: ["32473.123.789", "32473.300.900", "32473.456.99999"],
  doesNotContain: ["32473.123", "32473.123.789.0", "32474.123.789", "32473.500.789", "32473.123.700"],
} as const;

/**
 * Section 7.3: the CertificatePropertyList of the example file, which encodes a trust_anchor_id property of 32473.1
 * and a trust_anchor_groups property with the patterns 2187.2.{100-200} and 32473.3.{42-}.{100-200}.
 */
export const PROPERTIES_EXAMPLE = {
  base64: "ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==",
  id: "32473.1",
  groups: ["2187.2.{100-200}", "32473.3.{42-}.{100-200}"],
} as const;

/** Section 7.3: the PEM-encoded CertificatePropertyList of a path with no properties. */
export const EMPTY_PROPERTIES = "AAA=";

/** Appendix B: patterns and the IDs they do or do not contain, in hex, with the draft's note on each. */
export const APPENDIX_B: readonly { pattern: string; patternText: string; contained: boolean; ids: readonly { hex: string; note: string }[] }[] = [
  {
    pattern: "81fd5981fd597b8348861580",
    patternText: "32473.{123-456}.{789-}",
    contained: true,
    ids: [
      { hex: "81fd597b8615", note: "32473.123.789" },
      { hex: "81fd59822c8704", note: "32473.300.900" },
      { hex: "81fd598348868d1f", note: "32473.456.99999" },
      { hex: "81fd59834881ffffffffffffffff7f", note: "32473.456.(2^64-1)" },
      { hex: "81fd59834882808080808080808000", note: "32473.456.(2^64)" },
    ],
  },
  {
    pattern: "81fd5981fd597b8348861580",
    patternText: "32473.{123-456}.{789-}",
    contained: false,
    ids: [
      { hex: "81fd597b", note: "32473.123, too few components" },
      { hex: "81fd597b861500", note: "32473.123.789.0, too many components" },
      { hex: "81fd5a7b8615", note: "32474.123.789, first component out of range" },
      { hex: "81fd5983748615", note: "32473.500.789, second component out of range" },
      { hex: "81fd597b853c", note: "32473.123.700, third component out of range" },
      { hex: "8081fd597b8615", note: "invalid ID, not minimally encoded" },
      { hex: "81fd597b8695", note: "invalid ID, component was truncated" },
    ],
  },
  {
    pattern: "81fd5981fd598280808080808080800182808080808080808003",
    patternText: "32473.{2^64+1 - 2^64+3}",
    contained: true,
    ids: [
      { hex: "81fd5982808080808080808001", note: "32473.(2^64+1)" },
      { hex: "81fd5982808080808080808002", note: "32473.(2^64+2)" },
      { hex: "81fd5982808080808080808003", note: "32473.(2^64+3)" },
    ],
  },
  {
    pattern: "81fd5981fd598280808080808080800182808080808080808003",
    patternText: "32473.{2^64+1 - 2^64+3}",
    contained: false,
    ids: [
      { hex: "81fd5902", note: "32473.2" },
      { hex: "81fd5982808080808080808000", note: "32473.2^64" },
      { hex: "81fd5982808080808080808004", note: "32473.(2^64+4)" },
    ],
  },
];

/** Appendix B.1: an ID and an invalid pattern, which the procedure of section 5.3.1 must fail on. */
export const APPENDIX_B1: readonly { id: string; idNote: string; pattern: string; why: string }[] = [
  { id: "81fd59", idNote: "32473", pattern: "81fd59", why: "The pattern is invalid with an odd number of components" },
  { id: "81fd59", idNote: "32473", pattern: "81fd", why: "The pattern is invalid with a truncated min value" },
  { id: "81fd59", idNote: "32473", pattern: "81fd5981ffff", why: "The pattern is invalid with a truncated max value" },
  { id: "00", idNote: "0", pattern: "8042", why: "The pattern is invalid because min cannot be infinity" },
];
