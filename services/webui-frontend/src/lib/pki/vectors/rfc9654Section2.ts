/*
 * A known answer from RFC 9654, "Online Certificate Status Protocol (OCSP) Nonce Extension" (August 2024), which
 * obsoletes RFC 8954: the example of section 2.1, an encoded Nonce extension carrying a 32-octet nonce, copied
 * unchanged from the RFC's text, its hex joined. This code was derived from IETF RFC 9654.
 * Please reproduce this note if possible.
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
 * full. RFC 9654's own copyright notice reads:
 *
 *   Copyright (c) 2024 IETF Trust and the persons identified as the document
 *   authors. All rights reserved.
 *
 * The hex is as the RFC prints it, its spaces and line breaks taken out. Only tests import this file; it is not part
 * of the page.
 */

/** Section 2.1: an encoded OCSP Nonce extension (id-pkix-ocsp-nonce) with a 32-octet nonce. */
export const RFC9654_NONCE_EXTENSION = "302f06092b0601050507300102042204" + "20dd49d4072c449da1c317bd1c1bdffe" + "dbe150312ec4cd0add18e5bd6f84bf14" + "c8";
