/*
 * Known answers from RFC 8448, "Example Handshake Traces for TLS 1.3" (January
 * 2019), Section 4, "Resumed 0-RTT Handshake": the handshake that resumes Section
 * 3's with the PSK its NewSessionTicket made, in psk_dhe_ke mode over X25519. The
 * two X25519 key pairs, the PSK, the ClientHello before and after its binder, the
 * binder and each secret of the schedule, the ServerHello, EncryptedExtensions,
 * EndOfEarlyData and both Finished messages, copied unchanged as hex by a script
 * from the RFC's text, each checked against the length the RFC gives. This code
 * was derived from IETF RFC 8448. Please reproduce this note if possible.
 *
 * Copyright (c) 2019 IETF Trust and the persons identified as authors of the code.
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
 * full. RFC 8448 calls it the "Simplified BSD License", the name the Trust's
 * correction of 2021-09-21 says was wrong; the text was always the one above.
 * RFC 8448's own copyright notice reads:
 *
 *   Copyright (c) 2019 IETF Trust and the persons identified as the document
 *   authors. All rights reserved.
 *
 * The trace's values are tables of hex octets (a listed Code Component type).
 * Only tests import this file; it is not part of the page.
 */

/**
 * RFC 8448 Section 4, each value under the name of the step that prints it (hex). The trace prints the binder key as
 * the "PRK" of its PSK binder step, the binder's finished key as "expanded" and the binder as "finished". Kept as pairs,
 * not as `name: value`, so that a secret scanner does not read a published example's "...Secret" or "...Key" as an
 * assignment of a live one.
 */
const VALUES = [
  ["clientPrivateKey",
    "bff91188283846dd6a2134ef7180ca2b0b14fb10dce707b5098c0dddc813b2df"],
  ["clientPublicKey",
    "e4ffb68ac05f8d96c99da26698346c6be16482badddafe051a66b4f18d668f0b"],
  ["psk",
    "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3"],
  ["earlySecret",
    "9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c"],
  ["clientHelloPrefix",
    "010001fc03031bc3ceb6bbe39cff938355b5a50adb6db21b7a6af649d7b4bc419d7876487d95000006130113031302010001cd0000000b0009000006736572766572ff01000100000a00140012001d00170018001901000101010201030104003300260024001d0020e4ffb68ac05f8d96c99da26698346c6be16482badddafe051a66b4f18d668f0b002a0000002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c0002400100150057000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002900dd00b800b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785abc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934ae4d357fad6aacb"],
  ["binderHash",
    "63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14"],
  ["binderKey",
    "69fe131a3bbad5d63c64eebcc30e395b9d8107726a13d074e389dbc8a4e47256"],
  ["binderFinishedKey",
    "5588673e72cb59c87d220caffe94f2dea9a3b1609f7d50e90a48227db9ed7eaa"],
  ["binder",
    "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d"],
  ["clientHello",
    "010001fc03031bc3ceb6bbe39cff938355b5a50adb6db21b7a6af649d7b4bc419d7876487d95000006130113031302010001cd0000000b0009000006736572766572ff01000100000a00140012001d00170018001901000101010201030104003300260024001d0020e4ffb68ac05f8d96c99da26698346c6be16482badddafe051a66b4f18d668f0b002a0000002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c0002400100150057000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002900dd00b800b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785abc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934ae4d357fad6aacb0021203add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d"],
  ["transcriptHashToClientHello",
    "08ad0fa05d7c7233b1775ba2ff9f4c5b8b59276b7f227f13a976245f5d960913"],
  ["clientEarlyTrafficSecret",
    "3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62"],
  ["earlyExporterSecret",
    "b2026866610937d7423e5be90862ccf24c0e6091186d34f812089ff5be2ef7df"],
  ["serverPrivateKey",
    "de5b4476e7b490b2652d338acbf2948066f255f9440e23b98fc69835298dc107"],
  ["serverPublicKey",
    "121761ee42c333e1b9e77b60dd57c2053cd94512ab47f115e86eff50942cea31"],
  ["serverHello",
    "0200005c03033ccfd2dec890222763472ae8136777c9d7358777bb66e91ea5122495f559ea2d00130100003400290002000000330024001d0020121761ee42c333e1b9e77b60dd57c2053cd94512ab47f115e86eff50942cea31002b00020304"],
  ["derivedForHandshake",
    "5f1790bbd82c5e7d376ed2e1e52f8e6038c9346db61b43be9a52f77ef3998e80"],
  ["sharedSecret",
    "f44194756ff9ec9d25180635d66ea6824c6ab3bf179977be37f723570e7ccb2e"],
  ["handshakeSecret",
    "005cb112fd8eb4ccc623bb88a07c64b3ede1605363fc7d0df8c7ce4ff0fb4ae6"],
  ["transcriptHashToServerHello",
    "f736cb34fe25e701551bee6fd24c1cc7102a7daf9405cb15d97aafe16f757d03"],
  ["clientHandshakeTrafficSecret",
    "2faac08f851d35fea3604fcb4de82dc62c9b164a70974d0462e27f1ab278700f"],
  ["serverHandshakeTrafficSecret",
    "fe927ae271312e8bf0275b581c54eef020450dc4ecffaa05a1a35d27518e7803"],
  ["derivedForMain",
    "e2f16030251df0874ba19b9aba257610bc6d531c1dd206df0ca6e84ae2a26742"],
  ["mainSecret",
    "e2d32d4ed66dd37897a0e80c84107503ce58bf8aad4cb55a5002d77ecb890ece"],
  ["encryptedExtensions",
    "080000280026000a00140012001d00170018001901000101010201030104001c0002400100000000002a0000"],
  ["serverFinishedKey",
    "4bb74cae7a5dc8914604c0bfbe2f0c062396883922bec8a15e2a9b532a5d392c"],
  ["serverVerifyData",
    "48d3e0e1b3d907c6acff145e16090388c77b05c050b634ab1a88bbd0dd1a34b2"],
  ["serverFinished",
    "1400002048d3e0e1b3d907c6acff145e16090388c77b05c050b634ab1a88bbd0dd1a34b2"],
  ["transcriptHashToServerFinished",
    "b0aeffc46a2cfe33114e6fd7d51f9f04b1ca3c497dab08934a774a9d9ad7dbf3"],
  ["clientApplicationTrafficSecret",
    "2abbf2b8e381d23dbebe1dd2a7d16a8bf484cb4950d23fb7fb7fa8547062d9a1"],
  ["serverApplicationTrafficSecret",
    "cc21f1bf8feb7dd5fa505bd9c4b468a9984d554a993dc49e6d285598fb672691"],
  ["exporterSecret",
    "3fd93d4ffddc98e64b14dd107aedf8ee4add23f4510f58a4592d0b201bee56b4"],
  ["endOfEarlyData",
    "05000000"],
  ["clientFinishedKey",
    "5ace394c26980d581243f627d1150ae27e37fa52364e0a7f20ac686d09cd0e8e"],
  ["clientVerifyData",
    "7230a9c952c25cd6138fc5e6628308c41c5335dd81b9f96bcea50fd32bda416d"],
  ["clientFinished",
    "140000207230a9c952c25cd6138fc5e6628308c41c5335dd81b9f96bcea50fd32bda416d"],
  ["transcriptHashToClientFinished",
    "c3c122e0bd907a4a3ff6112d8fd53dbf89c773d9552e8b6b9d56d361b3a97bf6"],
  ["resumptionSecret",
    "5e95bdf1f89005ea2e9aa0ba85e728e3c19c5fe0c699e3f5bee59faebd0b5406"],
] as const;

export type Rfc8448Section4Name = (typeof VALUES)[number][0];
export const RFC8448_SECTION4: Record<Rfc8448Section4Name, string> =
  Object.fromEntries(VALUES) as Record<Rfc8448Section4Name, string>;
