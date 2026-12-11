/*
 * Known answers from RFC 8448, "Example Handshake Traces for TLS 1.3" (January
 * 2019), Section 3, "Simple 1-RTT Handshake": the two X25519 key pairs, the
 * handshake messages and every secret, key and IV the trace prints, copied
 * unchanged as hex by a script from the RFC's text, each checked against the
 * length the RFC gives. This code was derived from IETF RFC 8448. Please
 * reproduce this note if possible.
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
 * RFC 8448 Section 3, each value under the name of the step that prints it (hex). Kept as pairs,
 * not as `name: value`, so that a secret scanner does not read a published example's
 * "...Secret" or "...Key" as an assignment of a live one.
 */
const VALUES = [
  ["clientPrivateKey",
    "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005"],
  ["clientPublicKey",
    "99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c"],
  ["clientHello",
    "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001"],
  ["earlySecret",
    "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"],
  ["serverPrivateKey",
    "b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e"],
  ["serverPublicKey",
    "c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f"],
  ["serverHello",
    "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304"],
  ["emptyTranscriptHash",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["derivedInfo",
    "00200d746c733133206465726976656420e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["derivedForHandshake",
    "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"],
  ["sharedSecret",
    "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"],
  ["handshakeSecret",
    "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"],
  ["transcriptHashToServerHello",
    "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"],
  ["clientHandshakeTrafficInfo",
    "002012746c7331332063206873207472616666696320860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"],
  ["clientHandshakeTrafficSecret",
    "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"],
  ["serverHandshakeTrafficSecret",
    "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"],
  ["derivedForMain",
    "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4"],
  ["mainSecret",
    "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"],
  ["serverHandshakeKey",
    "3fce516009c21727d0f2e4e86ee403bc"],
  ["serverHandshakeIv",
    "5d313eb2671276ee13000b30"],
  ["encryptedExtensions",
    "080000240022000a00140012001d00170018001901000101010201030104001c0002400100000000"],
  ["certificate",
    "0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de10000"],
  ["certificateVerify",
    "0f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea20d53dfacd42f74f3"],
  ["serverFinishedKey",
    "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8"],
  ["serverVerifyData",
    "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718"],
  ["serverFinished",
    "140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718"],
  ["transcriptHashToServerFinished",
    "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13"],
  ["clientApplicationTrafficSecret",
    "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"],
  ["serverApplicationTrafficSecret",
    "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"],
  ["exporterSecret",
    "fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50"],
  ["serverApplicationKey",
    "9f02283b6c9c07efc26bb9f2ac92e356"],
  ["serverApplicationIv",
    "cf782b88dd83549aadf1e984"],
  ["clientHandshakeKey",
    "dbfaa693d1762c5b666af5d950258d01"],
  ["clientHandshakeIv",
    "5bd3c71b836e0b76bb73265f"],
  ["clientFinishedKey",
    "b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4"],
  ["clientVerifyData",
    "a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61"],
  ["clientFinished",
    "14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61"],
  ["clientApplicationKey",
    "17422dda596ed5d9acd890e3c63f5051"],
  ["clientApplicationIv",
    "5b78923dee08579033e523d9"],
  ["transcriptHashToClientFinished",
    "209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d"],
  ["resumptionSecret",
    "7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c"],
  ["newSessionTicket",
    "040000c90000001efad6aac502000000b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785abc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934ae4d3570008002a000400000400"],
] as const;

export type Rfc8448Name = (typeof VALUES)[number][0];
export const RFC8448_SECTION3: Record<Rfc8448Name, string> = Object.fromEntries(VALUES) as Record<Rfc8448Name, string>;
