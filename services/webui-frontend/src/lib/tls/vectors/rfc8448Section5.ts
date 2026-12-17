/*
 * Known answers from RFC 8448, "Example Handshake Traces for TLS 1.3" (January
 * 2019), Section 5, "HelloRetryRequest": the handshake in which the client's
 * first ClientHello carries an X25519 share, the server answers with a
 * HelloRetryRequest for P-256 and a cookie, and the client retries. The client's
 * X25519 key pair, both ClientHellos, the HelloRetryRequest, the two P-256 key
 * pairs, the ServerHello, EncryptedExtensions, Certificate, CertificateVerify,
 * both Finished messages and every secret, traffic key and IV the trace prints,
 * copied unchanged as hex by a script from the RFC's text, each checked against
 * the length the RFC gives. This code was derived from IETF RFC 8448. Please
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
 * RFC 8448 Section 5, each value under the name of the step that prints it (hex). The trace labels the HelloRetryRequest
 * "ServerHello", the message type it shares with one; it is helloRetryRequest here. Kept as pairs, not as `name: value`, so
 * that a secret scanner does not read a published example's "...Secret" or "...Key" as an assignment of a live one.
 */
const VALUES = [
  ["clientX25519PrivateKey",
    "0ed02f8e8117efc75ca7ac32aa7e34eda64cdc0ddad154a5e85289f959f63204"],
  ["clientX25519PublicKey",
    "e8e8e3f3b93a25ed97a14a7dcacb8a272c6288e585c6484d05262fcad062ad1f"],
  ["clientHello1",
    "010000b00303b0b1c5a5aa37c5919f2ed1d5c6fff7fcb7849716945a2b8cee9258a346677b6f000006130113031302010000810000000b0009000006736572766572ff01000100000a00080006001d00170018003300260024001d0020e8e8e3f3b93a25ed97a14a7dcacb8a272c6288e585c6484d05262fcad062ad1f002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001"],
  ["helloRetryRequest",
    "020000ac0303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c001301000084003300020017002c0074007271dcd04bb88bc3189119398a00000000eefafc76c146b823b096f8aacad365dd0030953f4edf625636e5f21bb2e23fcc654b1b5b40318d10d137abcbb87574e36e8a1f025f7dfa5d6e50781b5eda4aa15b0c8be778257d16aa3030e9e7841dd9e4c0342267e8ca0caf571fb2b7cff0f934b0002b00020304"],
  ["clientP256PrivateKey",
    "ab5473467e19346ceb0a0414e41da21d4d2445bc3025afe97c4e8dc8d513da39"],
  ["clientP256PublicKey",
    "04a6da7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f0151812677c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780"],
  ["clientHello2",
    "010001fc0303b0b1c5a5aa37c5919f2ed1d5c6fff7fcb7849716945a2b8cee9258a346677b6f000006130113031302010001cd0000000b0009000006736572766572ff01000100000a00080006001d001700180033004700450017004104a6da7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f0151812677c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002c0074007271dcd04bb88bc3189119398a00000000eefafc76c146b823b096f8aacad365dd0030953f4edf625636e5f21bb2e23fcc654b1b5b40318d10d137abcbb87574e36e8a1f025f7dfa5d6e50781b5eda4aa15b0c8be778257d16aa3030e9e7841dd9e4c0342267e8ca0caf571fb2b7cff0f934b0002d00020101001c00024001001500af00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"],
  ["earlySecret",
    "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"],
  ["serverP256PrivateKey",
    "8c510601f9765bfb8ed693449a48989859b5cfa879cb9f5443c41c5ff10634ed"],
  ["serverP256PublicKey",
    "04583e054b7a66672ae020ad9d2686fcc85b5ad41a134a0f03ee72b893052bd85b4c8de6776f5b04ac07d83540eab3e3d9c547bc6528c4317d294686093a6cad7d"],
  ["serverHello",
    "020000770303bb341d847fd789c47c387172dc0c9bf147fccacb5043d86ca4c598d3ff571b9800130100004f003300450017004104583e054b7a66672ae020ad9d2686fcc85b5ad41a134a0f03ee72b893052bd85b4c8de6776f5b04ac07d83540eab3e3d9c547bc6528c4317d294686093a6cad7d002b00020304"],
  ["emptyTranscriptHash",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["derivedInfo",
    "00200d746c733133206465726976656420e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["derivedForHandshake",
    "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"],
  ["sharedSecret",
    "c142ce13ca11b5c2233652e63ad3d97844f1621fbfb9de69d547dc8fedeabeb4"],
  ["handshakeSecret",
    "ce022e5e6e81e50736d773f2d3adfce8220d049bf510f0dbfac927ef4243b148"],
  ["transcriptHashToServerHello",
    "8aa8e828ec2f8a884fec95a3139de01c15a3daa7ff5bfc3f4bfcc21b438d7bf8"],
  ["clientHandshakeTrafficInfo",
    "002012746c73313320632068732074726166666963208aa8e828ec2f8a884fec95a3139de01c15a3daa7ff5bfc3f4bfcc21b438d7bf8"],
  ["clientHandshakeTrafficSecret",
    "158aa7ab8855073582b41d674b4055cabcc534728f659314861b4e08e2011566"],
  ["serverHandshakeTrafficSecret",
    "3403e781e2af7b6508da28574f6e95a1abf162de83a97927c37672a4a0cef8a1"],
  ["derivedForMain",
    "ad1cbcd3a0dc7053eeb3ed3a47901d16a9fc63a73c64beb567481a7dfb3a2cb3"],
  ["mainSecret",
    "1131545d0baf79ddce9b87f06945781a57dd18ef378dcd2060f8f9a569027ed8"],
  ["serverHandshakeKey",
    "4646bfac1712c426cd78d8a24a8a6f6b"],
  ["serverHandshakeIv",
    "c7d395c08d62f297d13768ea"],
  ["encryptedExtensions",
    "080000180016000a0008000600170018001d001c0002400100000000"],
  ["certificate",
    "0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de10000"],
  ["certificateVerify",
    "0f0000840804008033ab13d4462707231b5dcae6c8190b63d1dabc74f28c395370da0b07e5b83066d0246a31acd95df475bfd799a4a70d33ad93d3a317a9b2c0d237a5685b219e774112e391a247607d1aeff1bbd0a39f382ee1a5fe88ae99ec59228e6497e45d48ce275a6d5ef40d169fb6f9d33b052ed3dcdd6b5a48baafffbcb290128415bd38"],
  ["serverFinishedKey",
    "e7f8bb3ea4b6c30c4710b3d09c3313658117e70b097e850368e2510ca5631f74"],
  ["serverVerifyData",
    "8863e6bfb0420a927fa27f34336a70ae426e968e3eb884945b96856dba3976d1"],
  ["serverFinished",
    "140000208863e6bfb0420a927fa27f34336a70ae426e968e3eb884945b96856dba3976d1"],
  ["transcriptHashToServerFinished",
    "50f63cbf36b0dd049e7a0ba27d6455745ea2aaac54bb167f9950b2b7ce9509da"],
  ["clientApplicationTrafficSecret",
    "75ecf4b972525aa0dcd057c9944d4cd5d82671d8843141d7dc2a4ff15a21dc51"],
  ["serverApplicationTrafficSecret",
    "5c74f87df04225db0f8209c9de6429e49435fdefa7cad61864874d12f31cfc8d"],
  ["exporterSecret",
    "7c06d3ae106a3a374ace4837b3985cac67780a6e2c5c04b58319d584df09d223"],
  ["serverApplicationKey",
    "f27a5d97bd25550c4823b0f3e5d29388"],
  ["serverApplicationIv",
    "0dd631f7b71cbbc797c35fe7"],
  ["clientHandshakeKey",
    "2f1f918663d590e7421149a29d94b0b6"],
  ["clientHandshakeIv",
    "414d5485235e1a688793bd74"],
  ["clientFinishedKey",
    "81be4131fbb9b6f4471450846f74fd1e68c5224ba7c2a8677f5c53ad226fdc13"],
  ["clientVerifyData",
    "23f52fdb0709a55bd7f79b991f25484087bcfd4d4380b12326a52a28b2e368e1"],
  ["clientFinished",
    "1400002023f52fdb0709a55bd7f79b991f25484087bcfd4d4380b12326a52a28b2e368e1"],
  ["clientApplicationKey",
    "a7eb2a0525eb4331d58fcbf9f7ca2e9c"],
  ["clientApplicationIv",
    "86e8be227c1bd2b3e39cb444"],
  ["transcriptHashToClientFinished",
    "0e8b349158b855fdcd0c11dbbc4e83e43caa6e483c6c65df53151888e50165f4"],
  ["resumptionSecret",
    "09170c6d472721566f9cf99b08699daff561ec8fb22d5a32c3f94ce009b69975"],
] as const;

export type Rfc8448Section5Name = (typeof VALUES)[number][0];
export const RFC8448_SECTION5: Record<Rfc8448Section5Name, string> =
  Object.fromEntries(VALUES) as Record<Rfc8448Section5Name, string>;
