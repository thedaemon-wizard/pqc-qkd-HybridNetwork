/**
 * A dated copy of a real checkpoint: what sum.golang.org, the checksum database Go's go command checks modules against,
 * served at https://sum.golang.org/latest on 25 December 2026, and the two keys Go's own source checks it with. /ca
 * verifies it with mtcNote.ts (checklist rows 4.4h.126 and 4.4h.127). The page fetches nothing, so the log has grown since.
 *
 * The keys are copied from src/cmd/go/internal/modfetch/key.go of the Go source at
 * f5502b774a978526436e7e00b1ddcdd37467d183 (the tag go1.27.5; the file is the same at go1.28rc1), whose comments say:
 * the ML-DSA-44 key is "required alongside Ed25519 for post-quantum security", in use since Go 1.28 and backported to
 * Go 1.27.5 and 1.26.12, and each key verifies on its own, one after the other, all of them having to pass.
 *
 * Copyright 2009 The Go Authors.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 *    * Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *    * Redistributions in binary form must reproduce the above
 * copyright notice, this list of conditions and the following disclaimer
 * in the documentation and/or other materials provided with the
 * distribution.
 *    * Neither the name of Google LLC nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
import { openCheckpointNote, parseVerifierKey, type NoteResult } from "./mtcNote";

/** When the copy was fetched (the server's Date header). */
export const GO_CHECKPOINT_FETCHED = "2026-12-25 13:53:23 UTC";

const ED25519_VKEY = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8";
const MLDSA44_VKEY =
  "sum.golang.org+c987407f+BjyK38Wvx91l/CPqPVRHgDgf+rabx7zGT36P7NdCmNXM6+rCZk6v9WdNxHntHWHwZAB5lDBTv3uxgOl8mpeDbKX/" +
  "VXY991yo62slcnoNhfjIR6gT5oxK2KxOwZMDeLPhvh+G0Ny8ehSKrRvZYZ2XNZUvEUmN/jU++vV+/Ts035az2yRTt4s0Io1LKK+tvfQ22T6734wP" +
  "EDrV1ZcPwQv9kADPjQn/FxUowpn3OMdmQP0IG0rfhZEXCoG84/xd0ayEOl8nldLxfLsPxXbN2QbRKRiDj4A44F+BuaoxAd8WHtt51U7ilFG5QMn2" +
  "3Vgmx2DBnG47TWo2RRCdpWax88SQEmMYJHP1t7n7ktqBNWstR3G90hYoVYuX9cxOcjy+p2aUHTtCAvQ+MKGJX3q5eOnHipOfI7sLCI8IC3QeTwVl" +
  "d5nXqXe/6OH+txkT1OASnZuHQHI81J8HresXzyszoINLcRDPFRUpan9Q1hZFpn0luDhA1x2jmby5Y7Gl7wHM/xACBy3GRI2XRwJQhnaEOLJS6cuA" +
  "p4SYyjyK835rlHMqfJOx6qm/Qy2TBhaDiyS9r+JH3nKb+xVVn6rGL+38XN7uNVPnjQMKcwv3d5uNuRtuozRUTeEQ1DvVJn18iT6tq8pae6CIQCbu" +
  "2aIinDD5WaKylu7hy4DZDzZEhZwzzliTsNL2tIdApwTwF/k2D6/Q1KvV/xdxBkMn+Q8vTbX9ls30vdDrqnGDpdlxVY3dNJBNsVzA5PrpSlaSnNBl" +
  "xS8ZXM1xJA+HYzqHXxY6rVxL3Sd4A83htY3vAPF00JdFqvI7NUMmAyoIE0Bpa0rWlcoW/6+AO30z0B3GGnAMiz/j99ZdfD6bOktFDs+ARSqI22hF" +
  "e7kUR7lpjYe7dGV/0LlOBODY6d+8zQ/4c1PujCsngXPteB2iyxWiBzcpFIXl+MRSPUC4QWLMuiyz6+6h5ldC0Ojkfoi+Xrrdnywjmfc3IxWVxIio" +
  "Ol6EepIJ8Eu/y4YL2Bw4VlFiJCMeMOboBEQbkf2VI90K+u8CC6KHwg4QPIa3HSChFtvQJemiT9RyiR6bXJLNtY15HhSLsxLCxwgvtcUP5U7i5xiM" +
  "+f4SrXykb7fCbCKOu9BidtYHsiDKfu6xKnopDSpCP4qv+eo38lfyJx1hqXhwH3Wlp+GAX2tTkFlhcIkhRSwrMN86OFuRMsMhPLVGuVNJM8knVMmI" +
  "DKrneM5J05H4gCzzFGKg9ybW+3sZGLHw4bCphv4qI+QxE3OqQ7jhtmor4mZi2RVerllNHbGkqeBXUuEYry+ibkhyGT6+VnF11+EIiFq0KJK7JuDQ" +
  "OC/916vHbLQrSAQOG5eci5sb+tUodS3ISLnKCYMVzPbjRYfU2f1N0XrWZGsxb4UXeAm7YVBQMvXiJQY7krMXFURBc+6KuN4/VBNjgjZIj+XhG78E" +
  "jKni4wLiAn1SGV0AQQyhSrjjkSRu8C3tLmxRKmsqyepm/GAQdAGO6+M43eER2JwDgGQLXGUdF3WZ/ziBkIaTGE2mp84yXdeFjqArBQ8TPtdwwCHy" +
  "vpx7MuFd2IZRx1K/oFX9JwWOkcE1N7V3tXpKZKwcar715OdvGYKDQlcqz7uZRgjU+LRv4FqEjTmRccsYX52nkhYNXHOYyAdODq1SkFErCYwIpf+H" +
  "xaJRWDG/ovO8nUnYB6umC/vnJ4KUoFRxFtflXquGP6EwsEQAamWlWXsgvd3vsEkpT7UB+N4TGfL9Z7yLydgU2LaKunwRAtA=";

/** The base64 of the two signature lines, each a key ID, then the signature (the ML-DSA-44 one after an eight-byte time). */
const ED25519_SIGNATURE = "Az3grgnO/XP4/nmp5ZyZryjJC4GBIcQydw3K2dZE9ugj8s7+siyWD+Y8Od+YbqfZYW98LzIAOx0IQ75/03Iyca9JXQ0=";
const MLDSA44_SIGNATURE =
  "yYdAfwAAAABrLnVOxBJV8N4LzjFVCDjBiXSISj8pOaXb4o2Zev4mhVjTOKoJqxtyco3NHLcy4OWARLGfVvepGM3HNQl63wit1XHOg3XgmIhTZOAq" +
  "SCCnWVlF3rr0W2BFEPZpzKa6BZnZCqWv0AoMkGKSV1tycapLLWnRF8sxHUvPENu7xHJrH3IdbpoH37HhK/ac3s32WUCwkyFkAPc4y1nQVzSrm4ae" +
  "Y47HldpWQ//hdNDF30xUwIFDzjn5tPljguhzZeLDHPnj9TQxxOK2EafbT+p0q25yLqFeaj4BRqSAWAue6Tdh+6MsjyS3GvO6F9logzNn+Eh8olr+" +
  "7AaQBTugYPM/UJMHcCwZfwb9aOTB9aHCisO1XuFm9sYG+ZKzXHhZDCWeDsEXv3cHmNbseN3wCRWVtDa5kEfkfZw3y+nK0pdDDHPeoJNoLhNbAtU5" +
  "VLagHRsmwOmMeks0czlcRbO1RrIF4BVakLuAfq6y3BLjopfoFRbPjEgv3jALDpN2Farjtk11Rhth/YcJEAVBGL9L4obroeOuIFPap2tb3W+N0KnP" +
  "IfYT/EkRJaQxfa6EbSPMwB4WyYjU7L9os8Ipzjnf84v5NX8vjVICMDakPurC0FucK2TP8GBCNccvA3y4trZETbexjL4d3tpxqLDKHA60UvEXlnWR" +
  "4tzcaITmc43DZFtrivG22dx1qCHTF9w9dA3hO58u3dTgXkxjXAA9t8mYL6Xo43v8jYpJnKD46+IHU0ddKLXtzpUmUjrDU4IbpZ6A5nFimhE7bUzM" +
  "8U7m8mfR3apSdHhluoYyd5oDoyPKdfrjW3l+HHlDYQT6mkMQZ458hHcHnMACDSQKkuqvwVqdjXMlLJ9AUtbRALS+bkcg6LzW+X6QECjjHr5mhvbk" +
  "5854/Q7yAncU76mcEDslkp4xlJ34HIxnPqNcOims14gQ0K1OEgf4Hf91KYJJ/UAYgk2C+HZwwXfvXTm6RQZ3J3EVrTenx/hGO0wT0qY7WT+En0Zs" +
  "rBqLdzE+EZRXPih6U0hGJ/0i0IqeVC9YwkpwNMkP4yFszhxecZHb8dp8M7FbejnmaKcFlUdPlw8ptxxRG1aAGX0dfbgwYwuwrivqe7JbHrMM7+Dv" +
  "z9xSTnTBuuIlgKmFjnvFjBm4AnIMYOOHbrEgGG82atao8tvKfnrb8DV1eSRonPnvkEpLTZAOARPjgZfKqUsVyfj2vqsqPvtZM4OTXsYznzUn29Nw" +
  "fM0g3S0e/SZ62FfKRpJ792kfkm7CZrYIRVpyqEnx5JGkK9IwNdDJNgxsvWl7BWi81ACKoQqaA7imp7vJh1RUwYa9uyptJUvu0mddpL2AmfjPU9i9" +
  "aELgXXCY+ZMsUrU6sGAsElZ8RPupasNsqJPtITzt1zsdKr7KAosYeIxULmUKzXZmZSUfMmwZ2HiKA034rm46wWiXBzkZE09/JdbDjw/SSeqc7Maa" +
  "Bkx39dzfMNkvTlJgHyN3tcYdG1P+nV8Cm++hpBfA/zScfj7ZXn7QymlH6835gF5e8eeLVmpHNsNkrWuvw4sVUx/M6Z+JCnWN/lFW0nc3JQg6UZ2a" +
  "ofxsAshc9vsV2AYQ+7EC2lYUoYInCTd2FOvUhJ+u/OcyVT6Tfbaxr4/hF2UR1JkDoO0oBbx4TIsp/ruIOFTPbhKOoob14CP47JoxAqq+EZ3S9FtJ" +
  "8PTpivNEd7yv2kIcSX5s+Krdvt2Pkn1qJiUNEA6mXmqR1SpeZENf044UpMdpaq982eP46e46Wkc9zvADZ+5X6xkwaPqeIEjrA4aJHPQr6NerEe8s" +
  "ux8+TDdl4zkYSzBWh/VSpDmTcDb0Y9l/U/SRecjKH4XbNDtwm4jyxnO+WNiu045aXlkE0l0+qBbw2Mys3yvGkaeoEhZ4DXuMZu07fk9tgFcVhCrX" +
  "j8pLx4X0sXWjViTPqaZV1zBb5LUjTKz3MH5/RfGPlI8ra7KriSw4AzWPS+Q/2y1Ak21Kptns/jAEK+tTPmnNrSgNmJLIHhqzX/EMix70hg3tlFQ3" +
  "dtC9ihIok9LVIDaTXgsLRjJSUk8lxcrr82zpuEPW9aBxNg7EpckvTR6KEgcWZTchRWYFcI2P4+uHOHl5G4Y8ZlAIfKsy+qytKnkmQpq4b5YBtZb7" +
  "vIN0cJv8ChNl1iLoO+mQ6gO7q8sCwtyNvNuMyVnRsCe1Cv5q49OIxUsEutXZehAIlKCpF75f+6buC+IXhXUPXi/9W/HEtXAhhhu6YXLQNy0uRFd7" +
  "/Jnv/ijwE3PT0bML6Bj1JK0CE1Aeg1qRiY8yyKTk5y7/8/drtVFLSWNg/QkGd99jSRBO/sfBs0gdYGP5v/9Hz0ooEeis3qEojhTi3BUnOsLk69+o" +
  "9i0TdG01XkMg1PvoDygx1xoUavF4zOSnB6jjZPP4wpinzx0zX3rP4EmVTBLZ3cT0iYuLICaYoe53jVKk6/q6MSDGYDCCWBhfn29cTedWehGr78bj" +
  "evf5f/u2zQsf1DkDeFmjHBNLszuDlPBWM7J5qXfOrJXl+gj5itTNWYeB3zGwGmkxc4ZNgt5JLb2jonD/XnF0N7X79w7wf90Jq0c3LufriyuNhduO" +
  "9hy//cwWGDTSf4f8lfCY8DdQR3Wk7B4EHdqSJPZ133Y4GhSj+Xc7seoPBCv/7QYBRVUg7sEVycLtSVdx9nmTQBHjhLcHLyIxnDotjg7nXgo+TESw" +
  "c25Yz7hdVUKpRqPGnknWGCjGIvx5aRPAl2NCpbnJdMjqK063alh4X2ML/qq0Lcx1DLxPPRqhpPD3Fa6RFsmD69YgLFgPlLxp69S7XM2/g4Wfeo7K" +
  "pD6kJy2Mj+Qr9cyZPFxDspriaJZBMImc344zWy4/t5fhJBVwcV2R+cjWBzmlgrPdXtFPPJz4xije76uP1XMEQa4Kgosa3OgkVpzyZiL0Q03lRWJj" +
  "Xst+6TsvBNO7vJA2PlB0/rebebxzyoYTAS0EGThoW85oXD4sMuEOazESsASvd8EBwTdxtOOi0HvMzRsDf7nNfUk2/i8Ub5TMHP/sRjLByTdvhD4h" +
  "dE+E2Cd5u7UA3DgPbPH2bI0/Cf5psMlq8OLaA2LS6diPSkg4ala79crRdtuJF13i93Sil771A+69cDZlIzjkWHqud4YshfdiakQRfnYgz28GDBcp" +
  "MDpSe5qgqq25xMni6wgeHyQnLDU9P1BkboCHm6ClsvAGFzFJTVdobpyrssX2EBYrXF94kMbZ3PH3AAAAAAAAAAAAAAAAAAAAAAAAABEkMT0=";

/** The checkpoint as served, 3452 bytes. */
export const GO_CHECKPOINT = `go.sum database tree
74850207
ozpTFQ2g8aX/+bA2T/QP9GGnnxYEy0VnzWFfEbGvbHY=

\u2014 sum.golang.org ${ED25519_SIGNATURE}
\u2014 sum.golang.org ${MLDSA44_SIGNATURE}
`;

/** The two keys, the newer first, as key.go lists them and the go command checks them. */
export const GO_KEYS = [
  { label: "ML-DSA-44", vkey: MLDSA44_VKEY },
  { label: "Ed25519", vkey: ED25519_VKEY },
] as const;

/** The checkpoint with the last digit of its tree size one higher: 74850208 for 74850207. */
export function changeOneDigit(note: string): string {
  return note.replace("\n74850207\n", "\n74850208\n");
}

/** The note opened with each key on its own, as the go command does; it takes the record only if every key passes. */
export function readWithGoKeys(note: string): { label: string; result: NoteResult }[] {
  return GO_KEYS.map(({ label, vkey }) => ({ label, result: openCheckpointNote(note, [parseVerifierKey(vkey)!]) }));
}
