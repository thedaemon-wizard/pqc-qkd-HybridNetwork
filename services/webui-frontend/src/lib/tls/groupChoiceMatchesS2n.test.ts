/**
 * Checklist row 4.4g.25: the two s2n-tls clients of groupChoice.ts are what s2n-tls 1.7.15 sends. groupChoice.ts reads
 * them from s2n-tls's source; here s2nc, built in the CI job tls-demo from s2n-tls 1.7.15 and AWS-LC 5.15.0
 * (submodules/s2n-tls, submodules/aws-lc), sends a ClientHello under each policy to tools/s2n-tls/client_hello_capture.py,
 * and the page's own ClientHello reader reads it: the groups in "supported_groups", in order, and the groups and
 * lengths of the key shares in "key_share" must be the profile's, and whether the x25519 share is the last 32 bytes of
 * the X25519MLKEM768 share (the same X25519 key, which RFC 9954 allows and RFC 9846 section 4.3.8 does not) must be what
 * the profile's reusesHybridClassicalKey says.
 *
 * Runs only with S2N_HELLO_JSONL set to the capture's output: one {"profile", "client_hello"} line per policy.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CLIENTS, NAMED_GROUPS, type NamedGroupName } from "./groupChoice";
import { EXTENSION, extension, readClientHello, readClientKeyShare } from "./messages";

const PATH = process.env.S2N_HELLO_JSONL ?? "";
const NAME_OF = new Map<number, NamedGroupName>(
  (Object.entries(NAMED_GROUPS) as [NamedGroupName, number][]).map(([name, code]) => [code, name]));
const named = (code: number) => NAME_OF.get(code) ?? `0x${code.toString(16).padStart(4, "0")}`;
/** The key_exchange lengths RFC 10024 and RFC 8446 give (the hybrid: ML-KEM-768's encapsulation key, then X25519's share). */
const SHARE_BYTES: Partial<Record<NamedGroupName, number>> = { X25519MLKEM768: 1184 + 32, x25519: 32, secp256r1: 65, secp384r1: 97 };

/** NamedGroupList: named_group_list<2..2^16-1>, each a 2-byte NamedGroup (RFC 9846 section 4.3.7). */
function readSupportedGroups(data: Uint8Array): number[] {
  const length = (data[0] << 8) | data[1];
  if (length + 2 !== data.length || length % 2 !== 0) throw new Error("supported_groups is not one even-length vector");
  const out: number[] = [];
  for (let i = 2; i < data.length; i += 2) out.push((data[i] << 8) | data[i + 1]);
  return out;
}

const PROFILES = ["s2n-tls-cloudfront-2019", "s2n-tls-default-pq"] as const;

describe.skipIf(!PATH)("groupChoice's s2n-tls clients are what s2n-tls 1.7.15's s2nc sends", () => {
  const hellos = PATH ? readFileSync(PATH, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { profile: string; client_hello: string }) : [];

  it.each(PROFILES)("%s: the ClientHello has the profile's groups, shares, share lengths and reuse", (profile) => {
    const hello = hellos.find((h) => h.profile === profile);
    expect(hello, `no ClientHello for ${profile}`).toBeDefined();
    const ch = readClientHello(Uint8Array.from(Buffer.from(hello!.client_hello, "hex")));
    const want = CLIENTS.find((c) => c.id === profile)!;
    expect(readSupportedGroups(extension(ch.extensions, EXTENSION.supportedGroups)!).map(named)).toEqual(want.supportedGroups);
    const entries = readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!);
    expect(entries.map((e) => named(e.group))).toEqual(want.keyShares);
    for (const e of entries) expect(e.share.length, named(e.group)).toBe(SHARE_BYTES[named(e.group) as NamedGroupName]);
    const hybrid = entries.find((e) => named(e.group) === "X25519MLKEM768");
    const x25519 = entries.find((e) => named(e.group) === "x25519");
    if (hybrid && x25519) {
      const reused = Buffer.from(hybrid.share.subarray(hybrid.share.length - 32)).equals(Buffer.from(x25519.share));
      expect(reused, "x25519 share = the hybrid's X25519 part").toBe(want.reusesHybridClassicalKey === true);
    } else {
      expect(want.reusesHybridClassicalKey, "a profile without both shares cannot reuse").toBeUndefined();
    }
  });
});
