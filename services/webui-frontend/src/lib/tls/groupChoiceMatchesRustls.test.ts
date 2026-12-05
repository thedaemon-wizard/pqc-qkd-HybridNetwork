/**
 * Checklist row 4.4g.20: the two rustls clients of groupChoice.ts are what rustls 0.23.48 writes. groupChoice.ts reads
 * them from rustls's source; here rustls itself writes a ClientHello with each provider's default groups
 * (tools/rustls-hello, built in the CI job tls-demo) and the page's own ClientHello reader reads it back: the groups in
 * "supported_groups", in order, and the groups and lengths of the key shares in "key_share" must be the profile's.
 *
 * Runs only with RUSTLS_HELLO_JSON set to that tool's output: [{"provider": "aws-lc-rs" | "ring", "client_hello": hex}].
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CLIENTS, NAMED_GROUPS, type NamedGroupName } from "./groupChoice";
import { EXTENSION, extension, readClientHello, readClientKeyShare } from "./messages";

const PATH = process.env.RUSTLS_HELLO_JSON ?? "";
const NAME_OF = new Map<number, NamedGroupName>(
  (Object.entries(NAMED_GROUPS) as [NamedGroupName, number][]).map(([name, code]) => [code, name]));
const named = (code: number) => NAME_OF.get(code) ?? `0x${code.toString(16).padStart(4, "0")}`;

/** The key_exchange lengths RFC 10024 (the hybrid: ML-KEM-768's encapsulation key, then X25519's share) and RFC 8446 give. */
const SHARE_BYTES: Partial<Record<NamedGroupName, number>> = {
  X25519MLKEM768: 1184 + 32, x25519: 32, secp256r1: 65, secp384r1: 97,
};

/** NamedGroupList: named_group_list<2..2^16-1>, each a 2-byte NamedGroup (RFC 9846 section 4.3.7). */
function readSupportedGroups(data: Uint8Array): number[] {
  const length = (data[0] << 8) | data[1];
  if (length + 2 !== data.length || length % 2 !== 0) throw new Error("supported_groups is not one even-length vector");
  const out: number[] = [];
  for (let i = 2; i < data.length; i += 2) out.push((data[i] << 8) | data[i + 1]);
  return out;
}

const PROVIDERS = [
  { provider: "aws-lc-rs", profile: "rustls-aws-lc-rs" },
  { provider: "ring", profile: "rustls-ring" },
] as const;

describe.skipIf(!PATH)("groupChoice's rustls clients are what rustls 0.23.48 writes", () => {
  const hellos = PATH ? (JSON.parse(readFileSync(PATH, "utf8")) as { provider: string; client_hello: string }[]) : [];

  for (const { provider, profile } of PROVIDERS) {
    it(`the ${provider} provider's ClientHello has the ${profile} profile's groups, shares and share lengths`, () => {
      const hello = hellos.find((h) => h.provider === provider);
      expect(hello, `no ClientHello for ${provider}`).toBeDefined();
      const ch = readClientHello(Uint8Array.from(Buffer.from(hello!.client_hello, "hex")));
      const groups = extension(ch.extensions, EXTENSION.supportedGroups);
      const shares = extension(ch.extensions, EXTENSION.keyShare);
      expect(groups, "supported_groups").toBeDefined();
      expect(shares, "key_share").toBeDefined();
      const want = CLIENTS.find((c) => c.id === profile)!;
      expect(readSupportedGroups(groups!).map(named)).toEqual(want.supportedGroups);
      const entries = readClientKeyShare(shares!);
      expect(entries.map((e) => named(e.group))).toEqual(want.keyShares);
      for (const e of entries) expect(e.share.length, named(e.group)).toBe(SHARE_BYTES[named(e.group) as NamedGroupName]);
    });
  }
});
