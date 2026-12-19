/**
 * Checklist row 4.4g.49: rustls 0.23.49 with rustls-graviola 0.4.6's CryptoProvider writes the ClientHello /tls's group
 * choice gives its rustls client with the aws-lc-rs provider's default groups (`rustls-aws-lc-rs`). The model has no
 * client of its own for graviola, and needs none: rustls-graviola's ALL_KX_GROUPS (src/kx.rs at 0.4.6) lists
 * X25519MLKEM768, P-384, X25519 and P-256, the groups and order of aws-lc-rs's DEFAULT_KX_GROUPS in rustls 0.23.49, and
 * the key shares are chosen by rustls's own default selector, PostQuantumAndClassical, whichever provider it runs on.
 * tools/graviola's graviola-hello writes the ClientHello into a buffer (the CI job graviola), and the page's own reader
 * reads it back as groupChoiceMatchesRustls.test.ts reads rustls's: the groups in "supported_groups", in order, and the
 * groups and lengths of the key shares in "key_share" must be the profile's.
 *
 * Runs only with GRAVIOLA_HELLO_JSON set to that tool's output, [{"provider": "graviola", "client_hello": hex}];
 * GRAVIOLA_PROFILE names another profile of the model for the job's negative control.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CLIENTS, NAMED_GROUPS, type NamedGroupName } from "./groupChoice";
import { EXTENSION, extension, readClientHello, readClientKeyShare } from "./messages";

const PATH = process.env.GRAVIOLA_HELLO_JSON ?? "";
const PROFILE = process.env.GRAVIOLA_PROFILE ?? "rustls-aws-lc-rs";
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

describe.skipIf(!PATH)(`rustls 0.23.49 with graviola 0.4.6's provider writes the ${PROFILE} client's ClientHello`, () => {
  it("has the profile's supported_groups, key shares and share lengths", () => {
    const hellos = JSON.parse(readFileSync(PATH, "utf8")) as { provider: string; client_hello: string }[];
    expect(hellos.map((h) => h.provider)).toEqual(["graviola"]);
    const ch = readClientHello(Uint8Array.from(Buffer.from(hellos[0].client_hello, "hex")));
    const groups = extension(ch.extensions, EXTENSION.supportedGroups);
    const shares = extension(ch.extensions, EXTENSION.keyShare);
    expect(groups, "supported_groups").toBeDefined();
    expect(shares, "key_share").toBeDefined();
    const want = CLIENTS.find((c) => c.id === PROFILE)!;
    expect(readSupportedGroups(groups!).map(named)).toEqual(want.supportedGroups);
    const entries = readClientKeyShare(shares!);
    expect(entries.map((e) => named(e.group))).toEqual(want.keyShares);
    for (const e of entries) expect(e.share.length, named(e.group)).toBe(SHARE_BYTES[named(e.group) as NamedGroupName]);
    expect(want.reusesHybridClassicalKey, "the profile reuses no key").toBeUndefined();
  });
});
