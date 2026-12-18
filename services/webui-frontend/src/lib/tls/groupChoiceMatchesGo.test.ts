/**
 * Checklist row 4.4g.43: the Go client of groupChoice.ts is what Go 1.27.5's crypto/tls writes. groupChoice.ts reads it
 * from Go's source (src/crypto/tls/defaults.go and handshake_client.go at go1.27.5); here Go itself, in the official
 * golang:1.27.5 image, sends a ClientHello with a default tls.Config to a listener on 127.0.0.1 (tools/go-hello, built in
 * the CI job tls-demo), and the page's own ClientHello reader reads it back: the groups in "supported_groups", in order,
 * and the groups and lengths of the key shares in "key_share" must be the profile's. The same tool sends one more
 * ClientHello under GODEBUG=tlsdemote256ecc=0, which restores Go's earlier order and shares; it is not a client of the
 * model, and is read here as what defaults.go and clientKeyShares give for that setting: X25519 and P-256 ahead of P-384
 * and P-521, and the hybrid's share with a standalone x25519 share that is its X25519 part.
 *
 * Runs only with GO_HELLO_JSON set to that tool's output:
 * [{"client": "go-default" | "go-tlsdemote256ecc-0", "go_version": "go1.27.5", "godebug": "...", "client_hello": hex}].
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CLIENTS, NAMED_GROUPS, type ClientOffer, type NamedGroupName } from "./groupChoice";
import { EXTENSION, extension, readClientHello, readClientKeyShare } from "./messages";

const PATH = process.env.GO_HELLO_JSON ?? "";
const GO_VERSION = "go1.27.5";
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

/**
 * Go 1.27.5 under GODEBUG=tlsdemote256ecc=0: curvePreferenceOrder()'s classical four become X25519, P-256, P-384 and
 * P-521 (defaults.go), and clientKeyShares sends the first group's share alone, the hybrid keeping its standalone
 * X25519 share, from the same key, as X25519 is listed (handshake_client.go).
 */
const DEMOTED: ClientOffer & { reuses: boolean } = {
  supportedGroups: ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1"],
  keyShares: ["X25519MLKEM768", "x25519"],
  reuses: true,
};

const PROFILE = CLIENTS.find((c) => c.id === "go-crypto-tls");
const CASES: { client: string; godebug: string; want?: ClientOffer & { reuses: boolean } }[] = [
  { client: "go-default", godebug: "", want: PROFILE && { ...PROFILE, reuses: PROFILE.reusesHybridClassicalKey === true } },
  { client: "go-tlsdemote256ecc-0", godebug: "tlsdemote256ecc=0", want: DEMOTED },
];

describe.skipIf(!PATH)("groupChoice's Go client is what Go 1.27.5's crypto/tls writes", () => {
  const hellos = PATH
    ? (JSON.parse(readFileSync(PATH, "utf8")) as { client: string; go_version: string; godebug: string; client_hello: string }[])
    : [];

  for (const { client, godebug, want } of CASES) {
    it(`the ${client} ClientHello (GODEBUG "${godebug}") has the expected groups, shares and share lengths`, () => {
      expect(want, "groupChoice.ts has the go-crypto-tls profile").toBeDefined();
      const hello = hellos.find((h) => h.client === client);
      expect(hello, `no ClientHello for ${client}`).toBeDefined();
      expect(hello!.go_version).toBe(GO_VERSION);
      expect(hello!.godebug).toBe(godebug);
      const ch = readClientHello(Uint8Array.from(Buffer.from(hello!.client_hello, "hex")));
      const groups = extension(ch.extensions, EXTENSION.supportedGroups);
      const shares = extension(ch.extensions, EXTENSION.keyShare);
      expect(groups, "supported_groups").toBeDefined();
      expect(shares, "key_share").toBeDefined();
      expect(readSupportedGroups(groups!).map(named)).toEqual(want!.supportedGroups);
      const entries = readClientKeyShare(shares!);
      expect(entries.map((e) => named(e.group))).toEqual(want!.keyShares);
      for (const e of entries) expect(e.share.length, named(e.group)).toBe(SHARE_BYTES[named(e.group) as NamedGroupName]);
      const hybrid = entries.find((e) => named(e.group) === "X25519MLKEM768");
      const x25519 = entries.find((e) => named(e.group) === "x25519");
      const reused = !!hybrid && !!x25519
        && Buffer.from(hybrid.share.subarray(hybrid.share.length - 32)).equals(Buffer.from(x25519.share));
      expect(reused, "an x25519 share that is the hybrid's X25519 part").toBe(want!.reuses);
    });
  }
});
