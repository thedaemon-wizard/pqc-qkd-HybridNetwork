/**
 * The external-PSK handshake /tls runs over each hybrid of RFC 10024 (pskHandshake.ts): the flight RFC 9846 gives a PSK
 * handshake, the PSK and the hybrid secret both in the schedule, each check of sections 4.3.11 and 4.3.9 at the end
 * that must make it with the alert it names, and the cases of who could compute the client's application key.
 */
import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { equalBytes, hex } from "../pki/der";
import { GROUPS, sizesOf, TlsAlert, type HybridName } from "./hybrid";
import { BINDER_LABEL, earlySecretOf, keySchedule } from "./keySchedule";
import {
  EXTENSION, extension, readClientHello, readServerHello, writeClientHello, writeServerHello,
} from "./messages";
import { LAB_PSK_IDENTITY, LAB_PSK_SENTENCE, labPsk, PSK_KE_MODE, pskKeyExchangeModes, readOfferedPsks, readPskKeyExchangeModes, readSelectedPsk } from "./psk";
import {
  checkPskServerHello, eavesdroppers, EAVESDROPPERS, PSK_GROUPS, PSK_TAMPERS, pskClientHello, pskSchedulesAgree, pskServerRespond,
  runPskHandshake,
} from "./pskHandshake";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const psk = labPsk();
const alertOf = (f: () => unknown) => {
  try {
    f();
  } catch (e) {
    return e instanceof TlsAlert ? e.alert : `not an alert: ${(e as Error).message}`;
  }
  return "no alert";
};

describe("the lab PSK", () => {
  it("is a fixed configured value: 32 bytes, the SHA-256 of a published sentence, under a fixed identity", () => {
    expect(psk.key).toHaveLength(32);
    expect(hex(psk.key)).toBe(hex(sha256(new TextEncoder().encode(LAB_PSK_SENTENCE))));
    expect(new TextDecoder().decode(psk.identity)).toBe(LAB_PSK_IDENTITY);
    expect(LAB_PSK_IDENTITY).toMatch(/^[a-z0-9-]+$/);
  });
});

describe.each(PSK_GROUPS)("a PSK handshake over %s", (group) => {
  const run = runPskHandshake(group, psk, seeded(`psk ${group}`));

  it("finishes, both ends agreeing at every step, with RFC 9846's PSK flight and no certificate", () => {
    expect(run.alert).toBeUndefined();
    expect(pskSchedulesAgree(run)).toBe(true);
    expect(run.sent.map((s) => `${s.from} ${s.name}`)).toEqual(
      ["client ClientHello", "server ServerHello", "server EncryptedExtensions", "server Finished", "client Finished"]);
    expect(run.checks.map((c) => [c.by, c.ok])).toEqual([["server", true], ["client", true], ["client", true]]);
  });

  it("offers the PSK last, with psk_dhe_ke alone and no signature_algorithms", () => {
    const ch = readClientHello(run.sent[0].bytes);
    expect(ch.cipherSuites).toEqual([0x1301]);
    expect(ch.extensions.map((e) => e.type)).toEqual([EXTENSION.supportedVersions, EXTENSION.supportedGroups, EXTENSION.keyShare,
      EXTENSION.pskKeyExchangeModes, EXTENSION.preSharedKey]);
    expect(readPskKeyExchangeModes(extension(ch.extensions, EXTENSION.pskKeyExchangeModes)!)).toEqual([PSK_KE_MODE.psk_dhe_ke]);
    const offered = readOfferedPsks(ch.extensions.at(-1)!.data);
    expect(offered.identities.map((i) => [new TextDecoder().decode(i.identity), i.obfuscatedTicketAge])).toEqual([[LAB_PSK_IDENTITY, 0]]);
    expect(offered.binders.map((b) => b.length)).toEqual([32]);
    expect(hex(offered.binders[0])).toBe(hex(run.binder.value));
    expect(run.binder.truncatedLength).toBe(run.sent[0].bytes.length - 35);
    expect(run.sent[0].share?.length).toBe(sizesOf(group).clientShare);
  });

  it("answers with its key share and the first identity", () => {
    const sh = readServerHello(run.sent[1].bytes);
    expect(sh.cipherSuite).toBe(0x1301);
    expect(readSelectedPsk(extension(sh.extensions, EXTENSION.preSharedKey)!)).toBe(0);
    expect(run.sent[1].share?.length).toBe(sizesOf(group).serverShare);
  });

  it("starts the schedule from the PSK, derives the binder key with ext binder, and takes the hybrid secret second", () => {
    const s = run.client!.schedule!;
    expect(s.steps.map((x) => x.name).slice(0, 4)).toEqual(["Early Secret", "binder_key", "derived", "Handshake Secret"]);
    expect(s.steps[0].how).toBe("HKDF-Extract(salt = 0, IKM = the 32-byte external PSK)");
    expect(s.steps[1].how).toBe(`Derive-Secret(Early Secret, "${BINDER_LABEL.external}", "")`);
    expect(hex(s.earlySecret)).toBe(hex(earlySecretOf(psk.key)));
    expect(run.client!.sharedSecret).toHaveLength(sizesOf(group).sharedSecret);
    expect(equalBytes(run.client!.sharedSecret, run.server!.sharedSecret)).toBe(true);
  });

  it("would reach other keys with the same messages and hybrid secret but no PSK", () => {
    const flight = { clientHello: run.sent[0].bytes, serverHello: run.sent[1].bytes, serverFlight: [run.sent[2].bytes, run.sent[3].bytes] };
    const without = keySchedule(run.client!.sharedSecret, flight);
    expect(hex(without.clientApplicationTrafficSecret)).not.toBe(hex(run.client!.schedule!.clientApplicationTrafficSecret));
  });
});

describe("who could compute the client's application key", () => {
  it.each(PSK_GROUPS)("over %s: only with the PSK, the ML-KEM secret and the ECDH secret together", (group: HybridName) => {
    const run = runPskHandshake(group, psk, seeded(`eaves ${group}`));
    const zeros = (n: number) => new Uint8Array(n);
    const cases = eavesdroppers(run, psk, zeros);
    expect(cases.map((c) => c.id)).toEqual(EAVESDROPPERS.map((e) => e.id));
    expect(cases.map((c) => c.same)).toEqual([false, false, false, true]);
    const guessed = eavesdroppers(run, psk, seeded(`guess ${group}`));
    expect(guessed.map((c) => c.same)).toEqual([false, false, false, true]);
    for (const c of cases) expect(c.key).toHaveLength(16);
  });

  it("has nothing to say of a run that stopped", () => {
    expect(eavesdroppers(runPskHandshake("X25519MLKEM768", psk, seeded("stopped"), "psk-binder"), psk, () => new Uint8Array(32))).toEqual([]);
  });
});

describe("each way of breaking it stops the end RFC 9846 names, with its alert", () => {
  it.each(PSK_TAMPERS.map((t) => [t.id, t.stops, t.alert] as const))("%s: the %s sends %s", (id, stops, alert) => {
    for (const group of PSK_GROUPS) {
      const run = runPskHandshake(group, psk, seeded(`${id} ${group}`), id);
      expect(run.alert, group).toMatchObject({ from: stops, alert });
      expect(run.client?.schedule, group).toBeUndefined();
      expect(run.sent.at(-1)!.name, group).toBe(stops === "server" ? "ClientHello" : "Finished");
    }
  });

  it("checks the binder only after the extension order, and names the check that failed", () => {
    const binder = runPskHandshake("X25519MLKEM768", psk, seeded("b"), "psk-binder");
    expect(binder.checks).toEqual([expect.objectContaining({ by: "server", name: "the binder validates", ok: false })]);
    const notLast = runPskHandshake("X25519MLKEM768", psk, seeded("n"), "psk-not-last");
    expect(notLast.checks).toEqual([]);
    expect(notLast.alert!.why).toMatch(/not the last extension/);
    const identity = runPskHandshake("X25519MLKEM768", psk, seeded("i"), "psk-identity");
    expect(identity.alert!.why).toMatch(/selected identity 1, past the 1/);
    const noShare = runPskHandshake("X25519MLKEM768", psk, seeded("k"), "psk-no-key-share");
    expect(noShare.alert!.why).toMatch(/no key share, which psk_dhe_ke/);
    expect(noShare.server!.sharedSecret).toEqual(new Uint8Array(32));
  });

  it("puts pre_shared_key before psk_key_exchange_modes when it is not last, the rest unchanged", () => {
    const run = runPskHandshake("X25519MLKEM768", psk, seeded("order"), "psk-not-last");
    expect(readClientHello(run.sent[0].bytes).extensions.map((e) => e.type).slice(-2)).toEqual([EXTENSION.preSharedKey, EXTENSION.pskKeyExchangeModes]);
  });

  it("with the resumption label, sends a binder the external label does not give", () => {
    const good = pskClientHello("X25519MLKEM768", psk, seeded("same"));
    const res = pskClientHello("X25519MLKEM768", psk, seeded("same"), { label: BINDER_LABEL.resumption });
    expect(hex(res.binder)).not.toBe(hex(good.binder));
    expect(res.truncatedLength).toBe(good.truncatedLength);
  });
});

describe("the server's other checks", () => {
  const random = seeded("server checks");
  const hello = pskClientHello("X25519MLKEM768", psk, random);
  const ch = readClientHello(hello.clientHello);
  const rewrite = (exts: typeof ch.extensions) => writeClientHello({ ...ch, extensions: exts });

  it("stops with missing_extension when pre_shared_key comes without psk_key_exchange_modes (RFC 9846 section 9.2)", () => {
    const without = rewrite(ch.extensions.filter((e) => e.type !== EXTENSION.pskKeyExchangeModes));
    expect(alertOf(() => pskServerRespond("X25519MLKEM768", without, psk, random))).toBe("missing_extension");
  });

  it("stops with handshake_failure when only psk_ke is offered, which it does not take", () => {
    const keOnly = rewrite(ch.extensions.map((e) => (e.type === EXTENSION.pskKeyExchangeModes ? pskKeyExchangeModes([PSK_KE_MODE.psk_ke]) : e)));
    expect(alertOf(() => pskServerRespond("X25519MLKEM768", keOnly, psk, random))).toBe("handshake_failure");
  });

  it("stops with handshake_failure for an identity it does not hold, having no certificate to answer with", () => {
    const other = { identity: new TextEncoder().encode("another-identity"), key: psk.key };
    expect(alertOf(() => pskServerRespond("X25519MLKEM768", hello.clientHello, other, random))).toBe("handshake_failure");
  });

  it("answers a good ClientHello, and the client takes the answer", () => {
    const flight = pskServerRespond("X25519MLKEM768", hello.clientHello, psk, random);
    expect(checkPskServerHello(flight.serverHello, 1, "X25519MLKEM768")).toHaveLength(sizesOf("X25519MLKEM768").serverShare);
  });

  it("is refused by the client when its suite's hash is not the PSK's", () => {
    const flight = pskServerRespond("X25519MLKEM768", hello.clientHello, psk, random);
    const sh = readServerHello(flight.serverHello);
    const sha384 = writeServerHello({ ...sh, cipherSuite: 0x1302 });
    expect(alertOf(() => checkPskServerHello(sha384, 1, "X25519MLKEM768"))).toBe("illegal_parameter");
    expect(GROUPS.X25519MLKEM768).toBe(0x11ec);
  });
});
