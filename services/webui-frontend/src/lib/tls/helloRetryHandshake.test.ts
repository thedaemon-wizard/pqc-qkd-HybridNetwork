/**
 * The handshake /tls runs through a HelloRetryRequest, with the lab's own keys: for each group the page runs, a
 * first ClientHello without a share for it, the HelloRetryRequest that asks for it, the second ClientHello and the
 * rest; both ends reach one schedule over a transcript that starts with message_hash, the server's rebuilt from its
 * cookie; and each way of breaking it stops the end RFC 9846 names, with the alert it names where it names one.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { makeMlDsaChain } from "../pki/build";
import { hex } from "../pki/der";
import { CLIENTS } from "./groupChoice";
import {
  COOKIE_LENGTH, HELLO_RETRY_RANDOM, isHelloRetryRequest, makeCookie, openCookie, readCookie, readHelloRetryRequest, secondClientHelloFault,
  supportedGroupsOf,
} from "./helloRetry";
import {
  canRun, groupName, LISTED_GROUPS, RETRY_CHECK, RETRY_GROUP_NAMES, RETRY_TAMPERS, retryCannotRun, retryClientShare, retryParts,
  retrySchedulesAgree, retryServerRespond, retryTamperApplies, runRetryHandshake, unlistedGroup, type ListedGroupName, type RetryGroupName,
  type RetryOffer,
} from "./helloRetryHandshake";
import { TlsAlert } from "./hybrid";
import { keySchedule, messageHash, transcriptHash } from "./keySchedule";
import { EXTENSION, extension, readClientHello, readClientKeyShare, readServerHello, readServerKeyShare } from "./messages";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 13, 12));
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", AT, seeded("retry chain"));
const ALL: ListedGroupName[] = [...RETRY_GROUP_NAMES];
/** A client that lists every group the page runs and sends a share for `first` alone. */
const offering = (first: RetryGroupName | null): RetryOffer => ({ supportedGroups: ALL, keyShares: first ? [first] : [] });
const SIZES: Record<RetryGroupName, [number, number, number]> = {
  X25519MLKEM768: [1216, 1120, 64], SecP256r1MLKEM768: [1249, 1153, 64], SecP384r1MLKEM1024: [1665, 1665, 80],
  x25519: [32, 32, 32], secp256r1: [65, 65, 32], secp384r1: [97, 97, 48],
};
const names = (r: { sent: { name: string }[] }) => r.sent.map((s) => s.name);

describe("the groups a retried handshake runs over", () => {
  it("are the four of the main handshake and P-256 and P-384 alone, with the registry's code points", () => {
    expect([...RETRY_GROUP_NAMES].sort()).toEqual(["SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519MLKEM768", "secp256r1", "secp384r1", "x25519"]);
    expect(LISTED_GROUPS).toMatchObject({ secp256r1: 0x0017, secp384r1: 0x0018, x25519: 0x001d, SecP256r1MLKEM768: 0x11eb,
      X25519MLKEM768: 0x11ec, SecP384r1MLKEM1024: 0x11ed });
    expect(canRun("secp521r1")).toBe(false);
    expect(canRun("MLKEM768")).toBe(false);
    expect(groupName(0x0017)).toBe("secp256r1");
    expect(groupName(0x4242)).toBe("0x4242");
  });

  it.each(RETRY_GROUP_NAMES)("%s: each end computes the same secret, with the share and secret sizes of its group", (group) => {
    const r = seeded(`exchange ${group}`);
    const client = retryClientShare(group, r);
    const server = retryServerRespond(group, client.share, r);
    const done = client.finish(server.share);
    expect([client.share.length, server.share.length, server.sharedSecret.length]).toEqual(SIZES[group]);
    expect(hex(done.sharedSecret)).toBe(hex(server.sharedSecret));
    expect(retryParts(group, "client").reduce((n, p) => n + p.length, 0)).toBe(SIZES[group][0]);
    expect(retryParts(group, "secret").reduce((n, p) => n + p.length, 0)).toBe(SIZES[group][2]);
  });

  it("refuse a P-256 share in compressed form and one off the curve, as the hybrids' ECDH part does", () => {
    const r = seeded("bad p256");
    const good = retryClientShare("secp256r1", r).share;
    const alert = (share: Uint8Array) => {
      try { retryServerRespond("secp256r1", share, r); } catch (e) { return e instanceof TlsAlert ? e.alert : String(e); }
      return "no alert";
    };
    expect(alert(Uint8Array.from(good, (v, i) => (i === 0 ? 2 : v)))).toBe("illegal_parameter");
    expect(alert(Uint8Array.from(good, (v, i) => (i === good.length - 1 ? v ^ 1 : v)))).toBe("illegal_parameter");
  });
});

describe("whether a retry can be run for an offer", () => {
  it("needs a group the client lists, sent no share for, and that the page runs", () => {
    expect(retryCannotRun(offering("x25519"), "secp256r1")).toBeNull();
    expect(retryCannotRun(offering("x25519"), "x25519")).toMatch(/already sends a share/);
    expect(retryCannotRun({ supportedGroups: ["x25519"], keyShares: ["x25519"] }, "secp256r1")).toMatch(/does not list/);
    expect(retryCannotRun({ supportedGroups: ["x25519", "secp521r1"], keyShares: ["x25519"] }, "secp521r1")).toMatch(/does not run secp521r1/);
    expect(retryCannotRun({ supportedGroups: ["MLKEM768", "x25519"], keyShares: ["MLKEM768"] }, "x25519")).toMatch(/does not run MLKEM768/);
    expect(() => runRetryHandshake(offering("x25519"), "x25519", chain, seeded("x"))).toThrow(/no retried handshake/);
  });

  it("can run every HelloRetryRequest the group choice's clients can be sent for a group the page runs", () => {
    let ran = 0;
    for (const c of CLIENTS) {
      for (const g of c.supportedGroups.filter((x) => !c.keyShares.includes(x) && canRun(x))) {
        const r = runRetryHandshake(c, g, chain, seeded(`${c.id}/${g}`));
        expect(r.alert, `${c.id} retried to ${g}`).toBeUndefined();
        expect(retrySchedulesAgree(r)).toBe(true);
        ran++;
      }
    }
    expect(ran).toBeGreaterThanOrEqual(10);
  });
});

describe.each(RETRY_GROUP_NAMES)("a handshake retried to %s", (group) => {
  const first: RetryGroupName = group === "x25519" ? "secp256r1" : "x25519";
  const r = runRetryHandshake(offering(first), group, chain, seeded(`retry ${group}`));
  const [clientHello1, helloRetryRequest, clientHello2, serverHello] = r.sent.map((s) => s.bytes);

  it("sends ClientHello1, HelloRetryRequest, ClientHello2, ServerHello and the rest, and finishes", () => {
    expect(names(r)).toEqual(["ClientHello1", "HelloRetryRequest", "ClientHello2", "ServerHello", "EncryptedExtensions", "Certificate",
      "CertificateVerify", "Finished", "Finished"]);
    expect(r.alert).toBeUndefined();
    expect(r.checks.map((c) => [c.by, c.name, c.ok])).toEqual([
      ["client", RETRY_CHECK.retry, true], ["server", RETRY_CHECK.cookie, true], ["server", RETRY_CHECK.second, true],
      ["client", RETRY_CHECK.hello, true], ["client", RETRY_CHECK.chain, true], ["client", RETRY_CHECK.signature, true],
      ["client", RETRY_CHECK.finished, true],
    ]);
  });

  it("asks for the group with the special random, the session ID echoed, TLS 1.3 and the page's cookie", () => {
    const hrr = readHelloRetryRequest(helloRetryRequest);
    const ch1 = readClientHello(clientHello1);
    expect(isHelloRetryRequest(helloRetryRequest)).toBe(true);
    expect(hex(readServerHello(helloRetryRequest).random)).toBe(hex(HELLO_RETRY_RANDOM));
    expect([hrr.selectedGroup, hrr.selectedVersion, hex(hrr.sessionId)]).toEqual([LISTED_GROUPS[group], 0x0304, hex(ch1.sessionId)]);
    expect(hrr.cookie).toHaveLength(COOKIE_LENGTH);
    expect(hex(hrr.cookie!.subarray(0, 32))).toBe(hex(sha256(clientHello1)));
    expect(hex(r.cookie)).toBe(hex(hrr.cookie!));
    expect(supportedGroupsOf(ch1)).toEqual(ALL.map((g) => LISTED_GROUPS[g]));
    expect(readClientKeyShare(extension(ch1.extensions, EXTENSION.keyShare)!).map((e) => e.group)).toEqual([LISTED_GROUPS[first]]);
  });

  it("retries with one share, of that group, and the cookie, and nothing else changed", () => {
    const ch2 = readClientHello(clientHello2);
    const shares = readClientKeyShare(extension(ch2.extensions, EXTENSION.keyShare)!);
    expect(shares.map((e) => [e.group, e.share.length])).toEqual([[LISTED_GROUPS[group], SIZES[group][0]]]);
    expect(hex(readCookie(extension(ch2.extensions, EXTENSION.cookie)!))).toBe(hex(r.cookie));
    expect(secondClientHelloFault(clientHello1, helloRetryRequest, clientHello2)).toBeNull();
    expect(hex(ch2.random)).toBe(hex(readClientHello(clientHello1).random));
    const sh = readServerHello(serverHello);
    expect(isHelloRetryRequest(serverHello)).toBe(false);
    expect(readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!).group).toBe(LISTED_GROUPS[group]);
    expect(r.sent[2].share).toMatchObject({ length: SIZES[group][0] });
    expect(r.sent[3].share).toMatchObject({ length: SIZES[group][1] });
  });

  it("has both ends hash message_hash where the first ClientHello was, the server from its cookie, and agree at every step", () => {
    expect(hex(r.messageHash)).toBe(hex(messageHash(clientHello1)));
    expect(hex(r.hashOfClientHello1)).toBe(hex(sha256(clientHello1)));
    expect(r.transcriptStart).toEqual({ client: "message_hash", server: "message_hash, from the cookie" });
    const want = transcriptHash(messageHash(clientHello1), helloRetryRequest, clientHello2, serverHello);
    expect(hex(r.transcriptToServerHello.client!)).toBe(hex(want));
    expect(hex(r.transcriptToServerHello.server!)).toBe(hex(want));
    expect(hex(r.client!.schedule!.transcriptHashToServerHello)).toBe(hex(want));
    expect(retrySchedulesAgree(r)).toBe(true);
    expect(r.client!.sharedSecret).toHaveLength(SIZES[group][2]);
    expect(hex(r.client!.sharedSecret)).toBe(hex(r.server!.sharedSecret));
    expect(r.client!.schedule!.steps.at(-1)!.name).toBe("resumption_secret");
  });

  it("reaches other traffic secrets than a transcript without message_hash, or started again at the second ClientHello, would", () => {
    const flight = { clientHello: clientHello2, serverHello, serverFlight: r.sent.slice(4, 8).map((s) => s.bytes) };
    const right = hex(r.client!.schedule!.serverHandshakeTrafficSecret);
    expect(hex(keySchedule(r.client!.sharedSecret, { ...flight, before: [r.messageHash, helloRetryRequest] }).serverHandshakeTrafficSecret)).toBe(right);
    expect(hex(keySchedule(r.client!.sharedSecret, { ...flight, before: [clientHello1, helloRetryRequest] }).serverHandshakeTrafficSecret)).not.toBe(right);
    expect(hex(keySchedule(r.client!.sharedSecret, flight).serverHandshakeTrafficSecret)).not.toBe(right);
  });
});

describe("an empty key_share (RFC 9846 section 4.3.8: a client asking the server to pick the group)", () => {
  const r = runRetryHandshake(offering(null), "X25519MLKEM768", chain, seeded("empty"));

  it("sends a first ClientHello with no share, is asked for the group, and finishes", () => {
    const ch1 = readClientHello(r.sent[0].bytes);
    expect(readClientKeyShare(extension(ch1.extensions, EXTENSION.keyShare)!)).toEqual([]);
    expect(r.sent[0].share).toBeUndefined();
    expect(r.alert).toBeUndefined();
    expect(retrySchedulesAgree(r)).toBe(true);
  });

  it("has no first key share for two of the ways of breaking it", () => {
    const applies = Object.fromEntries(RETRY_TAMPERS.map((t) => [t.id, retryTamperApplies(t, offering(null))]));
    expect(applies).toEqual({ "second-retry": true, "retry-shared-group": false, "retry-unlisted-group": true, "second-hello-random": true,
      "second-hello-shares": false, "cookie-changed": true, "no-message-hash": true });
    expect(() => runRetryHandshake(offering(null), "x25519", chain, seeded("e"), "retry-shared-group")).toThrow(/no key share/);
    expect(RETRY_TAMPERS.every((t) => retryTamperApplies(t, offering("x25519")))).toBe(true);
  });
});

describe("each way of breaking a retried handshake", () => {
  const offer = offering("x25519");
  const broken = (id: (typeof RETRY_TAMPERS)[number]["id"], group: RetryGroupName = "X25519MLKEM768") =>
    runRetryHandshake(offer, group, chain, seeded(`broken ${id}`), id);

  it.each(RETRY_TAMPERS.map((t) => [t.label, t.id, t.stops, t.alert] as const))("%s: the %s... stops", (_label, id, stops, alert) => {
    const r = broken(id);
    expect(r.alert?.from).toBe(stops);
    expect(r.alert?.alert).toBe(alert);
    expect(retrySchedulesAgree(r)).toBe(false);
    expect(r.sent.some((s) => s.from === "client" && s.name === "Finished")).toBe(false);
  });

  it("a second HelloRetryRequest is unexpected_message, at the message that should have been the ServerHello", () => {
    const r = broken("second-retry");
    expect(names(r)).toEqual(["ClientHello1", "HelloRetryRequest", "ClientHello2", "HelloRetryRequest"]);
    expect(isHelloRetryRequest(r.sent[3].bytes)).toBe(true);
    expect(r.alert!.why).toMatch(/a second HelloRetryRequest .*RFC 9846 section 4\.2\.4/);
  });

  it("a retry for a group already shared, or not listed, stops the client before it sends a second ClientHello", () => {
    const shared = broken("retry-shared-group");
    expect(shared.askedFor).toBe("x25519");
    expect(names(shared)).toEqual(["ClientHello1", "HelloRetryRequest"]);
    expect(shared.alert!.why).toMatch(/asks for x25519, which the ClientHello already carried a key share for \(RFC 9846 section 4\.3\.8/);
    expect(shared.checks).toEqual([{ by: "client", name: RETRY_CHECK.retry, ok: false, detail: shared.alert!.why }]);
    const unlisted = broken("retry-unlisted-group");
    expect(unlisted.askedFor).toBe(unlistedGroup(offer));
    expect(offer.supportedGroups).not.toContain(unlisted.askedFor);
    expect(names(unlisted)).toEqual(["ClientHello1", "HelloRetryRequest"]);
    expect(unlisted.alert!.why).toMatch(/which the ClientHello did not list in supported_groups \(RFC 9846 section 4\.3\.8/);
  });

  it("a second ClientHello with a new random, or with the first share kept, stops the server at the comparison, the cookie being good", () => {
    for (const [id, what] of [["second-hello-random", /its random is not the first ClientHello's/], ["second-hello-shares", /its key_share carries 2 shares/]] as const) {
      const r = broken(id);
      expect(names(r)).toEqual(["ClientHello1", "HelloRetryRequest", "ClientHello2"]);
      expect(r.checks.map((c) => [c.name, c.ok])).toEqual([[RETRY_CHECK.retry, true], [RETRY_CHECK.cookie, true], [RETRY_CHECK.second, false]]);
      expect(r.alert!.why).toMatch(what);
      expect(r.alert!.why).toMatch(/RFC 9846 section 4\.2\.2 lists what a ClientHello sent after a HelloRetryRequest may change; it names no alert/);
    }
  });

  it("a changed cookie stops the server at the cookie, before it compares anything", () => {
    const r = broken("cookie-changed");
    expect(r.checks.map((c) => [c.name, c.ok])).toEqual([[RETRY_CHECK.retry, true], [RETRY_CHECK.cookie, false]]);
    expect(r.alert!.why).toMatch(/does not carry this server's HMAC/);
    expect(r.alert!.why).toMatch(/the alert is this page's choice/);
  });

  it("without message_hash on the server, the signature and the Finished both fail, and every transcript secret differs", () => {
    const r = broken("no-message-hash");
    expect(r.transcriptStart).toEqual({ client: "message_hash", server: "ClientHello1 itself" });
    expect(hex(r.transcriptToServerHello.client!)).not.toBe(hex(r.transcriptToServerHello.server!));
    expect(r.checks.slice(-3).map((c) => [c.name, c.ok])).toEqual([[RETRY_CHECK.chain, true], [RETRY_CHECK.signature, false], [RETRY_CHECK.finished, false]]);
    expect(r.alert).toMatchObject({ from: "client", alert: "decrypt_error" });
    expect(r.alert!.why).toMatch(/CertificateVerify does not verify .*RFC 9846 section 4\.5\.2.*its Finished is not the client's own either/);
    const [c, s] = [r.client!.schedule!, r.server!.schedule!];
    expect(hex(r.client!.sharedSecret)).toBe(hex(r.server!.sharedSecret));
    // The secrets before the transcript enters are the same; each one after it differs.
    const same = c.steps.map((x, i) => hex(x.value) === hex(s.steps[i].value));
    expect(c.steps.map((x) => x.name)).toEqual(["Early Secret", "derived", "Handshake Secret", "client_handshake_traffic_secret",
      "server_handshake_traffic_secret", "derived", "Main Secret", "client_application_traffic_secret_0",
      "server_application_traffic_secret_0", "exporter_secret"]);
    expect(same).toEqual([true, true, true, false, false, true, true, false, false, false]);
  });

  it("stops the same end with the same alert over each group the page runs", () => {
    for (const group of RETRY_GROUP_NAMES) {
      const from: RetryOffer = offering(group === "x25519" ? "secp384r1" : "x25519");
      for (const t of RETRY_TAMPERS) {
        const r = runRetryHandshake(from, group, chain, seeded(`all ${group} ${t.id}`), t.id);
        expect([r.alert?.from, r.alert?.alert], `${t.id} over ${group}`).toEqual([t.stops, t.alert]);
      }
    }
  });
});

describe("the page's cookie (RFC 9846 section 4.3.2: a cookie that lets a server keep no state)", () => {
  const key = seeded("cookie key")(32);
  const clientHello1 = runRetryHandshake(offering("x25519"), "secp256r1", chain, seeded("cookie run")).sent[0].bytes;
  const cookie = makeCookie(key, clientHello1, 0x0017);
  const alertOf = (f: () => unknown) => { try { f(); } catch (e) { return e instanceof TlsAlert ? e.alert : String(e); } return "no alert"; };

  it("is Hash(ClientHello1), the group and an HMAC, 66 bytes, and opens to the hash and the group", () => {
    expect(cookie).toHaveLength(66);
    expect(COOKIE_LENGTH).toBe(66);
    const opened = openCookie(key, cookie);
    expect([hex(opened.hashOfClientHello1), opened.selectedGroup]).toEqual([hex(sha256(clientHello1)), 0x0017]);
  });

  it("is refused with any byte changed, under another key, or cut short", () => {
    for (const at of [0, 31, 32, 33, 34, 65]) {
      expect(alertOf(() => openCookie(key, Uint8Array.from(cookie, (v, i) => (i === at ? v ^ 1 : v)))), `byte ${at}`).toBe("illegal_parameter");
    }
    expect(alertOf(() => openCookie(seeded("another key")(32), cookie))).toBe("illegal_parameter");
    expect(alertOf(() => openCookie(key, cookie.subarray(0, 65)))).toBe("illegal_parameter");
  });
});
