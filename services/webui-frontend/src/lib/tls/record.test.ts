/**
 * The record layer of /tls: the protected records of RFC 8448 section 3 are made byte for byte and opened again, WebCrypto's AES-GCM
 * opens what the page seals, a finished handshake's records give the receiver the messages that were sent, and a record with one
 * bit turned does not open and ends the run.
 */
import { shake256 } from "@noble/hashes/sha3.js";
import { describe, expect, it } from "vitest";
import { makeMlDsaChain } from "../pki/build";
import { concat, hex } from "../pki/der";
import { makeClientPki } from "./clientAuth";
import { runHandshake } from "./handshake";
import { trafficKeys } from "./keySchedule";
import { nonce, openRecord, RECORD, sealRecord, wireRecords, type Keys, type TlsRecord } from "./record";
import { RFC8448_SECTION3 as V } from "./vectors/rfc8448Section3";

let n = 0;
const random = (len: number) => shake256(new TextEncoder().encode(`record/${n++}`), { dkLen: len });
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", new Date(Date.UTC(2026, 11, 29, 12)), random);
const LINES = { client: "hello from the client", server: "hello from the server" };
const split = (b: Uint8Array): TlsRecord => ({ type: b[0], header: b.subarray(0, 5), body: b.subarray(5) });

describe("RFC 8448 section 3, the protected records", () => {
  const v = (name: keyof typeof V) => Uint8Array.from(V[name].match(/../g)!, (x) => parseInt(x, 16));
  const keys = (who: "client" | "server", what: "Handshake" | "Application"): Keys => ({ key: v(`${who}${what}Key`), iv: v(`${who}${what}Iv`) });
  const flight = concat(v("encryptedExtensions"), v("certificate"), v("certificateVerify"), v("serverFinished"));
  const alert = Uint8Array.of(1, 0);
  it.each([
    ["the server's flight in one record", "serverFlightRecord", keys("server", "Handshake"), 0, RECORD.handshake, flight],
    ["the client's Finished", "clientFinishedRecord", keys("client", "Handshake"), 0, RECORD.handshake, v("clientFinished")],
    ["the NewSessionTicket", "newSessionTicketRecord", keys("server", "Application"), 0, RECORD.handshake, v("newSessionTicket")],
    ["the client's application data", "clientApplicationRecord", keys("client", "Application"), 0, RECORD.applicationData, v("applicationPayload")],
    ["the server's application data", "serverApplicationRecord", keys("server", "Application"), 1, RECORD.applicationData, v("applicationPayload")],
    ["the client's close_notify", "clientAlertRecord", keys("client", "Application"), 1, RECORD.alert, alert],
    ["the server's close_notify", "serverAlertRecord", keys("server", "Application"), 2, RECORD.alert, alert],
  ] as const)("%s", (_, record, k, seq, type, content) => {
    expect(hex(sealRecord(k, seq, type, content))).toBe(V[record]);
    const read = openRecord(k, seq, split(v(record)));
    expect([read.type, hex(read.content)]).toEqual([type, hex(content)]);
    expect(() => openRecord(k, seq + 1, split(v(record)))).toThrow();
  });
});

describe("the records of a finished handshake", () => {
  it.each(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519"] as const)("%s: the receiver reads what was sent, and the line shows none of it", (group) => {
    const run = runHandshake(group, chain, random), wire = wireRecords(run, LINES);
    expect(wire.map((r) => r.name)).toEqual([...run.sent.map((s) => s.name), "Application Data", "Application Data"]);
    wire.forEach((r, i) => {
      const sent = run.sent[i]?.bytes ?? new TextEncoder().encode(LINES[r.from]);
      expect(hex(r.read!.content)).toBe(hex(sent));
      const open = i < 2;
      expect(hex(r.bytes.subarray(0, 5))).toBe(`${open ? "16" : "17"}0303${(sent.length + (open ? 0 : 17)).toString(16).padStart(4, "0")}`);
      expect(hex(r.bytes).includes(hex(sent))).toBe(open);
    });
    expect(wire.map((r) => `${r.from} ${r.under} ${r.seq}`)).toEqual(["client nothing 0", "server nothing 0", ...[0, 1, 2, 3].map((s) => `server handshake keys ${s}`),
      "client handshake keys 0", "client application keys 0", "server application keys 0"]);
  });

  it("numbers the client's own flight too, and WebCrypto opens every sealed record", async () => {
    const run = runHandshake("X25519MLKEM768", chain, random, undefined, { clientAuth: { pki: makeClientPki(new Date(Date.UTC(2026, 11, 29, 12)), random), sends: "client-auth" } });
    const wire = wireRecords(run, LINES), s = run.server!.schedule!;
    expect(wire.filter((r) => r.from === "client" && r.under === "handshake keys").map((r) => [r.name, r.seq])).toEqual([["Certificate", 0], ["CertificateVerify", 1], ["Finished", 2]]);
    for (const r of wire.filter((x) => x.under !== "nothing")) {
      const hs = r.under === "handshake keys";
      const k = trafficKeys(r.from === "client" ? (hs ? s.clientHandshakeTrafficSecret : s.clientApplicationTrafficSecret) : (hs ? s.serverHandshakeTrafficSecret : s.serverApplicationTrafficSecret));
      const key = await crypto.subtle.importKey("raw", k.key as BufferSource, "AES-GCM", false, ["decrypt"]);
      const inner = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce(k.iv, r.seq) as BufferSource, additionalData: r.bytes.slice(0, 5) }, key, r.bytes.slice(5)));
      expect([inner[inner.length - 1], hex(inner.subarray(0, -1))]).toEqual([r.read!.type, hex(r.read!.content)]);
    }
  });

  it("a record with one bit turned does not open, and nothing follows it", () => {
    const run = runHandshake("X25519MLKEM768", chain, random);
    for (let i = 2; i < 9; i++) {
      const wire = wireRecords(run, LINES, i);
      expect(wire.length).toBe(i + 1);
      expect(wire.map((r) => r.read !== null)).toEqual([...Array<boolean>(i).fill(true), false]);
    }
    expect(wireRecords(runHandshake("X25519MLKEM768", chain, random, "finished"), LINES)).toEqual([]);
  });
});
