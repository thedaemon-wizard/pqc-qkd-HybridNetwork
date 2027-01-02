import { describe, expect, it } from "vitest";
import { MSS } from "./bothEnds";
import { answerWord, CERTIFICATES, certificateSteps, CHECKERS, checkWord, CHOICES, clientWord, MAIL_CHOICES, says, SIGNATURES, takenBy, verdict, way, WINDOW, type Checks } from "./serverCertificates";
import { PROGRAMS, SERVERS, SHIPPED, SYSTEMS } from "./shippedPairs";

/** The record of tools/shipped-pairs/certificates.py and what /tls draws and says of it (checklist rows 4.4m.8 and 4.4m.9). */
const taken = CHOICES.filter((c) => takenBy(c).takes), cases = taken.flatMap((c) => SIGNATURES.map((s) => [c, s] as const));

describe("the certificates that servers take", () => {
  it("are of the servers, versions and systems of the other tables", () => {
    expect(Object.keys(CERTIFICATES.servers)).toEqual(SERVERS);
    for (const n of SERVERS) expect(takenBy(n).version, n).toBe(SHIPPED.servers[n].version);
    expect(Object.keys(CERTIFICATES.mail)).toEqual(SYSTEMS);
    for (const s of SYSTEMS) for (const m of ["Postfix", "Exim", "Dovecot"] as const) expect([s, m, CERTIFICATES.mail[s][m]?.version, CERTIFICATES.mail[s][m]?.library]).toEqual([s, m, SHIPPED.mail[s][m]?.version, SHIPPED.mail[s][m]?.library]);
    expect(MAIL_CHOICES.length).toBe(26);
  });

  it("draws every packet that was counted, and the connection at the round trip that was measured", () => {
    expect(cases.length).toBe(4 * 30);
    for (const [c, s] of cases) {
      const [trips, packets, first, bytes] = takenBy(c).answers[s]!, steps = certificateSteps(c, s), drawn = steps.flatMap((x) => x.packets), from = drawn.filter((p) => p.from === "server");
      expect(from.length, `${c}, ${s}`).toBe(packets);
      expect(from.filter((p) => p.arrived <= 1.5 * CERTIFICATES.delay_ms).length, `${c}, ${s}`).toBe(first);
      expect(Math.max(...from.map((p) => p.arrived)), `${c}, ${s}`).toBe(trips * CERTIFICATES.delay_ms);
      expect(packets, `${c}, ${s}`).toBeGreaterThanOrEqual(Math.ceil(bytes / MSS));
      expect(says(c, s)).toContain(`after ${trips === 1 ? "one round trip" : `${trips} round trips`}.`);
      expect(steps.every((x) => x.text && x.lights.length === 2)).toBe(true);
    }
  });

  it("names the one reason for each second round trip, and the counts have no other", () => {
    for (const [c, s] of cases) {
      const [trips, packets, first] = takenBy(c).answers[s]!, w = way(c, s), is = `${c}, ${s}: ${w}`;
      if (w === "at once") expect([trips, first], is).toEqual([1, packets]);
      if (w === "cut") expect([trips, first, packets > WINDOW], is).toEqual([2, WINDOW, true]);
      if (w === "held") expect([trips, first, packets <= WINDOW], is).toEqual([2, packets - 1, true]);
      if (w === "asks again") expect([trips, first, c], is).toEqual([2, 1, "PostgreSQL 17"]);
    }
    const with87 = (w: string) => taken.filter((c) => way(c, "ML-DSA-87") === w);
    expect(with87("cut").map((c) => c.replace(/^.*, (?=Exim)/, ""))).toEqual(["nginx", "Apache httpd", "HAProxy", "PostgreSQL 19, ML-KEM added", "MySQL", "MariaDB", "Redis", "Valkey", "Exim", "Exim"]);
    expect(new Set(with87("held").map((c) => c.replace(/^.*, /, "")))).toEqual(new Set(["Mosquitto", "Postfix"]));
    // ML-DSA-44 and -65 are short enough for every server that does not hold back.
    for (const s of ["ML-DSA-44", "ML-DSA-65"] as const) expect(taken.filter((c) => way(c, s) === "cut")).toEqual([]);
  });

  it("says why a server does not take it", () => {
    const why = Object.fromEntries(CHOICES.filter((c) => !takenBy(c).takes).map((c) => [c, verdict(c).text]));
    expect(Object.keys(why).length).toBe(5 + 14);
    for (const [c, text] of Object.entries(why)) expect(text, c).toMatch(/^Not taken: (its OpenSSL (1\.1|3\.[0-4])\.\d+ has no ML-DSA, which came with 3\.5|the TLS of its Java 25\.0\.4 has no ML-DSA signatures|the system-wide policy (in its image )?leaves ML-DSA out|its GnuTLS 3\.\d+\.\d+ does not know the signature, and Exim then answers no STARTTLS)\.$/);
    for (const c of Object.keys(why)) { const own = takenBy(c as never).library; if (own) expect(why[c], c).toContain(own); }
    expect(why["MySQL 8.4"]).toContain("system-wide policy in its image");
    expect(why["RHEL 9, Postfix"]).toContain("system-wide policy leaves");
    expect(verdict("RHEL 9, DEFAULT:PQ, Postfix" as never).word).toBe("yes");
    for (const c of Object.keys(why)) expect(SIGNATURES.map((s) => answerWord(c as never, s).word), c).toEqual(["–", "–", "–", "–"]);
  });

  it("does not call a server ready whose own client needs a setting", () => {
    expect(CHOICES.filter((c) => verdict(c).word === "with a setting")).toEqual(["Caddy", "Traefik", "PostgreSQL 17", "PostgreSQL 18", "PostgreSQL 19", "PostgreSQL 19, ML-KEM added", "MySQL", "NATS"]);
    expect(verdict("PostgreSQL 19").text).toBe("Taken, with channel_binding=disable in psql.");
    expect(verdict("MySQL").text).toBe("Taken, with use_pqc_sign=ON and --use-pqc-sign in mysql.");
    expect(verdict("Caddy").text).toBe("Taken, with the key as its seed alone.");
    expect(CHOICES.filter((c) => clientWord(c).word.endsWith("fails"))).toEqual([]);
    for (const n of ["MySQL", "MariaDB"] as const) expect(takenBy(n).names_root!.slice(0, 3), n).toEqual([2, 12, 10]);
  });

  it("says which clients can check it, by who signed the certificate (row 4.4m.9)", () => {
    const { runtimes, systems } = CERTIFICATES, kind = (c: Checks) => `${c.from_mldsa ? "yes" : "no"}, ${c.from_ecdsa ? "yes" : "no"}`;
    expect(Object.keys(runtimes)).toEqual(PROGRAMS);
    for (const n of PROGRAMS) expect(runtimes[n].version, n).toBe(SHIPPED.programs[n].version);
    expect(PROGRAMS.filter((n) => kind(runtimes[n]) === "no, no")).toEqual(["Java 17", "Java 21", "Java 25", "Java 27", "Erlang/OTP 27"]);
    expect(PROGRAMS.filter((n) => kind(runtimes[n]) === "no, yes")).toEqual(["Go 1.27"]);
    expect(Object.keys(systems)).toEqual(SYSTEMS);
    // curl and Python of a system agree, so that the table has one row for both; and each can where the system's Postfix, which uses the same OpenSSL, serves it.
    for (const s of SYSTEMS) {
      expect(systems[s].Python, s).toEqual(systems[s].curl);
      expect(kind(systems[s].curl), s).toBe(takenBy(`${s}, Postfix`).takes ? "yes, yes" : "no, no");
    }
    // The table's words, in its two columns.
    const words = (name: string) => `${checkWord(name, "Certificate signed with ML-DSA-65").word}, ${checkWord(name, "Certificate signed with ECDSA P-384").word}`;
    expect(Object.keys(CHECKERS).map((n) => [n, words(n)])).toEqual([...PROGRAMS.map((n) => [`${n}: ${runtimes[n].version}`, kind(runtimes[n])]), ...SYSTEMS.map((n) => [`${n}: curl and Python`, kind(systems[n].curl)])]);
    expect(SERVERS.filter((n) => n.startsWith("PostgreSQL")).map((n) => takenBy(n).login_by_ecdsa)).toEqual([true, true, true, true]);
  });

  it("has OpenVPN need more round trips with each longer certificate, on every system the same", () => {
    for (const [n, { trips }] of Object.entries(CERTIFICATES.openvpn)) expect(SIGNATURES.map((s) => trips[s]), n).toEqual([3, 5, 7, 7]);
  });
});
