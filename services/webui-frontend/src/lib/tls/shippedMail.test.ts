/** The mail servers of the systems on /tls, "Linux as shipped" (checklist row 4.4m.6): the record against itself, a paper's measurement, and what the page says of it. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import ShippedMailPanel from "../../components/ShippedMailPanel";
import { ENDS, hopHasKem, MAIL, MAIL_COLUMNS, type Mail, mailFigure, mailSteps, mailWord, meets, offerOf, offers, POSTFIX_SET, PROGRAMS, programOf, READ_ON, READERS, readHasKem, READINGS, serverOf, split, type Ways } from "./shippedMail";
import { isPostQuantum, SHIPPED, SYSTEMS, taken, type System } from "./shippedPairs";

const reference = SHIPPED.reference as System, later = (v: string, than: readonly number[]) => { const n = v.split(".").map(Number), at = than.findIndex((x, i) => n[i] !== x); return at < 0 || n[at] > than[at]; };

type End = (typeof ENDS)[number];
type Reading = (typeof READINGS)[number];

describe("the record of the mail servers", () => {
  it("has Postfix everywhere, and all three but in Red Hat's public repositories and Amazon's", () => {
    expect(SYSTEMS.filter((s) => !MAIL[s].Postfix)).toEqual([]);
    expect(SYSTEMS.filter((s) => !MAIL[s].Exim)).toEqual(["RHEL 9", "RHEL 9, DEFAULT:PQ", "RHEL 10", "Amazon Linux 2023"]);
    expect(SYSTEMS.filter((s) => !MAIL[s].Dovecot)).toEqual(["RHEL 9", "RHEL 9, DEFAULT:PQ", "RHEL 10"]);
    expect(ENDS).toHaveLength(18);
  });
  it("has Postfix follow its version: ML-KEM by itself from 3.11, with one setting from 3.10, and not at all before", () => {
    for (const s of SYSTEMS) {
      const p = MAIL[s].Postfix!, library = later(SHIPPED.systems[s].openssl, [3, 5]);
      for (const group of [p.sends, p.receives, p.receives_named]) expect(isPostQuantum(group), `${s}, ${p.version}`).toBe(library && later(p.version, [3, 11]));
      expect(p.added !== null, `${s}, ${p.version}, asked with the setting`).toBe(later(p.version, [3, 10]));
      // With it, each does what 3.11 does by itself: both ways, and with a share for X25519 alone.
      if (p.added) expect([offers(p.added), p.added.shares, isPostQuantum(p.added.receives), isPostQuantum(p.added.receives_named)], `${s}, ${p.version}, set`).toEqual(["named", ["x25519"], true, true]);
    }
  });
  it("has Exim follow its library, and Dovecot the system's openssl", () => {
    for (const s of SYSTEMS) {
      const { Exim, Dovecot } = MAIL[s];
      if (Exim) for (const group of [Exim.sends, Exim.receives, Exim.receives_named]) expect(isPostQuantum(group), s).toBe(Exim.library === null);
      if (Dovecot) expect(Dovecot.receives, s).toBe(taken("TLS 1.3", reference, s));
    }
  });
  it("is what Arifin and Chung have of these programs (arXiv:2612.10319v1, Table 4 and section 4)", () => {
    // Its K4, "a default Postfix 3.11 sender": the hybrid first, and a share for X25519 alone. Its K1, no hybrid: Postfix 3.10 and Exim with GnuTLS.
    for (const end of ENDS) {
      const { mta } = split(end), s = serverOf(end);
      if (mta === "Postfix" && s.version.startsWith("3.11.")) expect([offerOf(end), s.shares], end).toEqual(["named", ["x25519"]]);
      if (mta === "Postfix" && s.version.startsWith("3.10.")) expect(offerOf(end), end).toBe("none");
      if (s.library?.startsWith("GnuTLS")) expect(offerOf(end), end).toBe("none");
    }
    // None of the 204 servers that named themselves Ubuntu's Exim 4.99.1 chose the hybrid.
    expect([MAIL["Ubuntu 26.04"].Exim!.version, isPostQuantum(MAIL["Ubuntu 26.04"].Exim!.receives)]).toEqual(["4.99.1", false]);
  });
});

describe("the record of the programs that read mail", () => {
  it("has five programs on seven systems, but no Thunderbird where Ubuntu has it as a snap", () => {
    expect([READ_ON.length, PROGRAMS, READINGS.length]).toEqual([7, ["Thunderbird", "NeoMutt", "Mutt", "fetchmail", "isync"], 33]);
    expect(READ_ON.filter((s) => !READERS[s].Thunderbird)).toEqual(["Ubuntu 24.04", "Ubuntu 26.04"]);
  });
  it("has each follow its library: Thunderbird NSS, fetchmail and isync the system's openssl, Mutt and NeoMutt GnuTLS", () => {
    for (const r of READINGS) {
      const { system, name, library, tls, shares } = programOf(r);
      expect(library, r).toBe({ Thunderbird: "NSS", fetchmail: "OpenSSL", isync: "OpenSSL", Mutt: "GnuTLS", NeoMutt: "GnuTLS" }[name]);
      expect(isPostQuantum(tls), r).toBe(library === "NSS" || (library === "GnuTLS" ? system === "Fedora 45" : isPostQuantum(taken("TLS 1.3", system as System, reference))));
      // Who names ML-KEM sends its share, so that the server need not ask again; and nobody gets a group that it sent no share for.
      expect(shares, r).toContain(tls);
      for (const to of ENDS) { const box = MAIL[split(to).system].Dovecot; expect(readHasKem(to, r), `${r} from ${to}`).toBe(box && isPostQuantum(box.receives) && isPostQuantum(tls)); }
    }
  });
});

describe("the way of a mail", () => {
  const ways = (receives: string, receives_named: string, sends: string, ...shares: string[]): Ways => ({ receives, receives_named, sends, shares }), KEM = "X25519MLKEM768", EC = "x25519";
  it("asks the receiver about the offer that the sender makes: with a share for ML-KEM, or with its name alone", () => {
    // No server of the record tells the two apart; a Postfix with a plain list of names does, and was the first setting tried here.
    const plain = ways(KEM, EC, KEM, KEM), names311 = ways(KEM, KEM, KEM, EC), none = ways(EC, EC, EC, EC);
    expect([offers(plain), offers(names311), offers(none)]).toEqual(["share", "named", "none"]);
    expect([meets(plain, plain), meets(names311, plain), meets(plain, names311), meets(names311, names311), meets(none, plain), meets(plain, none)]).toEqual([true, false, true, true, false, false]);
  });
  it("puts each answer in its own column, and draws a hop as what it is", () => {
    const made = { Postfix: { version: "1", library: null, ...ways("a", "b", "c"), added: ways("d", "e", "f") }, Exim: { version: "1", library: null, ...ways("g", "h", "i") }, Dovecot: { version: "1", library: null, receives: "j" } } as Mail[System];
    expect(Object.entries(MAIL_COLUMNS).map(([name, of]) => [name, of(made)])).toEqual([["Postfix sends", "c"], ["Postfix receives", "a"], ["Postfix with the setting", "d"], ["Exim sends", "i"], ["Exim receives", "g"], ["Dovecot, read", "j"]]);
    expect([undefined, null, EC, KEM].map((g) => mailWord(g))).toEqual([{ word: "not measured", tone: "none" }, { word: "needs 3.10", tone: "bad" }, { word: "classical", tone: "bad" }, { word: "ML-KEM", tone: "good" }]);
    const lines = (from: End, to: End, by: Reading) => Object.fromEntries(mailFigure(from, to, by).links.map((l) => [l.name, l.state])), first = (from: End) => mailSteps(from, from, "Debian 13, Mutt")[0].text, last = (to: End, by: Reading) => mailSteps(to, to, by).at(-1)!.text;
    expect(lines("Fedora 45, Postfix", "openSUSE Leap 16.0, Exim", "Debian 12, Thunderbird")).toEqual({ hop: "closed", inside: undefined, read: "closed" });
    expect(lines("Fedora 45, Postfix", "Debian 12, Postfix", "Debian 12, Thunderbird")).toEqual({ hop: "open", inside: undefined, read: "open" });
    expect(lines("Debian 13, Postfix", "Ubuntu 26.04, Postfix", "Fedora 45, Mutt")).toEqual({ hop: "open", inside: undefined, read: "closed" });
    expect(lines("Debian 13, Postfix", "Ubuntu 26.04, Postfix", "Debian 13, Mutt")).toEqual({ hop: "open", inside: undefined, read: "open" });
    expect([last("Debian 13, Postfix", "Debian 13, Thunderbird"), last("Debian 12, Postfix", "Debian 13, Thunderbird"), last("Debian 13, Postfix", "Debian 13, Mutt"), last("Debian 12, Postfix", "Debian 13, Mutt"), last("RHEL 10, Postfix", "Debian 13, Mutt")]).toEqual([
      "Thunderbird fetches it from Dovecot under a key from X25519 and ML-KEM-768.", "Thunderbird fetches it from Dovecot under a classical key: the server did not use ML-KEM.", "Mutt fetches it from Dovecot under a classical key: the program did not use ML-KEM.",
      "Mutt fetches it from Dovecot under a classical key: the server and the program did not use ML-KEM.", "The repositories of Red Hat's public images have no Dovecot, so this step was not measured."]);
    expect([first("Fedora 45, Postfix"), first("Fedora 45, Exim"), first("Debian 13, Postfix")]).toEqual(["The sending server names ML-KEM first, and sends a key share for X25519 alone.", "The sending server names ML-KEM first and sends a key share for it.", "The sending server names no post-quantum group."]);
  });
  it("is post-quantum between the four servers that offer and take ML-KEM, and nowhere else", () => {
    const kem = ENDS.filter((e) => offerOf(e) !== "none");
    expect(kem).toEqual(["openSUSE Leap 16.0, Postfix", "openSUSE Leap 16.0, Exim", "Fedora 45, Postfix", "Fedora 45, Exim"]);
    for (const from of ENDS) for (const to of ENDS) expect(hopHasKem(from, to), `${from} to ${to}`).toBe(kem.includes(from) && kem.includes(to));
  });
  it("lights only what the figure has, asks again only after an offer without the share, and joins the boxes", () => {
    for (const from of ENDS) for (const to of ENDS) for (const by of ["Debian 13, Thunderbird", "Debian 13, Mutt"] as const) {
      const steps = mailSteps(from, to, by), figure = mailFigure(from, to, by), known = [...figure.links.map((l) => l.name), ...figure.parts.map((p) => `${p.node}:${p.name}`)], at = `${from} to ${to}`;
      for (const s of steps) for (const light of s.lights) expect(known, at).toContain(light);
      expect(steps.some((s) => s.label === "Asked again"), at).toBe(offerOf(from) === "named" && hopHasKem(from, to));
      for (const l of figure.links) for (const [x, y] of [l.ps[0], l.ps.at(-1)!]) expect(figure.parts.some((p) => Math.abs(Math.abs(x - p.x) - p.w / 2) < 1 && y === p.y || Math.abs(Math.abs(y - p.y) - p.h / 2) < 1 && x === p.x), `${at}, ${l.name}`).toBe(true);
    }
  });
});

describe("the section", () => {
  it("says it with the names that the record gives", () => {
    const text = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(ShippedMailPanel))).replace(/<!-- -->/g, "").replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
    const [rhel9, rhel10] = (["RHEL 9, DEFAULT:PQ", "RHEL 10"] as const).map((s) => MAIL[s].Postfix!.version);
    // Postfix 3.11's own default, which `postconf -d tls_eecdh_auto_curves` prints.
    expect(POSTFIX_SET).toBe("tls_eecdh_auto_curves = ?X25519MLKEM768:DEFAULT");
    for (const says of [`postconf -e '${POSTFIX_SET}'`, "on 1 November 2026: of those with TLS 1.3, 8.93 % chose it, and none of the 204 that called themselves Ubuntu's Exim 4.99.1", "not against one who can change it", "On Ubuntu 26.04, Debian 13, RHEL 9 with DEFAULT:PQ and RHEL 10 the web servers use ML-KEM and Postfix does not", "On Ubuntu 26.04 and Debian 13, with Postfix 3.10, one setting, which is the default of 3.11, puts it there for mail that comes and mail that goes, where the other server has it too",
      `Do not use it on RHEL 9 with DEFAULT:PQ (Postfix ${rhel9}) and RHEL 10 (Postfix ${rhel10})`, "The Exim of Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, Debian 12 and Debian 13 is built with GnuTLS", "A record of measurements, not a simulation",
      "From server to server: classical, not post-quantum.", "To the reader: ML-KEM, post-quantum.", "Thunderbird uses NSS and not the system's openssl, and has ML-KEM on Ubuntu 22.04 and Debian 12 too, whose openssl has none.", "Mutt and NeoMutt are built with GnuTLS, and are classical on Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, Debian 12, Debian 13 and openSUSE Leap 16.0.", `Debian 13, Postfix ${MAIL["Debian 13"].Postfix!.version}`]) expect(text).toContain(says);
    expect(text).not.toMatch(/\b(secure|safe|compliant|certified)\b/i);
  });
});
