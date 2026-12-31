import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import ShippedPairsPanel, { ShippedPairsFigure } from "../../components/ShippedPairsPanel";
import { choose, NAMED_GROUPS, type NamedGroupName } from "./groupChoice";
import { drawn, isPostQuantum, libraryHasKem, lists, meaning, programMeaning, PROGRAMS, PROTOCOLS, recorded, ROLES, serverMeaning, SERVERS, SHIPPED, shippedFigure, shippedSteps, SYSTEMS, taken, type System } from "./shippedPairs";

const pairs = SYSTEMS.flatMap((c) => SYSTEMS.map((s) => [c, s] as const)), got = (p: (typeof PROTOCOLS)[number], c: System, s: System) => recorded(c, s)[p === "SSH" ? "ssh" : "tls"];
const known = (g: readonly string[]) => g.filter((x): x is NamedGroupName => x in NAMED_GROUPS);

describe("the record of the systems as shipped", () => {
  it("has every pair once, and is given for both protocols by the two systems' own lists", () => {
    expect([SHIPPED.pairs.length, new Set(SHIPPED.pairs.map((p) => `${p.client}|${p.server}`)).size]).toEqual([SYSTEMS.length ** 2, SYSTEMS.length ** 2]);
    for (const [c, s] of pairs) for (const p of PROTOCOLS) expect(taken(p, c, s), `${p}, ${c} to ${s}`).toBe(got(p, c, s));
  });
  it("needs the client's order for SSH and the server's groups for TLS: without them the rule misses the record", () => {
    const misses = (p: (typeof PROTOCOLS)[number], f: (c: readonly string[], s: readonly string[]) => string | undefined) => pairs.filter(([c, s]) => { const l = lists(p, c, s); return f(l.client, l.server) !== got(p, c, s); }).length;
    expect(misses("SSH", (c, s) => s.find((m) => c.includes(m)))).toBeGreaterThan(0);
    expect(misses("SSH", (c, s) => [...c].sort((a, b) => Number(isPostQuantum(b)) - Number(isPostQuantum(a))).find((m) => s.includes(m)))).toBeGreaterThan(0);
    expect(misses("TLS 1.3", (c) => c[0])).toBeGreaterThan(0);
  });
  it("is what the page's group choice gives for these ClientHellos, under OpenSSL's tuples and by the shares alone", () => {
    for (const [c, s] of pairs) {
      const client = SHIPPED.systems[c], groups = known(SHIPPED.systems[s].tls_groups), kem = groups.filter(isPostQuantum), offer = { supportedGroups: known(client.tls_groups), keyShares: known(client.tls_shares) };
      const servers = [{ groups, policy: "share-first" as const }, { groups, policy: "openssl-tuples" as const, tuples: kem.length ? [kem, groups.filter((g) => !kem.includes(g))] : [groups] }];
      for (const server of servers) expect(choose(offer, server), `${c} to ${s}, ${server.policy}`).toMatchObject({ kind: "server-hello", group: recorded(c, s).tls });
    }
  });
  it("bears out what the page says of it", () => {
    const kem = SYSTEMS.filter((n) => SHIPPED.systems[n].tls_groups.some(isPostQuantum));
    expect(kem).toEqual(["Ubuntu 26.04", "Debian 13", "RHEL 9, DEFAULT:PQ", "RHEL 10", "openSUSE Leap 16.0", "Fedora 45"]);
    for (const [c, s] of pairs) expect(isPostQuantum(recorded(c, s).tls), `${c} to ${s}`).toBe(kem.includes(c) && kem.includes(s));
    // The policy module that some have and do not use.
    expect(SYSTEMS.filter((n) => SHIPPED.systems[n].has_pq_policy && !kem.includes(n))).toEqual(["RHEL 9", "Amazon Linux 2023"]);
    // Ubuntu 22.04's client never uses the method it has, also with the six servers that have it.
    const old = pairs.filter(([c]) => c === "Ubuntu 22.04");
    expect(old.some(([c, s]) => isPostQuantum(recorded(c, s).ssh))).toBe(false);
    expect(old.filter(([c, s]) => lists("SSH", c, s).server.includes("sntrup761x25519-sha512@openssh.com")).map(([, s]) => s)).toEqual(["Ubuntu 22.04", "Ubuntu 24.04", "Ubuntu 26.04", "Debian 12", "Debian 13", "openSUSE Leap 16.0"]);
    // Only one of the clients says when the exchange is not post-quantum.
    expect([...new Set(SHIPPED.pairs.filter((p) => p.ssh_warned).map((p) => p.client))]).toEqual(["Ubuntu 26.04"]);
    for (const p of SHIPPED.pairs.filter((x) => x.client === "Ubuntu 26.04")) expect(p.ssh_warned, p.server).toBe(!isPostQuantum(p.ssh));
  });
});

/**
 * What another project measured of the same systems and runtimes: the Post-Quantum Index (pq-doctor and HelloWorld PC), results of
 * 30 December 2026, CC BY 4.0, by its own keys. Each host is that release's image, for RHEL its rebuild Rocky Linux; each runtime is a client.
 */
const INDEX: Record<string, readonly [key: string, library: string, ready: boolean]> = {
  "Ubuntu 22.04": ["ubuntu/22.04/server/default", "3.0.2", false], "Ubuntu 24.04": ["ubuntu/24.04/server/default", "3.0.13", false], "Ubuntu 26.04": ["ubuntu/26.04/server/default", "3.5.5", true],
  "Debian 12": ["debian/12/server/default", "3.0.22", false], "Debian 13": ["debian/13/server/default", "3.5.10", true],
  "RHEL 9": ["rocky-linux/9/server/default", "3.5.10", false], "RHEL 9, DEFAULT:PQ": ["rocky-linux/9/server/policy-pq", "3.5.10", true], "RHEL 10": ["rocky-linux/10/server/default", "3.5.10", true],
  "Amazon Linux 2023": ["amazon-linux/2023/server/default", "3.5.8", false], "openSUSE Leap 16.0": ["opensuse-leap/16.0/server/default", "3.5.0", true], "Fedora 45": ["fedora/45/server/default", "4.0.4", true],
  "Java 17": ["java/17/client/default", "17.0.21", false], "Java 21": ["java/21/client/default", "21.0.13", false], "Java 25": ["java/25/client/default", "25.0.5", true], "Java 27": ["java/27/client/default", "27.0.1", true],
  "Go 1.27": ["go/1.27/client/default", "1.27.5", true], "Node.js 22": ["node/22/client/default", "22.24.0", true], "Node.js 24": ["node/24/client/default", "24.24.0", true], "Node.js 26": ["node/26/client/default", "26.15.1", true],
  "Bun 1": ["bun/1.5/client/default", "1.5.0", true], "Deno 2": ["deno/2.9/client/default", "2.9.10", true], "Erlang/OTP 27": ["erlang/27/client/default", "27", false], "Erlang/OTP 28": ["erlang/28/client/default", "28", true], "Erlang/OTP 29": ["erlang/29/client/default", "29", true],
};

/** The same project's servers, by the group that its own client got; it has no Tomcat and no Mosquitto. */
const INDEX_SERVERS: Record<string, readonly [key: string, version: string, group: string]> = {
  nginx: ["nginx/1.31/server/default/debian", "1.31.11", "X25519MLKEM768"], "Apache httpd": ["apache-httpd/2.4/server/default/debian", "2.4.72", "X25519MLKEM768"], HAProxy: ["haproxy/3.5/server/default/debian", "3.5.1", "X25519MLKEM768"],
  Caddy: ["caddy/2.11/server/default/alpine", "2.11.9", "X25519MLKEM768"], Traefik: ["traefik/3.8/server/default/alpine", "3.8.3", "X25519MLKEM768"],
  "PostgreSQL 17": ["postgresql/17/server/default/debian", "17.12", "secp256r1"], "PostgreSQL 18": ["postgresql/18/server/default/debian", "18.7", "X25519"], "PostgreSQL 19": ["postgresql/19/server/default/debian", "19.0", "X25519"],
  "PostgreSQL 19, ML-KEM added": ["postgresql/19/server/ssl_groups/debian", "19.0", "X25519MLKEM768"], "MySQL 8.4": ["mysql/8.4/server/default/oraclelinux", "8.4.13", "secp256r1"], MySQL: ["mysql/26.10/server/default/oraclelinux", "26.10.0", "X25519MLKEM768"],
  "MariaDB 11.8": ["mariadb/11.8/server/default/ubuntu2404", "11.8.10", "X25519"], MariaDB: ["mariadb/13.1/server/default/ubuntu2604", "13.1.2", "X25519MLKEM768"],
  "MongoDB 8.0": ["mongodb/8.0/server/default/ubuntu2404", "8.0.40", "X25519"], MongoDB: ["mongodb/9.0/server/default/ubuntu2604", "9.0.9", "X25519MLKEM768"],
  "Redis 8.2": ["redis/8.2/server/default/debian", "8.2.13", "X25519"], Redis: ["redis/8.12/server/default/debian", "8.12.2", "X25519MLKEM768"], Valkey: ["valkey/9.2/server/default/debian", "9.2.2", "X25519MLKEM768"],
  RabbitMQ: ["rabbitmq/4.4/server/default/ubuntu2604", "4.4.2", "X25519MLKEM768"], NATS: ["nats/2.15/server/default/alpine", "2.15.4", "X25519MLKEM768"], Kafka: ["kafka/4.4/server/default/alpine", "4.4.0", "X25519"],
};

describe("the records beside another project's", () => {
  it("says of every system and every runtime what the Post-Quantum Index says of it", () => {
    expect(Object.keys(INDEX)).toEqual([...SYSTEMS, ...PROGRAMS]);
    for (const n of SYSTEMS) expect(SHIPPED.systems[n].tls_groups.some(isPostQuantum), `${n}, ${INDEX[n][0]}`).toBe(INDEX[n][2]);
    for (const n of PROGRAMS) expect(isPostQuantum(SHIPPED.programs[n].client), `${n}, ${INDEX[n][0]}`).toBe(INDEX[n][2]);
  });
  it("has the servers on the very group that the Post-Quantum Index found", () => {
    expect(SERVERS.filter((n) => !(n in INDEX_SERVERS))).toEqual(["Tomcat", "Mosquitto"]);
    for (const [n, [key, , group]] of Object.entries(INDEX_SERVERS)) expect(SHIPPED.servers[n as keyof typeof SHIPPED.servers].tls.toLowerCase(), key).toBe(group.toLowerCase());
  });
});

describe("the record of the servers", () => {
  const { servers } = SHIPPED, classical = SERVERS.filter((n) => !isPostQuantum(servers[n].tls));
  it("has eight that are classical as they come: four with a library that has ML-KEM, four with one that has not", () => {
    expect(classical.filter(libraryHasKem)).toEqual(["PostgreSQL 17", "PostgreSQL 18", "PostgreSQL 19", "MySQL 8.4"]);
    expect(classical.filter((n) => !libraryHasKem(n))).toEqual(["MariaDB 11.8", "MongoDB 8.0", "Redis 8.2", "Kafka"]);
    // A server on ML-KEM whose library is said to be without it would show that rule to be wrong.
    for (const n of SERVERS) if (!classical.includes(n)) expect(libraryHasKem(n), `${n}, ${servers[n].library}`).toBe(true);
  });
  it("has PostgreSQL 19 twice, and only the setting makes the difference", () => {
    const [plain, added] = [servers["PostgreSQL 19"], servers["PostgreSQL 19, ML-KEM added"]];
    expect([plain.set, added.set]).toEqual([null, "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'"]);
    expect({ ...plain, set: null, tls: "" }).toEqual({ ...added, set: null, tls: "" });
    expect([serverMeaning("PostgreSQL 19").word, serverMeaning("PostgreSQL 19, ML-KEM added").word]).toEqual(["classical, x25519", "ML-KEM"]);
  });
});

describe("the record of the programs", () => {
  const reference = SHIPPED.reference as System, theirs = SHIPPED.systems[reference].tls_groups;
  it("has nginx, Apache, curl and Python of every system, each on the group that the system's openssl takes with the reference", () => {
    expect(isPostQuantum(theirs[0])).toBe(true);
    for (const n of SYSTEMS) {
      const { nginx, Apache, curl, Python } = SHIPPED.systems[n].programs;
      for (const server of [nginx, Apache]) expect(server.tls, n).toBe(taken("TLS 1.3", reference, n));
      for (const client of [curl, Python]) expect(client.tls, n).toBe(taken("TLS 1.3", n, reference));
    }
  });
  it("has every runtime in both roles: as the client on a hybrid wherever it has one, and three without any", () => {
    for (const n of PROGRAMS) {
      const p = SHIPPED.programs[n];
      // OpenSSL's server takes a hybrid that the client only names, too, and asks for its share: so Erlang/OTP 28's client.
      expect(p.client, n).toBe(p.tls_groups.find((g) => isPostQuantum(g) && theirs.includes(g)) ?? p.tls_shares.find((g) => theirs.includes(g)));
      expect(ROLES.map((r) => programMeaning(n, r).word), n).toEqual(ROLES.map((r) => (isPostQuantum(p[r]) ? "ML-KEM" : "classical")));
    }
    expect(PROGRAMS.filter((n) => !isPostQuantum(SHIPPED.programs[n].client))).toEqual(["Java 17", "Java 21", "Erlang/OTP 27"]);
    // Its groups in its own order, which it goes by as the server: x25519 is the first, the hybrid after it.
    expect(PROGRAMS.filter((n) => isPostQuantum(SHIPPED.programs[n].client) !== isPostQuantum(SHIPPED.programs[n].server))).toEqual(["Erlang/OTP 28"]);
    expect(SHIPPED.programs["Erlang/OTP 28"].tls_groups[0]).toBe("x25519");
  });
});

describe("what the page says of a pair", () => {
  it("names the method's family and why there is none", () => {
    for (const [c, s] of pairs) for (const p of PROTOCOLS) {
      const m = got(p, c, s), { word, tone, text } = meaning(p, c, s), l = lists(p, c, s), mine = l.client.some(isPostQuantum), theirs = l.server.some(isPostQuantum), at = `${p}, ${c} to ${s}`;
      expect([word, tone], at).toEqual(/mlkem/i.test(m) ? ["ML-KEM", "good"] : /sntrup/.test(m) ? ["NTRU Prime", "good"] : ["classical", "bad"]);
      if (tone === "good" && word === "ML-KEM") expect(text.includes("the client lists it first"), at).toBe(l.client[0] === m);
      if (word === "classical") expect(text, at).toMatch(!mine || !theirs ? /has no ML-KEM|leaves it out|offers? no post-quantum method/ : /^Both ends have .*(before it, and in SSH the client's order decides|not the same one)/);
    }
    expect(meaning("TLS 1.3", "RHEL 9", "Fedora 45").text).toBe("RHEL 9's OpenSSL 3.5.10 has ML-KEM and its system-wide policy leaves it out.");
    expect(meaning("TLS 1.3", "Fedora 45", "Debian 12").text).toMatch(/^Debian 12's OpenSSL 3\.0\.\d+ has no ML-KEM\.$/);
    expect(meaning("SSH", "Ubuntu 22.04", "Debian 13").text).toBe("Both ends have sntrup761x25519-sha512@openssh.com, but the client lists curve25519-sha256 before it, and in SSH the client's order decides.");
    expect(meaning("SSH", "Debian 12", "RHEL 10").text).toBe("Both ends have a post-quantum method, but not the same one: the client sntrup761x25519-sha512, the server mlkem768x25519-sha256.");
    expect(meaning("SSH", "RHEL 9", "Amazon Linux 2023").text).toBe("RHEL 9's ssh and Amazon Linux 2023's sshd offer no post-quantum method.");
    expect(meaning("SSH", "RHEL 9", "Debian 13").text).toBe("RHEL 9's ssh offers no post-quantum method.");
  });
});

describe("the choice, step by step", () => {
  it("goes through the client's list to the first the server has, and draws every method that a step names", () => {
    for (const [c, s] of pairs) {
      const steps = shippedSteps(c, s), last = steps.at(-1)!;
      for (const p of PROTOCOLS) expect(last.tried[p].at(-1), `${p}, ${c} to ${s}`).toBe(got(p, c, s));
      for (const step of steps) {
        const figure = shippedFigure(c, s, step), names = figure.links.map((l) => l.name);
        for (const light of step.lights) expect(names, `${c} to ${s}, ${step.label}`).toContain(light);
        // A closed link ends on the server's box of that name; an open one before the server's frame.
        for (const l of figure.links) { const [x, y] = l.ps.at(-1)!, hit = figure.parts.find((q) => q.node.startsWith("server") && Math.abs(q.x - q.w / 2 - x) < 1 && Math.abs(q.y - y) < 1); expect(!!hit, l.name).toBe(l.state === "closed"); if (hit) expect(l.name.endsWith(hit.name.split(". ")[1])).toBe(true); }
        for (const q of figure.parts) expect(q.y + q.h / 2, q.name).toBeLessThanOrEqual(figure.frames.find((f) => Math.abs(f.x + f.w / 2 - q.x) < 1 && q.y > f.y && q.y < f.y + f.h)!.y + 154);
      }
    }
  });
  it("draws at most four methods of a list, with their places in it", () => {
    for (const [c, s] of pairs) for (const p of PROTOCOLS) for (const list of Object.values(lists(p, c, s))) expect(drawn(list).length).toBeLessThanOrEqual(4);
    expect(drawn(SHIPPED.systems["Ubuntu 22.04"].ssh_client)).toEqual([{ name: "curve25519-sha256", place: 1 }, { name: "sntrup761x25519-sha512@openssh.com", place: 6 }]);
  });
});

describe("the section", () => {
  const plain = (e: Parameters<typeof renderToStaticMarkup>[0]) => renderToStaticMarkup(e).replace(/<!-- -->/g, "").replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/\s+/g, " ");
  it("says what was measured, when, and what it does not cover", () => {
    const text = plain(createElement(MemoryRouter, null, createElement(ShippedPairsPanel)));
    expect(text).toContain(`measured on ${SHIPPED.measured}`);
    expect(text).toContain("121 pairs");
    expect(text).toContain("A record of measurements, not a simulation");
    expect(text).toContain("update-crypto-policies --set DEFAULT:PQ");
    // Which systems the sentences name, one by one: they come from the record, and a swapped list must not pass.
    for (const says of ["As shipped, Ubuntu 26.04, Debian 13, RHEL 10, openSUSE Leap 16.0 and Fedora 45 do.", "RHEL 9 and Amazon Linux 2023 have an OpenSSL with ML-KEM, and their system-wide policy leaves it out",
      "Ubuntu 22.04, Ubuntu 24.04 and Debian 12 have only the first, RHEL 10 and Fedora 45 only the second.", "only the ssh of Ubuntu 26.04 warned", "Ubuntu 22.04.5 LTS, OpenSSL 3.0.2, OpenSSH 8.9p1"]) expect(text).toContain(says);
    for (const says of ["The nginx, Apache, curl and Python of all these systems, with the configuration they come with, used what the system's openssl uses", `Six were tried, in ${PROGRAMS.length} versions, each from its official container image. Java 17, Java 21 and Erlang/OTP 27 are without ML-KEM. Erlang/OTP 28 takes it only as the client`,
      "An application that uses the TLS of Java 17 or 21 in these builds", `Erlang/OTP 28: ${SHIPPED.programs["Erlang/OTP 28"].version} ML-KEM classical`, `Java 21: ${SHIPPED.programs["Java 21"].version} classical classical`, `Go 1.27: ${SHIPPED.programs["Go 1.27"].version} ML-KEM ML-KEM`, "A browser can have a list of its own too"]) expect(text).toContain(says);
    for (const says of ["The library in the images of PostgreSQL 17, PostgreSQL 18, PostgreSQL 19 and MySQL 8.4 has ML-KEM", "Of the others, MariaDB 11.8, MongoDB 8.0, Redis 8.2 and Kafka have a library without ML-KEM",
      `these servers do not use it. PostgreSQL 18 and 19 have a list of their own, ssl_groups , and with ML-KEM on it the table has 19 using it: ${SHIPPED.servers["PostgreSQL 19, ML-KEM added"].set} . PostgreSQL 17's setting takes one curve.`,
      `MySQL 8.4: ${SHIPPED.servers["MySQL 8.4"].version}, ${SHIPPED.servers["MySQL 8.4"].library} classical, secp256r1`, `through Erlang/OTP ML-KEM`]) expect(text).toContain(says);
    expect(text).not.toMatch(/\b(secure|safe|compliant|certified)\b/i);
  });
  it("labels the drawing as a record", () => {
    expect(plain(createElement(ShippedPairsFigure, { client: "Ubuntu 22.04", server: "Debian 13", step: null, playing: false }))).toContain(`measured ${SHIPPED.measured}, not a simulation`);
  });
});
