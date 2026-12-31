import type { FlowFigure, FlowLink, FlowPart } from "../figures/flowFigures";
import type { ReplayStep } from "../replay/replay";
import record from "./shippedPairs.json";

/**
 * Which key exchange two Linux systems use with each other as shipped. The record is measured by
 * tools/shipped-pairs/measure.py, which a scheduled job runs again every week; `taken` must give it for every pair
 * from the two systems' lists alone (checklist row 4.4m.3).
 */
export const SHIPPED = record;
export type System = keyof typeof record.systems;
export const SYSTEMS = Object.keys(record.systems) as System[];
export const PROTOCOLS = ["TLS 1.3", "SSH"] as const;
export type Protocol = (typeof PROTOCOLS)[number];
export const recorded = (client: System, server: System) => record.pairs.find((p) => p.client === client && p.server === server)!;

/** Post-quantum by name: a hybrid with ML-KEM, or one with Streamlined NTRU Prime, which is not a NIST standard. */
export const isPostQuantum = (method: string) => /mlkem|sntrup/i.test(method);
/** The client's methods in its order, and those the server has. In TLS the client's are the groups it sends a key share for. */
export function lists(protocol: Protocol, client: System, server: System): { client: readonly string[]; server: readonly string[] } {
  const c = record.systems[client], s = record.systems[server];
  return protocol === "SSH" ? { client: c.ssh_client, server: s.ssh_server } : { client: c.tls_shares, server: s.tls_groups };
}
/** The first of the client's that the server has: SSH's rule (RFC 4253, section 7.1), and what OpenSSL's server does with the key shares these clients send. */
export const taken = (protocol: Protocol, client: System, server: System) => {
  const l = lists(protocol, client, server);
  return l.client.find((m) => l.server.includes(m))!;
};

/** Why an end has no post-quantum TLS: its OpenSSL is older than 3.5, the first with ML-KEM, or its settings leave it out. */
const without = (n: System) => { const v = record.systems[n].openssl, [major, minor] = v.split(".").map(Number); return major > 3 || (major === 3 && minor >= 5) ? `${n}'s OpenSSL ${v} has ML-KEM and its system-wide policy leaves it out` : `${n}'s OpenSSL ${v} has no ML-KEM`; };
/** An outcome in a word for the table, and why in a sentence. */
export function meaning(protocol: Protocol, client: System, server: System): { word: string; tone: "good" | "bad"; text: string } {
  const l = lists(protocol, client, server), method = taken(protocol, client, server), mine = l.client.filter(isPostQuantum), theirs = l.server.filter(isPostQuantum);
  if (/mlkem/i.test(method)) return { word: "ML-KEM", tone: "good", text: l.client[0] === method ? "Both ends have it, and the client lists it first." : "It is the first of the client's that the server has." };
  if (isPostQuantum(method)) return { word: "NTRU Prime", tone: "good", text: `It is the first of the client's that the server has. NTRU Prime is post-quantum, but not one of NIST's standards.${theirs.some((m) => /mlkem/i.test(m)) && mine.some((m) => /mlkem/i.test(m)) ? " Both ends also have ML-KEM, which the client lists after it." : ""}` };
  const lacks = [...new Set([...(mine.length ? [] : [client]), ...(theirs.length ? [] : [server])])];
  if (lacks.length) return { word: "classical", tone: "bad", text: protocol === "SSH" ? `${lacks.join("'s ssh and ")}'s ${lacks.length > 1 ? "sshd" : lacks[0] === client && !mine.length ? "ssh" : "sshd"} offer${lacks.length > 1 ? "" : "s"} no post-quantum method.` : `${lacks.map(without).join(", and ")}.` };
  const common = mine.find((m) => l.server.includes(m));
  return { word: "classical", tone: "bad", text: common ? `Both ends have ${common}, but the client lists ${method} before it, and in SSH the client's order decides.` : `Both ends have a post-quantum method, but not the same one: the client ${mine[0]}, the server ${theirs[0]}.` };
}

/** Language runtimes, each from its official container image, as the client and as the server of the reference's openssl, which has ML-KEM. */
export type Program = keyof typeof record.programs;
export const PROGRAMS = Object.keys(record.programs) as Program[];
export const ROLES = ["client", "server"] as const;
export const programMeaning = (program: Program, role: (typeof ROLES)[number]): { word: string; tone: "good" | "bad" } => (isPostQuantum(record.programs[program][role]) ? { word: "ML-KEM", tone: "good" } : { word: "classical", tone: "bad" });

/** Web servers, databases and brokers from their official images, with a port and a certificate added, as the reference's openssl finds them. */
export type Server = keyof typeof record.servers;
export const SERVERS = Object.keys(record.servers) as Server[];
export const serverMeaning = (server: Server): { word: string; tone: "good" | "bad" } => { const { tls } = record.servers[server]; return isPostQuantum(tls) ? { word: "ML-KEM", tone: "good" } : { word: `classical, ${tls}`, tone: "bad" }; };
/** Whether the library in the image has ML-KEM: OpenSSL from 3.5, Java from 25.0.5; Go is built in, and all here have it. */
export const libraryHasKem = (server: Server) => {
  const [name, version = "0"] = record.servers[server].library.split(" "), v = version.split(".").map(Number), from = name === "OpenSSL" ? [3, 5] : name === "Java" ? [25, 0, 5] : [0];
  const at = from.findIndex((n, i) => (v[i] ?? 0) !== n);
  return at < 0 || (v[at] ?? 0) > from[at];
};

/** What the figure draws of a list: its post-quantum methods and the first classical one, each with its place. */
export const drawn = (list: readonly string[]) => list.map((name, i) => ({ name, place: i + 1 })).filter((m) => isPostQuantum(m.name) || m.name === list.find((x) => !isPostQuantum(x)));

/** `tried`: the client's methods gone through up to this step, in each protocol. */
export interface ShippedStep extends ReplayStep { tried: Record<Protocol, readonly string[]> }
const tried = (protocol: Protocol, client: System, server: System) => { const l = lists(protocol, client, server); return l.client.slice(0, l.client.indexOf(taken(protocol, client, server)) + 1); };
export function shippedSteps(client: System, server: System): ShippedStep[] {
  const all = { "TLS 1.3": tried("TLS 1.3", client, server), SSH: tried("SSH", client, server) };
  return PROTOCOLS.flatMap((protocol): ShippedStep[] => {
    const upTo = (k: number) => ({ "TLS 1.3": protocol === "SSH" ? all["TLS 1.3"] : all["TLS 1.3"].slice(0, k), SSH: protocol === "SSH" ? all.SSH.slice(0, k) : [] });
    return [
      { label: `${protocol}: the lists`, lights: [], tried: upTo(0), text: protocol === "SSH" ? "Client and server send each other the methods they have, each in its own order. Both then go through the client's list." : "The client names the groups it has, and sends key shares for one or two of them. OpenSSL's server looks for the first share it can use." },
      ...all[protocol].map((m, k): ShippedStep => { const has = k === all[protocol].length - 1; return { label: has ? `${protocol}: taken` : `${protocol}: next`, lights: [`${protocol} ${m}`], tried: upTo(k + 1), text: `The client's ${all[protocol].length > 1 ? `${["first", "second", "third", "fourth", "fifth", "sixth"][k]} is` : "is"} ${m}. The server ${has ? `has it, so the key exchange is ${isPostQuantum(m) ? "post-quantum" : "classical"}` : "does not have it"}.` }; }),
    ];
  });
}

const X = { client: 200, server: 660 } as const, HALF = 176, Y: Record<Protocol, number> = { "TLS 1.3": 24, SSH: 210 }, ROW = 36;
/** The two ends' lists, TLS above and SSH below, and how far the client's have been gone through. */
export function shippedFigure(client: System, server: System, step: ShippedStep | null): FlowFigure {
  const ends = [["client", client], ["server", server]] as const, at = (protocol: Protocol, i: number) => Y[protocol] + 20 + i * ROW;
  const shown = (protocol: Protocol) => { const l = lists(protocol, client, server); return { client: drawn(l.client), server: drawn(l.server) }; };
  return {
    W: 860, H: 370, loops: [],
    frames: PROTOCOLS.flatMap((protocol) => ends.map(([end, name]) => ({ label: `${name}, ${protocol === "SSH" ? (end === "client" ? "ssh" : "sshd") : `${end}'s ${end === "client" ? "key shares" : "groups"}`}`, x: X[end] - HALF - 10, y: Y[protocol], w: 2 * HALF + 20, h: 154 }))),
    parts: PROTOCOLS.flatMap((protocol) => ends.flatMap(([end]) => shown(protocol)[end].map(({ name, place }, i): FlowPart => ({ node: `${end}, ${protocol}`, name: `${place}. ${name}`, kind: "box", x: X[end], y: at(protocol, i), w: 2 * HALF, h: 28, unused: !isPostQuantum(name) })))),
    links: PROTOCOLS.flatMap((protocol) => (step?.tried[protocol] ?? []).flatMap((m): FlowLink[] => {
      const l = shown(protocol), from = l.client.findIndex((x) => x.name === m), to = l.server.findIndex((x) => x.name === m), has = lists(protocol, client, server).server.includes(m);
      // Classical methods after the first are not drawn; none of them is ever taken here (shippedPairs.test.ts).
      if (from < 0) return [];
      const start: [number, number] = [X.client + HALF, at(protocol, from)], end: [number, number] = has ? [X.server - HALF, at(protocol, to)] : [X.server - HALF - 24, at(protocol, from)];
      return [{ name: `${protocol} ${m}`, kind: "step", heads: "none", ps: [start, end], state: has ? "closed" : "open" }];
    })),
  };
}
