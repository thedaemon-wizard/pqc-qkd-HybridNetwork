import type { FlowFigure } from "../figures/flowFigures";
import type { ReplayStep } from "../replay/replay";
import { isPostQuantum, SHIPPED, SYSTEMS, type System } from "./shippedPairs";

/**
 * The way of a mail between the mail servers that the systems of shippedPairs.ts package: which key exchange the hop from server to server uses, and the one from
 * the mailbox to its reader. tools/shipped-pairs/measure.py asks each server as a receiver, with two kinds of offer, looks at the offer of each as a sender, and lets
 * each program that reads mail meet a server that has ML-KEM; a hop follows from the two (checklist rows 4.4m.6 and 4.4m.7).
 */
export type Mta = "Postfix" | "Exim";
/** What a server does both ways; `added` is Postfix with POSTFIX_SET, and null before 3.10, which does not know that name. */
export interface Ways { receives: string; receives_named: string; sends: string; shares: string[] }
interface Server extends Ways { version: string; library: string | null; added?: Ways | null }
export type Mail = Record<System, Record<Mta, Server | null> & { Dovecot: { version: string; library: string | null; receives: string } | null }>;
export const MAIL = SHIPPED.mail as unknown as Mail;
/** The setting of Postfix that was measured beside the one it comes with. */
export const POSTFIX_SET = SHIPPED.postfix_set;
export type End = `${System}, ${Mta}`;
export const ENDS = SYSTEMS.flatMap((s) => (["Postfix", "Exim"] as const).filter((m) => MAIL[s][m]).map((m): End => `${s}, ${m}`));
export const split = (end: End) => { const i = end.lastIndexOf(", "); return { system: end.slice(0, i) as System, mta: end.slice(i + 2) as Mta }; };
export const serverOf = (end: End) => { const { system, mta } = split(end); return MAIL[system][mta]!; };

/** The programs with which a mail is read, where the system packages them; each is at its reader's computer, which is another one than the server. */
export interface Reader { version: string; library: string; tls: string; shares: string[] }
export const READERS = SHIPPED.readers as unknown as Record<string, Record<string, Reader | null>>;
export const READ_ON = Object.keys(READERS) as System[], PROGRAMS = Object.keys(READERS[READ_ON[0]]);
export type Reading = `${string}, ${string}`;
export const READINGS = READ_ON.flatMap((s) => PROGRAMS.filter((p) => READERS[s][p]).map((p): Reading => `${s}, ${p}`));
export const programOf = (r: Reading) => { const i = r.lastIndexOf(", "), name = r.slice(i + 2); return { system: r.slice(0, i), name, ...READERS[r.slice(0, i)][name]! }; };
/** From the mailbox to the reader: ML-KEM where both have it; null where the system's Dovecot was not measured. */
export const readHasKem = (to: End, by: Reading) => { const box = MAIL[split(to).system].Dovecot; return box && isPostQuantum(box.receives) && isPostQuantum(programOf(by).tls); };

/** What a sender says of ML-KEM: it sends its share, it only names it, or neither. */
export const offers = (s: Ways) => (!isPostQuantum(s.sends) ? "none" : s.shares.some(isPostQuantum) ? "share" : "named");
/** The hop between two servers: ML-KEM where the sender names it and the receiver takes it from such an offer. */
export const meets = (s: Ways, r: Ways) => { const offer = offers(s); return offer !== "none" && isPostQuantum(r[offer === "share" ? "receives" : "receives_named"]); };
export const offerOf = (from: End) => offers(serverOf(from)), hopHasKem = (from: End, to: End) => meets(serverOf(from), serverOf(to));

export function mailSteps(from: End, to: End, by: Reading): ReplayStep[] {
  const sender = serverOf(from), offer = offerOf(from), kem = hopHasKem(from, to), box = MAIL[split(to).system].Dovecot, reader = programOf(by);
  return [
    { label: "The offer", lights: [`sender:${split(from).mta} ${sender.version}`], text: offer === "none" ? "The sending server names no post-quantum group." : offer === "share" ? "The sending server names ML-KEM first and sends a key share for it." : "The sending server names ML-KEM first, and sends a key share for X25519 alone." },
    ...(offer === "named" && kem ? [{ label: "Asked again", lights: ["hop"], text: "The receiving server has ML-KEM and asks for its share, which costs one more round trip." }] : []),
    { label: "The hop", lights: ["hop"], text: kem ? "The mail travels under a key from X25519 and ML-KEM-768." : offer === "none" ? "The mail travels under a classical key: the sender did not offer more." : "The mail travels under a classical key: the receiver does not take ML-KEM." },
    { label: "The mailbox", lights: ["inside"], text: "The receiving server puts the mail into the mailbox. On the servers themselves TLS does not hide it." },
    { label: "Read", lights: box ? ["read"] : [], text: !box ? "The repositories of Red Hat's public images have no Dovecot, so this step was not measured." : readHasKem(to, by) ? `${reader.name} fetches it from Dovecot under a key from X25519 and ML-KEM-768.`
      : `${reader.name} fetches it from Dovecot under a classical key: ${[!isPostQuantum(box.receives) && "the server", !isPostQuantum(reader.tls) && "the program"].filter(Boolean).join(" and ")} did not use ML-KEM.` },
  ];
}

export function mailFigure(from: End, to: End, by: Reading): FlowFigure {
  const a = split(from), b = split(to), box = MAIL[b.system].Dovecot, kem = hopHasKem(from, to), read = readHasKem(to, by), reader = programOf(by);
  return {
    W: 900, H: 236, loops: [],
    frames: [{ label: `Sender: ${a.system}`, x: 8, y: 22, w: 250, h: 104 }, { label: `Receiver: ${b.system}`, x: 372, y: 22, w: 250, h: 206 }],
    parts: [
      { node: "sender", name: `${a.mta} ${serverOf(from).version}`, kind: "box", x: 133, y: 74, w: 210, h: 48 }, { node: "receiver", name: `${b.mta} ${serverOf(to).version}`, kind: "box", x: 497, y: 74, w: 210, h: 48 },
      { node: "receiver", name: box ? `Dovecot ${box.version}` : "mailbox", kind: "box", x: 497, y: 184, w: 210, h: 48, unused: !box }, { node: "reader", name: `${reader.name} ${reader.version}`, kind: "box", x: 800, y: 184, w: 182, h: 48, unused: !box },
    ],
    links: [
      { name: "hop", kind: "step", heads: "end", ps: [[238, 74], [392, 74]], state: kem ? "closed" : "open", label: { text: kem ? "ML-KEM" : "classical", x: 315, y: 62 } },
      { name: "inside", kind: "step", heads: "end", ps: [[497, 98], [497, 160]], unused: !box },
      { name: "read", kind: "step", heads: "end", ps: [[602, 184], [709, 184]], ...(box ? { state: read ? "closed" as const : "open" as const } : { unused: true }), label: { text: !box ? "not measured" : read ? "ML-KEM" : "classical", x: 665, y: 172 } },
    ],
  };
}

/** A cell of the table: what one server of a system does, in a word. */
export const mailWord = (group: string | null | undefined): { word: string; tone: "good" | "bad" | "none" } => (group === undefined ? { word: "not measured", tone: "none" } : group === null ? { word: "needs 3.10", tone: "bad" } : isPostQuantum(group) ? { word: "ML-KEM", tone: "good" } : { word: "classical", tone: "bad" });
export const MAIL_COLUMNS = {
  "Postfix sends": (m: Mail[System]) => m.Postfix?.sends, "Postfix receives": (m: Mail[System]) => m.Postfix?.receives, "Postfix with the setting": (m: Mail[System]) => m.Postfix && (m.Postfix.added === null ? null : m.Postfix.added!.receives),
  "Exim sends": (m: Mail[System]) => m.Exim?.sends, "Exim receives": (m: Mail[System]) => m.Exim?.receives, "Dovecot, read": (m: Mail[System]) => m.Dovecot?.receives,
} as const;
export const readWord = (r: Reader | null) => mailWord(r ? r.tls : undefined);
