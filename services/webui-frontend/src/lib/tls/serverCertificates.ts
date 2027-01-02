import type { FlightStep, Packet } from "./bothEnds";
import record from "./serverCertificates.json";
import { libraryHasKem, PROGRAMS, SERVERS, SHIPPED, SYSTEMS, type Program, type Server, type System } from "./shippedPairs";

/**
 * Which servers take a certificate signed with ML-DSA, how the first answer then travels over a line of 100 ms, and which clients can check it. The record is measured by
 * tools/shipped-pairs/certificates.py, which a scheduled job runs again every week (checklist rows 4.4m.8 and 4.4m.9). Nothing here is calculated: the figure draws the
 * server's packets as they were counted, and the ClientHello as one.
 */
export const SIGNATURES = ["ECDSA P-256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
export type Signature = (typeof SIGNATURES)[number];
/** Round trips until the client is connected, the answer's packets, those of them that the first round trip brings, and its bytes. */
export type Answer = readonly [trips: number, packets: number, first: number, bytes: number];
interface Client { name: string; works: boolean; needs: string | null; says?: string }
export interface Taken { version: string; library?: string | null; takes: boolean; needs?: string | null; client?: Client | null; answers: Partial<Record<Signature, Answer>>; names_root?: Answer; /** PostgreSQL: a login with a password goes through, bound to the connection, where an authority with ECDSA has signed the certificate. */ login_by_ecdsa?: boolean }
/** Whether a client takes a server's ML-DSA-65 key from OpenSSL's server, by the signature of the authority that it was given. */
export interface Checks { from_mldsa: boolean; from_ecdsa: boolean }
type Mail = "Postfix" | "Exim" | "Dovecot";
export const CERTIFICATES = record as unknown as { measured: string; delay_ms: number; servers: Record<Server, Taken>; mail: Record<System, Record<Mail, Taken | null>>; openvpn: Record<string, { version: string; trips: Record<Signature, number> }>; runtimes: Record<Program, Checks & { version: string }>; systems: Record<System, Record<"curl" | "Python", Checks>> };
const { servers, mail, delay_ms: RTT } = CERTIFICATES;

export type Choice = Server | `${System}, ${Mail}`;
export const MAIL_CHOICES = SYSTEMS.flatMap((s) => (Object.keys(mail[s]) as Mail[]).filter((m) => mail[s][m]).map((m): `${System}, ${Mail}` => `${s}, ${m}`));
export const CHOICES: readonly Choice[] = [...SERVERS, ...MAIL_CHOICES];
const split = (c: Choice) => { const i = c.lastIndexOf(", "); return { system: c.slice(0, i) as System, what: c.slice(i + 2) as Mail }; };
export const takenBy = (c: Choice): Taken => servers[c as Server] ?? mail[split(c).system][split(c).what]!;

/** The clients, by the name in the table: the runtimes, and the systems, whose curl and Python agree. */
export const CHECKERS: Readonly<Record<string, Checks>> = Object.fromEntries([...PROGRAMS.map((n) => [`${n}: ${CERTIFICATES.runtimes[n].version}`, CERTIFICATES.runtimes[n]]), ...SYSTEMS.map((n) => [`${n}: curl and Python`, CERTIFICATES.systems[n].curl])]);
export const AUTHORITIES = { "Certificate signed with ML-DSA-65": "from_mldsa", "Certificate signed with ECDSA P-384": "from_ecdsa" } as const;
export const checkWord = (client: string, authority: keyof typeof AUTHORITIES): { word: string; tone: "good" | "bad" } => (CHECKERS[client][AUTHORITIES[authority]] ? { word: "yes", tone: "good" } : { word: "no", tone: "bad" });

/** What the first answer does on the line: all at once; cut by OpenSSL in more packets than it needs, or longer than what may go first; its last packet held back; or the server asks for another key share before it. */
export type Way = "at once" | "cut" | "held" | "asks again";
/** The packets that Linux sends before it hears back. */
export const WINDOW = 10;
export function way(c: Choice, signed: Signature): Way {
  const { answers } = takenBy(c), a = answers[signed]!;
  if (answers["ECDSA P-256"]![0] > 1) return "asks again";
  return a[0] === 1 ? "at once" : a[1] > WINDOW ? "cut" : "held";
}

/** Why a server does not take the certificate. */
function refusal(c: Choice): string {
  const old = (openssl: string) => `its OpenSSL ${openssl} has no ML-DSA, which came with 3.5`;
  if (c in servers) {
    const { library } = SHIPPED.servers[c as Server];
    return library.startsWith("Java") ? `the TLS of its Java ${library.slice(5)} has no ML-DSA signatures` : libraryHasKem(c as Server) ? "the system-wide policy in its image leaves ML-DSA out" : old(library.slice(8));
  }
  const { system, what } = split(c), library = takenBy(c).library, { openssl } = SHIPPED.systems[system], [major, minor] = openssl.split(".").map(Number);
  return library?.startsWith("GnuTLS") ? `its ${library} does not know the signature, and ${what} then answers no STARTTLS` : major > 3 || (major === 3 && minor >= 5) ? "the system-wide policy leaves ML-DSA out" : old(openssl);
}

/** The outcome in a word for the tables, and in a sentence. */
export function verdict(c: Choice): { word: string; tone: "good" | "weak" | "bad"; text: string } {
  const t = takenBy(c);
  if (!t.takes) return { word: "no", tone: "bad", text: `Not taken: ${refusal(c)}.` };
  const needs = [t.needs, t.client?.needs && `${t.client.needs} in ${t.client.name}`].filter(Boolean);
  return { word: needs.length ? "with a setting" : "yes", tone: needs.length ? "weak" : "good", text: needs.length ? `Taken, with ${needs.join(" and ")}.` : "Taken as it comes." };
}
export const clientWord = (c: Choice): { word: string; tone: "good" | "weak" | "bad" | "none" } => {
  const k = takenBy(c).client;
  return !k ? { word: "not tried", tone: "none" } : !k.works ? { word: `${k.name}: fails`, tone: "bad" } : k.needs ? { word: `${k.name}: ${k.needs}`, tone: "weak" } : { word: k.name, tone: "good" };
};
const trips = (n: number) => `${n} round trip${n === 1 ? "" : "s"}`;
export const answerWord = (c: Choice, signed: Signature): { word: string; tone: "good" | "weak" | "none" } => {
  const a = takenBy(c).answers[signed];
  return a ? { word: trips(a[0]), tone: a[0] === 1 ? "good" : "weak" } : { word: "–", tone: "none" };
};

/** What the answer does, in a sentence. */
export function says(c: Choice, signed: Signature): string {
  const [n, packets, first] = takenBy(c).answers[signed]!, w = way(c, signed), all = `${packets} packet${packets === 1 ? "" : "s"}`;
  return w === "at once" ? `The server's answer, ${all}, goes at once, and the client is connected after one round trip.`
    : w === "asks again" ? `The server first asks for another key share, with either kind of certificate, and answers after that. The client is connected after ${trips(n)}.`
    : w === "held" ? `The server holds back the last of ${all} until the ${first} before it are acknowledged. The client is connected after ${trips(n)}.`
    : `The answer is ${all}, of which ${first} may go first; the rest waits until they are acknowledged. The client is connected after ${trips(n)}.`;
}

/** The connection as it was counted, burst by burst. The delay was added on the client's side alone; drawn is half of it each way. */
export function certificateSteps(c: Choice, signed: Signature): FlightStep[] {
  const [n, packets, first, bytes] = takenBy(c).answers[signed]!, w = way(c, signed), half = RTT / 2;
  const burst = (from: Packet["from"], kind: Packet["kind"], left: number, count: number, round: number): Packet[] => Array.from({ length: count }, () => ({ from, kind, left, arrived: left + half, bytes: 0, round }));
  const step = (label: string, text: string, ps: Packet[]): FlightStep => ({ label, text, packets: ps, lights: [`${ps[0].from}:${ps[0].kind}${ps[0].round > 1 ? ` ${ps[0].round}` : ""}`, `${ps[0].left} to ${ps[0].arrived} ms`] });
  const hello = step("ClientHello", "The client opens, with the signatures that it can check: ML-DSA is among them.", burst("client", "hello", 0, 1, 1)), rest = packets - first, what = `its certificate and its signature with ${signed}`;
  if (w === "asks again") return [hello,
    step("Another share", `The server asks for a key share that the client did not send, in ${first} packet${first === 1 ? "" : "s"}.`, burst("server", "tcp", half, first, 1)),
    step("ClientHello again", "The client sends it.", burst("client", "hello", RTT, 1, 2)),
    step("The server's answer", `The server sends ${what}, in ${rest} packets.`, burst("server", "server", RTT + half, rest, 1))];
  return [hello, step("The server's answer", `The server sends ${what}: ${bytes.toLocaleString("en-US")} bytes with its key share, in ${packets} packet${packets === 1 ? "" : "s"}. ${rest ? `${first} leave${w === "held" ? ", and the last one is held back" : " at once"}.` : "All leave at once."}`, burst("server", "server", half, first, 1)),
    ...(rest ? [step("The rest", `The client's acknowledgement is there, and the server sends the other ${rest === 1 ? "one" : rest}.`, burst("server", "server", (n - 1) * RTT + half, rest, 2))] : [])];
}
