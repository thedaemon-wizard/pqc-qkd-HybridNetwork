import type { Reach } from "../sim/usersOutside";
import type { FlowFigure, FlowLink, FlowPart } from "./flowFigures";
import type { P } from "../../components/archParts";
import type { ReplayStep } from "../replay/replay";

/** ITU-T Y Suppl. 79 (11/2023), Figs. 4 to 6: its use cases 1 to 3, for the ways of lib/sim/usersOutside.ts. */
const A = 390, B = 610, TOP = 300;
const at = (name: string, node: string, kind: FlowPart["kind"], x: number, y: number, w: number, h: number): FlowPart => ({ name, node, kind, x, y, w, h });
/** The same on user B's side, seen in a mirror. */
const both = (name: string, kind: FlowPart["kind"], x: number, y: number, w: number, h: number, where: "User" | "Gateway"): FlowPart[] => [at(name, `${where} A`, kind, x, y, w, h), at(name, `${where} B`, kind, 1000 - x, y, w, h)];
const mirror = (ps: readonly P[]): P[] => ps.map(([x, y]) => [1000 - x, y]);
/** One link on each side. The data goes from user A to user B, so on the far side its way is the other way round. */
const pair = (l: FlowLink): FlowLink[] => [l, l.heads === "none" ? { ...l, name: l.name.split(">").reverse().join(">"), ps: mirror(l.ps).reverse() } : { ...l, ps: mirror(l.ps) }];
const NODES: readonly P[] = [[390, 352], [568, 328], [508, 378]];
/** The network in its cloud, the same in the three figures: three nodes, the links between them and five that go on. */
const network = {
  parts: NODES.map(([x, y]) => at("QKD node", "QKD network", "node", x, y, 18, 18)),
  links: [...([[0, 1], [0, 2], [2, 1]] as const).map(([i, j]): FlowLink => ({ name: "QKD link", heads: "none", kind: "light", ps: [NODES[i], NODES[j]] })),
    ...([[0, 0, -26], [0, -30, 0], [1, 36, -8], [1, 48, 18], [2, 0, 26]] as const).map(([i, dx, dy]): FlowLink => ({ name: "QKD link onward", heads: "none", kind: "light", ps: [NODES[i], [NODES[i][0] + dx, NODES[i][1] + dy]] }))],
};
const antennas = both("antenna", "antenna", A, 150, 44, 96, "Gateway");
const across: FlowLink = { name: "antenna>antenna", heads: "none", kind: "message", ps: [[A + 22, 126], [B - 22, 126]] };
const key = (name: string, to: number): FlowLink[] => pair({ name, heads: "end", kind: "key", ps: [[A, TOP], [A, to]] });
const figure = (parts: readonly FlowPart[], links: readonly FlowLink[]): FlowFigure => ({ W: 1000, H: 442, frames: [], loops: [], parts: [...network.parts, ...parts], links: [...network.links, ...links] });

export const USERS_FIGURES: Record<Reach, FlowFigure> = {
  ends: figure([at("TLS client", "User A", "box", A, 126, 124, 50), at("TLS server", "User B", "box", B, 126, 124, 50)], [
    { name: "data in", heads: "end", kind: "step", ps: [[236, 126], [A - 62, 126]] }, { name: "TLS client>TLS server", heads: "none", kind: "message", ps: [[A + 62, 126], [B - 62, 126]] },
    { name: "data out", heads: "end", kind: "step", ps: [[B + 62, 126], [764, 126]] }, ...key("KSA-key", 151)]),
  middle: figure([...both("car", "car", 46, 124, 64, 32, "User").slice(0, 1), at("person", "User B", "person", 954, 124, 34, 52), ...both("IKE responder", "box", 146, 88, 118, 44, "User"), ...both("IKE initiator", "box", 302, 118, 112, 44, "Gateway"), ...antennas], [
    ...pair({ name: "IKE responder>IKE initiator", heads: "none", kind: "message", ps: [[205, 88], [226, 96], [246, 110]] }), ...pair({ name: "IKE initiator>antenna", heads: "none", kind: "message", ps: [[358, 112], [372, 112]] }),
    across, ...key("KSA-key", 200)]),
  forwarded: figure([...both("car", "car", 46, 112, 64, 32, "User").slice(0, 1), at("person", "User B", "person", 954, 112, 34, 52), ...both("originator", "originator", 104, 136, 20, 20, "User"), ...antennas, ...both("recipient", "recipient", A, 208, 20, 20, "Gateway")], [
    { name: "car>antenna", heads: "none", kind: "message", ps: [[78, 100], [220, 78], [A - 20, 118]] }, across, { name: "antenna>person", heads: "none", kind: "message", ps: mirror([[A - 20, 118], [220, 78], [64, 100]]) },
    ...pair({ name: "recipient>originator", heads: "end", kind: "key", ps: [[A - 11, 206], [246, 160], [116, 138]] }), ...key("KSA-key", 220)]),
};
/** The links that carry the users' data, one for each of PORTIONS; the first way has one stretch only. */
export const DATA_LINKS: Record<Reach, readonly (readonly string[])[]> = {
  ends: [["TLS client>TLS server"], ["TLS client>TLS server"], ["TLS client>TLS server"]],
  middle: [["IKE responder>IKE initiator", "IKE initiator>antenna"], ["antenna>antenna"], ["antenna>IKE initiator", "IKE initiator>IKE responder"]],
  forwarded: [["car>antenna"], ["antenna>antenna"], ["antenna>person"]],
};
const step = (label: string, text: string, ...lights: string[]): ReplayStep => ({ label, text, lights });
/** What the steps say, by the way and by whether the two users add an ML-KEM key of their own. */
const steps = (own: boolean): Record<Reach, readonly ReplayStep[]> => {
  const opens = own ? "takes off its own layer; the users' own key still closes the data" : "opens it";
  return {
    ends: [
      step("A key to both users", "The QKD network gives the same key to the TLS client and the TLS server. Both stand in a node of the network.", "KSA-key"),
      step("Data in", "User A's data comes in at the client, inside the node.", "data in"),
      step("Across", own ? "It crosses under the QKD key and the users' own ML-KEM key." : "It crosses under the QKD key, and no public-key exchange is needed for it.", "TLS client>TLS server"),
      step("Data out", "The server opens it, inside its node.", "data out")],
    middle: [
      step("A key to both gateways", "The QKD network gives the same key to the two gateways, not to the users.", "KSA-key"),
      step("To the first gateway", `User A's data goes to the first gateway under an ML-KEM key. The gateway ${opens}.`, "IKE responder>IKE initiator", "IKE initiator>antenna"),
      step("Across", "It crosses under the QKD key and an ML-KEM key of the gateways.", "antenna>antenna"),
      step("To user B", `The second gateway ${opens}. It sends it on under another ML-KEM key.`, "antenna>IKE initiator", "IKE initiator>IKE responder")],
    forwarded: [
      step("A key to both gateways", "The QKD network gives the same key to the two gateways.", "KSA-key"),
      step("Passed on", "Each gateway passes the key on to its user, under an ML-KEM key. The supplement calls them the recipient and the originator, after ITU-T X.509.", "recipient>originator"),
      step("The data", own ? "The data crosses all three stretches under the QKD key and the users' own ML-KEM key." : "The data crosses all three stretches under the QKD key. It is as safe as every copy of that key.", "car>antenna", "antenna>antenna", "antenna>person")],
  };
};
const [WITHOUT, WITH] = [steps(false), steps(true)];
export const usersSteps = (reach: Reach, own: boolean): readonly ReplayStep[] => (own ? WITH : WITHOUT)[reach];
