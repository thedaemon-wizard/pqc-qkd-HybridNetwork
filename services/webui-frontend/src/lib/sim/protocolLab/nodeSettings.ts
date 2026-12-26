/**
 * What an SDN controller writes to each node of a route, for /protocol-lab's section on the control layer. The names are
 * those of ETSI GS QKD 015 V2.1.1 (04/2022): clause 5.4 says who gets what for a virtual link (each relay the previous and
 * the next node, each end its one hop and the bandwidth), and clauses 4.4 to 4.6 and Annex A name the parameters.
 *
 * WHAT IS THIS PAGE'S CHOICE. One interface per end of a QKD link, numbered from 1 in the order of the network's data;
 * the bandwidth, the slowest reported rate on the route; the made-up identifiers; and the three checks.
 */
import { routingGraph } from "./levelRouting";
import type { TopologyPreset } from "./publishedNetworks";
import type { RouteChoice } from "./routing";

export interface NodeSettings {
  node: string;
  prev?: string;
  next?: string;
  /** The interfaces the node has. */
  interfaces: number[];
  /** Its QKD links on the route: the link, the node at its far end and the interface it is set to use. */
  links: { id: string; to: string; interface: number }[];
}

/** The settings of every node on the route, first end to second. */
export function writeSettings(preset: TopologyPreset, route: RouteChoice): NodeSettings[] {
  return route.nodes.map((node, i) => {
    const mine = routingGraph(preset).links.filter((l) => l.a === node || l.b === node);
    const used = mine.filter((l) => l.id === route.linkIds[i - 1] || l.id === route.linkIds[i]);
    return { node, prev: route.nodes[i - 1], next: route.nodes[i + 1], interfaces: mine.map((_, k) => k + 1),
      links: used.map((l) => ({ id: l.id, to: l.a === node ? l.b : l.a, interface: mine.indexOf(l) + 1 })) };
  });
}

/** virt_bandwidth, a whole number of bit/s: the slowest reported rate on the route, or null where a link reports none. */
export const bandwidth = (route: RouteChoice) => (route.bottleneckBps === null ? null : Math.floor(route.bottleneckBps));

/** The one thing each button breaks, on a route with a relay. */
export const FAULTS = [
  { id: "gap", name: "A route that does not connect" },
  { id: "loop", name: "A loop" },
  { id: "interface", name: "An interface that does not exist" },
] as const;
export type Fault = (typeof FAULTS)[number]["id"];

export function breakSettings(settings: readonly NodeSettings[], fault: Fault): NodeSettings[] {
  const s = structuredClone(settings) as NodeSettings[], relay = s[s.length - 2];
  if (fault === "gap") s[0].next = s[s.length - 1].node; // past the relays, where no QKD link leads
  if (fault === "loop") relay.next = relay.prev;
  if (fault === "interface") relay.links[0].interface = relay.interfaces.length + 1;
  return s;
}

/** This page's own three checks: each one's rule, and what breaks it, or null. */
export function checkSettings(settings: readonly NodeSettings[], label = (id: string) => id): { id: Fault; rule: string; broken: string | null }[] {
  let gap: string | null = null, loop: string | null = null, missing: string | null = null;
  for (const n of settings) {
    for (const hop of [n.prev, n.next]) {
      if (hop && !n.links.some((l) => l.to === hop)) gap ??= `${label(n.node)} is sent to ${label(hop)}, and no QKD link of its own leads there`;
    }
    for (const l of n.links) {
      if (!n.interfaces.includes(l.interface)) missing ??= `${label(n.node)} is told to use interface ${l.interface}, and it has ${n.interfaces.length}`;
    }
  }
  const walked = [settings[0].node];
  for (let at = settings[0].next; at && !loop; at = settings.find((n) => n.node === at)?.next) {
    if (walked.includes(at)) loop = `the next hops lead ${[...walked, at].map(label).join(" > ")}`;
    walked.push(at);
  }
  return [
    { id: "gap", rule: "every hop is over a QKD link of the node", broken: gap },
    { id: "loop", rule: "the next hops pass no node twice", broken: loop },
    { id: "interface", rule: "every interface named exists", broken: missing },
  ];
}

const TYPES = "etsi-qkd-node-types";
/** An identifier of the form the module asks for, made up from a kind and a number: 1 node, 2 QKD link, 3 virtual link, 4 application. */
const uuid = (kind: number, n: number) => `00000000-0000-4000-8000-${String(kind * 1000 + n).padStart(12, "0")}`;

/** The same settings as data for ETSI's YANG module etsi-qkd-sdn-node, in JSON (RFC 7951): one document per node. */
export function yangDocuments(preset: TopologyPreset, route: RouteChoice, settings: readonly NodeSettings[]) {
  const node = (id: string) => uuid(1, preset.nodes.findIndex((n) => n.id === id) + 1);
  const link = (id: string) => uuid(2, preset.links.findIndex((l) => l.id === id) + 1);
  const ends = [settings[0].node, settings[settings.length - 1].node];
  return settings.map((s, i) => {
    const far = i === 0 ? ends[1] : i === settings.length - 1 ? ends[0] : null;
    return { "etsi-qkd-sdn-node:qkd_node": {
      qkdn_id: node(s.node),
      qkd_applications: { qkd_app: [{
        app_id: uuid(4, 1), app_type: `${TYPES}:INTERNAL`, backing_qkdl_id: s.links.map((l) => link(l.id)), local_qkdn_id: node(s.node),
        ...(far && { remote_qkdn_id: node(far) }),
      }] },
      qkd_interfaces: { qkd_interface: s.interfaces.map((qkdi_id) => ({ qkdi_id })) },
      qkd_links: { qkd_link: [
        { qkdl_id: uuid(3, 1), qkdl_type: `${TYPES}:VIRT`,
          ...(far && { qkdl_local: { qkdn_id: node(s.node) }, qkdl_remote: { qkdn_id: node(far) } }),
          ...(s.prev && { virt_prev_hop: node(s.prev) }), ...(s.next && { virt_next_hop: [node(s.next)] }),
          ...(far && bandwidth(route) !== null && { virt_bandwidth: bandwidth(route) }) },
        ...s.links.map((l) => ({ qkdl_id: link(l.id), qkdl_type: `${TYPES}:PHYS`,
          qkdl_local: { qkdn_id: node(s.node), qkdi_id: l.interface }, qkdl_remote: { qkdn_id: node(l.to) } })),
      ] },
    } };
  });
}
