import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { placePackets, VpnPacketFigure } from "../../components/VpnPacketPanel";
import { innerSizes, LAYERS, LISTENERS, listenerLine, PACKET_RECORD, packetRows, packetSteps, readableField, type Lane } from "./packets";

const LANES: Lane[] = ["ipsec", "wireguard"];
const cases = LANES.flatMap((lane) => innerSizes(lane).map((inner) => [lane, inner] as const));

describe("the sizes", () => {
  it.each(cases)("%s: a packet of %i bytes is as large on the wire as the running stack's", (lane, inner) => {
    const rows = packetRows(lane, inner), rec = PACKET_RECORD[lane].find((r) => r.inner === inner)!;
    expect(rows.at(-1)!.bytes).toBe(rec.wire);
    if ("wg1" in rec) expect(rows[1].bytes).toBe(rec.wg1);
    for (const r of rows) expect(r.fields.reduce((n, f) => n + f.bytes, 0)).toBe(r.bytes);
  });

  it("the last of each lane is the largest that fits into 1,500 bytes, or into wg1", () => {
    expect(packetRows("ipsec", 1438).at(-1)!.bytes).toBe(1500);
    expect(packetRows("ipsec", 1439).at(-1)!.bytes).toBeGreaterThan(1500);
    // The node's own arithmetic: wg1's MTU is wg0's less an IPv4 header, UDP, WireGuard's header and the tag.
    const node = readFileSync(fileURLToPath(new URL("../../../../../nodes/alice/entrypoint.sh", import.meta.url)), "utf8");
    const overhead = Number(node.match(/^WG_IPV4_ENCAP_OVERHEAD=(\d+)/m)![1]);
    expect(overhead).toBe(20 + 8 + 16 + 16);
    expect(innerSizes("wireguard").at(-1)).toBe(1420 - overhead);
  });
});

describe("the fields", () => {
  it("IPsec: the order and the two spans of RFC 3948 section 3.4 (RFC 4303 section 3.1.2 in UDP), with RFC 4106's IV at the start of what ESP carries", () => {
    // Typed in from the RFC: new h. | UDP | ESP | orig IP hdr | TCP | Data | ESP Trailer | ESP Auth. TCP and Data are one field here.
    const wire = packetRows("ipsec", 84)[1].fields;
    expect(wire.map((f) => f.name)).toEqual(["IP", "UDP", "ESP", "IV", "IP", "data", "trailer", "ICV"]);
    expect(wire.filter((f) => f.under.length).map((f) => f.name)).toEqual(["IP", "data", "trailer"]);
    expect(LAYERS.ipsec[0].checksHeader).toBe(true);
    expect([wire[2].bytes, wire[3].bytes, wire[7].bytes]).toEqual([4 + 4, 8, 16]);
  });

  it("WireGuard: type, reserved, receiver and counter in front of the encrypted packet, whose tag has 16 bytes; and wg1's message whole inside wg0's", () => {
    const [app, wg1, wg0] = packetRows("wireguard", 84);
    expect(wg1.fields.map((f) => f.name)).toEqual(["IP", "UDP", "WG", "IP", "data", "padding", "tag"]);
    expect(wg1.fields[2].bytes).toBe(1 + 3 + 4 + 8);
    expect(wg0.fields.slice(3, -2).map(({ name, bytes, of }) => [name, bytes, of])).toEqual(wg1.fields.map(({ name, bytes, of }) => [name, bytes, of]));
    expect(app.fields.every((f) => f.of === null)).toBe(true);
    // Padding to a multiple of 16 bytes, but never past the interface's MTU (the paper, section 5.4.6).
    expect((wg1.bytes - 60) % 16).toBe(0);
    expect(packetRows("wireguard", 1360).slice(1).map((r) => r.fields.at(-2)!.bytes)).toEqual([0, 0]);
  });
});

describe("the listener", () => {
  it.each(LANES)("%s: the application's packet is readable with the keys of every tunnel and with fewer it is not", (lane) => {
    const wire = packetRows(lane, 84).at(-1)!.fields, app = wire.filter((f) => f.of === null);
    for (const l of LISTENERS[lane]) {
      const all = LAYERS[lane].every((t) => l.known.includes(t.id));
      expect(app.map((f) => readableField(f, l.known))).toEqual(app.map(() => all));
      expect(listenerLine(lane, 84, l.known).startsWith("The listener reads the application's packet")).toBe(all);
    }
  });

  it("a field is as readable in the packets on the way as it is on the wire, and the exports say so", () => {
    for (const lane of LANES) for (const { known } of LISTENERS[lane]) {
      const rows = packetRows(lane, 84), wire = rows.at(-1)!.fields;
      for (const row of rows) for (const f of row.fields) {
        const there = wire.find((w) => w.name === f.name && w.of === f.of)!;
        expect(readableField(f, known), `${lane}, ${known}: ${row.id} ${f.of}:${f.name}`).toBe(there.under.every((l) => known.includes(l)));
      }
    }
  });

  it("wg1's keys alone open nothing more than no key at all; wg0's show wg1's header", () => {
    const wire = packetRows("wireguard", 84).at(-1)!.fields, readable = (known: string[]) => wire.filter((f) => readableField(f, known)).map((f) => `${f.of}:${f.name}`);
    expect(readable(["wg1"])).toEqual(readable([]));
    expect(readable([])).toEqual(["wg0:IP", "wg0:UDP", "wg0:WG", "wg0:tag"]);
    expect(readable(["wg0"])).toContain("wg1:WG");
    expect(readable(["wg0"]).filter((x) => x.startsWith("null"))).toEqual([]);
  });
});

describe("the figure", () => {
  it.each(cases)("%s, %i bytes: the fields of a row meet, and a packet lies over its place in the next one", (lane, inner) => {
    const rows = packetRows(lane, inner), places = placePackets(rows);
    places.forEach((row, r) => {
      expect(row).toHaveLength(rows[r].fields.length);
      row.forEach((p, i) => { expect(p.w).toBeGreaterThanOrEqual(50); if (i) expect(p.x).toBeCloseTo(row[i - 1].x + row[i - 1].w, 9); });
      if (r) places[r - 1].forEach((p) => expect(row).toContainEqual(p));
    });
  });

  it("the spans are those of the figures: ESP encrypts from the inner IP header to the trailer and checks from its own header on; WireGuard checks what it encrypts", () => {
    const span = (lane: Lane, what: string) => {
      const rows = packetRows(lane, 84), places = placePackets(rows), svg = renderToStaticMarkup(createElement(VpnPacketFigure, { lane, inner: 84, step: null, playing: false, known: [] }));
      return [...svg.matchAll(new RegExp(`data-span="${what}" d="M([\\d.]+) [\\d.]+V[\\d.]+H([\\d.]+)V`, "g"))].map((m, i) => {
        const at = places[i + 1], fields = rows[i + 1].fields, over = fields.filter((_, k) => at[k].x + 1 >= Number(m[1]) - 2 && at[k].x + at[k].w - 1 <= Number(m[2]) + 2);
        return over.map((f) => f.name).join(" ");
      });
    };
    expect(span("ipsec", "encrypted")).toEqual(["IP data trailer"]);
    expect(span("ipsec", "checked")).toEqual(["ESP IV IP data trailer"]);
    expect(span("wireguard", "encrypted")).toEqual(["IP data padding", "IP UDP WG IP data padding tag padding"]);
    expect(span("wireguard", "checked")).toEqual([]);
  });

  it.each(LANES)("%s: every step lights a row that is drawn, goes down at Alice and up at Bob, and what is readable is marked", (lane) => {
    const steps = packetSteps(lane, 84), rows = packetRows(lane, 84), order = steps.map((s) => rows.findIndex((r) => r.id === s.lights[0]));
    const last = rows.length - 1;
    expect(order).toEqual([...rows.keys(), last, ...[...rows.keys()].slice(1).reverse(), 0]);
    expect(steps.map((s) => s.actor ?? "wire")).toEqual([...rows.map(() => "a"), "wire", ...rows.map(() => "b")]);
    for (const l of LISTENERS[lane]) {
      const svg = renderToStaticMarkup(createElement(VpnPacketFigure, { lane, inner: 84, step: steps[1], playing: false, known: l.known }));
      expect((svg.match(/data-field=/g) ?? []).length).toBe(rows.reduce((n, r) => n + r.fields.length, 0));
      expect((svg.match(/data-readable="false"/g) ?? []).length).toBe(rows.flatMap((r) => r.fields).filter((f) => !readableField(f, l.known)).length);
      // A tunnel is drawn open only when those around it are open too.
      const shut = LAYERS[lane].filter((_, i) => !LAYERS[lane].slice(i).every((t) => l.known.includes(t.id))).length;
      expect((svg.match(/data-icon="lock"/g) ?? []).length).toBe(shut);
    }
  });
});
