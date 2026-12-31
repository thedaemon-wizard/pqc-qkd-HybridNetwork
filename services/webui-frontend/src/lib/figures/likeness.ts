/**
 * How far a figure of this app is like the published figure it is drawn after, from what is in both: the parts, the links
 * between them, and which part stands left of or above which. The published side is typed in from the figure by eye
 * (sourceFigures.ts); no image is in the repository.
 */
export interface SourceFigure {
  /** Where the figure is printed. */
  source: string;
  /** Each part's name, the node or site it is in, and its middle in the printed figure, in any unit. */
  parts: readonly (readonly [name: string, node: string, x: number, y: number])[];
  /**
   * Each kind of link: how many there are, where the arrowheads are, and the parts it goes from and to. A name "from>to" says the
   * parts itself; null is an end that touches no part, such as a frame.
   */
  links: Readonly<Record<string, readonly [n: number, heads: "end" | "both" | "none", from?: string | null, to?: string | null]>>;
  /** Icons and numbered marks, with how many there are. */
  marks: Readonly<Record<string, number>>;
}
export interface Likeness { parts: number; links: number; marks: number; order: number; away: Away; missing: string[] }
/** How far parts are from their places in the source, in % of its longer side: the middle value, the largest, and which part that is. */
export interface Away { median: number; largest: number; part: string }

const attr = (tag: string, name: string) => new RegExp(` ${name}="([^"]*)"`).exec(tag)?.[1];

/** The share of the pairs of things that stand in the same order, left to right and top to bottom, in the source and in the drawing. */
export function orderKept(both: readonly { from: { x: number; y: number }; to: { x: number; y: number } }[]): number {
  // Two count as level when they are closer than a twentieth of the figure's longer side.
  const near = (side: "from" | "to") => Math.max(...(["x", "y"] as const).map((axis) => { const v = both.map((f) => f[side][axis]); return Math.max(...v) - Math.min(...v); })) / 20;
  const level = { from: near("from"), to: near("to") };
  let kept = 0, pairs = 0;
  for (const axis of ["x", "y"] as const) {
    both.forEach((a, i) => both.slice(i + 1).forEach((b) => {
      const order = (side: "from" | "to") => { const d = b[side][axis] - a[side][axis]; return Math.abs(d) <= level[side] ? 0 : Math.sign(d); };
      const [p, q] = [order("from"), order("to")];
      pairs++;
      if (p === q || p === 0 || q === 0) kept++; // level in one of the two is no contradiction
    }));
  }
  return pairs ? kept / pairs : 1;
}

/** What is left between the drawing's places and the source's once the drawing is moved, and stretched by one factor for its width and one for its height, to fit best. */
export function partsAway(both: readonly { name: string; from: { x: number; y: number }; to: { x: number; y: number } }[]): Away {
  const axis = (k: "x" | "y") => {
    const mid = (side: "from" | "to") => both.reduce((a, b) => a + b[side][k], 0) / both.length, [f, t] = [mid("from"), mid("to")];
    const across = both.reduce((a, b) => a + (b.to[k] - t) ** 2, 0), scale = across ? both.reduce((a, b) => a + (b.to[k] - t) * (b.from[k] - f), 0) / across : 1;
    const v = both.map((b) => b.from[k]);
    return { off: both.map((b) => scale * (b.to[k] - t) + f - b.from[k]), long: Math.max(...v) - Math.min(...v) };
  };
  const [x, y] = [axis("x"), axis("y")], long = Math.max(x.long, y.long);
  const d = both.map((b, i) => ({ name: b.name, d: (100 * Math.hypot(x.off[i], y.off[i])) / long })).sort((a, b) => a.d - b.d);
  return { median: d[d.length >> 1].d, largest: d[d.length - 1].d, part: d[d.length - 1].name };
}

/** The first and the last point of the first line or path in a piece of markup. */
function ends(piece: string): [number, number][] {
  const tag = /<(?:path|line) [^>]*>/.exec(piece)![0], d = attr(tag, "d");
  if (!d) return [[Number(attr(tag, "x1")), Number(attr(tag, "y1"))], [Number(attr(tag, "x2")), Number(attr(tag, "y2"))]];
  const points = [...d.matchAll(/[ML]([-\d.]+) ([-\d.]+)/g)].map((m): [number, number] => [Number(m[1]), Number(m[2])]);
  return [points[0], points[points.length - 1]];
}
/** How near an end of a link has to be to a part to touch it. */
const TOUCH = 12;

/**
 * The shares of the published figure's parts, links and marks that the drawing has, and of the pairs of parts that stand in the same
 * order. What the drawing has too many of counts against it, as does a link with other arrowheads or between other parts.
 */
export function likeness(svg: string, figure: SourceFigure): Likeness {
  const tags = svg.match(/<[a-z]+ [^>]*>/g) ?? [], missing: string[] = [];
  const drawn = tags.filter((t) => attr(t, "data-part")).map((t) => {
    const [x, y] = attr(t, "data-at")!.split(",").map(Number);
    const [w, h] = attr(t, "data-size")!.split(",").map(Number);
    return { name: attr(t, "data-part")!, node: attr(t, "data-node")!, x, y, w, h, used: false };
  });
  const found = figure.parts.map(([name, node, x, y]) => {
    // Of several with the same name in the same node, the leftmost that is not taken yet, as the list goes from left to right.
    const hit = drawn.filter((d) => !d.used && d.name === name && d.node === node).sort((a, b) => a.x - b.x || a.y - b.y)[0];
    if (hit) hit.used = true; else missing.push(`part ${name} in ${node}`);
    return hit && { name: `${name} in ${node}`, from: { x, y }, to: hit };
  });
  for (const d of drawn) if (!d.used) missing.push(`not in the source: part ${d.name} in ${d.node}`);
  const share = (wanted: readonly (readonly [string, number])[], counted: (key: string) => number, what: string) => {
    let have = 0, all = 0;
    for (const [key, n] of wanted) {
      const c = counted(key);
      have += Math.max(0, n - Math.abs(n - c)); all += n;
      if (c !== n) missing.push(`${what} ${key}: ${c}, not ${n}`);
    }
    return all ? have / all : 1;
  };
  const drawnLinks = svg.split(/(?=<g [^>]*data-link=")/).slice(1).map((piece) => ({ name: attr(piece.slice(0, piece.indexOf(">")) + ">", "data-link")!.replace(/&gt;/g, ">"),
    heads: /data-heads="([^"]*)"/.exec(piece)?.[1], ends: ends(piece) }));
  for (const l of drawnLinks) if (!(l.name in figure.links)) missing.push(`not in the source: link ${l.name}`);
  const touches = ([x, y]: [number, number], part: string | null) => part === null || drawn.some((d) => d.name === part
    && Math.hypot(Math.max(0, Math.abs(x - d.x) - d.w / 2), Math.max(0, Math.abs(y - d.y) - d.h / 2)) <= TOUCH);
  const links = share(Object.entries(figure.links).map(([key, [n]]) => [key, n] as const), (key) => {
    const named = key.includes(">") ? key.split(">") : [null, null];
    const [, heads, from = named[0], to = named[1]] = figure.links[key];
    return drawnLinks.filter((l) => l.name === key).filter((l) => {
      // Also where there is no arrowhead: the dot that plays a link goes from its first point to its last.
      const right = l.heads === heads && touches(l.ends[0], from) && touches(l.ends[1], to);
      if (!right) missing.push(`link ${key}: heads ${l.heads}, not ${heads}, or its ends are elsewhere`);
      return right;
    }).length;
  }, "link");
  const marks = share(Object.entries(figure.marks), (key) => tags.filter((t) => attr(t, "data-icon") === key || `stage ${attr(t, "data-stage")}` === key || attr(t, "data-mark") === key).length, "mark");
  const both = found.filter((f) => f !== undefined);
  return { parts: both.length / figure.parts.length, links, marks, order: orderKept(both), away: partsAway(both), missing };
}
