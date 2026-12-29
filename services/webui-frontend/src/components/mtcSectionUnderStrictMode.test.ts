/**
 * /ca's Merkle Tree Certificates section, its own click handlers and effects run as React may run them in development,
 * under StrictMode (src/main.tsx), which renders a component twice and replays its queued state updates in the second
 * render, so that a function given to a state setter is called twice on the same state, one result kept; and on mount
 * runs each effect, cleans it up and runs it again. (React 18.3.1 reuses an update it computed eagerly, when nothing else
 * was pending, so a lone press calls the function once; a second press queued before the first had rendered called it
 * twice, in a Vite dev build on 2026-12-04.) The tests here have no DOM, so React's hooks are replaced, for MtcSection
 * alone, by a renderer of one component that always calls such a function twice, the stricter case, keeps state, refs
 * and memos between renders, runs an effect after a render that changed its dependencies, and renders again while
 * effects set state. The section's elements are then read as data: a button pressed is its onClick called.
 *
 * - Each move of the clock logs one batch (checklist row 4.4h.61): the section ran advance, which adds to the CA's log,
 *   inside a state updater, so that in development a replayed press logged two; production builds call an updater once.
 * - The site's certificates carry the end entity's key, and a new end entity starts the section again with its key, the
 *   reader's choices kept (row 4.4h.59).
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ReactElement, ReactNode } from "react";

const hooks = vi.hoisted(() => {
  type Slot = { value?: unknown; deps?: readonly unknown[]; cleanup?: unknown };
  const same = (a?: readonly unknown[], b?: readonly unknown[]) =>
    !!a && !!b && a.length === b.length && a.every((x, k) => Object.is(x, b[k]));
  const h = {
    slots: [] as Slot[],
    at: 0,
    queued: [] as (() => void)[],
    changed: false,
    reset() {
      h.slots = [];
      h.at = 0;
      h.queued = [];
      h.changed = false;
    },
    useState(init: unknown) {
      const k = h.at++;
      if (!h.slots[k]) h.slots[k] = { value: typeof init === "function" ? (init as () => unknown)() : init };
      const slot = h.slots[k];
      const set = (next: unknown) => {
        if (typeof next === "function") {
          const update = next as (s: unknown) => unknown;
          update(slot.value); // StrictMode's second render replays it on the same state; the first result is dropped
          slot.value = update(slot.value);
        } else {
          slot.value = next;
        }
        h.changed = true;
      };
      return [slot.value, set];
    },
    useRef(initial: unknown) {
      const k = h.at++;
      if (!h.slots[k]) h.slots[k] = { value: { current: initial } };
      return h.slots[k].value;
    },
    useMemo(make: () => unknown, deps: readonly unknown[]) {
      const k = h.at++;
      if (!h.slots[k] || !same(h.slots[k].deps, deps)) h.slots[k] = { value: make(), deps };
      return h.slots[k].value;
    },
    useEffect(effect: () => unknown, deps?: readonly unknown[]) {
      const k = h.at++;
      const before = h.slots[k];
      h.slots[k] ??= {};
      if (before && same(before.deps, deps)) return;
      h.queued.push(() => {
        if (typeof before?.cleanup === "function") (before.cleanup as () => void)();
        let cleanup = effect();
        if (!before) {
          // StrictMode, in development: a mounted effect is cleaned up and run again.
          if (typeof cleanup === "function") (cleanup as () => void)();
          cleanup = effect();
        }
        h.slots[k] = { deps, cleanup };
      });
    },
  };
  return h;
});

vi.mock("react", async (importOriginal) => {
  const real = await importOriginal<typeof import("react")>();
  return { ...real, useState: hooks.useState, useRef: hooks.useRef, useMemo: hooks.useMemo, useEffect: hooks.useEffect };
});

import type { MtcMade } from "../lib/cbom/cbom";
import { mlDsaParty, party } from "../lib/pki/build";
import { decode, hex } from "../lib/pki/der";
import { readMtcCaCertificate, readTbsCertificate } from "../lib/pki/mtcCert";
import { BATCH, MTC_TAMPERS, siteKeyOf, type SiteKey } from "../lib/pki/mtcScenario";
import MtcSection from "./MtcSection";

type Props = Parameters<typeof MtcSection>[0];
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** The section rendered, its effects run, and rendered again until it stops setting state. */
function render(props: Props): ReactElement {
  for (let pass = 0; pass < 20; pass++) {
    hooks.at = 0;
    hooks.changed = false;
    const tree = MtcSection(props);
    for (const effect of hooks.queued.splice(0)) effect();
    if (!hooks.changed) return tree;
  }
  throw new Error("the section kept setting state");
}

const isElement = (n: unknown): n is ReactElement<Record<string, unknown>> => typeof n === "object" && n !== null && "props" in n;
function* elements(node: ReactNode): Generator<ReactElement<Record<string, unknown>>> {
  if (Array.isArray(node)) for (const n of node) yield* elements(n);
  else if (isElement(node)) {
    yield node;
    yield* elements(node.props.children as ReactNode);
  }
}
const textOf = (node: ReactNode): string => {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  return isElement(node) ? textOf(node.props.children as ReactNode) : "";
};
const find = (tree: ReactNode, test: (e: ReactElement<Record<string, unknown>>) => boolean) => {
  const found = [...elements(tree)].filter(test);
  expect(found).toHaveLength(1);
  return found[0];
};
/** The line under the controls: the time, the log's size and what the last action did. */
const live = (tree: ReactNode) => textOf(find(tree, (e) => e.props["aria-live"] === "polite").props.children as ReactNode).replace(/\s+/g, " ");
const press = (tree: ReactNode, label: string) => (find(tree, (e) => typeof e.props.onClick === "function" && textOf(e.props.children as ReactNode) === label).props.onClick as () => void)();
const choose = (tree: ReactNode, select: string, value: string) =>
  (find(tree, (e) => e.props["aria-label"] === select).props.onChange as (e: { target: { value: string } }) => void)({ target: { value } });
const value = (tree: ReactNode, select: string) => find(tree, (e) => e.props["aria-label"] === select).props.value;
const spkiOf = (cert: Uint8Array) => hex(readTbsCertificate(decode(cert).children[0].raw).fields.spki);

let made: MtcMade | null;
let logged: string[];
const props = (endEntity: SiteKey): Props => ({
  narrow: false, endEntity, onLog: (line) => logged.push(line), onMade: (m) => { made = m; },
});

beforeEach(() => {
  hooks.reset();
  made = null;
  logged = [];
});

describe("a move of the clock, as StrictMode runs the section in development (row 4.4h.61)", () => {
  it("logs one batch a press, and allocates its landmark at that size", () => {
    const p = props(siteKeyOf(mlDsaParty("ML-DSA-44", "Lab end entity (simulated)", random)));
    let tree = render(p);
    expect(live(tree)).toMatch(/^2026-12-01 00:00 UTC, 4 entries in the log: /);
    press(tree, "Move the clock an hour");
    tree = render(p);
    expect(live(tree)).toMatch(new RegExp(`^2026-12-01 01:00 UTC, ${4 + BATCH} entries in the log: the clock moved an hour`));
    press(tree, "Move the clock a day");
    tree = render(p);
    expect(live(tree)).toMatch(new RegExp(`^2026-12-02 01:00 UTC, ${4 + 2 * BATCH} entries in the log: the clock moved a day`));
    press(tree, "Move the clock a week");
    tree = render(p);
    expect(live(tree)).toMatch(new RegExp(`^2026-12-09 01:00 UTC, ${4 + 3 * BATCH} entries in the log: the clock moved a week`));
    // The landmarks table: one landmark a move, each at the log's size then.
    const rows = (find(tree, (e) => e.props["aria-label"] === "Landmarks").props.children as ReactElement<{ children: ReactNode }>);
    const sizes = [...elements(rows)].filter((e) => e.type === "tr").slice(1).map((r) => textOf((r.props.children as ReactNode[])[1]));
    expect(sizes).toEqual(["7", "10", "13"]);
    // A renewal, an update and a policy are logged once too: one entry for the renewal, none for the others.
    press(tree, "Update the relying party's landmarks");
    tree = render(p);
    choose(tree, "Cosigner policy", "caAndBoth");
    tree = render(p);
    press(tree, "Renew the site's certificate");
    tree = render(p);
    expect(live(tree)).toMatch(new RegExp(`, ${4 + 3 * BATCH + 1} entries in the log: the site renewed`));
    expect(logged.filter((l) => l.includes("the clock moved"))).toHaveLength(3);
  });
});

describe("the site is the end entity (row 4.4h.59)", () => {
  it("carries the end entity's key, says which, and keeps it through a renewal, a new CA and other cosigners", async () => {
    const composite = siteKeyOf(await party("id-MLDSA87-ECDSA-P521-SHA512", "Lab end entity (simulated)", random));
    const p = props(composite);
    let tree = render(p);
    // Mounted, its effects run twice as StrictMode runs them: nothing starts again, and nothing is logged.
    expect(live(tree)).toBe("2026-12-01 00:00 UTC, 4 entries in the log: The CA has issued the site's certificate and a first batch, standalone. No landmark yet.");
    expect(logged).toEqual([]);
    expect(textOf(tree).replace(/\s+/g, " ")).toContain(
      `the end entity's id-MLDSA87-ECDSA-P521-SHA512 key, ${composite.spki.length.toLocaleString("en")} bytes of SubjectPublicKeyInfo in every size below`);
    expect(made && spkiOf(made.certificate)).toBe(hex(composite.spki));
    press(tree, "Renew the site's certificate");
    tree = render(p);
    expect(made && spkiOf(made.certificate)).toBe(hex(composite.spki));
    expect(live(tree)).toContain("for the same key, the end entity's");
    press(tree, "Begin again with a new CA");
    tree = render(p);
    expect(made && spkiOf(made.certificate)).toBe(hex(composite.spki));
    choose(tree, "Cosigner algorithm", "ML-DSA-87");
    tree = render(p);
    expect(made && readMtcCaCertificate(made.caCertificate).cosignerAlgorithm).toBe("2.16.840.1.101.3.4.3.19");
    expect(made && spkiOf(made.certificate)).toBe(hex(composite.spki));
  });

  it("starts again with a new end entity's key, the reader's choices kept, and not for the same key again", async () => {
    const first = siteKeyOf(mlDsaParty("ML-DSA-44", "Lab end entity (simulated)", random));
    let tree = render(props(first));
    choose(tree, "Cosigner algorithm", "ML-DSA-65");
    tree = render(props(first));
    choose(tree, "Cosigner policy", "caAndBoth");
    tree = render(props(first));
    press(tree, "Move the clock a day");
    tree = render(props(first));
    const before = made!.caCertificate;
    // The same key in a new object, as a render of the page passes it, is not a new end entity.
    tree = render(props({ spki: first.spki.slice(), algorithm: first.algorithm }));
    expect(live(tree)).toContain(`${4 + BATCH} entries in the log: the clock moved a day`);
    expect(hex(made!.caCertificate)).toBe(hex(before));
    // A new hierarchy: a new end entity, of another algorithm.
    const next = siteKeyOf(await party("id-MLDSA44-ECDSA-P256-SHA256", "Lab end entity (simulated)", random));
    tree = render(props(next));
    expect(live(tree)).toBe("2026-12-01 00:00 UTC, 4 entries in the log: the hierarchy has a new end entity: a new CA has issued the "
      + "site's certificate for its id-MLDSA44-ECDSA-P256-SHA256 key, and a first batch, standalone.");
    expect(logged.at(-1)).toBe(`Merkle Tree Certificates: ${live(tree).replace(/^.*? entries in the log: /, "")}`);
    expect(made && spkiOf(made.certificate)).toBe(hex(next.spki));
    expect(hex(made!.caCertificate)).not.toBe(hex(before));
    expect([value(tree, "Cosigner algorithm"), value(tree, "Cosigner policy")]).toEqual(["ML-DSA-65", "caAndBoth"]);
    expect(made && readMtcCaCertificate(made.caCertificate).cosignerAlgorithm).toBe("2.16.840.1.101.3.4.3.18");
  });
});

it("reports what the relying party checked, a refused certificate's too, for the page's files", () => {
  let checked: Parameters<NonNullable<Props["onChecked"]>>[0] | undefined;
  const p = { ...props(siteKeyOf(mlDsaParty("ML-DSA-44", "Lab end entity (simulated)", random))), onChecked: (r: typeof checked) => { checked = r; } };
  const tree = render(p);
  expect(checked!.broken).toBeNull();
  expect(checked!.checks.length).toBeGreaterThan(1);
  expect(checked!.checks.every((c) => c.ok)).toBe(true);
  press(tree, MTC_TAMPERS[0].label);
  render(p);
  expect(checked!.broken).toBe(MTC_TAMPERS[0].label);
  expect(checked!.checks.some((c) => !c.ok && c.detail)).toBe(true);
  expect(made).toBeNull();
});
