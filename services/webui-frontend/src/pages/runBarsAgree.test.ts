/**
 * The same control behaves the same on every page: the buttons of a run bar come in one order, a tab
 * in the address goes into the browser's history, so Back returns to the tab before, and Resume is
 * offered only while a run is paused. Read from the source, as the other page guards are.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const HERE = dirname(fileURLToPath(import.meta.url));
const read = (f: string) => readFileSync(join(HERE, f), "utf8");
const ORDER = ["▶ Run", "⏸ Pause", "▶ Resume", "⏭ Step", "⛔ Abort", "⏹ Reset"];
const BARS = ["BB84.tsx", "CvQkdLab.tsx", "PaperDataExchange.tsx", "ProtocolLab.tsx", "QkdProtocols.tsx",
  "QuantumSecureE2E.tsx", "../components/QkdCvView.tsx"];

describe("a run bar", () => {
  it.each(BARS)("%s has its buttons in the one order", (file) => {
    const labels = [...read(file).matchAll(/>(▶ Run|⏸ Pause|▶ Resume|⏭ Step|⛔ Abort|⏹ Reset)<\/Button>/g)].map((m) => m[1]);
    expect(labels).toEqual(ORDER.filter((l) => labels.includes(l)));
    expect(labels).toEqual(expect.arrayContaining(["▶ Run", "⏸ Pause", "⏭ Step", "⏹ Reset"]));
  });

  it.each(["PaperDataExchange.tsx", "ProtocolLab.tsx", "QuantumSecureE2E.tsx"])("%s offers Resume only while paused", (file) => {
    expect(read(file)).toMatch(/disabled=\{status !== "paused"\}>▶ Resume/);
  });

  it("Run and Resume on /protocol-lab never pause the replay they are meant to play", () => {
    const play = /play: \(\) => .*/.exec(read("../components/LevelRoutingSection.tsx"))?.[0];
    expect(play).toContain('if (!replay.state.playing) replay.dispatch({ type: "play" })');
  });
});

describe("a tab in the address", () => {
  it.each(["CvQkdLab.tsx", "ProtocolLab.tsx", "QkdProtocols.tsx", "../components/TabList.tsx"])("%s adds to the history", (file) => {
    expect(read(file)).not.toMatch(/replace: true/);
  });
});

describe("the saved exports list", () => {
  it("says whether it is open, and Escape closes it and returns to its button", () => {
    const picker = read("../components/SavedExportsPicker.tsx");
    expect(picker).toMatch(/expanded=\{open\}/);
    expect(picker).toMatch(/if \(!isDismissKey\(e\.key\)\) return;\s*setOpen\(false\);\s*boxRef\.current\?\.querySelector\("button"\)\?\.focus\(\);/);
    expect(read("../components/Button.tsx")).toMatch(/aria-expanded=\{expanded\}/);
  });
});
