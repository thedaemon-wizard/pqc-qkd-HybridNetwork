/** /physics's section on data light in the same fibre: its controls cover the paper's ranges, and it says what it is. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import FibreDistancePanel from "./FibreDistancePanel";

const html = renderToStaticMarkup(createElement(FibreDistancePanel));
const text = html.replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'").replace(/\s+/g, " ");

describe("the section on data light in the same fibre", () => {
  it("labels its three controls, each over the range of Tables IV and V", () => {
    expect(html).toMatch(/<label[^>]*>Quantum wavelength<select>.*1548 nm.*1310 nm/);
    expect(html).toMatch(/<label[^>]*>Data light, each way: 1 mW \(0 dBm\)<input type="range" min="-10" max="10"/);
    expect(html).toMatch(/<label[^>]*>Filter width: 100 GHz<input type="range" min="20" max="1200"/);
  });

  it("gives the longest fibre first, then both wavelengths at each power of the paper", () => {
    expect(text).toContain("Longest fibre with a key at 1548 nm: 119 km");
    expect(text).toContain("0.1 mW1691260.5 mW1351141 mW1191065 mW828810 mW6579");
  });

  it("says that it is another model than the key rate above, which width it takes, and what it leaves out", () => {
    expect(text).toContain("This is not the decoy-state key rate above");
    expect(text).toContain("the integral in the paper's Eq. (22); Eq. (26) as printed");
    expect(text).toMatch(/single photons, every photon arrives on time .*, and the detectors are taken to tell one photon from several/);
    expect(text).toContain("Raman noise at 1310 nm is taken as zero");
  });
});
