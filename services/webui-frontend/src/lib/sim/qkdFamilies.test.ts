/**
 * /qkd-protocols' three views draw their curves through qkdFamilies.ts, and that file
 * computes nothing of its own: the discrete-variable curves are protocolRates.ts and
 * the continuous-variable curves are cvqkdWdm.ts without classical channels, the rate
 * /cv-qkd draws. Held here to both, on a table of inputs and at the two golden files'
 * numbers, so the comparison cannot drift from the page of either family.
 */
import { describe, expect, it } from "vitest";

import cvGolden from "./cvqkdWdmGolden.json";
import dvGolden from "./protocolRatesGolden.json";
import {
  PAGE_DEFAULTS, curveLengths, fibreTransmittance, gg02Rate, maxDistanceKm as cvMaxDistanceKm, rateAt,
  type CvParams, type Detection,
} from "./cvqkdWdm";
import { asymptoticRate, linkAt } from "./cvqkdRun";
import { PUBLISHED_RATE_PARAMS, maxDistanceKm, ratePoint, type RateParams } from "./protocolRates";
import {
  CV_CURVE_NAMES, CV_VIEW_DEFAULTS, DETECTIONS, DV_CURVE_NAMES, QKD_VIEWS, RATE_PROTOCOLS, VIEW_PARAM, VIEW_TABS,
  cvCurve, cvLengths, cvReach, cvReceiver, dvCurves, dvLengths, dvReach, onFibre, queryForView, viewAfterKey,
  viewFromQuery,
} from "./qkdFamilies";

describe("the views", () => {
  it("are DV, CV and the comparison, DV first, each tab named by its text", () => {
    expect(QKD_VIEWS).toEqual(["dv", "cv", "compare"]);
    expect(VIEW_TABS).toEqual({
      dv: "Discrete variable (DV)", cv: "Continuous variable (CV)", compare: "Compare DV and CV",
    });
  });

  it("come from the query, and anything else is the DV view", () => {
    expect(viewFromQuery("cv")).toBe("cv");
    expect(viewFromQuery("compare")).toBe("compare");
    expect(viewFromQuery("dv")).toBe("dv");
    for (const other of [null, undefined, "", "CV", "all", "dv ", "__proto__"]) expect(viewFromQuery(other)).toBe("dv");
  });

  it("go back into the query beside the page's seed, the DV view with no parameter at all", () => {
    const seeded = new URLSearchParams("seed=7");
    expect(queryForView(seeded, "cv").toString()).toBe("seed=7&view=cv");
    expect(queryForView(new URLSearchParams("seed=7&view=cv"), "compare").toString()).toBe("seed=7&view=compare");
    expect(queryForView(new URLSearchParams("view=compare&seed=7"), "dv").toString()).toBe("seed=7");
    expect(queryForView(new URLSearchParams(""), "dv").toString()).toBe("");
    expect(seeded.toString()).toBe("seed=7"); // the query it was given is not changed
    expect(VIEW_PARAM).toBe("view");
    for (const v of QKD_VIEWS) expect(viewFromQuery(queryForView(new URLSearchParams(), v).get(VIEW_PARAM))).toBe(v);
  });

  it("move with the keys of a tab list: the arrows wrap round, Home and End go to the ends", () => {
    expect(viewAfterKey("dv", "ArrowRight")).toBe("cv");
    expect(viewAfterKey("cv", "ArrowRight")).toBe("compare");
    expect(viewAfterKey("compare", "ArrowRight")).toBe("dv");
    expect(viewAfterKey("dv", "ArrowLeft")).toBe("compare");
    expect(viewAfterKey("compare", "ArrowLeft")).toBe("cv");
    expect(viewAfterKey("cv", "Home")).toBe("dv");
    expect(viewAfterKey("cv", "End")).toBe("compare");
    for (const key of ["Enter", " ", "Tab", "ArrowDown", "ArrowUp", "a", "Escape"]) expect(viewAfterKey("cv", key)).toBeNull();
  });
});

describe("the discrete-variable curves", () => {
  const TABLE: { params: RateParams; relayShare: number; pF: number }[] = [
    { params: { ...PUBLISHED_RATE_PARAMS }, relayShare: 0.5, pF: 0 },
    { params: { ...PUBLISHED_RATE_PARAMS }, relayShare: 0.25, pF: 1e-6 },
    { params: { alphaDbPerKm: 0.16, etaD: 0.6, pd: 1e-7, eD: 0.01, f: 1.1 }, relayShare: 0.5, pF: 0 },
    { params: { alphaDbPerKm: 0.21, etaD: 0.05, pd: 1e-5, eD: 0.03, f: 1.22 }, relayShare: 0.7, pF: 1e-5 },
  ];
  const LENGTHS = [0, 5, 50, 120, 200, 300];

  it.each(TABLE)("are protocolRates.ts's, point for point, with p_f on the MDI curve alone (relay at $relayShare, p_f $pF)", ({ params, relayShare, pF }) => {
    const got = dvCurves(LENGTHS, params, relayShare, pF);
    for (const name of RATE_PROTOCOLS) {
      expect(got[name]).toEqual(LENGTHS.map((l) => ratePoint(name, l, params, relayShare, name === "mdi" ? pF : 0)));
    }
    expect(dvReach(params, relayShare, pF)).toEqual({
      bb84: maxDistanceKm("bb84", params, relayShare),
      bbm92: maxDistanceKm("bbm92", params, relayShare),
      mdi: maxDistanceKm("mdi", params, relayShare, pF),
    });
  });

  it("reach the reference's lengths at the published parameters, and with a relay that fakes announcements", () => {
    expect(dvReach(PUBLISHED_RATE_PARAMS, 0.5, 0)).toEqual(dvGolden.max_distance_km);
    for (const c of dvGolden.max_distance_km_mdi_fake_announcements) {
      expect(dvReach(PUBLISHED_RATE_PARAMS, 0.5, c.p_f)).toEqual({ ...dvGolden.max_distance_km, mdi: c.mdi });
    }
  });

  it("are drawn every 5 km to 400 km, and named", () => {
    const km = dvLengths();
    expect(km).toHaveLength(81);
    expect([km[0], km[1], km[80]]).toEqual([0, 5, 400]);
    expect(DV_CURVE_NAMES).toEqual({ bb84: "BB84, decoy states", bbm92: "BBM92, thermal PDC source", mdi: "MDI-QKD, decoy states" });
  });
});

describe("the continuous-variable curves", () => {
  // Detection, V_A, eta, v_el, xi0, beta, dB/km and km: every value is passed straight to cvqkdWdm.ts.
  const TABLE: [Detection, number, number, number, number, number, number, number][] = [
    ["homodyne", 10, 0.426, 0.01, 0.01, 0.9, 0.21, 0],
    ["homodyne", 10, 0.426, 0.01, 0.01, 0.9, 0.21, 20],
    ["homodyne", 10, 0.426, 0.01, 0.01, 0.9, 0.21, 50.6],
    ["homodyne", 10, 0.426, 0.01, 0.01, 0.9, 0.21, 60],
    ["heterodyne", 10, 0.426, 0.01, 0.01, 0.9, 0.21, 20],
    ["heterodyne", 10, 0.426, 0.01, 0.01, 0.9, 0.21, 45],
    ["homodyne", 4, 1, 0, 0.02, 0.95, 0.2, 35],
    ["heterodyne", 4.71, 0.685, 0.019, 0.002, 0.95, 0.16, 100],
    ["homodyne", 40, 0.6, 0.1, 0, 1, 0.18, 150],
    ["heterodyne", 0.5, 0.9, 0.001, 0.05, 0.8, 0.25, 8],
  ];

  it.each(TABLE)("are cvqkdWdm.ts's rate without classical channels: %s, V_A %d, eta %d, v_el %d, xi0 %d, beta %d, %d dB/km, %d km",
    (detection, vA, eta, vEl, xi0, beta, alphaDbPerKm, km) => {
      const p: CvParams = { ...CV_VIEW_DEFAULTS, vA, eta, vEl, xi0, beta, alphaDbPerKm };
      const [got] = cvCurve(detection, [km], p);
      const direct = gg02Rate(vA, fibreTransmittance(alphaDbPerKm, km), xi0, eta, vEl, beta, detection);
      expect(got).toBe(direct > 0 ? direct : 0);
      expect(got).toBe(rateAt({ ...p, detection }, km, false));
      // The detection named in the parameters is not the one drawn: the function's argument is.
      const other: Detection = detection === "homodyne" ? "heterodyne" : "homodyne";
      expect(cvCurve(detection, [km], { ...p, detection: other })[0]).toBe(got);
      expect(cvReach(p)[detection]).toBe(cvMaxDistanceKm({ ...p, detection }, false));
    });

  it("start at /cv-qkd's parameters, with no classical channel in the fibre", () => {
    expect(CV_VIEW_DEFAULTS).toEqual({ ...PAGE_DEFAULTS, forwardChannels: 0, backwardChannels: 0 });
    expect(cvReceiver(CV_VIEW_DEFAULTS)).toEqual({ vA: 10, eta: 0.426, vEl: 0.01, xi0: 0.01, beta: 0.9, alphaDbPerKm: 0.21 });
    expect(cvLengths()).toEqual(curveLengths());
  });

  it("are /cv-qkd's curve without classical channels, whatever channels its parameters name", () => {
    const km = cvLengths();
    expect(cvCurve("homodyne", km, CV_VIEW_DEFAULTS)).toEqual(km.map((l) => rateAt(PAGE_DEFAULTS, l, false)));
    expect(cvCurve("homodyne", km, { ...CV_VIEW_DEFAULTS, forwardChannels: 38, powerDbm: 10 }))
      .toEqual(cvCurve("homodyne", km, CV_VIEW_DEFAULTS));
    // And the reference's curve, which tools/cvqkd_wdm.py wrote.
    const reference = cvGolden.page.curve;
    expect(reference).toHaveLength(km.length);
    const drawn = cvCurve("homodyne", km, CV_VIEW_DEFAULTS);
    reference.forEach((r, i) => {
      expect(r.length_km).toBe(km[i]);
      expect(Math.abs(drawn[i] - r.rate_without)).toBeLessThanOrEqual(Math.max(1e-9 * r.rate_without, 1e-15));
    });
  });

  it("are the asymptotic rate /cv-qkd's run sets beside its finite-size rate, when the run counts no classical channel", () => {
    // The run of 2026-12-13 has an asymptotic rate of its own making (cvqkdRun.ts, from cvqkdWdm.ts's terms): the
    // same number as the curve here at every length, for both receivers, and negative where the curve has no key.
    for (const detection of DETECTIONS) {
      const km = [0, 5, 20, 40, 43.21, 50.67, 60, 120];
      const drawn = cvCurve(detection, km, CV_VIEW_DEFAULTS);
      km.forEach((l, i) => {
        const run = asymptoticRate(linkAt({ ...PAGE_DEFAULTS, detection }, l, false));
        expect(run > 0 ? run : 0, `${detection}, ${l} km`).toBe(drawn[i]);
      });
      expect(drawn[1]).toBeGreaterThan(0);
      expect(drawn.at(-1)).toBe(0);
    }
  });

  it("end where /cv-qkd's curve ends: 50.67 km with homodyne detection, and 43.21 km with heterodyne", () => {
    expect(cvReach(CV_VIEW_DEFAULTS)).toEqual({ homodyne: 50.67, heterodyne: 43.21 });
    expect(cvReach(CV_VIEW_DEFAULTS).homodyne).toBe(cvGolden.page.max_distance_km.without);
    expect(cvReach(CV_VIEW_DEFAULTS).homodyne).toBe(cvGolden.qi2010_fig4.model.max_distance_km["0"]);
  });

  it("over the comparison's fibre keep the receiver and change the fibre alone", () => {
    const here = onFibre(CV_VIEW_DEFAULTS, 0.2);
    expect(here).toEqual({ ...CV_VIEW_DEFAULTS, alphaDbPerKm: 0.2 });
    expect(CV_VIEW_DEFAULTS.alphaDbPerKm).toBe(0.21);
    expect(cvReach(here)).toEqual({ homodyne: 53.21, heterodyne: 45.37 });
    // The rate depends on the fibre through its transmittance alone, so the reach scales as one over the loss.
    expect(Math.abs(cvReach(here).homodyne - 50.67 * 0.21 / 0.2)).toBeLessThan(0.02);
    expect(onFibre(CV_VIEW_DEFAULTS, 0.21)).toEqual(CV_VIEW_DEFAULTS);
  });

  it("follow the channel's transmittance at high loss when there is no excess noise and reconciliation is perfect", () => {
    // What the continuous-variable view's table says of this model.
    for (const detection of DETECTIONS) {
      const p: CvParams = { ...CV_VIEW_DEFAULTS, xi0: 0, beta: 1, detection };
      const perT = [100, 150, 200].map((km) => rateAt(p, km, false) / fibreTransmittance(p.alphaDbPerKm, km));
      expect(perT[0]).toBeGreaterThan(0.25);
      expect(Math.abs(perT[1] / perT[0] - 1)).toBeLessThan(0.01);
      expect(Math.abs(perT[2] / perT[1] - 1)).toBeLessThan(0.002);
      // With the published excess noise and efficiency the key ends instead.
      expect(rateAt({ ...CV_VIEW_DEFAULTS, detection }, 100, false)).toBe(0);
    }
  });

  it("are named by their receiver", () => {
    expect(DETECTIONS).toEqual(["homodyne", "heterodyne"]);
    expect(CV_CURVE_NAMES).toEqual({ homodyne: "GG02, homodyne detection", heterodyne: "GG02, heterodyne detection" });
  });
});

describe("how far the pages say a key reaches", () => {
  it("does not print a length for a key that does not end", async () => {
    const { reachText } = await import("./protocolRates");
    const noBackground = { ...PUBLISHED_RATE_PARAMS, pd: 0 };
    // BBM92's rate ends at 781 km in double precision; in exact arithmetic it does not end.
    for (const [name, km] of Object.entries(dvReach(noBackground, 0.5, 0))) expect(reachText(km), name).toBe("beyond 400");
    expect(reachText(dvReach(PUBLISHED_RATE_PARAMS, 0.5, 0).bb84)).toBeLessThan(400);
  });
});
