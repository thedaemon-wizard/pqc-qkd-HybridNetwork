import type { ReplayStep } from "../replay/replay";
import { gaussian } from "./gg02Round";
import { seededDraw } from "./qkdRounds";

/**
 * The signals of a published CV-QKD experiment, computed from its printed numbers: Jain et al., Nature Communications 13, 4740 (2022),
 * doi:10.1038/s41467-022-32161-y, Fig. 2, its text and its Supplementary Notes 3 to 5. Its preprint, arXiv:2110.09262v1, has other
 * numbers. Gaussian symbols ride on a sideband beside a pilot tone, a laser of
 * the receiver's own, detuned from the transmitter's, turns the light into a beat on two photodiodes, and the receiver finds the symbols
 * again with the pilot's phase. A simulation of the signals: none of the experiment's samples are used. Frequencies in MHz, one sample a
 * nanosecond, powers in photon-number units (PNU).
 */
export const JAIN = {
  source: "Jain et al., Nat. Commun. 13, 4740 (2022), Fig. 2", sampleRate: 1000, symbolRate: 100, rollOff: 0.2, span: 20,
  /** The quantum band's middle and the pilot, both above the transmitter's laser; and how far the receiver's laser is above it. */
  band: 200, pilot: 25, detuning: 320,
  /** Mean photons per symbol at the channel's input, efficiencies of channel and receiver, noises at the receiver's output; and the signal-to-noise ratio that Supplementary Note 5 estimates. */
  mu: 1.45, eta: 0.36, tau: 0.69, excess: 5.2e-3, electronic: 25.71e-3, reportedSnr: 0.335,
} as const;
/** Read by eye from the right inset: what the modulator leaves of the carrier, in dB below the pilot. */
export const CARRIER_BELOW_PILOT_DB = 14;
const PER_SYMBOL = JAIN.sampleRate / JAIN.symbolRate;
/** The signal-to-noise ratio of a symbol that the paper's own numbers give. */
export const snrFromNumbers = (): number => (JAIN.eta * JAIN.tau * JAIN.mu) / (1 + JAIN.excess + JAIN.electronic);
/** The standard deviation of the ratio that `n` symbols show, from that of a correlation. */
export const snrSpread = (n: number): number => { const share = snrFromNumbers() / (1 + snrFromNumbers()); return Math.sqrt((2 * share) / n) / (1 - share); };
/** Where the receiver sees each part of the light: the beat between the two lasers turns the spectrum round. */
export const beats = () => ({ band: JAIN.detuning - JAIN.band, pilot: JAIN.detuning - JAIN.pilot, carrier: JAIN.detuning });

export interface Complex { re: Float64Array; im: Float64Array }
const complex = (n: number): Complex => ({ re: new Float64Array(n), im: new Float64Array(n) });

/** A root-raised-cosine filter of unit energy, `span` symbols long. */
export function rootRaisedCosine(rollOff: number = JAIN.rollOff, span: number = JAIN.span, perSymbol = PER_SYMBOL): Float64Array {
  const h = Float64Array.from({ length: span * perSymbol + 1 }, (_, i) => {
    const t = i / perSymbol - span / 2, edge = 4 * rollOff * t;
    if (Math.abs(t) < 1e-9) return 1 - rollOff + (4 * rollOff) / Math.PI;
    if (Math.abs(Math.abs(edge) - 1) < 1e-9) return (rollOff / Math.SQRT2) * ((1 + 2 / Math.PI) * Math.sin(Math.PI / (4 * rollOff)) + (1 - 2 / Math.PI) * Math.cos(Math.PI / (4 * rollOff)));
    return (Math.sin(Math.PI * t * (1 - rollOff)) + edge * Math.cos(Math.PI * t * (1 + rollOff))) / (Math.PI * t * (1 - edge * edge));
  });
  const norm = Math.sqrt(h.reduce((s, v) => s + v * v, 0));
  return h.map((v) => v / norm);
}

export interface CvExperiment { sent: Complex; awg: Complex; adc: Float64Array; received: Complex; delay: number; foundDelay: number; phaseError: number; snr: number }

/** One run of `n` symbols. */
export function runExperiment(n: number, seed: number): CvExperiment {
  const random = seededDraw(seed), normal = () => gaussian(random(), random()), h = rootRaisedCosine(), turn = (2 * Math.PI) / JAIN.sampleRate;
  const sent = complex(n), length = n * PER_SYMBOL + h.length, awg = complex(length);
  // The symbols, each quadrature with half of the mean photon number, and their shaped baseband signal.
  for (let k = 0; k < n; k++) {
    sent.re[k] = normal() * Math.sqrt(JAIN.mu / 2); sent.im[k] = normal() * Math.sqrt(JAIN.mu / 2);
    for (let i = 0; i < h.length; i++) { awg.re[k * PER_SYMBOL + i] += sent.re[k] * h[i]; awg.im[k * PER_SYMBOL + i] += sent.im[k] * h[i]; }
  }
  // Up to the band's middle, with a pilot as strong as the whole band ("of the same order", the supplement's section 3.D).
  const pilot = Math.sqrt(JAIN.mu / PER_SYMBOL);
  for (let t = 0; t < length; t++) {
    const c = Math.cos(JAIN.band * turn * t), s = Math.sin(JAIN.band * turn * t), { re, im } = { re: awg.re[t], im: awg.im[t] };
    awg.re[t] = re * c - im * s + pilot * Math.cos(JAIN.pilot * turn * t); awg.im[t] = re * s + im * c + pilot * Math.sin(JAIN.pilot * turn * t);
  }
  // Fibre and receiver: loss, a delay, the two lasers' phase, the beat, and white noise that gives a symbol 1 PNU of shot noise and more.
  const delay = Math.floor(random() * 64), phase = 2 * Math.PI * random(), gain = Math.sqrt(JAIN.eta * JAIN.tau), adc = new Float64Array(length + 64);
  const sigma = Math.sqrt((1 + JAIN.excess + JAIN.electronic) / 2), carrier = pilot * 10 ** (-CARRIER_BELOW_PILOT_DB / 20);
  for (let t = 0; t < adc.length; t++) {
    const u = t - delay, inside = u >= 0 && u < length, a = phase - JAIN.detuning * turn * t;
    const re = (inside ? awg.re[u] : 0) + carrier, im = inside ? awg.im[u] : 0;
    adc[t] = Math.SQRT2 * gain * (re * Math.cos(a) - im * Math.sin(a)) + sigma * normal();
  }
  // The pilot's phase, then the band down to 0 and through the same filter.
  let pr = 0, pi = 0;
  for (let t = 0; t < adc.length; t++) { const a = (JAIN.detuning - JAIN.pilot) * turn * t; pr += adc[t] * Math.cos(a); pi += adc[t] * Math.sin(a); }
  const seen = Math.atan2(pi, pr), base = complex(adc.length);
  for (let t = 0; t < adc.length; t++) { const a = (JAIN.detuning - JAIN.band) * turn * t - seen; base.re[t] = Math.SQRT2 * adc[t] * Math.cos(a); base.im[t] = Math.SQRT2 * adc[t] * Math.sin(a); }
  const symbol = (k: number, late: number): [number, number] => { let re = 0, im = 0; for (let i = 0; i < h.length; i++) { re += base.re[k * PER_SYMBOL + late + i] * h[i]; im += base.im[k * PER_SYMBOL + late + i] * h[i]; } return [re, im]; };
  // The delay is where the received symbols follow the sent ones most closely, once turned by what band and pilot differ in it.
  const follow = (late: number, m: number): [number, number] => { let re = 0, im = 0; for (let k = 0; k < m; k++) { const [r, i] = symbol(k, late); re += r * sent.re[k] + i * sent.im[k]; im += i * sent.re[k] - r * sent.im[k]; } return [re, im]; };
  const back = (late: number) => (JAIN.band - JAIN.pilot) * turn * late, trial = Math.min(n, 512);
  const strength = Array.from({ length: 64 }, (_, late) => { const [re, im] = follow(late, trial); return re * Math.cos(back(late)) - im * Math.sin(back(late)); });
  const foundDelay = strength.indexOf(Math.max(...strength)), c = Math.cos(back(foundDelay)), s = Math.sin(back(foundDelay)), received = complex(n);
  for (let k = 0; k < n; k++) { const [re, im] = symbol(k, foundDelay); received.re[k] = re * c - im * s; received.im[k] = re * s + im * c; }
  return { sent, awg, adc, received, delay, foundDelay, ...compare(sent, received) };
}

/** How far the received symbols are turned against the sent ones, and their signal-to-noise ratio, from the correlation of the two. */
function compare(sent: Complex, got: Complex): { phaseError: number; snr: number } {
  let xx = 0, yy = 0, re = 0, im = 0;
  for (let k = 0; k < sent.re.length; k++) {
    xx += sent.re[k] ** 2 + sent.im[k] ** 2; yy += got.re[k] ** 2 + got.im[k] ** 2;
    re += got.re[k] * sent.re[k] + got.im[k] * sent.im[k]; im += got.im[k] * sent.re[k] - got.re[k] * sent.im[k];
  }
  const share = (re * re + im * im) / (xx * yy);
  return { phaseError: Math.atan2(im, re), snr: share / (1 - share) };
}

const SEGMENT = 4096;
/** The mean power spectrum in dB at `SEGMENT` steps of the sample rate from 0, of overlapping Hann-windowed pieces. */
export function spectrum(x: { re: Float64Array; im?: Float64Array }): { mhz: number; dB: number }[] {
  const power = new Float64Array(SEGMENT), window = Float64Array.from({ length: SEGMENT }, (_, i) => 0.5 - 0.5 * Math.cos((2 * Math.PI * i) / SEGMENT));
  let pieces = 0;
  for (let from = 0; from + SEGMENT <= x.re.length; from += SEGMENT / 2, pieces++) {
    const re = window.map((w, i) => w * x.re[from + i]), im = window.map((w, i) => w * (x.im?.[from + i] ?? 0));
    fft(re, im);
    for (let k = 0; k < SEGMENT; k++) power[k] += re[k] ** 2 + im[k] ** 2;
  }
  return Array.from({ length: SEGMENT / 2 }, (_, k) => ({ mhz: (k * JAIN.sampleRate) / SEGMENT, dB: 10 * Math.log10(power[k] / pieces) }));
}
/** In place, for a power of two. */
export function fft(re: Float64Array, im: Float64Array): void {
  const n = re.length;
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) { [re[i], re[j]] = [re[j], re[i]]; [im[i], im[j]] = [im[j], im[i]]; }
  }
  for (let size = 2; size <= n; size *= 2) {
    for (let k = 0; k < size / 2; k++) {
      const c = Math.cos((2 * Math.PI * k) / size), s = -Math.sin((2 * Math.PI * k) / size);
      for (let i = k; i < n; i += size) {
        const j = i + size / 2, r = re[j] * c - im[j] * s, m = re[j] * s + im[j] * c;
        re[j] = re[i] - r; im[j] = im[i] - m; re[i] += r; im[i] += m;
      }
    }
  }
}

/** The parts of the experiment in the order in which a symbol passes them; `lights` are the links of the figure that carry it. */
export function experimentSteps(run: Pick<CvExperiment, "snr">): ReplayStep[] {
  const at = beats();
  const step = (label: string, text: string, ...lights: string[]): ReplayStep => ({ label, text, lights });
  return [
    step("Random numbers", "The QRNG splits a laser's light with nothing but vacuum at the other input; the difference of two photodiodes is random. The FPGA makes random bits of it, and from the bits come Gaussian numbers.",
      "LO>BS", "vacuum>BS", "BS>PD", "PD>minus", "minus>FPGA", "FPGA>computer"),
    step("Waveform", `The computer gives every pair of numbers a pulse, one each 10 ns, shifts the pulses to ${JAIN.band} MHz and adds a pilot tone at ${JAIN.pilot} MHz.`, "computer>AWG"),
    step("Onto the light", `The modulator writes both beside the laser's own frequency, on one side of it. 1 % of the light steers the modulator's bias; the attenuator leaves ${JAIN.mu} photons to a symbol on average.`,
      "AWG>IQmod", "Tx laser>IQmod", "IQmod>1:99 BS", "1:99 BS>PD", "PD>ABC", "ABC>IQmod", "1:99 BS>VATT", "VATT>FI"),
    step("Fibre", `Of 100 photons ${100 * JAIN.eta} pass the 20 km channel. The polarization controller turns their polarization to that of the receiver's laser.`, "FI>fibre", "fibre>PC"),
    step("Beat", `The receiver's own laser, ${JAIN.detuning} MHz away, meets the light at a beam splitter, and the difference of the two photodiodes holds the beat of the two.`,
      "PC>50:50 BS", "Rx laser>50:50 BS", "50:50 BS>PD", "PD>minus"),
    step("Samples", `The waveform generator tells the digitizer when to start, and one clock runs both. The beat turns the spectrum round: the symbols are at ${at.band} MHz, the pilot at ${at.pilot}, what is left of the first laser at ${at.carrier}.`, "minus>ADC", "clock>Tx", "clock>Rx", "trigger"),
    step("Symbols", `The computer takes the phase between the lasers from the pilot, shifts the symbols down and reads one each 10 ns. Signal to noise in this run: ${run.snr.toFixed(2)}.`, "ADC>computer"),
  ];
}
