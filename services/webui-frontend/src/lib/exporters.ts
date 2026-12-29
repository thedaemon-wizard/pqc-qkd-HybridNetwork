/**
 * Frontend export helpers.
 *
 * Each helper takes some in-page state and triggers a browser download.
 * html-to-image and modern-gif are lazy-loaded so pages that never export
 * keep the initial bundle small.
 *
 * Capture settings below are DEFAULTS, not fixed values -- every one is
 * overridable by the caller. The toolbar exposes three of them to the user:
 * capture duration, WebM frame rate and GIF frame rate. It does NOT expose
 * bitrate; this comment used to say it did.
 */

/** Default animation capture length. */
export const DEFAULT_CAPTURE_MS = 10_000;
/** GIF is 256-colour and grows fast; a lower frame rate is the right default. */
export const DEFAULT_GIF_FPS = 4;
/** Smooth playback without an unreasonable file size. */
export const DEFAULT_WEBM_FPS = 25;
/** ~12 Mbit/s keeps text in the diagrams legible after compression. */
export const DEFAULT_WEBM_BITRATE = 12_000_000;

/** Frame-size caps, to bound export size on large diagrams. */
const GIF_MAX_WIDTH = 1280;
const WEBM_MAX_WIDTH = 1920;
/** MediaRecorder timeslice; smaller values yield more, smaller chunks. */
const WEBM_CHUNK_MS = 100;
/** Matches the app background so exports do not render on transparent black. */
const CANVAS_BG = "#0a0e17";
/**
 * GIF stores frame delay in centiseconds, and most decoders treat anything
 * under 2 cs as "unspecified" and substitute 100 ms. Clamping here keeps a
 * fast frame fast instead of letting the decoder stretch it tenfold.
 */
const MIN_GIF_DELAY_MS = 20;

/**
 * Per-frame delays from the times the frames were actually captured.
 *
 * The capture loop used to sleep `1000 / fps` between frames and then encode
 * every frame with that same delay -- but rendering an SVG to a PNG data URL
 * is not free, so each frame cost `render + interval` of wall clock while
 * claiming to have cost `interval`. A 10-second recording played back in
 * appreciably less than 10 seconds, faster than the animation it recorded.
 *
 * Timing the captures instead makes playback match the recording whatever the
 * render cost, which also means a slow machine produces a shorter but
 * real-time GIF rather than a sped-up one.
 */
export function gifFrameDelays(captureTimes: number[], endedAt: number): number[] {
  return captureTimes.map((t, i) => {
    const until = i + 1 < captureTimes.length ? captureTimes[i + 1] : endedAt;
    return Math.max(MIN_GIF_DELAY_MS, Math.round(until - t));
  });
}

function timestamp(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  // UTC, matching services/webui-backend/app/main.py's `time.strftime` in the
  // container. These were local vs UTC, so two artefacts saved from one click
  // sequence -- a client-side PNG and a backend-saved copy -- carried
  // timestamps hours apart and sorted apart in a directory listing.
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}`
    + `-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
}

/**
 * A data: URL's bytes as a Blob, decoded here rather than by `fetch(dataUrl)`.
 *
 * The site's Content-Security-Policy (deploy/Caddyfile) has `connect-src 'self'`,
 * and a fetch of a data: URL is a connection that 'self' does not match. Once the
 * policy was enforced (2026-11-20), every PNG export failed with "Failed to
 * fetch" after the image was drawn; scripts/spa_tabs_smoke.py found it on
 * 2026-11-25. Decoding keeps the policy as it is.
 */
export function dataUrlToBlob(dataUrl: string): Blob {
  const m = /^data:([^,]*),(.*)$/s.exec(dataUrl);
  if (!m) throw new Error("not a data: URL");
  const meta = m[1];
  const type = meta.split(";")[0] || "text/plain";
  const bytes = /;base64$/i.test(meta)
    ? Uint8Array.from(atob(m[2]), (c) => c.charCodeAt(0))
    : new TextEncoder().encode(decodeURIComponent(m[2]));
  return new Blob([bytes], { type });
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.style.display = "none";
  document.body.appendChild(a); a.click();
  setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url); }, 1000);
}

/**
 * A note about the last export, for the toolbar to display.
 *
 * Not an error channel: the user receives their file, but for a recording whose figure was closed. It exists because
 * the backend save can fail while the download succeeds, and the two outcomes
 * are meaningfully different -- one puts the artefact in the saved-exports
 * gallery, the other does not. Previously that difference was a console.warn,
 * so on a static-only deployment every export took the local path, the gallery
 * stayed permanently empty, and nothing on screen explained why.
 */
let pendingNotice = "";

/** Record that the file was delivered, but not everywhere it was meant to go. */
export function noteExportFallback(reason: string): void {
  pendingNotice = reason;
}

/**
 * Read and clear the note left by the most recent export.
 *
 * Clearing on read is the point: the toolbar reads once per export, and a
 * sticky notice would keep reporting a stale local-only save long after the
 * backend came back.
 */
export function takeExportNotice(): string {
  const n = pendingNotice;
  pendingNotice = "";
  return n;
}

/**
 * Whether the figure being recorded has left the page while its toolbar stayed: a page that changes tab takes it away.
 * Until 2026-12-30 the recording went on with the last state of it and was saved as if whole.
 */
function figureGone(target: Element): boolean {
  if (target.isConnected) return false;
  noteExportFallback("nothing saved: the figure being recorded was closed");
  return true;
}

/** Per-export options. */
export interface ExportOptions {
  /** Aborted when the page the recording was started on is left: it then ends and saves nothing. */
  signal?: AbortSignal;
  /**
   * Also POST a copy to the shared saved-exports gallery. Off unless the user
   * asks for it.
   *
   * Every export -- 10-60 s WebM captures included -- used to be base64-encoded
   * and uploaded as a side effect of downloading it, so the server became a
   * bandwidth and storage dependency for work the browser had already
   * finished, and visitors' files landed in a gallery every other visitor sees
   * without anyone choosing that.
   */
  gallery?: boolean;
}

/** Deliver the file from memory, then (only if asked) offer it to the backend's catalogue.
 *
 *  The order used to be the other way round: upload first, then download from
 *  the URL the backend returned. Two costs, and the second is the one the
 *  project's own rule cares about.
 *
 *  1. The visitor waited on a network round trip for a file their browser
 *     already held. A high-DPI PNG or a 10 s WebM is megabytes, base64 inflates
 *     it by a third, and none of that work produced anything the file needed.
 *  2. It put every export on the server. The standing rule for this demo is
 *     that the browser computes and the server is not a compute or bandwidth
 *     dependency; an upload-then-download of the browser's own output is the
 *     clearest violation of that, precisely because it looks like storage
 *     rather than load.
 *
 *  Delivering first also deletes a failure mode instead of reporting it: by
 *  the time the POST can fail, the visitor has the file. The catalogue is a
 *  convenience on top, so `takeExportNotice` now says the saved-exports list
 *  did not get a copy rather than that the download fell back to local. */
async function saveToBackendAndDownload(
  blob: Blob, name: string, ext: string, filenameFallback: string, opts: ExportOptions,
): Promise<void> {
  // The file the visitor asked for, before anything can go wrong.
  triggerDownload(blob, filenameFallback);
  if (!opts.gallery) return;
  try {
    const buf = await blob.arrayBuffer();
    // Chunked base64 — spreading a multi-MB byte array into String.fromCharCode
    // overflows the call stack (high-DPI PNG / WebM are large).
    const bytes = new Uint8Array(buf);
    let binary = "";
    const CHUNK = 0x8000;
    for (let i = 0; i < bytes.length; i += CHUNK) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK) as unknown as number[]);
    }
    const b64 = btoa(binary);
    const r = await fetch("/api/exports/save", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, ext, content_b64: b64 }),
    });
    if (!r.ok) throw new Error(`backend save HTTP ${r.status}`);
    // The response is read, not discarded: a 200 with a body this code cannot
    // parse means the catalogue did not get what it claims to have.
    await r.json();
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    // NOT "downloaded to this device only" any more -- it always is, and that
    // wording implied a lesser outcome that no longer happens. What is
    // genuinely lost is the entry in the Saved exports picker.
    noteExportFallback(`saved exports did not get a copy (${why})`);
    console.warn("backend export catalogue save failed; the file was delivered locally", e);
  }
}

/** Bumped when an exported field is REMOVED or changes meaning, not when one is
 *  added. Adding is backward compatible for anyone reading an old file.
 *
 *  Why this exists: the export store is a rolling window and keeps artefacts
 *  produced by older builds. A JSON saved in June 2026 still carries
 *  `dual_path`, a `PaperSim` field that was deleted because nothing in the UI
 *  could set it — so a reader who opens an old artefact sees a key the current
 *  build never writes, with nothing in the file to say which build made it.
 *  That is not a defect in the old artefact; it is history. The version makes
 *  it legible as history rather than as a contradiction.
 *
 *  3: /e2e's run state renamed `current_phase`, `phase_name` and
 *     `history[].phase` to `current_step`, `step_name` and `history[].step`
 *     (its numbering is its own, not /paper-flow's phases); /paper-flow's
 *     cascade `triggered_at` now means "when the cascade clock reached the
 *     stage" (null while pending) instead of a scheduled wall-clock time;
 *     /bb84: key_pool renamed key_pool_bits; rounds (total) added -- both in
 *     the on-screen engine-stats JSON; the JSON export gained `rounds_total`.
 *     A round that sifted nothing now has `last_qber` / `qber_history[]` /
 *     the CSV's `qber` null (the log prints n/a) where it was 0, and the
 *     CSV's and log's `round` count from the start of the run instead of
 *     from 0 in the kept window.
 *
 *  4: /bb84's `eve`, the controls' setting, is `eve_for_the_next_round`, and
 *     `eve_history` has each round's own; `reproducible` is false once a round
 *     was run with Eve. /cv-qkd's top-level `length_km`, tab D's fibre, is
 *     `coexistence_length_km`, and `run` has its own `length_km`. Its
 *     `cv-experiment` file has no `source`: the paper it named gives the
 *     parameters, not the spectra. A latest rotation's steps have no `p05` and
 *     `p95`, which were the one time again. /e2e's `rate_mbps` is
 *     `animation_paced_mbps`. `protocol-lab-demands` and `protocol-lab-layers`
 *     hold the step on screen, not the last one. In the CSVs, which carry no
 *     version: the same, /protocol-lab's `buf_*` columns end in their unit,
 *     and several files have new columns for the choices they depend on. */
export const EXPORT_SCHEMA_VERSION = 4;

export async function downloadJSON(
  name: string, data: unknown, opts: ExportOptions = {},
): Promise<void> {
  // Stamped here rather than at each call site, so no page can forget it and
  // no page can disagree with another about the number.
  //
  // Only object payloads are stamped. An array or a primitive is left exactly
  // as the page produced it -- wrapping it would change the shape every
  // existing consumer reads, which is a worse problem than the one being
  // solved. No current provider returns a non-object; the guard is here so
  // that a future one does not silently get restructured.
  const stamped =
    data !== null && typeof data === "object" && !Array.isArray(data)
      ? { schema_version: EXPORT_SCHEMA_VERSION, ...(data as object) }
      : data;
  const blob = new Blob(
    [JSON.stringify(stamped, null, 2)],
    { type: "application/json" },
  );
  await saveToBackendAndDownload(blob, name, "json", `${name}-${timestamp()}.json`, opts);
}

/**
 * The CSV text `downloadCSV` saves for a non-empty row set.
 *
 * One column per key, in the order keys first appear across the rows, so a
 * key that only a later row carries still gets a column. Separate from the
 * download so a test can read the header a page actually ships rather than a
 * list of keys assembled beside it.
 */
export function csvText(rows: Record<string, any>[]): string {
  const cols = Array.from(
    rows.reduce((acc: Set<string>, r) => { Object.keys(r).forEach(k => acc.add(k)); return acc; },
                new Set<string>()),
  );
  const esc = (v: any) => {
    if (v == null) return "";
    const s = String(v).replace(/"/g, '""');
    return /[",\n]/.test(s) ? `"${s}"` : s;
  };
  return [
    cols.join(","),
    ...rows.map(r => cols.map(c => esc(r[c])).join(",")),
  ].join("\n");
}

export async function downloadCSV(
  name: string, rows: Record<string, any>[], opts: ExportOptions = {},
): Promise<void> {
  if (!rows.length) {
    await saveToBackendAndDownload(new Blob(["# empty\n"], { type: "text/csv" }),
                                     name, "csv", `${name}-${timestamp()}.csv`, opts);
    return;
  }
  await saveToBackendAndDownload(new Blob([csvText(rows)], { type: "text/csv" }),
                                   name, "csv", `${name}-${timestamp()}.csv`, opts);
}

/**
 * Copy the live computed transform and opacity of each element onto its clone before XMLSerializer writes it.
 *
 * XMLSerializer reads attributes and inline styles, not computed styles: an inline `style="transform: translate(...)"`
 * or `opacity: 1` is the transition's destination, so a recording made from the serialised clone showed every dot at
 * its destination and every fade at its end -- a GIF's frames were identical within a block (fixed source, no movement;
 * found on /cv-qkd 2026-12-22). getComputedStyle returns the in-between value of a running CSS transition; setting it
 * inline freezes that frame in the standalone SVG the <img> draws. `transition` is removed so the clone does not wait
 * to animate anything. Only the two properties the figures transition are copied (runMotion.ts); a later animation of
 * another property would need a line here.
 */
function copySvgMotion(src: Element, dst: Element): void {
  const cs = getComputedStyle(src);
  const style = (dst as SVGElement).style;
  if (cs.transform && cs.transform !== "none") {
    style.setProperty("transform", cs.transform);
    style.setProperty("transform-box", cs.transformBox);
    style.setProperty("transform-origin", cs.transformOrigin);
  }
  style.setProperty("opacity", cs.opacity);
  style.removeProperty("transition");
  const a = src.children, b = dst.children;
  for (let i = 0; i < a.length && i < b.length; i++) copySvgMotion(a[i], b[i]);
}

/**
 * Convert an inline <svg> to a PNG data URL via XMLSerializer + Canvas.
 * This is the standard, reliable path for SVG-only export (html-to-image
 * produced black images because the off-screen cloned SVG never received
 * computed styles or layout). We capture the SVG's intrinsic viewBox so the
 * exported image preserves the *whole* architecture diagram regardless of
 * the on-screen scaled width. Before serialising, copySvgMotion freezes each
 * element's current computed transform and opacity, so an animation frame is
 * what the recording shows and not each transition's destination.
 */
async function svgToPngDataUrl(svg: SVGSVGElement,
                                width: number, height: number,
                                bg: string = "#0a0e17",
                                scale: number = 2): Promise<string> {
  // Clone the SVG so we can inject the xmlns and a fixed size without
  // touching the live DOM, and embed computed styles.
  const clone = svg.cloneNode(true) as SVGSVGElement;
  copySvgMotion(svg, clone);
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("xmlns:xlink", "http://www.w3.org/1999/xlink");
  clone.setAttribute("width", String(width));
  clone.setAttribute("height", String(height));
  // Ensure all text inherits a readable default colour even outside the page.
  const styleEl = document.createElementNS("http://www.w3.org/2000/svg", "style");
  styleEl.textContent =
    "text{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','Hiragino Sans',sans-serif;}";
  clone.insertBefore(styleEl, clone.firstChild);
  const xml = new XMLSerializer().serializeToString(clone);
  const svgBlob = new Blob([
    '<?xml version="1.0" encoding="UTF-8"?>\n', xml,
  ], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(svgBlob);
  try {
    const img = new Image();
    img.crossOrigin = "anonymous";
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("SVG image load failed"));
      img.src = url;
    });
    // Render at `scale`× the intrinsic size for a crisp high-DPI PNG.
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("2D context unavailable");
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    return canvas.toDataURL("image/png");
  } finally {
    URL.revokeObjectURL(url);
  }
}

export async function downloadPNG(name: string,
                                   target: HTMLElement | SVGSVGElement,
                                   opts: ExportOptions = {}): Promise<void> {
  if (target instanceof SVGSVGElement) {
    // Prefer the explicit viewBox dimensions so the exported PNG matches the
    // architecture diagram's full canvas, not the squashed on-screen size.
    const vb = target.viewBox && target.viewBox.baseVal;
    const w = vb && vb.width ? vb.width : (target.getBoundingClientRect().width || 1240);
    const h = vb && vb.height ? vb.height : (target.getBoundingClientRect().height || 620);
    const dataUrl = await svgToPngDataUrl(target, Math.round(w), Math.round(h));
    const blob = dataUrlToBlob(dataUrl);
    await saveToBackendAndDownload(blob, name, "png", `${name}-${timestamp()}.png`, opts);
    return;
  }
  const mod = await import("html-to-image");
  // pixelRatio 2 → high-DPI/retina-quality PNG (default ~1 was low quality).
  const dataUrl = await mod.toPng(target, { backgroundColor: "#0a0e17", pixelRatio: 2 });
  const blob = dataUrlToBlob(dataUrl);
  await saveToBackendAndDownload(blob, name, "png", `${name}-${timestamp()}.png`, opts);
}

/**
 * Animated GIF export.
 *
 * Encoded with `modern-gif`, which is actively maintained and does its
 * quantisation in a worker. It replaced `gifshot`, which had not been released
 * since 2017, shipped no type declarations, and was the only remaining
 * unmaintained runtime dependency.
 *
 * GIF is capped at 256 colours, so frames are captured at scale 1 -- extra DPI
 * cannot survive quantisation and would only inflate the file. Use WebM for a
 * high-fidelity capture.
 */
export async function downloadGif(
  name: string,
  target: HTMLElement | SVGSVGElement,
  durationMs: number = DEFAULT_CAPTURE_MS,
  fps: number = DEFAULT_GIF_FPS,
  opts: ExportOptions = {},
): Promise<void> {
  if (fps <= 0) throw new Error(`gif fps must be positive, got ${fps}`);
  const intervalMs = 1000 / fps;

  const frames: string[] = [];
  const captureTimes: number[] = [];
  const t0 = performance.now();
  // Absolute schedule rather than a fixed sleep, so a slow render steals from
  // the next gap instead of adding to the total.
  let nextCaptureAt = t0;
  let frameW = 0, frameH = 0;

  while (performance.now() - t0 < durationMs) {
    if (opts.signal?.aborted || figureGone(target)) return;
    captureTimes.push(performance.now());
    let dataUrl: string;
    if (target instanceof SVGSVGElement) {
      const vb = target.viewBox && target.viewBox.baseVal;
      const w = vb && vb.width ? vb.width : (target.getBoundingClientRect().width || 1240);
      const h = vb && vb.height ? vb.height : (target.getBoundingClientRect().height || 620);
      const gw = Math.min(Math.round(w), GIF_MAX_WIDTH);
      const gh = Math.round(gw * (h / w));
      dataUrl = await svgToPngDataUrl(target, gw, gh, CANVAS_BG, 1);
      frameW = gw; frameH = gh;
    } else {
      const mod = await import("html-to-image");
      dataUrl = await mod.toPng(target, { backgroundColor: CANVAS_BG });
      frameW = target.clientWidth;
      frameH = target.clientHeight;
    }
    frames.push(dataUrl);
    nextCaptureAt += intervalMs;
    const wait = nextCaptureAt - performance.now();
    if (wait > 0) await new Promise(r => setTimeout(r, wait));
  }
  const endedAt = performance.now();
  if (opts.signal?.aborted) return;

  if (!frames.length) throw new Error("no frames captured");
  if (!frameW || !frameH) throw new Error("target has zero size; nothing to record");

  const { Encoder } = await import("modern-gif");
  const delays = gifFrameDelays(captureTimes, endedAt);
  const output = await encodeGifFrames(Encoder, frameW, frameH, frames, delays);

  await saveToBackendAndDownload(
    new Blob([output as BlobPart], { type: "image/gif" }),
    name, "gif", `${name}-${timestamp()}.gif`, opts,
  );
}

/** The slice of modern-gif's `Encoder` that `encodeGifFrames` uses. */
export interface GifEncoderLike {
  encode(frame: { data: string; delay: number }): Promise<unknown>;
  flush(): Promise<ArrayBuffer | Blob>;
}
export type GifEncoderClass = new (opts: { width: number; height: number }) => GifEncoderLike;

/**
 * Encode captured frames into one GIF, awaiting every frame before the flush.
 *
 * modern-gif's convenience `encode({frames})` is `new Encoder(opts).flush()`:
 * the constructor starts `encode(frame)` for each frame WITHOUT awaiting it,
 * and a frame given as a URL -- every frame here is a PNG data URL -- is only
 * queued after its image has loaded. `flush()` therefore ran on an empty
 * queue, and every GIF this project exported was a header, a colour table and
 * a loop extension with no image in it: 801 bytes, zero frames, found on the
 * live demo on 2026-09-25 by parsing the file rather than checking that a
 * download happened.
 */
export async function encodeGifFrames(
  EncoderClass: GifEncoderClass, width: number, height: number,
  frames: string[], delays: number[],
): Promise<ArrayBuffer | Blob> {
  if (frames.length !== delays.length) {
    throw new Error(`${frames.length} frames but ${delays.length} delays`);
  }
  const encoder = new EncoderClass({ width, height });
  for (let i = 0; i < frames.length; i++) {
    await encoder.encode({ data: frames[i], delay: delays[i] });
  }
  return encoder.flush();
}

/**
 * High-quality animation export as WebM (2026 best practice — no 256-colour GIF
 * limit). Records the live diagram via MediaRecorder + canvas.captureStream:
 * each frame the current SVG is rendered to a high-DPI canvas being streamed,
 * and VP9/VP8 chunks are muxed into a .webm. The animation must be running
 * (press Run first) for a meaningful capture.
 */
export async function downloadWebM(
  name: string,
  target: HTMLElement | SVGSVGElement,
  durationMs: number = DEFAULT_CAPTURE_MS,
  fps: number = DEFAULT_WEBM_FPS,
  bitsPerSecond: number = DEFAULT_WEBM_BITRATE,
  opts: ExportOptions = {},
): Promise<void> {
  const captureStream = (HTMLCanvasElement.prototype as any).captureStream;
  if (typeof MediaRecorder === "undefined" || !captureStream) {
    throw new Error("WebM recording not supported in this browser — use the GIF Animation instead");
  }
  if (fps <= 0) throw new Error(`webm fps must be positive, got ${fps}`);

  // Source dimensions: the SVG viewBox, or the element's own box.
  let w: number, h: number;
  if (target instanceof SVGSVGElement) {
    const vb = target.viewBox && target.viewBox.baseVal;
    const box = target.getBoundingClientRect();
    w = (vb && vb.width) || box.width;
    h = (vb && vb.height) || box.height;
  } else {
    w = target.clientWidth; h = target.clientHeight;
  }
  if (!w || !h) throw new Error("target has zero size; nothing to record");

  const cw = Math.min(Math.round(w * 2), WEBM_MAX_WIDTH);  // high-DPI, capped
  const ch = Math.round(cw * (h / w));
  const scale = cw / w;
  const canvas = document.createElement("canvas");
  canvas.width = cw; canvas.height = ch;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("2D context unavailable");
  ctx.imageSmoothingEnabled = true; ctx.imageSmoothingQuality = "high";
  ctx.fillStyle = CANVAS_BG; ctx.fillRect(0, 0, cw, ch);

  const loadImg = (src: string) => new Promise<HTMLImageElement>((res, rej) => {
    const i = new Image(); i.onload = () => res(i);
    i.onerror = () => rej(new Error("frame image load failed")); i.src = src;
  });
  // Draw a frame before starting the stream and the recorder: captureStream's first sample otherwise caught the
  // canvas's dark background, so every WebM opened on a blank frame (found on /cv-qkd 2026-12-22, alongside the
  // frozen motion).
  const drawFrame = async () => {
    let dataUrl: string;
    if (target instanceof SVGSVGElement) {
      dataUrl = await svgToPngDataUrl(target, Math.round(w), Math.round(h), CANVAS_BG, scale);
    } else {
      const mod = await import("html-to-image");
      dataUrl = await mod.toPng(target, { backgroundColor: CANVAS_BG, pixelRatio: 2 });
    }
    const img = await loadImg(dataUrl);
    ctx.drawImage(img, 0, 0, cw, ch);
  };

  await drawFrame();
  const stream = captureStream.call(canvas, fps) as MediaStream;
  // Codec support genuinely varies by browser and platform, so negotiate at
  // runtime rather than assuming VP9.
  const mime = ["video/webm;codecs=vp9", "video/webm;codecs=vp8", "video/webm"]
    .find((m) => MediaRecorder.isTypeSupported(m)) || "video/webm";
  const rec = new MediaRecorder(stream, { mimeType: mime, videoBitsPerSecond: bitsPerSecond });
  const chunks: Blob[] = [];
  rec.ondataavailable = (e) => { if (e.data.size > 0) chunks.push(e.data); };
  const stopped = new Promise<void>((res) => { rec.onstop = () => res(); });
  rec.start(WEBM_CHUNK_MS);
  const t0 = performance.now();
  // An absolute schedule, as the GIF's: a sleep of a whole interval after each drawing gave 17 frames a second for 25.
  let next = t0;
  let gone = false;
  while (performance.now() - t0 < durationMs && !opts.signal?.aborted && !(gone = figureGone(target))) {
    await drawFrame();
    next = Math.max(next + 1000 / fps, performance.now());
    await new Promise((r) => setTimeout(r, next - performance.now()));
  }
  rec.stop();
  await stopped;
  if (opts.signal?.aborted || gone) return;
  const blob = new Blob(chunks, { type: "video/webm" });
  if (!blob.size) throw new Error("WebM capture produced no data");
  await saveToBackendAndDownload(blob, name, "webm", `${name}-${timestamp()}.webm`, opts);
}

export async function downloadServiceLog(service: string, lines: number = 1000): Promise<void> {
  const r = await fetch(`/api/logs/download/${service}?lines=${lines}`);
  // Check the status. Without this, a 404 or 500 body downloaded as a .log and
  // looked like a successful export of an empty-looking file.
  if (!r.ok) {
    throw new Error(`server log ${service} unavailable (HTTP ${r.status})`);
  }
  // A missing file is a 404 now (the backend used to answer 200 with a
  // "# log file ... not found" body, which this function had to sniff for).
  const text = await r.text();
  triggerDownload(new Blob([text], { type: "text/plain" }),
                  `${service}-${timestamp()}.log`);
}

/**
 * Save client-side text (a run log) without a server round trip.
 *
 * Deliberately does NOT go through saveToBackendAndDownload: a page that
 * computes entirely in the browser should not have to post its log to the
 * backend to hand it to the user.
 */
export function downloadText(name: string, ext: string, text: string): void {
  triggerDownload(new Blob([text], { type: "text/plain" }),
                  `${name}-${timestamp()}.${ext}`);
}

/** The same, as a file of another media type: a CycloneDX BOM is application/vnd.cyclonedx+json. */
export function downloadTextAs(name: string, ext: string, text: string, type: string): void {
  triggerDownload(new Blob([text], { type }), `${name}-${timestamp()}.${ext}`);
}

/** Bytes, a DER message, as a file of `type`: an OCSP request is application/ocsp-request (RFC 6960 Appendix C). */
export function downloadBytes(name: string, ext: string, bytes: Uint8Array, type: string): void {
  triggerDownload(new Blob([bytes.slice()], { type }), `${name}-${timestamp()}.${ext}`);
}
