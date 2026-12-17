/**
 * BB84 Monte-Carlo on WebGL2 — a GPU-compute tier for browsers that
 * have WebGL2 but NOT WebGPU (e.g. Safari, older Chrome/Firefox). Uses the
 * standard WebGL2 GPGPU pattern: draw N GL_POINTS whose vertex shader simulates
 * one pulse each (PRNG seeded by gl_VertexID), scatter them across a float
 * accumulation framebuffer, and let ONE/ONE additive blending sum the
 * (sifted, error) counts in hardware; one readPixels reduces the bins.
 *
 * It is only ADOPTED if it actually beats the CPU Worker (the controller
 * benchmarks it) — so a software rasteriser (SwiftShader) won't be used.
 *
 * readPixels returns summed counts only, so the photon table is reconstructed
 * by replaying the first vertices of the same draw on the CPU
 * (bb84Channel.ts) — the pulses this round actually simulated, rather than the
 * unrelated Math.random() sample it used to display.
 */
import type { Bb84Cfg, RoundResult } from "./bb84Gpu";
import { advanceKeyPool, f32Thresholds, framesFromGlRound, type ChannelCfg, roundQber } from "./bb84Channel";

const GRID = 256;                 // 256×256 = 65 536 accumulation bins
/**
 * The vertex shader, one pulse per vertex. Exported for
 * `scripts/bb84_shader_replay_check.py`, which runs this exact text in a
 * browser and compares its sums with the replay in bb84Channel.ts.
 *
 * `uSignal` is 1 - exp(-eta mu) and `uClick` that plus Y0 (Q_mu,
 * docs/keyrate.md section 2), computed on the CPU in f64 by `clickThresholds`
 * and rounded once to f32 (`f32Thresholds`): the shader does no arithmetic on
 * them, so a driver's float precision can not move a comparison.
 */
export const BB84_GLSL_VS = `#version 300 es
uniform uint  uSeed;
uniform float uSignal;            // 1 - exp(-eta mu)
uniform float uClick;             // uSignal + Y0
uniform float uED;
uniform float uEveProb;           // 0 when Eve off
flat out vec2 vCount;             // (sifted, error)
uint rng(inout uint s){ s ^= s << 13u; s ^= s >> 17u; s ^= s << 5u; return s; }
float rf(inout uint s){ return float(rng(s)) / 4294967296.0; }
uint  rb(inout uint s){ return rf(s) < 0.5 ? 1u : 0u; }
void main() {
  uint s = uSeed ^ (uint(gl_VertexID) * 2654435761u + 1u);
  if (s == 0u) s = 1u;
  float sifted = 0.0; float err = 0.0;
  float u = rf(s);
  if (u < uClick) {
    uint aBit = rb(s); uint aBasis = rb(s);
    uint bBasis; uint bBit;
    if (u >= uSignal) {
      // background click: Bob's own random bit, e0 = 1/2
      bBasis = rb(s); bBit = rb(s);
    } else {
      uint cBit = aBit;  uint cBasis = aBasis;
      if (uEveProb > 0.0 && rf(s) < uEveProb) {
        uint eBasis = rb(s);
        uint eBit = eBasis == aBasis ? aBit : rb(s);
        cBit = eBit; cBasis = eBasis;
      }
      bBasis = rb(s);
      if (bBasis == cBasis) { bBit = rf(s) < uED ? cBit ^ 1u : cBit; }
      else { bBit = rb(s); }
    }
    if (aBasis == bBasis) { sifted = 1.0; if (aBit != bBit) err = 1.0; }
  }
  vCount = vec2(sifted, err);
  uint bin = uint(gl_VertexID) % uint(${GRID * GRID});
  float px = float(bin % uint(${GRID}));
  float py = float(bin / uint(${GRID}));
  vec2 ndc = (vec2(px, py) + 0.5) / float(${GRID}) * 2.0 - 1.0;
  gl_Position = vec4(ndc, 0.0, 1.0);
  gl_PointSize = 1.0;
}`;
export const BB84_GLSL_FS = `#version 300 es
precision highp float;
flat in vec2 vCount;
out vec4 outColor;
void main() { outColor = vec4(vCount, 0.0, 0.0); }`;

export class Bb84Gl {
  private gl: WebGL2RenderingContext | null = null;
  private prog: WebGLProgram | null = null;
  private fbo: WebGLFramebuffer | null = null;
  private tex: WebGLTexture | null = null;
  private uSeed!: WebGLUniformLocation | null;
  private uSignal!: WebGLUniformLocation | null;
  private uClick!: WebGLUniformLocation | null;
  private uED!: WebGLUniformLocation | null;
  private uEve!: WebGLUniformLocation | null;
  private readBuf = new Float32Array(GRID * GRID * 4);
  private pool = 0;

  /** Returns true if WebGL2 + float framebuffer initialised; false otherwise. */
  init(): boolean {
    const canvas = document.createElement("canvas");
    canvas.width = GRID; canvas.height = GRID;
    const gl = canvas.getContext("webgl2", { antialias: false, depth: false });
    if (!gl) return false;
    if (!gl.getExtension("EXT_color_buffer_float")) return false;   // need float RTT
    this.gl = gl;
    const vs = compile(gl, gl.VERTEX_SHADER, BB84_GLSL_VS);
    const fs = compile(gl, gl.FRAGMENT_SHADER, BB84_GLSL_FS);
    if (!vs || !fs) return false;
    const prog = gl.createProgram()!;
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
      // Real implementation error → surface it (diagnose-before-fallback).
      throw new Error("WebGL link failed: " + gl.getProgramInfoLog(prog));
    }
    this.prog = prog;
    this.uSeed = gl.getUniformLocation(prog, "uSeed");
    this.uSignal = gl.getUniformLocation(prog, "uSignal");
    this.uClick = gl.getUniformLocation(prog, "uClick");
    this.uED = gl.getUniformLocation(prog, "uED");
    this.uEve = gl.getUniformLocation(prog, "uEveProb");
    this.tex = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, this.tex);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA32F, GRID, GRID, 0, gl.RGBA, gl.FLOAT, null);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
    this.fbo = gl.createFramebuffer();
    gl.bindFramebuffer(gl.FRAMEBUFFER, this.fbo);
    gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, this.tex, 0);
    if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) return false;
    return true;
  }

  /**
   * One draw of vertices `first` to `first + count - 1` with an explicit seed,
   * returning the summed counters.
   *
   * `runRound` is this from vertex 0 with the round's seed. Public so that
   * `scripts/bb84_shader_replay_check.py` can run the shader through this same
   * uniform setup and compare it with `countsFromGlRound`, one vertex at a time
   * as well as whole rounds.
   */
  countsForSeed(cfg: Bb84Cfg, seed: number, first: number, count: number):
    { sifted: number; errors: number } {
    const gl = this.gl!;
    gl.bindFramebuffer(gl.FRAMEBUFFER, this.fbo);
    gl.viewport(0, 0, GRID, GRID);
    gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
    gl.useProgram(this.prog);
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE);
    gl.uniform1ui(this.uSeed, seed >>> 0);
    const t = f32Thresholds(cfg);
    gl.uniform1f(this.uSignal, t.signal);
    gl.uniform1f(this.uClick, t.click);
    gl.uniform1f(this.uED, cfg.eD);
    gl.uniform1f(this.uEve, cfg.eveOn ? cfg.eveProb : 0);
    gl.drawArrays(gl.POINTS, first, count);
    gl.disable(gl.BLEND);
    gl.readPixels(0, 0, GRID, GRID, gl.RGBA, gl.FLOAT, this.readBuf);
    let sifted = 0, errors = 0;
    for (let i = 0; i < this.readBuf.length; i += 4) {
      sifted += this.readBuf[i]; errors += this.readBuf[i + 1];
    }
    return { sifted, errors };
  }

  /**
   * One round, drawn from `seed`: vertex `v` seeds its generator with
   * `seed ^ (v * 2654435761 + 1)` and simulates one pulse, so every pulse of
   * the round is a function of the seed and its vertex, and nothing else. The
   * engine passes the run's seed for the round (runSeed.ts, `roundSeed`).
   * Until 2026-12-14 this drew its own seed from Math.random(), so a page
   * opened with `?seed=` gave other rounds on this tier on every visit.
   */
  runRound(cfg: Bb84Cfg, seed: number): RoundResult {
    const t0 = performance.now();
    // The uniform and the frame replay take the same seed.
    seed >>>= 0;
    const { sifted, errors } = this.countsForSeed(cfg, seed, 0, cfg.pulsesPerRound);
    const dt = Math.max(performance.now() - t0, 1e-3);
    const qber = roundQber(sifted, errors);
    this.pool = advanceKeyPool(this.pool, sifted, qber, cfg.qberAbort);
    return {
      qber, pool_size: this.pool,
      pulsesPerSec: Math.round(cfg.pulsesPerRound / (dt / 1000)),
      frames: framesFromGlRound(cfg as ChannelCfg, seed, cfg.pulsesPerRound, 16),
    };
  }

  /** Continue from the pool the previous tier reached, so adoption does not reset it. */
  seedPool(bits: number) { this.pool = bits; }

  dispose() {
    const gl = this.gl; if (!gl) return;
    gl.deleteProgram(this.prog); gl.deleteFramebuffer(this.fbo); gl.deleteTexture(this.tex);
    this.gl = null;
  }
}

function compile(gl: WebGL2RenderingContext, type: number, src: string): WebGLShader | null {
  const sh = gl.createShader(type)!;
  gl.shaderSource(sh, src); gl.compileShader(sh);
  if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
    throw new Error("WebGL shader compile failed: " + gl.getShaderInfoLog(sh));
  }
  return sh;
}
