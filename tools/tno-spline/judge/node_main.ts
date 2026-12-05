// The judge's Node runner: node node.mjs HEADER COEF ROWS OUT POINTS RUNS (bundled by build_tno_spline.py judge).
import { readFileSync, writeFileSync } from "node:fs";
import { runBuffers } from "./harness";

const [header, coef, rows, out, points, runs] = process.argv.slice(2);
const buf = readFileSync(coef);
const rbuf = readFileSync(rows);
const res = runBuffers(JSON.parse(readFileSync(header, "utf8")), buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
  new Float64Array(rbuf.buffer.slice(rbuf.byteOffset, rbuf.byteOffset + rbuf.byteLength)), Number(points), Number(runs));
writeFileSync(out, JSON.stringify({ ...res, node: process.version }));
