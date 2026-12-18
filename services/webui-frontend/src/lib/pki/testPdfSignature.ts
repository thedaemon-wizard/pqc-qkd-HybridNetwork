/**
 * Test support only: no page imports it. The CI job `pyhanko` (checklist rows 4.4f.31 and 4.4f.32) needs the signed
 * bytes and the CMS SignedData of a PDF signature, which ISO 32000-2:2020 section 12.8.1 lays out so: the signature
 * dictionary's /ByteRange [offset1 length1 offset2 length2] names the two parts of the file the signature covers, and
 * the gap between them is exactly the dictionary's /Contents, a hexadecimal string holding the DER of the SignedData,
 * padded with zeros to the room reserved for it. Read strictly, for a file with one signature and one revision after
 * it, as the job's PDFs are: one /ByteRange in the file; four integers, the first range from the start and the second
 * to the end of the file, so that only /Contents is left out; the gap a hexadecimal string, the /Contents key before
 * it; one DER element in it and only zeros after it. A placeholder still all zeros, as pyHanko leaves one for an
 * external signer to fill, has no SignedData yet.
 */
import { concat } from "./der";

export interface PdfSignature {
  byteRange: [number, number, number, number];
  /** The two ranges, concatenated: what the SignedData's message digest is over. */
  signedBytes: Uint8Array;
  /** The DER of the SignedData in /Contents, its padding dropped; null while /Contents is all zeros. */
  cms: Uint8Array | null;
  /** The bytes /Contents has room for. */
  capacity: number;
}

const latin1 = (b: Uint8Array) => Array.from(b, (x) => String.fromCharCode(x)).join("");

/** The length of the DER element at the start of `b`, its identifier and length octets included. */
function derLength(b: Uint8Array): number {
  if (b.length < 2 || (b[0] & 0x1f) === 0x1f) throw new Error("/Contents does not start with a DER element of a short tag");
  const first = b[1];
  if (first < 0x80) return 2 + first;
  const n = first & 0x7f;
  if (n === 0 || n > 4 || b.length < 2 + n) throw new Error("/Contents: a DER length of an unsupported form");
  let len = 0;
  for (let i = 0; i < n; i++) len = len * 256 + b[2 + i];
  return 2 + n + len;
}

export function readPdfSignature(pdf: Uint8Array): PdfSignature {
  const text = latin1(pdf);
  const found = [...text.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)];
  if (text.split("/ByteRange").length !== 2 || found.length !== 1) throw new Error(`${text.split("/ByteRange").length - 1} /ByteRange entries, not one`);
  const [o1, l1, o2, l2] = found[0].slice(1, 5).map(Number) as [number, number, number, number];
  if (o1 !== 0) throw new Error(`the first range starts at ${o1}, not at the start of the file`);
  if (!(l1 > 0 && o2 > l1 + 1 && l2 > 0)) throw new Error(`the ranges [${o1} ${l1} ${o2} ${l2}] do not leave a gap between them`);
  if (o2 + l2 !== pdf.length) throw new Error(`the second range ends at ${o2 + l2}, the file at ${pdf.length}`);
  if (pdf[l1] !== 0x3c || pdf[o2 - 1] !== 0x3e) throw new Error("the gap between the ranges is not a hexadecimal string");
  if (!/\/Contents\s*$/.test(text.slice(Math.max(0, l1 - 32), l1))) throw new Error("the gap between the ranges is not the /Contents value");
  const digits = text.slice(l1 + 1, o2 - 1);
  if (!/^(?:[0-9A-Fa-f]{2})+$/.test(digits)) throw new Error("/Contents is not an even run of hexadecimal digits");
  const contents = Uint8Array.from(digits.match(/../g)!, (h) => parseInt(h, 16));
  const signedBytes = concat(pdf.subarray(0, l1), pdf.subarray(o2, o2 + l2));
  if (contents.every((b) => b === 0)) return { byteRange: [o1, l1, o2, l2], signedBytes, cms: null, capacity: contents.length };
  const n = derLength(contents);
  if (n > contents.length) throw new Error(`the DER element is ${n} bytes, /Contents holds ${contents.length}`);
  if (!contents.subarray(n).every((b) => b === 0)) throw new Error("/Contents has bytes other than zeros after its DER element");
  return { byteRange: [o1, l1, o2, l2], signedBytes, cms: contents.subarray(0, n), capacity: contents.length };
}
