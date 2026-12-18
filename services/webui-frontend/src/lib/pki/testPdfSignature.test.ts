/**
 * The PDF signature reader the CI job `pyhanko` uses (testPdfSignature.ts, checklist row 4.4f.31), on PDFs written
 * here: what it takes, and each way it refuses one.
 */
import { describe, expect, it } from "vitest";
import { concat, hex, octetString } from "./der";
import { readPdfSignature } from "./testPdfSignature";

const enc = (s: string) => new TextEncoder().encode(s);

/** A file whose signature dictionary's /Contents holds `contents` in `room` hexadecimal digits, the /ByteRange around it. */
function signedPdf(contents: Uint8Array, room = 64, o: { key?: string; tail?: string; byteRange?: (r: number[]) => number[]; extra?: string } = {}) {
  const head = `%PDF-1.7\n1 0 obj\n<< /Type /Sig ${o.key ?? "/Contents"} <`;
  const digits = (hex(contents) + "0".repeat(room)).slice(0, room);
  const placeholder = "/ByteRange [0000000000 0000000000 0000000000 0000000000]";
  const tail = `> ${placeholder} >>\nendobj\n${o.extra ?? ""}${o.tail ?? "%%EOF\n"}`;
  const l1 = head.length - 1;
  const o2 = l1 + 2 + room;
  const length = head.length + room + tail.length;
  const r = (o.byteRange ?? ((x) => x))([0, l1, o2, length - o2]);
  const filled = `/ByteRange [${r.map((n) => String(n).padStart(10, " ")).join(" ")}]`;
  return enc(head + digits + tail.replace(placeholder, filled.padEnd(placeholder.length, " ")));
}

describe("readPdfSignature", () => {
  const der = octetString(enc("a SignedData stands here"));

  it("reads the /ByteRange, the bytes it names, and the DER in /Contents without its padding", () => {
    const pdf = signedPdf(der);
    const s = readPdfSignature(pdf);
    expect(s.cms).toEqual(der);
    expect(s.capacity).toBe(32);
    const [, l1, o2, l2] = s.byteRange;
    expect(s.signedBytes).toEqual(concat(pdf.subarray(0, l1), pdf.subarray(o2, o2 + l2)));
    expect(new TextDecoder().decode(pdf.subarray(l1, o2))).toMatch(/^<[0-9a-f]{64}>$/);
  });

  it("gives no SignedData for a /Contents of zeros, as a placeholder", () => {
    expect(readPdfSignature(signedPdf(new Uint8Array())).cms).toBeNull();
  });

  it("refuses each malformed signature", () => {
    expect(() => readPdfSignature(signedPdf(der, 64, { extra: "/ByteRange [0 1 2 3]\n" }))).toThrow(/2 \/ByteRange entries/);
    expect(() => readPdfSignature(signedPdf(der, 64, { byteRange: ([a, b, c, d]) => [a, b, c, d - 1] }))).toThrow(/the second range ends/);
    expect(() => readPdfSignature(signedPdf(der, 64, { byteRange: ([a, b, c, d]) => [a + 1, b, c, d] }))).toThrow(/does not start at|starts at 1/);
    expect(() => readPdfSignature(signedPdf(der, 64, { byteRange: ([a, b, c, d]) => [a, b + 1, c, d] }))).toThrow(/not a hexadecimal string/);
    expect(() => readPdfSignature(signedPdf(der, 64, { key: "/Cert" }))).toThrow(/not the \/Contents value/);
    expect(() => readPdfSignature(signedPdf(concat(der, Uint8Array.of(1))))).toThrow(/other than zeros after its DER element/);
    expect(() => readPdfSignature(signedPdf(der, 40))).toThrow(/the DER element is 26 bytes, \/Contents holds 20/);
  });
});
