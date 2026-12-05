/**
 * The DER reader takes exactly DER, and the writer writes it.
 *
 * A certificate's signature is over bytes, so a reader that also accepted BER (an
 * indefinite length, a long length form where the short one fits, a redundant
 * leading octet in an INTEGER or an OID) would accept two encodings of one value.
 * Each of those is refused here, and every example of RFC 9881 Appendix C is read
 * whole and re-encoded to the same bytes.
 */
import { describe, expect, it } from "vitest";
import {
  bitString, boolean, decode, DerError, fromBase64, hex, integer, oid, pemBlocks, readBitStringBytes, readBoolean,
  readInteger, readOid, readTime, seq, time, tlv, toPem, concat, type DerNode,
} from "./der";
import { OID } from "./oids";
import { CERTIFICATES, INCONSISTENT, PRIVATE_KEYS, PUBLIC_KEYS } from "./vectors/rfc9881AppendixC";

const bytes = (...b: number[]) => Uint8Array.from(b);

/** Re-encode a decoded tree from its parts, not from `raw`. */
function reencode(n: DerNode): Uint8Array {
  return tlv(n.tag, n.constructed ? concat(...n.children.map(reencode)) : n.value);
}

describe("integers", () => {
  it.each([0n, 1n, 127n, 128n, 255n, 256n, 65535n, -1n, -128n, -129n, 2n ** 64n, -(2n ** 64n)])(
    "%s reads back as itself", (x) => {
      expect(readInteger(decode(integer(x)))).toBe(x);
    });

  it("uses the shortest two's-complement form", () => {
    expect(hex(integer(0))).toBe("020100");
    expect(hex(integer(127))).toBe("02017f");
    expect(hex(integer(128))).toBe("02020080");
    expect(hex(integer(-128))).toBe("020180");
    expect(hex(integer(-129))).toBe("0202ff7f");
  });

  it("refuses a redundant leading octet", () => {
    expect(() => readInteger(decode(bytes(0x02, 0x02, 0x00, 0x01)))).toThrow(/redundant/);
    expect(() => readInteger(decode(bytes(0x02, 0x02, 0xff, 0x80)))).toThrow(/redundant/);
  });
});

describe("object identifiers", () => {
  it("encodes id-ml-dsa-44 as RFC 9881's certificates carry it", () => {
    expect(hex(oid("2.16.840.1.101.3.4.3.17"))).toBe("0609608648016503040311");
  });

  it.each(["2.16.840.1.101.3.4.3.19", "1.2.840.113549.1.1.11", OID.basicConstraints, "0.9.2342.19200300.100.1.1", "2.999.1"])(
    "%s reads back as itself", (o) => {
      expect(readOid(decode(oid(o)))).toBe(o);
    });

  it("refuses an arc with a redundant leading octet, and one cut short", () => {
    expect(() => readOid(decode(bytes(0x06, 0x02, 0x80, 0x01)))).toThrow(/redundant/);
    expect(() => readOid(decode(bytes(0x06, 0x01, 0x81)))).toThrow(/inside an arc/);
  });
});

describe("times (RFC 5280, validity)", () => {
  it("writes UTCTime through 2049 and GeneralizedTime from 2050", () => {
    expect(new TextDecoder().decode(decode(time(new Date(Date.UTC(2049, 11, 31, 23, 59, 59)))).value)).toBe("491231235959Z");
    expect(new TextDecoder().decode(decode(time(new Date(Date.UTC(2050, 0, 1)))).value)).toBe("20500101000000Z");
  });

  it("reads a two-digit year 50 as 1950 and 49 as 2049", () => {
    expect(readTime(decode(bytes(0x17, 13, ...new TextEncoder().encode("500101000000Z")))).getUTCFullYear()).toBe(1950);
    expect(readTime(decode(bytes(0x17, 13, ...new TextEncoder().encode("490101000000Z")))).getUTCFullYear()).toBe(2049);
  });

  it("reads a GeneralizedTime of year 0000 to 0099 as that year, not 1900 to 1999, and writes it back the same", () => {
    // The "widest validity" a CA certificate can name starts at 00000101000000Z (BoringSSL's ca_widest_validity, row 4.4h.68).
    for (const [text, year] of [["00000101000000Z", 0], ["00991231235959Z", 99], ["99991231235959Z", 9999]] as const) {
      const node = decode(bytes(0x18, 15, ...new TextEncoder().encode(text)));
      const d = readTime(node);
      expect(d.getUTCFullYear(), text).toBe(year);
      expect(new TextDecoder().decode(decode(time(d)).value), text).toBe(text);
    }
  });

  it("refuses a time without seconds or Z", () => {
    expect(() => readTime(decode(bytes(0x17, 11, ...new TextEncoder().encode("5001010000Z"))))).toThrow(DerError);
  });
});

describe("lengths", () => {
  it.each([0, 127, 128, 255, 256, 65536])("a %i-byte value round-trips", (n) => {
    const v = new Uint8Array(n).map((_, i) => i & 0xff);
    const node = decode(tlv(0x04, v));
    expect(node.value).toEqual(v);
  });

  it("writes the shortest length form", () => {
    expect(hex(tlv(0x04, new Uint8Array(127))).slice(0, 4)).toBe("047f");
    expect(hex(tlv(0x04, new Uint8Array(128))).slice(0, 6)).toBe("048180");
    expect(hex(tlv(0x04, new Uint8Array(256))).slice(0, 8)).toBe("04820100");
  });

  it.each([
    ["the indefinite length", [0x30, 0x80, 0x00, 0x00], /indefinite/],
    ["a long form for a short length", [0x04, 0x81, 0x01, 0x00], /long length form/],
    ["a length with a leading zero octet", [0x04, 0x82, 0x00, 0x01, 0x00], /leading zero/],
    ["a length past the end", [0x04, 0x05, 0x00], /past the end/],
    ["data after the element", [0x04, 0x01, 0x00, 0x00], /left after/],
    ["the high-tag-number form", [0x1f, 0x22, 0x00], /high-tag-number/],
  ])("refuses %s", (_what, b, re) => {
    expect(() => decode(Uint8Array.from(b as number[]))).toThrow(re as RegExp);
  });
});

describe("other primitives", () => {
  it("BOOLEAN is 00 or FF only", () => {
    expect(readBoolean(decode(boolean(true)))).toBe(true);
    expect(() => readBoolean(decode(bytes(0x01, 0x01, 0x01)))).toThrow(/00 or FF/);
  });

  it("a key or signature BIT STRING has no unused bits", () => {
    expect(readBitStringBytes(decode(bitString(bytes(1, 2, 3))))).toEqual(bytes(1, 2, 3));
    expect(() => readBitStringBytes(decode(bytes(0x03, 0x02, 0x01, 0x00)))).toThrow(/unused bits/);
  });

  it("nests constructed elements", () => {
    const n = decode(seq(integer(1), seq(oid(OID.basicConstraints))));
    expect(n.children.length).toBe(2);
    expect(readOid(n.children[1].children[0])).toBe(OID.basicConstraints);
  });
});

describe("PEM (RFC 7468)", () => {
  it("round-trips", () => {
    const der = seq(integer(42));
    expect(pemBlocks(toPem("TEST", der), "TEST")).toEqual([der]);
  });

  it("refuses a block that is not base64", () => {
    expect(() => pemBlocks("-----BEGIN TEST-----\nAB*D\n-----END TEST-----\n", "TEST")).toThrow(/not base64/);
    expect(() => fromBase64("QUJD=")).toThrow(/not base64/);
  });
});

describe("every example of RFC 9881 Appendix C", () => {
  const all: [string, string][] = [
    ...Object.entries(PRIVATE_KEYS).flatMap(([s, f]) => Object.entries(f).map(([k, b64]) => [`${s} ${k} key`, b64] as [string, string])),
    ...Object.entries(PUBLIC_KEYS).map(([s, b64]) => [`${s} public key`, b64] as [string, string]),
    ...Object.entries(CERTIFICATES).map(([s, b64]) => [`${s} certificate`, b64] as [string, string]),
    ...INCONSISTENT.map((b64, i) => [`C.4 key ${i + 1}`, b64] as [string, string]),
  ];

  it("holds 18 of them", () => {
    expect(all.length).toBe(18);
  });

  it.each(all)("%s is read whole and re-encodes to the same bytes", (_name, b64) => {
    const der = fromBase64(b64);
    expect(reencode(decode(der))).toEqual(der);
  });
});
