/**
 * Trust anchor IDs, patterns and certificate properties against draft-ietf-tls-trust-anchor-ids-08: its examples
 * (sections 4, 4.1, 5.3.1 and 7.3) and the test vectors of Appendix B and B.1 (checklist row 4.4h.21).
 */
import { describe, expect, it } from "vitest";
import { decode, fromBase64, hex } from "./der";
import {
  decodeCertificateProperties,
  decodePattern,
  RESERVED_PROPERTY_TYPE,
  decodeRequestedTrustAnchors,
  encodeCertificateProperties,
  encodePattern,
  encodeRequestedTrustAnchors,
  isTrustAnchorId,
  matchCandidate,
  patternContains,
  patternFromText,
  patternToText,
  readRelativeOid,
  taiChild,
  taiComponents,
  taiDer,
  taiFromDotted,
  taiName,
  taiNameString,
  taiToDotted,
} from "./tai";
import { APPENDIX_B, APPENDIX_B1, EMPTY_PROPERTIES, EXAMPLE_ID, EXAMPLE_NAME, PATTERN_EXAMPLE, PROPERTIES_EXAMPLE } from "./vectors/taiDraft08";

const fromHex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));

/** A component as Appendix B writes it in its notes: 99999, 2^64, (2^64-1) or (2^64+3). */
function noteComponent(c: string): bigint {
  const m = /^\(?2\^(\d+)([+-]\d+)?\)?$/.exec(c);
  if (m) return 2n ** BigInt(m[1]) + BigInt(m[2] ?? 0);
  if (!/^\d+$/.test(c)) throw new Error(`not a component: ${c}`);
  return BigInt(c);
}

describe("trust anchor IDs, -08 section 4", () => {
  it("32473.1 is 81fd5901 in binary and 0d0481fd5901 in DER", () => {
    const bin = taiFromDotted(EXAMPLE_ID.dotted);
    expect(hex(bin)).toBe(EXAMPLE_ID.binary);
    expect(hex(taiDer(bin))).toBe(EXAMPLE_ID.der);
    expect(taiToDotted(fromHex(EXAMPLE_ID.binary))).toBe(EXAMPLE_ID.dotted);
    expect(hex(readRelativeOid(decode(fromHex(EXAMPLE_ID.der))))).toBe(EXAMPLE_ID.binary);
  });

  it("section 4.1: its distinguished name is 1.3.6.1.5.5.7.25.3=#0d0481fd5901, one RDN of one attribute", () => {
    const bin = fromHex(EXAMPLE_ID.binary);
    expect(taiNameString(bin)).toBe(EXAMPLE_NAME);
    const name = decode(taiName(bin));
    expect(name.children).toHaveLength(1);
    expect(name.children[0].children).toHaveLength(1);
    const [type, value] = name.children[0].children[0].children;
    expect(hex(type.value)).toBe("2b060105050719" + "03");
    expect(hex(value.raw)).toBe(EXAMPLE_ID.der);
  });

  it("an ID is 1 to 32 bytes of minimally encoded components, and arbitrarily large components are exact", () => {
    expect(taiComponents(new Uint8Array(0))).toBe("a trust anchor ID is not empty");
    expect(taiComponents(fromHex("8081fd5901"))).toBe("a value is not minimally encoded");
    expect(taiComponents(fromHex("81fd59"))).toEqual([32473n]);
    expect(taiComponents(fromHex("81fd5981"))).toBe("a value is truncated");
    expect(isTrustAnchorId(new Uint8Array(33).fill(1))).toBe(false);
    expect(isTrustAnchorId(new Uint8Array(32).fill(1))).toBe(true);
    expect(() => taiFromDotted("32473.01")).toThrow(/dotted decimal/);
    expect(taiToDotted(taiFromDotted("32473.18446744073709551616"))).toBe("32473.18446744073709551616");
    expect(taiToDotted(taiChild(taiFromDotted("32473.1"), 0, 1))).toBe("32473.1.0.1");
  });
});

describe("trust anchor ID patterns, -08 section 5.3.1", () => {
  it("the example pattern has the byte string the section gives, and back", () => {
    const pairs = patternFromText(PATTERN_EXAMPLE.text);
    expect(hex(encodePattern(pairs))).toBe(PATTERN_EXAMPLE.bytes);
    const decoded = decodePattern(fromHex(PATTERN_EXAMPLE.bytes));
    expect(Array.isArray(decoded) && patternToText(decoded)).toBe(PATTERN_EXAMPLE.text);
  });

  it.each(PATTERN_EXAMPLE.contains.map((id) => [id]))("contains %s", (id) => {
    expect(patternContains(fromHex(PATTERN_EXAMPLE.bytes), taiFromDotted(id))).toBe(true);
  });

  it.each(PATTERN_EXAMPLE.doesNotContain.map((id) => [id]))("does not contain %s", (id) => {
    expect(patternContains(fromHex(PATTERN_EXAMPLE.bytes), taiFromDotted(id))).toBe(false);
  });

  const cases = APPENDIX_B.flatMap((g) => g.ids.map((id) => [`${g.patternText} ${g.contained ? "contains" : "does not contain"} ${id.note}`, g, id] as const));
  it.each(cases)("Appendix B: %s", (_, g, id) => {
    expect(patternContains(fromHex(g.pattern), fromHex(id.hex))).toBe(g.contained);
    // Where the note is an ID, the hex is that ID's encoding; an "invalid ID" is not an ID at all.
    const dotted = id.note.split(",")[0];
    if (dotted.startsWith("invalid ID")) {
      expect(isTrustAnchorId(fromHex(id.hex))).toBe(false);
    } else {
      expect(taiComponents(fromHex(id.hex))).toEqual(dotted.split(".").map(noteComponent));
    }
  });

  it("Appendix B's second pattern is 32473.{2^64+1 - 2^64+3}", () => {
    const pattern = APPENDIX_B.find((g) => g.patternText.includes("2^64+1"))!;
    const pairs = decodePattern(fromHex(pattern.pattern));
    expect(pairs).toEqual([{ min: 32473n, max: 32473n }, { min: 2n ** 64n + 1n, max: 2n ** 64n + 3n }]);
    expect(hex(encodePattern(pairs as never))).toBe(pattern.pattern);
  });

  it.each(APPENDIX_B1.map((x) => [`${x.pattern}: ${x.why}`, x] as const))("Appendix B.1: %s", (_, x) => {
    expect(patternContains(fromHex(x.pattern), fromHex(x.id))).toBe(false);
    expect(typeof decodePattern(fromHex(x.pattern))).toBe("string");
  });
});

describe("matching a candidate path, -07 section 5.3", () => {
  const path = { id: taiFromDotted("32473.1"), groups: [encodePattern(patternFromText("32473.3.{42-}.{100-200}"))] };

  it("matches on the path's ID, or on an ID one of its group patterns contains", () => {
    expect(matchCandidate(path, [taiFromDotted("32473.1")])?.by).toBe("id");
    expect(matchCandidate(path, [taiFromDotted("2187.9"), taiFromDotted("32473.3.42.150")])?.by).toBe("group");
    expect(matchCandidate(path, [taiFromDotted("32473.3.41.150"), taiFromDotted("32473.2")])).toBeNull();
    expect(matchCandidate(path, [])).toBeNull();
  });

  it("RequestedTrustAnchorList round-trips, may be empty, and refuses an ID longer than 32 bytes", () => {
    const ids = [taiFromDotted("32473.1"), taiFromDotted("32473.3.42.150")];
    const data = encodeRequestedTrustAnchors(ids);
    expect(hex(data)).toBe("000d" + "0481fd5901" + "0781fd59032a8116");
    expect(decodeRequestedTrustAnchors(data).map(hex)).toEqual(ids.map(hex));
    expect(hex(encodeRequestedTrustAnchors([]))).toBe("0000");
    expect(() => decodeRequestedTrustAnchors(fromHex("0022" + "21" + "01".repeat(33)))).toThrow(/1 to 32 bytes/);
    expect(() => decodeRequestedTrustAnchors(fromHex("000300"))).toThrow();
  });
});

describe("certificate properties, -08 section 7", () => {
  it("section 7.3's example decodes to its ID and its two group patterns, nothing else, and re-encodes byte for byte", () => {
    const data = fromBase64(PROPERTIES_EXAMPLE.base64);
    const props = decodeCertificateProperties(data);
    expect(taiToDotted(props.id!)).toBe(PROPERTIES_EXAMPLE.id);
    expect(props.groups!.map((g) => patternToText(decodePattern(g) as never))).toEqual(PROPERTIES_EXAMPLE.groups);
    expect(props.others).toBeUndefined();
    expect(hex(encodeCertificateProperties(props))).toBe(hex(data));
  });

  it("section 7.3's empty list: a path with no properties is AAA=, both ways", () => {
    expect(decodeCertificateProperties(fromBase64(EMPTY_PROPERTIES))).toEqual({});
    expect(hex(encodeCertificateProperties({}))).toBe(hex(fromBase64(EMPTY_PROPERTIES)));
  });

  it("keeps the reserved type 2 aside, with or without data, acts on nothing in it, and writes it back unchanged", () => {
    const id = taiFromDotted("32473.1");
    // -07's example: the same list with -07's trust_anchor_negotiation property (type 2, empty) at its end.
    const older = fromHex(hex(fromBase64(PROPERTIES_EXAMPLE.base64)).replace(/^0026/, "002a") + "00020000");
    const props = decodeCertificateProperties(older);
    expect(RESERVED_PROPERTY_TYPE).toBe(2);
    expect(taiToDotted(props.id!)).toBe(PROPERTIES_EXAMPLE.id);
    expect(props.others).toEqual([{ type: 2, data: new Uint8Array(0) }]);
    expect(hex(encodeCertificateProperties(props))).toBe(hex(older));
    // With data, as a later document might give it: still kept, still not acted on, not refused.
    const withData = encodeCertificateProperties({ id, others: [{ type: 2, data: fromHex("00") }] });
    expect(decodeCertificateProperties(withData).others).toEqual([{ type: 2, data: fromHex("00") }]);
  });

  it("refuses unsorted or repeated types, an empty pattern list and bytes left over", () => {
    const id = taiFromDotted("32473.1");
    const prop = (type: number, data: string) => fromHex(type.toString(16).padStart(4, "0") + (data.length / 2).toString(16).padStart(4, "0") + data);
    const list = (...props: Uint8Array[]) => {
      const body = props.reduce((a, p) => Uint8Array.from([...a, ...p]), new Uint8Array(0));
      return Uint8Array.from([body.length >> 8, body.length & 0xff, ...body]);
    };
    expect(() => decodeCertificateProperties(list(prop(2, ""), prop(0, hex(id))))).toThrow(/not sorted/);
    expect(() => decodeCertificateProperties(list(prop(0, hex(id)), prop(0, hex(id))))).toThrow(/twice/);
    expect(() => decodeCertificateProperties(list(prop(1, "0000")))).toThrow(/no pattern/);
    expect(() => decodeCertificateProperties(Uint8Array.from([...list(prop(2, "")), 0]))).toThrow(/left after/);
    expect(() => decodeCertificateProperties(list(prop(0, "80")))).toThrow(/trust_anchor_id/);
    // A type -08 does not define is kept, and does not stop the rest being read.
    expect(decodeCertificateProperties(list(prop(0, hex(id)), prop(7, "abcd"))).others).toEqual([{ type: 7, data: fromHex("abcd") }]);
  });
});
