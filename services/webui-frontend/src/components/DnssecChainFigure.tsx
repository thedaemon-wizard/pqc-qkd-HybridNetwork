import { KeyIcon, T, Way, type P } from "./archParts";
import { colors } from "../lib/commonStyles";
import { algorithmName, CHAIN_ZONES, SIGNED_IN, type Chain } from "../lib/dnssec/chain";
import { keyTag, rdataWire, type DnskeyRdata } from "../lib/dnssec/wire";

export const DNSSEC_CHAIN_SVG_ID = "dnssec-chain-svg";
const W = 960, H = 372, FRAME = 252, GAP = 34, LEFT = 118, BOX = { w: 176, h: 44 };
const Y = { ksk: 78, set: 162, zsk: 246, signed: 330 } as const;
const cx = (i: number) => LEFT + i * (FRAME + GAP) + FRAME / 2;

/**
 * /dnssec's chain of trust, one frame a zone, drawn from RFC 4033 section 2's definition of an authentication chain, as no RFC has a
 * figure of one: a DS leads to a KSK, the KSK signs the DNSKEY RRset, a ZSK in it signs the next DS or the answer. `reached` are
 * the links the validator has followed, `at` those of the step shown, `failed` whether that step was refused.
 */
export default function DnssecChainFigure({ chain, reached, at, failed, moving }: {
  chain: Chain; reached: readonly string[]; at: readonly string[]; failed: boolean; moving: boolean;
}) {
  const colourOf = (link: string) => (at.includes(link) ? (failed ? colors.danger : colors.accent) : reached.includes(link) ? colors.success : colors.borderLt);
  const link = (name: string, ps: readonly P[], says: string, [x, y]: P) => (
    <g key={name} data-link={name} data-state={at.includes(name) ? (failed ? "failed" : "now") : reached.includes(name) ? "followed" : "not yet"}>
      <Way ps={ps} colour={colourOf(name)} on={at.includes(name) || reached.includes(name)} moving={moving && at.includes(name)} dash={failed && at.includes(name) ? "3 5" : undefined} />
      <T x={x} y={y} size={11.5}>{says}</T>
    </g>
  );
  const box = (name: string, i: number, y: number, lines: readonly [string, string], from: string, key?: boolean) => (
    <g data-part={name} data-node={CHAIN_ZONES[i]}>
      <rect x={cx(i) - BOX.w / 2} y={y - BOX.h / 2} width={BOX.w} height={BOX.h} rx={6} fill={colors.panelBg} stroke={colourOf(from)} strokeWidth={at.includes(from) ? 2.6 : 1.5} />
      {key && <KeyIcon gap={false} x={cx(i) - BOX.w / 2 + 22} y={y} colour={colourOf(from)} />}
      <T x={cx(i) + (key ? 16 : 0)} y={y - 3} size={13} colour={colors.textPri} bold>{lines[0]}</T><T x={cx(i) + (key ? 16 : 0)} y={y + 14} size={11.5}>{lines[1]}</T>
    </g>
  );
  const said = (name: string, k: DnskeyRdata) => [`${name}, tag ${keyTag(rdataWire(k))}`, algorithmName(k.algorithm)] as const;
  return (
    <svg id={DNSSEC_CHAIN_SVG_ID} viewBox={`0 -22 ${W} ${H + 22}`} width="100%" style={{ display: "block", maxWidth: W }} role="img"
         aria-label="The chain of trust from a trust anchor over the root and example. to www.lab.example.; the steps are read out above">
      <T x={W / 2} y={-5} size={15} bold colour={colors.warn}>A model: three zones signed in this tab, and no query is sent</T>
      {CHAIN_ZONES.map((zone, i) => (
        <g key={zone} data-frame={zone}>
          <rect x={cx(i) - FRAME / 2} y={16} width={FRAME} height={H - 24} rx={12} fill="#0d1320" stroke={colors.borderLt} />
          <T x={cx(i)} y={38} size={14} colour={colors.textPri} bold>{i ? zone : ". (the root)"}</T>
        </g>
      ))}
      <g data-part="trust anchor">
        <rect x={6} y={Y.ksk - 26} width={90} height={52} rx={6} fill={colors.panelBg} stroke={colourOf("0 DS>KSK")} strokeWidth={1.5} strokeDasharray="5 3" />
        <T x={51} y={Y.ksk - 5} size={12.5} colour={colors.textPri} bold>trust anchor</T><T x={51} y={Y.ksk + 13} size={11.5}>{`tag ${chain.anchor.keyTag}`}</T>
      </g>
      {link("0 DS>KSK", [[96, Y.ksk], [cx(0) - BOX.w / 2, Y.ksk]], "digest", [cx(0) - BOX.w / 2 - 19, Y.ksk - 8])}
      {chain.keys.map(({ ksk, zsk }, i) => (
        <g key={CHAIN_ZONES[i]}>
          {link(`${i} KSK>DNSKEY RRset`, [[cx(i), Y.ksk + 22], [cx(i), Y.set - 22]], "signs", [cx(i) + 30, (Y.ksk + Y.set) / 2 + 3])}
          {link(`${i} DNSKEY RRset>ZSK`, [[cx(i), Y.set + 22], [cx(i), Y.zsk - 22]], "holds", [cx(i) + 30, (Y.set + Y.zsk) / 2 + 3])}
          {link(`${i} ZSK>signed`, [[cx(i), Y.zsk + 22], [cx(i), Y.signed - 22]], "signs", [cx(i) + 30, (Y.zsk + Y.signed) / 2 + 3])}
          {i < 2 && link(`${i + 1} DS>KSK`, [[cx(i) + BOX.w / 2, Y.signed], [cx(i) + (FRAME + GAP) / 2, Y.signed], [cx(i) + (FRAME + GAP) / 2, Y.ksk], [cx(i + 1) - BOX.w / 2, Y.ksk]],
            "digest", [cx(i + 1) - BOX.w / 2 - 19, Y.ksk - 8])}
          {box("KSK", i, Y.ksk, said("KSK", ksk), `${i} DS>KSK`, true)}
          {box("DNSKEY RRset", i, Y.set, ["DNSKEY RRset", "the KSK and the ZSK"], `${i} KSK>DNSKEY RRset`)}
          {box("ZSK", i, Y.zsk, said("ZSK", zsk), `${i} DNSKEY RRset>ZSK`, true)}
          {box("signed", i, Y.signed, [SIGNED_IN[i], i < 2 ? "a digest of the KSK below" : "the answer"], `${i} ZSK>signed`)}
        </g>
      ))}
    </svg>
  );
}
