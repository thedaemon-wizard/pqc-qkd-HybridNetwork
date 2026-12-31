import { useMemo, useState } from "react";
import { KeyIcon, LockIcon, T, Way } from "./archParts";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { colors } from "../lib/commonStyles";
import { IKE_RECORD, IKE_ROWS, ikeSteps, LATER, readable, readableLine, SECRETS, type IkeRow, type MessageRow, type Secret } from "../lib/rotation/ikeMessages";
import { FIGURE_MIN_PX } from "../lib/layout";

export const IKE_MESSAGES_SVG_ID = "ike-messages-svg";
const W = 860, A = 70, B = 790, TOP = 54, MID = (A + B) / 2;
const height = (r: IkeRow) => (r.kind === "message" ? 56 : 50);
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;
const Lock = ({ x, y, on }: { x: number; y: number; on: boolean }) => <g transform={`translate(${x} ${y}) scale(0.62)`}><LockIcon x={0} y={0} colour={colors.success} on={on} /></g>;
const by = (s: readonly Secret[]) => (s.length ? s.map((x) => SECRETS[x]).join(" + ") : "nothing");

function Figure({ cursor, playing, known }: { cursor: number; playing: boolean; known: readonly Secret[] }) {
  const tops = IKE_ROWS.map((_, i) => TOP + IKE_ROWS.slice(0, i).reduce((n, r) => n + height(r), 0));
  const H = TOP + IKE_ROWS.reduce((n, r) => n + height(r), 0) + 8;
  return (
    <svg id={IKE_MESSAGES_SVG_ID} viewBox={`0 -22 ${W} ${H + 22}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label="The six IKE messages of a rotation with their payloads, the keys derived between them and what protects each">
      <T x={W / 2} y={-5} size={15} bold colour={colors.warn}>{`Payloads as strongSwan ${IKE_RECORD.strongswan} logged them on ${IKE_RECORD.measured}; no key is computed here`}</T>
      {([["Alice, initiator", A], ["Bob, responder", B]] as const).map(([name, x]) => (
        <g key={name}><T x={x} y={24} size={13} colour={colors.textPri} bold>{name}</T><path d={`M${x} 34V${H - 8}`} stroke={colors.borderLt} /></g>
      ))}
      {IKE_ROWS.map((r, i) => {
        const y = tops[i], on = i === cursor, open = r.kind !== "keys" && readable(r.under, known);
        const colour = open ? colors.danger : colors.success;
        return (
          <g key={r.id} data-row={r.id} data-open={r.kind === "keys" ? undefined : open} opacity={i <= cursor ? 1 : 0.3}>
            {on && <rect x={0} y={y} width={W} height={height(r)} fill={colors.active} opacity={0.7} />}
            {r.kind === "keys" && <>
              <rect x={A - 40} y={y + 6} width={B - A + 80} height={height(r) - 12} rx={8} fill={colors.panelBg} stroke={colors.qkd} strokeWidth={on ? 2 : 1.2} />
              <KeyIcon x={A - 14} y={y + height(r) / 2} colour={colors.qkd} gap={false} />
              <T x={MID} y={y + 22} size={13} colour={colors.textPri}>{r.formula}</T><T x={MID} y={y + 38} size={12}>{`from ${by(r.from)}`}</T>
            </>}
            {r.kind === "message" && <>
              <Way ps={r.from === "a" ? [[A, y + 40], [B, y + 40]] : [[B, y + 40], [A, y + 40]]} colour={on ? colors.accent : colors.textSec} on={on} moving={playing} />
              <T x={MID} y={y + 18} size={13} colour={colors.textPri} bold>{r.exchange}</T>
              <T x={MID} y={y + 34} size={12.5} colour={colors.textPri}>{r.payloads.join("  ")}</T>
              {r.under.length > 0 && !open && <Lock x={A + 28} y={y + 23} on={on} />}
              <T x={A + 78} y={y + 28} size={12} colour={r.under.length ? colour : colors.textSec}>{open && r.under.length ? "readable" : r.under.length ? "encrypted" : "in the clear"}</T>
            </>}
            {r.kind === "traffic" && <>
              <rect x={A} y={y + 10} width={B - A} height={30} rx={15} fill={colors.panelBg} stroke={colour} strokeWidth={2} />
              {!open && <Lock x={A + 28} y={y + 25} on={on} />}
              <T x={MID} y={y + 30} size={13} colour={colors.textPri}>{`${r.label}: ${open ? "readable" : `encrypted, keys from ${by(r.under)}`}`}</T>
            </>}
          </g>
        );
      })}
    </svg>
  );
}

/** `/?tab=rotation`, the IPsec lane: what the rotation's IKE messages carry and which secrets protect them (checklist row 4.3.30). */
export default function IkeMessagesPanel({ narrow }: { narrow: boolean }) {
  const steps = useMemo(ikeSteps, []);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const [later, setLater] = useState(LATER[0].id);
  const known = LATER.find((l) => l.id === later)!.known;
  const messages = IKE_ROWS.filter((r): r is MessageRow => r.kind === "message");
  const rows = () => IKE_ROWS.map((r) => ({ listener_learns: known.map((s) => SECRETS[s]).join(" + ") || "nothing", row: r.label, from: r.kind === "message" ? (r.from === "a" ? "Alice" : "Bob") : "", payloads: r.kind === "message" ? [...r.payloads, ...r.notes].join(" ") : r.kind === "keys" ? r.formula : "",
    secrets: (r.kind === "keys" ? r.from : r.under).map((s) => SECRETS[s]).join(" + "), readable: r.kind === "keys" ? "" : readable(r.under, known) }));
  return (
    <Panel title="Inside the six IKE messages" style={{ marginTop: 12 }}>
      <p style={{ ...text, margin: "0 0 8px" }}>
        The payloads are the running configuration&apos;s, read from strongSwan {IKE_RECORD.strongswan}&apos;s log, the same in {IKE_RECORD.rotations} rotations
        on {IKE_RECORD.measured}. The keys between them are the standards&apos;: RFC 7296, RFC 9370, RFC 9242 and RFC 8784. None is computed here.
      </p>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the messages" />
      <label style={{ ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", margin: "8px 0" }}>A listener kept every packet and later learns
        <select value={later} onChange={(e) => setLater(e.target.value)} style={{ minWidth: 0, maxWidth: "100%" }}>{LATER.map((l) => <option key={l.id} value={l.id}>{l.label}</option>)}</select>
      </label>
      <p role="status" style={{ ...text, color: colors.textPri, margin: "0 0 8px" }}>{readableLine(known)}</p>
      <ScrollRegion aria-label="The IKE messages, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX }}><Figure cursor={state.cursor} playing={state.playing} known={known} /></div>
      </ScrollRegion>
      <p style={{ ...text, margin: "8px 0" }}>
        The names are strongSwan&apos;s: No is the nonce, N(IKE_INT_SUP) the support of IKE_INTERMEDIATE, N(USE_PPK) that of a PPK, N(PPK_ID) the PPK&apos;s name. Left out of the
        figure are the other notifications: {[...new Set(messages.flatMap((m) => m.notes))].join(", ")}. ML-KEM&apos;s own two payloads are public values:
        reading them does not give its secret. The PPK is made of two secrets, the QKD key and arnika&apos;s own exchange with ML-KEM-1024 and P-384, so
        that knowing one of them does not give it.
      </p>
      <ExportToolbar name="ike-messages" logProvider={() => replayLog("the messages", steps, state)} pngTargetSelector={`#${IKE_MESSAGES_SVG_ID}`} csvProvider={rows}
                     jsonProvider={() => ({ ...IKE_RECORD, later_known: known.map((s) => SECRETS[s]), rows: rows() })} />
    </Panel>
  );
}
