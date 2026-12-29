import { colors } from "../../lib/commonStyles";
import { slotLines, type ChainBox, type ChainFigure, type ChainStep } from "../../lib/replay/pkiSteps";
import { replayLine, shownUpTo } from "../../lib/replay/replay";

/**
 * `/pki`'s chain, drawn as `lib/replay/pkiSteps.ts` places it and lit by its steps (docs/lab-diagrams-design.md
 * sections 2 and 6): the two keys and the two certificates, field by field, each check's ticks under its
 * certificate, a line that says the step shown, and a dashed box for what CI checks.
 *
 * A part no step has made yet is faint. The step shown outlines the parts it reads: in the accent colour, in red
 * where its check fails, in amber where a way of breaking the chain changed them, which stay marked after. A pointer
 * stands at the first of them. With motion allowed, the pointer glides from part to part and the outlines fade; with
 * "reduce motion" asked for, nothing glides or fades and each step shows at once (`reducedMotion`, from
 * `usePrefersReducedMotion`). Both move by CSS transitions alone, so a tab that is left keeps no timer or frame.
 *
 * The figure's text alternative is its name and the step shown, in the words of the replay's line, so it changes
 * with the step.
 */
export default function ChainSvg({ id, title, figure: f, steps, cursor: asked, reducedMotion }: {
  id: string;
  title: string;
  figure: ChainFigure;
  steps: readonly ChainStep[];
  cursor: number;
  reducedMotion: boolean;
}) {
  const cursor = shownUpTo(steps, asked);
  const now = cursor >= 0 ? steps[cursor] : undefined;
  const madeAt = new Map<string, number>();
  steps.forEach((s, i) => s.lights.forEach((l) => { if (!madeAt.has(l)) madeAt.set(l, i); }));
  const made = (part: string) => (madeAt.get(part) ?? Infinity) <= cursor;
  const brokenAt = steps.findIndex((s) => s.changes);
  const changed = new Set(brokenAt >= 0 && cursor >= brokenAt ? steps[brokenAt].changes : []);
  const stopAt = steps.findIndex((s) => s.failure);
  const reads = new Set(now ? (now.changes ?? now.reads) : []);
  const tone = !now ? colors.accent : now.check && !now.check.ok ? colors.danger : now.changes ? colors.warn : colors.accent;
  const byId = new Map(f.boxes.map((b) => [b.id, b]));
  const first = now ? [...(now.changes ?? []), ...now.reads].find((p) => byId.has(p)) : undefined;
  const pointer = first ? byId.get(first)!.pointer : null;
  const motion = (what: string) => (reducedMotion ? "none" : what);
  const label = `${title}. ${replayLine(steps, { count: steps.length, cursor: asked, playing: false })}`;

  const fill: Record<ChainBox["kind"], string> = {
    key: colors.active, cert: colors.panelBg, tbs: "none", row: colors.panelDark, half: colors.active,
  };
  const box = (b: ChainBox) => {
    const on = made(b.id);
    return (
      <g key={b.id} data-part={b.id} data-made={on} opacity={on ? 1 : 0.22}>
        <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={b.kind === "cert" ? 8 : b.kind === "row" || b.kind === "half" ? 3 : 6}
              fill={fill[b.kind]} stroke={b.kind === "row" || b.kind === "tbs" ? colors.border : colors.borderLt} strokeWidth={1} />
        {b.texts.map((t, i) => (
          <text key={i} x={t.x} y={t.y} textAnchor={t.anchor} fontSize={t.size} fontWeight={t.weight}
                fill={!on ? colors.textMute : t.muted ? colors.textMute : t.weight ? colors.textPri : colors.textSec}>{t.text}</text>
        ))}
      </g>
    );
  };

  const lines = slotLines(f, now);
  const failed = !!now && ((now.check && !now.check.ok) || !!now.failure);

  return (
    <svg id={id} viewBox={`0 0 ${f.width} ${f.height}`} width="100%" role="img" aria-label={label}
         data-cursor={cursor} data-layout={f.narrow ? "narrow" : "wide"}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8, maxWidth: f.narrow ? 460 : undefined,
                  margin: f.narrow ? "0 auto" : undefined }}>
      <text x={f.header.x} y={f.header.y} fontSize={f.font.title} fontWeight={700} fill={colors.textPri}>{f.header.text}</text>

      {f.edges.map((e) => {
        const on = made(e.id);
        const stroke = on ? colors.textSec : colors.borderLt;
        const [x2, y2] = e.points[e.points.length - 1];
        const [x1, y1] = e.points[e.points.length - 2];
        const len = Math.hypot(x2 - x1, y2 - y1) || 1;
        const ux = (x2 - x1) / len;
        const uy = (y2 - y1) / len;
        const head = `M ${x2} ${y2} L ${x2 - ux * 8 - uy * 4.5} ${y2 - uy * 8 + ux * 4.5} L ${x2 - ux * 8 + uy * 4.5} ${y2 - uy * 8 - ux * 4.5} Z`;
        const line = e.points.map(([x, y], i) => (i === e.points.length - 1 ? [x - ux * 7, y - uy * 7] : [x, y]));
        return (
          <g key={e.id} data-edge={e.id} data-made={on} opacity={on ? 1 : 0.22}>
            <polyline points={line.map(([x, y]) => `${x},${y}`).join(" ")} fill="none" stroke={stroke} strokeWidth={1.4} />
            <path d={head} fill={stroke} />
            {e.label && <text x={e.label.x} y={e.label.y} textAnchor={e.label.anchor} fontSize={f.font.value}
                              fill={on ? colors.textSec : colors.textMute}>{e.label.text}</text>}
          </g>
        );
      })}

      {f.boxes.filter((b) => b.kind === "cert" || b.kind === "tbs").map(box)}
      {f.boxes.filter((b) => b.kind === "key" || b.kind === "row").map(box)}
      {f.boxes.filter((b) => b.kind === "half").map(box)}

      {f.boxes.filter((b) => changed.has(b.id)).map((b) => (
        <rect key={`changed-${b.id}`} data-changed={b.id} x={b.x - 3} y={b.y - 3} width={b.w + 6} height={b.h + 6} rx={5}
              fill="none" stroke={colors.warn} strokeWidth={1.4} strokeDasharray="4 3" />
      ))}

      {f.ticks.map((t) => {
        let done = 0;
        const cells = Array.from({ length: t.count }, (_, k) => {
          const at = steps.findIndex((s) => s.tick?.who === t.who && s.tick.index === k);
          const shown = at >= 0 && at <= cursor;
          if (shown) done += 1;
          const state = shown ? (steps[at].check!.ok ? "pass" : "fail")
            : at < 0 && stopAt >= 0 && cursor >= stopAt ? "not run" : "pending";
          const x = t.x + k * t.pitch;
          return (
            <g key={k} data-tick={`${t.who}:${k}`} data-state={state}>
              <rect x={x} y={t.y} width={t.size} height={t.size} rx={2}
                    fill={state === "pass" ? colors.success : state === "fail" ? colors.danger : "none"}
                    stroke={state === "pending" ? colors.borderLt : state === "not run" ? colors.textMute : "none"}
                    strokeDasharray={state === "not run" ? "2 2" : undefined} opacity={state === "pending" ? 0.6 : 1} />
              {state === "fail" && <path d={`M${x + 2} ${t.y + 2}l${t.size - 4} ${t.size - 4}m0 ${4 - t.size}l${4 - t.size} ${t.size - 4}`} stroke={colors.bg} strokeWidth={2} />}
              {at === cursor && <rect x={x - 2} y={t.y - 2} width={t.size + 4} height={t.size + 4} rx={3} fill="none"
                                      stroke={state === "fail" ? colors.danger : colors.accent} strokeWidth={1.5} />}
            </g>
          );
        });
        return (
          <g key={t.who} data-ticks={t.who}>
            {cells}
            <text x={t.caption.x} y={t.caption.y} fontSize={f.font.value} fill={colors.textMute}>{`${done} of ${t.count} checks`}</text>
          </g>
        );
      })}

      <rect x={f.ci.x} y={f.ci.y} width={f.ci.w} height={f.ci.h} rx={6} fill="none" stroke={colors.textMute} strokeDasharray="5 4" />
      <text x={f.ci.x + 10} y={f.ci.y + 17} fontSize={f.font.label} fontWeight={700} fill={colors.textSec}>{f.ci.title}</text>
      {f.ci.lines.map((line, k) => (
        <text key={k} x={f.ci.x + 10} y={f.ci.y + 17 + (k + 1) * f.ci.lineH} fontSize={f.font.value} fill={colors.textMute}>{line}</text>
      ))}

      {/* What the step shown reads: every part has its outline, shown or not, so that a change of step can fade. */}
      {f.boxes.map((b) => (
        <rect key={`reads-${b.id}`} data-moves="outline" data-reads={b.id} data-on={reads.has(b.id)}
              x={b.x - 2} y={b.y - 2} width={b.w + 4} height={b.h + 4} rx={5} fill="none" stroke={tone} strokeWidth={2}
              style={{ opacity: reads.has(b.id) ? 1 : 0, transition: motion("opacity 200ms ease-out") }} />
      ))}
      <g data-moves="pointer" data-at={first ?? ""}
         style={{ transform: `translate(${pointer?.[0] ?? 0}px, ${pointer?.[1] ?? 0}px)`, opacity: pointer ? 1 : 0,
                  transition: motion("transform 320ms ease-in-out, opacity 200ms ease-out") }}>
        <path d="M 0 -5 L 7 0 L 0 5 Z" fill={tone} />
      </g>

      {/* Last in the figure, so that what changes with the step is also where the figure ends. */}
      <g data-slot={now ? (failed ? "failed" : "shown") : "before"}>
        <rect x={f.slot.x} y={f.slot.y} width={f.slot.w} height={f.slot.h} rx={6} fill={colors.panelBg}
              stroke={failed ? colors.danger : colors.borderLt} />
        {lines.map((l, k) => (
          <text key={k} x={f.slot.x + 10} y={f.slot.y + 6 + (k + 1) * f.slot.lineH - 3}
                fontSize={l.muted ? f.font.value : f.font.title} fontWeight={l.muted ? undefined : 600}
                fill={l.muted ? colors.textMute : failed ? colors.danger : colors.textPri}>{l.text}</text>
        ))}
      </g>
    </svg>
  );
}
