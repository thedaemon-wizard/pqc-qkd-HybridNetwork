/**
 * A replay of what a page computed, one step at a time (docs/lab-diagrams-design.md).
 *
 * A page computes its whole run first; its figure then shows the run's steps up to a
 * cursor. The state is kept by a pure reducer, so what Play, Pause, Step and Reset do is
 * tested without a browser; `src/components/replay/useReplay.ts` adds the timer.
 */

/** One step of a run, as the figure draws it and as one line of text says it. */
export interface ReplayStep {
  /** A few words for the figure. */
  label: string;
  /** One sentence, which the page reads out when the step is reached. */
  text: string;
  /** The lane that acts in this step, when it sends nothing. */
  actor?: string;
  /** A message the step sends from one lane to another. */
  /** `sealed`: the traffic keys TLS encrypts it with; its size is the one before that. */
  message?: { from: string; to: string; name: string; detail?: string; sealed?: "handshake" | "application" };
  /** The cells of the figure's side panel that this step lights, as `row:column`. */
  lights: string[];
  /** A check made in this step, and whether it passed. */
  check?: { name: string; ok: boolean };
  /** Where the run stopped: the message whose check failed, who stopped, and why. */
  failure?: { message: string; from: string; by: string; alert: string; why: string };
}

export interface ReplayState {
  count: number;
  /** The last step shown; -1 shows none. */
  cursor: number;
  playing: boolean;
}

export type ReplayAction =
  | { type: "load"; count: number }
  | { type: "play" }
  | { type: "pause" }
  | { type: "step" }
  | { type: "reset" }
  | { type: "tick" };

/** A new run is shown whole, so the page and its PNG show every step before anyone presses Play. */
export const initialReplay = (count: number): ReplayState => ({ count, cursor: count - 1, playing: false });

export function replay(state: ReplayState, action: ReplayAction): ReplayState {
  const last = state.count - 1;
  switch (action.type) {
    case "load":
      return initialReplay(action.count);
    case "play": {
      if (state.count === 0) return state;
      // From the end (or from nothing), Play starts again at the first step.
      const cursor = state.cursor >= last ? 0 : state.cursor + 1;
      return { ...state, cursor, playing: cursor < last };
    }
    case "tick": {
      if (!state.playing) return state;
      const cursor = Math.min(state.cursor + 1, last);
      return { ...state, cursor, playing: cursor < last };
    }
    case "pause":
      return { ...state, playing: false };
    case "step":
      if (state.count === 0) return state;
      return { ...state, playing: false, cursor: state.cursor >= last ? 0 : state.cursor + 1 };
    case "reset":
      return { ...state, playing: false, cursor: -1 };
  }
}

/** The replay's speeds, in milliseconds per step. */
export const REPLAY_SPEEDS = [
  { label: "Slow", ms: 1400 },
  { label: "Normal", ms: 800 },
  { label: "Fast", ms: 350 },
] as const;
export const DEFAULT_REPLAY_MS = 800;

/** What the page reads out for the state: the step reached, or what to press. */
export function replayLine(steps: readonly ReplayStep[], state: ReplayState): string {
  const at = shownUpTo(steps, state.cursor);
  if (at < 0) return "Before the first step: press Play or Step.";
  return `Step ${at + 1} of ${steps.length}: ${steps[at].text}${steps[at].message?.sealed ? ` TLS encrypts it with the sender's ${steps[at].message.sealed} traffic key.` : ""}`;
}

/** The cursor, kept inside the steps it is read against (a cursor of a longer run shows this run whole). */
export function shownUpTo(steps: readonly ReplayStep[], cursor: number): number {
  return Math.min(cursor, steps.length - 1);
}

/** The replay as text, for the file that Logs saves: what it is, the steps shown so far, what each lights, and how the figure is drawn. */
export function replayLog(what: string, steps: readonly ReplayStep[], state: ReplayState, drawn: "flat" | "in three dimensions" = "flat"): string {
  const at = shownUpTo(steps, state.cursor);
  return ["# The steps this page's figure plays; not a log of the running stack",
    steps.length ? `Replay of ${what}: ${at + 1} of ${steps.length} steps shown` : `Replay of ${what}: nothing to play yet`, `The figure is drawn ${drawn}`,
    ...steps.slice(0, at + 1).map((s, i) => `Step ${i + 1}: ${s.text}${s.lights.length ? ` [lit: ${s.lights.join(", ")}]` : ""}`)].join("\n");
}
