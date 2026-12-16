import Button from "../Button";
import { colors } from "../../lib/commonStyles";
import { REPLAY_SPEEDS, replayLine, type ReplayAction, type ReplayState, type ReplayStep } from "../../lib/replay/replay";

/**
 * Play or Pause, Step, Reset and a speed for a replay, and one line that says the step
 * reached. The line is a polite live region, so the figure is not the only place it is said.
 */
export default function ReplayControls({ steps, state, dispatch, stepMs, setStepMs, what }: {
  steps: readonly ReplayStep[];
  state: ReplayState;
  dispatch: (a: ReplayAction) => void;
  stepMs: number;
  setStepMs: (ms: number) => void;
  /** What is replayed, for the controls' names ("the handshake"). */
  what: string;
}) {
  return (
    <div style={{ marginBottom: 8 }}>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
        <Button size="sm" onClick={() => dispatch({ type: state.playing ? "pause" : "play" })}
                title={state.playing ? `Pause the replay of ${what}` : `Play ${what} step by step`}>
          {state.playing ? "Pause" : "Play"}
        </Button>
        <Button size="sm" variant="secondary" onClick={() => dispatch({ type: "step" })}
                title={`Show the next step of ${what}`}>
          Step
        </Button>
        <Button size="sm" variant="ghost" onClick={() => dispatch({ type: "reset" })} disabled={state.cursor < 0}
                title={`Reset the replay of ${what} to before its first step`}>
          Reset
        </Button>
        <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center" }}>
          Speed
          <select aria-label="Replay speed" value={stepMs} onChange={(e) => setStepMs(Number(e.target.value))}>
            {REPLAY_SPEEDS.map((s) => <option key={s.ms} value={s.ms}>{s.label}</option>)}
          </select>
        </label>
      </div>
      <p aria-live="polite" data-replay-line={what} style={{ fontSize: 12, color: colors.textSec, margin: "6px 0 0" }}>{replayLine(steps, state)}</p>
    </div>
  );
}
