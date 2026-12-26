import { useRef, type ComponentType, type KeyboardEvent } from "react";
import { useSearchParams } from "react-router-dom";
import ErrorBoundary from "../components/ErrorBoundary";
import { colors } from "../lib/commonStyles";
import { tabAfterKey } from "../lib/disclosure";
import { KIND_BADGE, KIND_COLOR, KIND_MEANS, queryForStackTab, STACK_TABS, stackTabOf, type StackTab } from "../lib/labMap";
import Benchmarks from "./Benchmarks";
import Console from "./Console";
import KeyFlow from "./KeyFlow";
import Overview from "./Overview";
import Topology from "./Topology";

/** What each tab of STACK_TABS (lib/labMap.ts) draws, by its id. */
const TAB_PAGE: Record<string, ComponentType> = {
  status: Overview, topology: Topology, keys: KeyFlow, rounds: Benchmarks, logs: Console,
};

const PANEL_ID = "stack-panel";

/**
 * `/`: the running stack in five tabs, four of which were pages of their own until
 * 2026-12-26. Each tab keeps its heading and its export toolbar.
 *
 * Only the open tab is mounted. Status asks the backend every 3 s, KME rounds every
 * second and Logs every 1.5 s, so a tab left mounted would keep asking for what nobody
 * sees. The tab is in the address, and choosing one adds to the history, so Back goes
 * to the tab before, as it went to the page before.
 */
export default function RunningStack() {
  const [query, setQuery] = useSearchParams();
  const open = stackTabOf(query);
  const buttons = useRef<Record<string, HTMLButtonElement | null>>({});
  const pick = (t: StackTab) => { if (t !== open) setQuery(queryForStackTab(query, t)); };
  // The keys of a tab list: the arrows, Home and End open a tab and take focus to it.
  function onTabKey(e: KeyboardEvent<HTMLDivElement>) {
    const to = tabAfterKey(STACK_TABS, open, e.key);
    if (to === null) return;
    e.preventDefault();
    pick(to);
    buttons.current[to.id]?.focus();
  }
  const Page = TAB_PAGE[open.id];

  return (
    <div>
      <div role="tablist" aria-label="Running stack" onKeyDown={onTabKey}
           style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 16 }}>
        {STACK_TABS.map((t) => {
          const chosen = t === open;
          return (
            <button key={t.id} type="button" role="tab" id={`stack-tab-${t.id}`} ref={(el) => { buttons.current[t.id] = el; }}
                    aria-selected={chosen} aria-controls={chosen ? PANEL_ID : undefined} tabIndex={chosen ? 0 : -1}
                    onClick={() => pick(t)}
                    style={{ padding: "8px 14px", fontSize: 13, fontWeight: 600, borderRadius: 6, cursor: "pointer",
                             color: chosen ? "#fff" : colors.textSec,
                             background: chosen ? colors.active : "transparent",
                             border: `1px solid ${chosen ? colors.accent : colors.borderLt}` }}>
              {t.title}
              {/* Overview's badge in the navigation says "live"; a tab that is not says so itself. */}
              {t.kind !== "running stack" && (
                <>{" "}<span title={`${t.kind}: ${KIND_MEANS[t.kind]}`}
                             style={{ fontSize: 10, fontWeight: 400, padding: "0 6px", borderRadius: 8,
                                      border: `1px solid ${KIND_COLOR[t.kind]}` }}>{KIND_BADGE[t.kind]}</span></>
              )}
            </button>
          );
        })}
      </div>
      <div role="tabpanel" id={PANEL_ID} aria-labelledby={`stack-tab-${open.id}`}>
        <ErrorBoundary key={open.id}><Page /></ErrorBoundary>
      </div>
    </div>
  );
}
