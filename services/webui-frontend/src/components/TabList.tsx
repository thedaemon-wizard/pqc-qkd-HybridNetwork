import { useRef, type KeyboardEvent, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { colors } from "../lib/commonStyles";
import { tabAfterKey } from "../lib/disclosure";
import { KIND_BADGE, KIND_COLOR, KIND_MEANS, queryForTab, tabOf, type PageTab } from "../lib/labMap";

/**
 * The tabs of a page that is one address (`/`, /ca and /tls): the tab list, and the panel each
 * tab names. The open tab is in the address, which the page reads with `tabOf`, and
 * choosing one adds to the history, so Back goes to the tab before. `name` is the stem
 * of the ids that tie a tab to its panel.
 */
export default function TabList<T extends PageTab>({ name, label, tabs }: { name: string; label: string; tabs: readonly T[] }) {
  const [query, setQuery] = useSearchParams();
  const open = tabOf(tabs, query);
  const buttons = useRef<Record<string, HTMLButtonElement | null>>({});
  const pick = (t: T) => { if (t !== open) setQuery(queryForTab(tabs, query, t)); };
  // The keys of a tab list: the arrows, Home and End open a tab and take focus to it.
  function onTabKey(e: KeyboardEvent<HTMLDivElement>) {
    const to = tabAfterKey(tabs, open, e.key);
    if (to === null) return;
    e.preventDefault();
    pick(to);
    buttons.current[to.id]?.focus();
  }

  return (
    <div role="tablist" aria-label={label} onKeyDown={onTabKey}
         style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 16 }}>
      {tabs.map((t) => {
        const chosen = t === open;
        return (
          <button key={t.id} type="button" role="tab" id={`${name}-tab-${t.id}`} ref={(el) => { buttons.current[t.id] = el; }}
                  aria-selected={chosen} aria-controls={chosen ? `${name}-panel-${t.id}` : undefined} tabIndex={chosen ? 0 : -1}
                  onClick={() => pick(t)}
                  style={{ padding: "8px 14px", fontSize: 13, fontWeight: 600, borderRadius: 6, cursor: "pointer",
                           color: chosen ? "#fff" : colors.textSec,
                           background: chosen ? colors.active : "transparent",
                           border: `1px solid ${chosen ? colors.accent : colors.borderLt}` }}>
            {t.title}
            {/* Overview's badge in the navigation says "live"; a tab that is not says so itself. */}
            {t.kind && t.kind !== "running stack" && (
              <>{" "}<span title={`${t.kind}: ${KIND_MEANS[t.kind]}`}
                           style={{ fontSize: 10, fontWeight: 400, padding: "0 6px", borderRadius: 8,
                                    border: `1px solid ${KIND_COLOR[t.kind]}` }}>{KIND_BADGE[t.kind]}</span></>
            )}
          </button>
        );
      })}
    </div>
  );
}

/** The panel of the tab `id`, hidden while another tab is open. */
export function TabPanel({ name, id, open, children }: { name: string; id: string; open: PageTab; children: ReactNode }) {
  return (
    <div role="tabpanel" id={`${name}-panel-${id}`} aria-labelledby={`${name}-tab-${id}`} hidden={open.id !== id}>{children}</div>
  );
}
