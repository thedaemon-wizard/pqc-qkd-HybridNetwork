import { lazy, type ComponentType } from "react";
import { useSearchParams } from "react-router";
import ErrorBoundary from "../components/ErrorBoundary";
import LazyPage from "../components/LazyPage";
import TabList, { TabPanel } from "../components/TabList";
import { STACK_TABS, tabOf } from "../lib/labMap";

/** What each tab of STACK_TABS (lib/labMap.ts) draws, by its id. Two of them bring a plotting library, so each is a file of its own. */
const TAB_PAGE: Record<string, ComponentType> = {
  status: lazy(() => import("./Overview")), topology: lazy(() => import("./Topology")), keys: lazy(() => import("./KeyFlow")),
  rounds: lazy(() => import("./Benchmarks")), rotation: lazy(() => import("./KeyRotation")),
  costs: lazy(() => import("./HybridCosts")), logs: lazy(() => import("./Console")),
};

/**
 * `/`: the running stack in seven tabs, four of which were pages of their own until
 * 2026-12-26. Each tab keeps its heading and its export toolbar.
 *
 * Only the open tab is mounted. Status asks the backend every 3 s, KME rounds every
 * second and Logs every 1.5 s, so a tab left mounted would keep asking for what nobody
 * sees.
 */
export default function RunningStack() {
  const open = tabOf(STACK_TABS, useSearchParams()[0]);
  const Page = TAB_PAGE[open.id];

  return (
    <div>
      <TabList name="stack" label="Running stack" tabs={STACK_TABS} />
      <TabPanel name="stack" id={open.id} open={open}>
        <ErrorBoundary key={open.id}><LazyPage><Page /></LazyPage></ErrorBoundary>
      </TabPanel>
    </div>
  );
}
