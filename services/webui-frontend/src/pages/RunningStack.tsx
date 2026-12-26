import type { ComponentType } from "react";
import { useSearchParams } from "react-router-dom";
import ErrorBoundary from "../components/ErrorBoundary";
import TabList, { TabPanel } from "../components/TabList";
import { STACK_TABS, tabOf } from "../lib/labMap";
import Benchmarks from "./Benchmarks";
import Console from "./Console";
import KeyFlow from "./KeyFlow";
import Overview from "./Overview";
import Topology from "./Topology";

/** What each tab of STACK_TABS (lib/labMap.ts) draws, by its id. */
const TAB_PAGE: Record<string, ComponentType> = {
  status: Overview, topology: Topology, keys: KeyFlow, rounds: Benchmarks, logs: Console,
};

/**
 * `/`: the running stack in five tabs, four of which were pages of their own until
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
        <ErrorBoundary key={open.id}><Page /></ErrorBoundary>
      </TabPanel>
    </div>
  );
}
