import { useEffect, useRef, useState, type ComponentProps } from "react";
import Plot from "react-plotly.js";
import { PLOT_CONFIG } from "../lib/plotConfig";
import { whenIdle } from "../lib/whenIdle";

type PlotProps = ComponentProps<typeof Plot>;

/**
 * A chart that a run changes many times: it is drawn, and takes new data, in a task of its own when the browser is idle,
 * 0.2 s later at most. Four charts redrawn in one task held the page for 90 ms at every block, and the figure's motion with it.
 */
export default function LivePlot(props: PlotProps) {
  const [drawn, setDrawn] = useState<PlotProps | null>(null);
  const latest = useRef(props);
  const waiting = useRef(false);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  useEffect(() => {
    latest.current = props;
    if (waiting.current || props === drawn) return;
    waiting.current = true;
    whenIdle(() => { waiting.current = false; if (mounted.current) setDrawn(latest.current); });
  }, [props, drawn]);
  return drawn ? <Plot {...drawn} config={PLOT_CONFIG} /> : <div style={{ height: (props.layout as { height?: number } | undefined)?.height }} />;
}
