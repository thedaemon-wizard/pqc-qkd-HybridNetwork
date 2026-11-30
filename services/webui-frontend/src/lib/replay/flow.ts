/**
 * Where a flow figure puts its parts (docs/lab-diagrams-design.md section 7): boxes, the
 * arrows between them, and the slots where each step's result is written. A page's steps
 * module places them; `src/components/replay/FlowSvg.tsx` draws them.
 */
export interface FlowNode { id: string; x: number; y: number; w: number; h: number; title: string; sub?: string }
export interface FlowEdge {
  id: string;
  x1: number; y1: number; x2: number; y2: number;
  label?: string; labelX?: number; labelY?: number; anchor?: "start" | "middle" | "end";
  dashed?: boolean;
}
export interface FlowSlot { id: string; x: number; y: number; w: number }
