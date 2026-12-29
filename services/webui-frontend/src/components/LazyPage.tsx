import { Suspense, type ReactNode } from "react";
import { colors } from "../lib/commonStyles";

/** Holds the place of a page or a tab whose file is still on its way. */
export default function LazyPage({ children }: { children: ReactNode }) {
  return <Suspense fallback={<p role="status" style={{ color: colors.textMute }}>Loading the page…</p>}>{children}</Suspense>;
}
