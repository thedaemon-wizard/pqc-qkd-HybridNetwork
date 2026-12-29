/// <reference types="vite/client" />

/** The installed @noble/post-quantum version, injected by vite.config.ts. */
declare const __NOBLE_PQ_VERSION__: string;
/** The installed versions of the four @noble libraries a lab's CBOM names, injected by vite.config.ts. */
declare const __NOBLE_VERSIONS__: Record<"@noble/post-quantum" | "@noble/curves" | "@noble/hashes" | "@noble/ciphers", string>;

/** plotly.js types only its whole; these are the parts the charts are built from (vite.config.ts). */
declare module "plotly.js/lib/core" {
  const Plotly: { register(parts: unknown[]): void };
  export default Plotly;
}
declare module "plotly.js/lib/contour";
declare module "plotly.js/lib/sankey";
declare module "plotly.js/lib/surface";
