/// <reference types="vite/client" />

/** The installed @noble/post-quantum version, injected by vite.config.ts. */
declare const __NOBLE_PQ_VERSION__: string;
/** The installed versions of the four @noble libraries a lab's CBOM names, injected by vite.config.ts. */
declare const __NOBLE_VERSIONS__: Record<"@noble/post-quantum" | "@noble/curves" | "@noble/hashes" | "@noble/ciphers", string>;
