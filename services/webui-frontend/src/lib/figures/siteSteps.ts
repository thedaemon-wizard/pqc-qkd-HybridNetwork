import type { ReplayStep } from "../replay/replay";

/** The three steps of ETSI GS QKD 014 V1.1.1, Fig. 2, as this stack takes them (docs/vici-ppk.md; submodules/arnika). */
export const SITE_STEPS: readonly ReplayStep[] = [
  { label: "Get key", text: "Alice's arnika, the master SAE in this stack, asks her KME for a key (enc_keys). The KME answers with a key and its key_ID.", lights: ["Get key", "KME A>SAE A"] },
  { label: "Key ID notification", text: "She sends Bob's arnika the key_ID, not the key, over UDP. The standard leaves this step to the applications.", lights: ["Key ID notification"] },
  { label: "Get key with key IDs", text: "Bob's arnika, the slave SAE, asks his own KME for the key with that key_ID (dec_keys). Both ends now hold the same key.", lights: ["Get key with key IDs", "KME B>SAE B"] },
];
