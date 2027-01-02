import record from "./opensslWords.json";
import { readExchange } from "./ownChain";

/** What the openssl of each system writes of one server that takes X25519MLKEM768, asked by tools/shipped-pairs/words.py, which a scheduled job runs again every week (checklist row 4.4m.13). */
export const WORDS: { measured: string; systems: Record<string, { openssl: string; writes: string[] }> } = record;

/** What those lines are worth, as the box for a reader's own text reads them. */
export function worth(writes: readonly string[]): { tone: "good" | "weak" | "bad"; says: string } {
  const x = readExchange(writes.join("\n"));
  if (!x?.group) return { tone: "weak", says: "Nothing of the key exchange" };
  if (x.tone === "good") return { tone: "good", says: "Post-quantum" };
  return { tone: "weak", says: x.tone === "weak" ? "Not post-quantum: this version has none to offer" : "Not post-quantum: this system's settings leave it out" };
}
