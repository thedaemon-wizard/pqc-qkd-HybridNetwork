/**
 * The Key Lab's state for this browser tab: the pool of simulated keys a /cv-qkd run has made, kept across routes of
 * the same tab so that /tls (and later /e2e) can take a key by its ID. Stored in sessionStorage under a versioned key;
 * a reload of the same tab continues, another tab starts empty. Nothing here is sent anywhere.
 */
import { canMake, EMPTY_KEYLAB, withSetting, type KeyLabState } from "./keyLab";

const STORAGE = "pqc-qkd-keylab-v1";
const listeners = new Set<() => void>();

function load(): KeyLabState {
  try {
    const raw = globalThis.sessionStorage?.getItem(STORAGE);
    if (!raw) return EMPTY_KEYLAB;
    const parsed = JSON.parse(raw) as Partial<KeyLabState>;
    if (!parsed || !parsed.settings || !Array.isArray(parsed.keys)) return EMPTY_KEYLAB;
    // Until 2026-12-31 a tab could store keys of a length SHA-256 cannot make, which stopped /cv-qkd at every load.
    return { ...EMPTY_KEYLAB, ...parsed, settings: withSetting(parsed.settings, {}), keys: parsed.keys.filter((k) => canMake(k.kdf, k.bits)) } as KeyLabState;
  } catch {
    return EMPTY_KEYLAB;
  }
}

let state: KeyLabState = load();

function persist(next: KeyLabState) {
  try {
    globalThis.sessionStorage?.setItem(STORAGE, JSON.stringify(next));
  } catch {
    /* a tab that will not store it still runs */
  }
}

export const getKeyLabState = (): KeyLabState => state;

export function setKeyLabState(next: KeyLabState): void {
  state = next;
  persist(state);
  for (const l of listeners) l();
}

export function updateKeyLab(fn: (s: KeyLabState) => KeyLabState): void {
  setKeyLabState(fn(state));
}

export function resetKeyLab(): void {
  setKeyLabState(EMPTY_KEYLAB);
}

export function subscribeKeyLab(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}
