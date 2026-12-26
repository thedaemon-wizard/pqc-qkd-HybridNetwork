import { useMemo, useState, useSyncExternalStore, type ChangeEvent } from "react";
import { colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import {
  EXPIRY_MAX, ID_FORM_CHOICES, KDF_CHOICES, KEY_BITS_CHOICES, KEY_TEMPLATES, KEYS_PER_BLOCK_MAX, POOL_MAX,
  containerOf, consumeKey, keysFromBlock, liveKeys, settingsOfTemplate,
  type KeyLabSettings, type KeyTemplate, type PoolKey,
} from "../lib/sim/keyLab";
import { getKeyLabState, subscribeKeyLab, updateKeyLab } from "../lib/sim/keyLabStore";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";

export const KEYLAB_NOTE = "a simulated key manager: the keys are derived from the run's seed, no key is sent and no live KME is read";
export const KEYLAB_TITLE = "Key Lab: the keys this run can hand out (a simulation)";
export const TEMPLATE_LABEL = "Template";
export const KEY_BITS_LABEL = "Key length (bits)";
export const KDF_LABEL = "How the key is derived";
export const ID_FORM_LABEL = "How the key is named";
export const SINGLE_USE_LABEL = "One key serves one use";
export const EXPIRY_LABEL = "A key expires after this many blocks (blank: never)";
export const SOURCE_LABEL = "Keys per block";
export const KEYS_PER_BLOCK_LABEL = "A fixed number per block";
export const POOL_MAX_LABEL = "The pool keeps at most this many keys";

/**
 * The line above the Key Lab's settings: the run's latest block, the keys it adds and the pool. When the block's
 * count would add more than the page's limit of KEYS_PER_BLOCK_MAX keys a block, the line says so with both numbers.
 */
export function keyLabBlockLine(block: number, lastBits: number | null, settings: KeyLabSettings, live: number): string {
  const n = (v: number) => v.toLocaleString("en-US");
  if (lastBits === null) return `from the run's block ${block}: no counted bits yet; pool has ${n(live)}`;
  const added = keysFromBlock(lastBits, settings);
  const uncapped = settings.source === "fixed" ? Math.floor(settings.keysPerBlock) : Math.floor(lastBits / settings.keyBits);
  const how = settings.source === "fixed" ? `a fixed ${n(uncapped)} a block` : `floor(${n(lastBits)} / ${settings.keyBits}) = ${n(uncapped)}`;
  const cap = uncapped > added ? `, capped at ${n(KEYS_PER_BLOCK_MAX)} a block (the page's limit)` : "";
  return `from the run's block ${block}: ${n(lastBits)} counted bits; this block adds ${n(added)} key(s), ${how}${cap}; pool has ${n(live)}`;
}
export const TAKE_LABEL = "Take a key from the pool";
export const CONTAINER_LABEL = "The live keys as ETSI GS QKD 014's Key Container";

const KDF_NAMES: Record<string, string> = {
  sha256: "SHA-256 of the run's seed, block and index",
  "hkdf-sha256": "HKDF-SHA256 over them",
  "hkdf-sha384": "HKDF-SHA384 over them",
};
const ID_FORM_NAMES: Record<string, string> = { uuid: "A UUID-like Key ID (36 characters)", seq: "A short sequence number", hex16: "16 hexadecimal digits" };

const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 8, marginBottom: 8 };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };

/**
 * /cv-qkd's Key Lab (docs/keyrate.md section 10.11): the run's counted bits become simulated keys, by a template the
 * reader can change or add. The pool is kept for this tab; /tls takes a key from it by its ID.
 */
export default function KeyLabSection({ lastBits, block, seed }: {
  lastBits: number | null;
  block: number;
  seed: number;
}) {
  const narrow = useNarrowLayout();
  const state = useSyncExternalStore(subscribeKeyLab, getKeyLabState, getKeyLabState);
  const [readerName, setReaderName] = useState("");
  const [taken, setTaken] = useState<{ keyId: string; bits: number } | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);



  const set = (patch: Partial<KeyLabSettings>) => updateKeyLab((s) => ({ ...s, settings: { ...s.settings, ...patch } }));
  const take = (keyId?: string) => {
    const before = getKeyLabState();
    const got = consumeKey(before, block, keyId);
    if (!got.key) return;
    updateKeyLab(() => got.state);
    setTaken({ keyId: got.key.keyId, bits: got.key.bits });
  };
  const live = liveKeys(state, block);
  const container = useMemo(() => JSON.stringify(containerOf(state, live.map((k) => k.keyId)), null, 2), [state, block]);
  const takeContainer = taken ? JSON.stringify(containerOf(state, [taken.keyId]), null, 2) : null;

  const template = state.templates.find((t) => t.id === state.settings.templateId) ?? KEY_TEMPLATES[0];
  const chooseTemplate = (id: string) => {
    const t = [...KEY_TEMPLATES, ...state.readerTemplates].find((x) => x.id === id);
    if (t) updateKeyLab((s) => ({ ...s, settings: settingsOfTemplate(t) }));
  };
  const saveTemplate = () => {
    const name = readerName.trim();
    if (!name) return;
    const id = `reader-${name.toLowerCase().replace(/[^a-z0-9-]+/g, "-").slice(0, 40)}`;
    if ([...KEY_TEMPLATES, ...state.readerTemplates].some((t) => t.id === id || t.label === name)) {
      setSaveError("a template of that name is already there");
      return;
    }
    const made: KeyTemplate = { id, label: name, keyBits: state.settings.keyBits, kdf: state.settings.kdf,
      idForm: state.settings.idForm, singleUse: state.settings.singleUse, expiryBlocks: state.settings.expiryBlocks, readerMade: true };
    updateKeyLab((s) => ({ ...s, templates: [...s.templates, made], readerTemplates: [...s.readerTemplates, made],
      settings: settingsOfTemplate(made) }));
    setReaderName("");
    setSaveError(null);
  };
  const takeNumber = (key: "keyBits" | "keysPerBlock" | "poolMax", min: number, max: number, integer = true) =>
    (e: ChangeEvent<HTMLInputElement>) => {
      const v = Number(e.target.value);
      if (e.target.value === "" || !Number.isFinite(v) || v < min || v > max || (integer && !Number.isInteger(v))) return;
      set({ [key]: v } as Partial<KeyLabSettings>);
    };
  const takeExpiry = (e: ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.value.trim();
    if (raw === "") { set({ expiryBlocks: null }); return; }
    const v = Number(raw);
    if (!Number.isFinite(v) || v < 1 || v > EXPIRY_MAX || !Number.isInteger(v)) return;
    set({ expiryBlocks: v });
  };

  return (
    <Panel title={KEYLAB_TITLE} style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", marginBottom: 8, fontSize: 12, color: colors.textSec }}
           data-keylab-note>
        <span>{KEYLAB_NOTE}</span>
        <span data-keylab-block-line>{keyLabBlockLine(block, lastBits, state.settings, live.length)}</span>
      </div>

      <div style={grid}>
        <label style={fieldStyle}>
          {TEMPLATE_LABEL}
          <select aria-label={TEMPLATE_LABEL} value={state.settings.templateId} style={{ maxWidth: "100%", minWidth: 0 }}
                  onChange={(e) => chooseTemplate(e.target.value)}>
            {state.templates.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
          </select>
        </label>
      </div>

      <details style={{ marginBottom: 8 }} open>
        <summary style={{ cursor: "pointer", fontSize: 12, color: colors.textPri }}>Template and pool settings</summary>
        <div style={{ ...grid, marginTop: 8 }}>
          <label style={fieldStyle}>
            {KEY_BITS_LABEL}
            <select aria-label={KEY_BITS_LABEL} value={state.settings.keyBits}
                    onChange={(e) => set({ keyBits: Number(e.target.value) })}>
              {KEY_BITS_CHOICES.map((b) => <option key={b} value={b}>{b}</option>)}
            </select>
          </label>
          <label style={fieldStyle}>
            {KDF_LABEL}
            <select aria-label={KDF_LABEL} value={state.settings.kdf} onChange={(e) => set({ kdf: e.target.value as KeyLabSettings["kdf"] })}>
              {KDF_CHOICES.map((k) => <option key={k} value={k}>{KDF_NAMES[k]}</option>)}
            </select>
          </label>
          <label style={fieldStyle}>
            {ID_FORM_LABEL}
            <select aria-label={ID_FORM_LABEL} value={state.settings.idForm} onChange={(e) => set({ idForm: e.target.value as KeyLabSettings["idForm"] })}>
              {ID_FORM_CHOICES.map((f) => <option key={f} value={f}>{ID_FORM_NAMES[f]}</option>)}
            </select>
          </label>
          <label style={{ ...fieldStyle, flexDirection: "row", alignItems: "center", gap: 6 }}>
            <input type="checkbox" aria-label={SINGLE_USE_LABEL} checked={state.settings.singleUse}
                   onChange={(e) => set({ singleUse: e.target.checked })} />
            {SINGLE_USE_LABEL}
          </label>
          <label style={fieldStyle}>
            {EXPIRY_LABEL}
            <input aria-label={EXPIRY_LABEL} type="number" min={1} max={EXPIRY_MAX} step={1}
                   value={state.settings.expiryBlocks ?? ""} onChange={takeExpiry} />
          </label>
          <label style={fieldStyle}>
            {SOURCE_LABEL}
            <select aria-label={SOURCE_LABEL} value={state.settings.source}
                    onChange={(e) => set({ source: e.target.value as "counted" | "fixed" })}>
              <option value="counted">floor(counted bits / key length)</option>
              <option value="fixed">a fixed number per block</option>
            </select>
          </label>
          <label style={fieldStyle}>
            {KEYS_PER_BLOCK_LABEL}
            <input aria-label={KEYS_PER_BLOCK_LABEL} type="number" min={1} max={KEYS_PER_BLOCK_MAX} step={1}
                   disabled={state.settings.source !== "fixed"} value={state.settings.keysPerBlock}
                   style={state.settings.source !== "fixed" ? { opacity: 0.5, cursor: "not-allowed" } : undefined}
                   onChange={takeNumber("keysPerBlock", 1, KEYS_PER_BLOCK_MAX)} />
          </label>
          <label style={fieldStyle}>
            {POOL_MAX_LABEL}
            <input aria-label={POOL_MAX_LABEL} type="number" min={1} max={POOL_MAX} step={1} value={state.settings.poolMax}
                   onChange={takeNumber("poolMax", 1, POOL_MAX)} />
          </label>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", fontSize: 12, color: colors.textSec, marginBottom: 6 }}>
          <label style={{ ...fieldStyle, maxWidth: 320 }}>
            A name for a template of these settings
            <input aria-label="A name for a template of these settings" value={readerName} onChange={(e) => setReaderName(e.target.value)} />
          </label>
          <Button variant="secondary" size="sm" onClick={saveTemplate} disabled={!readerName.trim()}>Save as a template</Button>
          {saveError && <span style={{ color: colors.danger }}>{saveError}</span>}
        </div>
        <div style={{ fontSize: 11, color: colors.textMute, marginBottom: 6 }}>
          A template of {template.label}: {template.keyBits} bits, {ID_FORM_NAMES[template.idForm].toLowerCase()}
          {template.singleUse ? ", one use" : ", reusable"}.
        </div>
      </details>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        <Button size="sm" onClick={() => take()} disabled={live.length === 0}>{TAKE_LABEL}</Button>
        {taken && <span style={{ fontSize: 12, color: colors.textSec }} data-keylab-taken={taken.keyId}>
          taken {taken.keyId} ({taken.bits} bits) — /tls can take a key by its ID, in its External PSK tab
        </span>}
        {live.length === 0 && <span style={{ fontSize: 12, color: colors.textMute }}>the pool is empty: run a block with key</span>}
      </div>

      <ScrollRegion aria-label="The Key Lab's pool">
        <table style={{ borderCollapse: "collapse" as const, fontSize: 12, color: colors.textSec, width: "100%", minWidth: narrow ? 420 : undefined }}
               data-keylab-pool>
          <thead><tr>{["Key ID", "Bits", "From block", "Taken"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {live.slice(-8).map((k: PoolKey) => (
              <tr key={k.keyId} data-keylab-key={k.keyId}>
                <td style={cell}><code>{k.keyId}</code></td>
                <td style={cell}>{k.bits}</td>
                <td style={cell}>{k.block}</td>
                <td style={cell}>{k.used > 0 ? `${k.used} time(s)` : "not yet"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>

      <details style={{ marginTop: 8 }}>
        <summary style={{ cursor: "pointer", fontSize: 12, color: colors.textPri }}>{CONTAINER_LABEL} ({live.length} key(s))</summary>
        <ScrollRegion aria-label={CONTAINER_LABEL}>
          <pre data-keylab-container style={{ margin: "6px 0", fontSize: 11, color: colors.textSec, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
            {container}
          </pre>
        </ScrollRegion>
        {takeContainer && (
          <pre data-keylab-taken-container style={{ margin: "6px 0", fontSize: 11, color: colors.textSec, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
            {takeContainer}
          </pre>
        )}
      </details>
    </Panel>
  );
}
