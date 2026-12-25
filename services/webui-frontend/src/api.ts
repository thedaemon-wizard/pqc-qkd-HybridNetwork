const BASE = "";

export type StackItem = {
  name: string; status: string; image?: string; started_at?: string;
  /** Set by the backend for services defined only in a compose OVERLAY behind
   *  a profile. For these, `status: "absent"` is the expected state unless the
   *  overlay was started -- it does not mean anything failed. See PROFILE_GATED
   *  in services/webui-backend/app/main.py. */
  optional?: boolean;
  /** The compose profile that would create it, e.g. "crossvalidate". */
  profile?: string;
  /** The compose file that defines it. */
  compose_file?: string;
  /** Human-readable form of the three fields above, from the backend. */
  note?: string;
  /** Why the row reads `unknown`: Docker failed for this container, or the
   *  backend could not ask -- stack-status did not answer, or this deployment
   *  runs none ("not available on this deployment"). */
  error?: string;
};
export type Stats = Record<string, any>;
export type Topo = { nodes: { id: string; label: string; type: string }[]; edges: { source: string; target: string; label: string }[] };

/** Mirrors the `/api/config` response in services/webui-backend/app/main.py. */
export type RuntimeConfig = {
  demo_mode: boolean;
  /** Whether the backend will actually accept /api/stack/* container control.
   *  Reported separately from demo_mode, because "not a demo" never implied
   *  "control is available". False from every current build: the backend
   *  holds no Docker socket, so it has no control to offer. */
  container_control: boolean;
  /** Whether the backend accepts POST /api/sim/params, /api/sim/params/reset
   *  and /api/sim/backend (ENABLE_LIVE_PARAM_OVERRIDES, off by default). Those
   *  routes change process-global state on both KMEs, so on a shared host one
   *  visitor's edit would silently become every visitor's. When false, /physics
   *  keeps edits in this browser only. */
  live_param_overrides: boolean;
  /** Whether DELETE /api/exports/{filename} deletes (ENABLE_SHARED_EXPORT_DELETE,
   *  off by default). The saved-exports gallery is one directory for every
   *  visitor, so on a shared host one visitor could delete everyone's files.
   *  When false the picker offers no Delete button and says why. */
  shared_export_delete: boolean;
  rate_limit: { max: number; window_s: number } | null;
  /** ARNIKA_INTERVAL as compose passed it (e.g. "30s"), or null if unset. */
  arnika_interval: string | null;
};

/**
 * The JSON body of a response, or an Error naming the status.
 *
 * Every helper below used to `return r.json()` unconditionally. FastAPI's error
 * bodies are valid JSON, so a 404 or 503 RESOLVED as `{detail: ...}` and the
 * page rendered it as data -- `/console` showed "loading..." forever for a
 * container that does not exist.
 */
async function okJson(r: Response): Promise<any> {
  const body = await r.json().catch(() => null);
  if (!r.ok) throw new Error(`HTTP ${r.status}${body?.detail ? `: ${body.detail}` : ""}`);
  if (body === null) throw new Error(`HTTP ${r.status}, but the answer is not JSON`); // a proxy's page, not data
  return body;
}

export async function getConfig(): Promise<RuntimeConfig> {
  return okJson(await fetch(`${BASE}/api/config`));
}

export async function getStack(): Promise<StackItem[]> {
  return okJson(await fetch(`${BASE}/api/stack`));
}
export async function getStats(): Promise<Stats> {
  return okJson(await fetch(`${BASE}/api/stats`));
}
export async function getTopology(): Promise<Topo> {
  return okJson(await fetch(`${BASE}/api/topology`));
}
export async function getLogs(name: string, tail = 200): Promise<{ name: string; log: string }> {
  return okJson(await fetch(`${BASE}/api/logs/${name}?tail=${tail}`));
}
/**
 * Start/stop/restart a container.
 *
 * Throws on a non-2xx. It used to `return r.json()` unconditionally, and that
 * is not a small omission: FastAPI's HTTPException body is valid JSON, so a 403
 * RESOLVED with `{detail: "container control is disabled; ..."}`. The caller
 * discarded the promise, so a refused restart was indistinguishable from a
 * successful one -- no toast, no console entry, not even an unhandled
 * rejection. Measured on the public demo, which renders ten of these buttons
 * while `/api/config` reports `container_control: false`; every click was a
 * silent 403.
 */
export async function postStack(action: "start"|"stop"|"restart", name: string) {
  const r = await fetch(`${BASE}/api/stack/${action}/${name}`, { method: "POST" });
  // `.catch` because an error response is not guaranteed to carry a body --
  // a 502 from a proxy in front of the backend would not.
  const body = await r.json().catch(() => ({} as Record<string, unknown>));
  if (!r.ok) {
    throw new Error(String(body.detail ?? `${action} ${name} failed: HTTP ${r.status}`));
  }
  return body;
}

/**
 * Delete one file from the saved-exports gallery.
 *
 * Throws on a non-2xx, with the server's `detail`, for the reason postStack
 * does: SavedExportsPicker used to `await fetch(..., { method: "DELETE" })`
 * and refresh, so a refused or failed delete -- a 403 from a host that does not
 * allow it, a 404 for a file another visitor removed first -- looked exactly
 * like one that worked, except that the file was still listed.
 */
export async function deleteExport(name: string) {
  const r = await fetch(`${BASE}/api/exports/${encodeURIComponent(name)}`, { method: "DELETE" });
  const body = await r.json().catch(() => ({} as Record<string, unknown>));
  if (!r.ok) {
    throw new Error(String(body.detail ?? `delete ${name} failed: HTTP ${r.status}`));
  }
  return body;
}

// Note: BB84 Eve/rotate and the /ws/frames stream were removed when the BB84
// page moved its Monte-Carlo client-side (src/lib/sim/bb84Sim.ts).
