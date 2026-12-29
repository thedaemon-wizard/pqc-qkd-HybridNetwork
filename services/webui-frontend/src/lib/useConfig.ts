import { useEffect, useState } from "react";
import { getConfig, type RuntimeConfig } from "../api";

/**
 * Fetches /api/config once (cached process-wide) so pages can adapt the UI to
 * the deployment's posture.
 *
 * Fails CLOSED. The previous default assumed `demo_mode: false` whenever the
 * backend could not be reached, which showed container-control buttons on a
 * deployment whose posture was unknown. Assuming the most restrictive posture
 * until the backend says otherwise costs nothing -- a hidden button on a
 * trusted host is a small annoyance, a visible one on an exposed host is not.
 */
const RESTRICTIVE: RuntimeConfig = {
  demo_mode: true,
  container_control: false,
  live_param_overrides: false,
  shared_export_delete: false,
  rate_limit: null,
  arnika_interval: null,
};

let cached: RuntimeConfig | null = null;
let inflight: Promise<RuntimeConfig> | null = null;

export function useRuntimeConfig(): RuntimeConfig {
  const [cfg, setCfg] = useState<RuntimeConfig>(cached ?? RESTRICTIVE);
  useEffect(() => {
    if (cached) { setCfg(cached); return; }
    // A failure is not kept: the next page that asks tries again. Until then the restrictive answer stands.
    inflight ??= getConfig().then((c) => { cached = c; return c; }).finally(() => { inflight = null; });
    inflight.then(setCfg, () => {});
  }, []);
  return cfg;
}

/**
 * Whether the backend will actually accept a container-control request.
 *
 * Gate the UI on this rather than on `!demo_mode`: "not a demo" never implied
 * "control is available", and no current backend offers control at all (it
 * holds no Docker socket), so this is false from every one of them.
 */
export function useContainerControl(): boolean {
  return useRuntimeConfig().container_control === true;
}

/**
 * Whether the backend will accept a live parameter override or backend switch.
 *
 * `=== true`, like `useContainerControl`: a backend that predates the field
 * omits it, and an absent flag must read as "not allowed" rather than as
 * permission the backend never gave.
 */
export function useLiveParamOverrides(): boolean {
  return useRuntimeConfig().live_param_overrides === true;
}

/**
 * Whether the backend will delete a file from the shared saved-exports
 * gallery (ENABLE_SHARED_EXPORT_DELETE, off by default).
 *
 * `=== true`, like the two above. A backend that predates the field omits it,
 * and that backend's route does delete; an absent flag still reads as "not
 * allowed", because the page cannot tell an old backend from an unreachable
 * one, and a missing button costs less than one that deletes everyone's files.
 */
export function useSharedExportDelete(): boolean {
  return useRuntimeConfig().shared_export_delete === true;
}
