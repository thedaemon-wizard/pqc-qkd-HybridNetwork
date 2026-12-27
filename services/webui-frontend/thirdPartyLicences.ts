/**
 * The licence files of every npm package whose code is in the bundle, written
 * next to it at build time so that the image that serves the bundle carries
 * them (services/webui-frontend/Dockerfile copies the directory to
 * /usr/share/licenses/npm/).
 *
 * The bundle is what ships, so the list is read from it, not from
 * package-lock.json: after tree-shaking, Rolldown records for each output chunk
 * the modules whose code it rendered, and a module under node_modules belongs
 * to the package whose directory holds it. Virtual modules are Vite's code (its
 * preload helper) or Rolldown's (its runtime), so they bring that licence.
 * Workers are bundled by a build of their own, so the same
 * collector is registered for them too (`worker.plugins`).
 *
 * The directory is outside dist/ on purpose: nginx serves everything in dist/,
 * and this is for whoever receives the image, not for the page. A package with
 * no licence file of its own fails the build, as a component without one fails
 * the images' builds (tools/licences/copy_licence_files.sh).
 */
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type { Plugin } from "vite";

/** Same names as tools/licences/copy_licence_files.sh, at a package's top level. */
const LICENCE_FILE = /^(licen[cs]e|copying|notice|patents|unlicense|copyright)/i;
const SOURCE_FILE = /\.(js|mjs|cjs|ts|mts|cts|tsx|json|map|d\.ts)$/i;
const NODE_MODULES = "/node_modules/";

/** The package directory a module id lies in, or undefined if it is not in node_modules. */
function packageDir(id: string): string | undefined {
  const path = id.replace(/^\0/, "").replace(/\?.*$/, "").replaceAll("\\", "/");
  const at = path.lastIndexOf(NODE_MODULES);
  if (at < 0) return undefined;
  const rest = path.slice(at + NODE_MODULES.length).split("/");
  const name = rest[0].startsWith("@") ? `${rest[0]}/${rest[1]}` : rest[0];
  return path.slice(0, at + NODE_MODULES.length) + name;
}

/** Name, version and declared licence, from the package's own package.json. */
function packageJson(dir: string): { name: string; version: string; license?: string } {
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  return { name: pkg.name, version: pkg.version, license: typeof pkg.license === "string" ? pkg.license : undefined };
}

export function thirdPartyLicences(root: string, outDir: string): { main: Plugin; worker: () => Plugin } {
  const dirs = new Set<string>();
  const vite = join(root, "node_modules", "vite");

  const collect: Plugin = {
    name: "third-party-licences-collect",
    apply: "build",
    generateBundle(_options, bundle) {
      for (const output of Object.values(bundle)) {
        if (output.type !== "chunk") continue;
        for (const [id, info] of Object.entries(output.modules)) {
          if (info.renderedLength === 0) continue;
          const dir = packageDir(id);
          if (dir) dirs.add(dir);
          else if (id.startsWith("\0rolldown/")) dirs.add(join(root, "node_modules", "rolldown"));
          else if (id.startsWith("\0")) dirs.add(vite);
        }
      }
    },
  };

  const main: Plugin = {
    ...collect,
    name: "third-party-licences",
    closeBundle() {
      rmSync(outDir, { recursive: true, force: true });
      mkdirSync(outDir, { recursive: true });
      const lines: string[] = [];
      const missing: string[] = [];
      for (const dir of [...dirs].sort()) {
        const pkg = packageJson(dir);
        const files = readdirSync(dir, { withFileTypes: true })
          .filter((e) => e.isFile() && LICENCE_FILE.test(e.name) && !SOURCE_FILE.test(e.name))
          .map((e) => e.name)
          .sort();
        lines.push(`${pkg.name} ${pkg.version} ${pkg.license ?? "(no licence field)"}`);
        if (files.length === 0) {
          missing.push(`${pkg.name} ${pkg.version}`);
          continue;
        }
        const dest = join(outDir, pkg.name);
        mkdirSync(dest, { recursive: true });
        for (const file of files) copyFileSync(join(dir, file), join(dest, file));
      }
      if (missing.length > 0) {
        throw new Error(`these packages are in the bundle but carry no licence file: ${missing.join(", ")}`);
      }
      writeFileSync(join(outDir, "PACKAGES"), `${lines.join("\n")}\n`);
    },
  };

  return { main, worker: () => ({ ...collect }) };
}
