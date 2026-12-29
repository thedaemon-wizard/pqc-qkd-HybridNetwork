/**
 * The interop matrix's rows (interopMatrix.json): each a comparison the repository's CI makes between a lab's code and
 * another implementation, with the version it pins, the checklist rows and CI job that hold it, and the differences
 * the repository names. tests/test_interop_matrix_matches_the_repo.py holds the JSON to the repository.
 */
export interface KnownDifference {
  summary: string;
  /** "owner/repo#N" where the repository names an upstream report, else null. */
  upstream: string | null;
}

export interface InteropEntry {
  id: string;
  implementation: string;
  version: string;
  licence: string | null;
  lab: string;
  topic: string;
  direction: "both" | "they read ours" | "we read theirs";
  what_is_checked: string;
  checklist_rows: string[];
  ci_job: string;
  known_differences: KnownDifference[];
  notes?: string[];
}

/** The GitHub address of "owner/repo#N" (GitHub sends an issue's number on to its pull request when it is one). */
export function upstreamUrl(ref: string): string {
  const m = /^([\w.-]+)\/([\w.-]+)#(\d+)$/.exec(ref);
  if (!m) throw new RangeError(`not an owner/repo#N reference: ${ref}`);
  return `https://github.com/${m[1]}/${m[2]}/issues/${m[3]}`;
}

export function matrixSummary(entries: readonly InteropEntry[]) {
  const differences = entries.flatMap((e) => e.known_differences);
  return {
    entries: entries.length,
    // A project whose parts have rows of their own, such as strongSwan (pki) and strongSwan (charon), counts once.
    implementations: new Set(entries.map((e) => e.implementation.split(" (")[0])).size,
    differences: differences.length,
    upstream: differences.filter((d) => d.upstream).length,
  };
}

/** The version as a closed row gives it: up to the first explanation, a commit by its first seven digits. The opened row has it in full. */
export function shortVersion(version: string): string {
  return version.split(/ \(|, |: |; /)[0].replace(/\b([0-9a-f]{7})[0-9a-f]{33}\b/g, "$1");
}

/** What a row says before it is opened: how many differences it names, and how many of them have an upstream report. */
export function differencesLine({ known_differences: all }: Pick<InteropEntry, "known_differences">): string {
  const upstream = all.filter((d) => d.upstream).length;
  if (!all.length) return "no difference named";
  return `${all.length} known difference${all.length > 1 ? "s" : ""}${upstream ? `, ${upstream} with an upstream report` : ""}`;
}
