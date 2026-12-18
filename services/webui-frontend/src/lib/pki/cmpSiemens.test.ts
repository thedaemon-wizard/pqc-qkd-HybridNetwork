/**
 * Siemens' CMP test suite (github.com/siemens/cmp-test-suite, Apache-2.0), a CMP client written in Robot Framework,
 * against /ca's issuing CA served live over HTTP on 127.0.0.1 (the CI job cmp-test-suite, checklist row 4.4h.106).
 *
 * labCmpServer (cmpServer.ts) serves the CA of an ML-DSA hierarchy and of the page's default composite one, each with
 * its two exchanges: PBMAC1 for an end entity that holds no certificate, and ML-KEM by the indirect method for one it
 * issued a certificate to. tools/cmp-test-suite/run_suite.py runs the tests tools/cmp-test-suite/selection.json selects,
 * those that apply to what the CA implements, the suite's own and the testbed's lab_ml_kem_cr.robot, written with the
 * suite's keywords for the ML-KEM exchange no test of the suite sends. Each must end as selection.json pins it: PASS,
 * or FAIL or SKIP with the part of robot's message it names, and why, which says whose the difference is by the RFC
 * text. Every other test of the suite's two server directories must be under one of its notApplicable rules, so that a
 * test the pinned commit adds cannot go unread; and the CA must have answered exactly the requests pinned below, by
 * which of its two exchanges and with what, so that a test that passes for another reason than the one pinned shows.
 *
 * run_suite.py tells the suite four things it has no setting for (cmp2021, PBMAC1 with HMAC-SHA-256, the senderKID of
 * RFC 9483 section 4.1.5, a MAC-protected first certConf); each probe gives one back to the suite and pins what the CA
 * then answers the setup's first ir with.
 *
 * Runs only with CMP_TEST_SUITE (the suite's directory) and CMP_TEST_SUITE_PYTHON (the Python of the virtual
 * environment tools/cmp-test-suite/requirements.txt installs) set; the suite's PQ extra needs liboqs, which the job
 * builds (OQS_INSTALL_PATH). CMP_TEST_SUITE_SECRET, when set, is what the suite is told the secret is, for the job's
 * control: the CA keeps the lab's.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { labCmpSecret } from "./cmpMac";
import { labCmpServer, type ServedRequest } from "./cmpServer";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy, type Hierarchy } from "./hierarchy";

const SUITE = process.env.CMP_TEST_SUITE ?? "";
const PYTHON = process.env.CMP_TEST_SUITE_PYTHON ?? "";
const HERE = new URL(".", import.meta.url).pathname;
const TOOLS = join(HERE, "../../../../../tools/cmp-test-suite");
const RUNNER = join(TOOLS, "run_suite.py");
const SELECTION_FILE = process.env.CMP_TEST_SUITE_SELECTION ?? join(TOOLS, "selection.json");

interface Selected { file: string; name: string; expect: "PASS" | "FAIL" | "SKIP"; message?: string; finding?: string; why: string }
interface Probe { dialect: string; file: string; name: string; failed?: string[]; failInfo?: string[]; setupFails?: string; why: string }
interface Rule { file: string; match?: string; why: string }
interface Selection { suite: { commit: string }; run: Selected[]; probes: Probe[]; notApplicable: Rule[] }
interface Ran { file: string; name: string; status: string; message: string }
interface Results { dialect: string[]; tests: Ran[]; considered: Record<string, string[]> }

const selection = JSON.parse(readFileSync(SELECTION_FILE, "utf8")) as Selection;
const lab = labCmpSecret();
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** The CA's answers to a run, one line each: the body asked, which exchange read it, the body answered and its failInfo. */
function tally(records: ServedRequest[]): string[] {
  const lines = records.map((r) => `${r.body} -> ${r.readBy}: ${r.answer.body}${r.answer.failInfo.length ? ` ${r.answer.failInfo.join(",")}` : ""}`
    + `${r.serverOwn ? " (the server's own)" : ""}`);
  const counts = new Map<string, number>();
  for (const l of lines) counts.set(l, (counts.get(l) ?? 0) + 1);
  return [...counts].map(([l, n]) => `${n} ${l}`).sort();
}

/**
 * The suite run by run_suite.py with `args` against `h`'s issuing CA, served on 127.0.0.1 for the run: what robot
 * wrote of each test, and the server's record of each request it answered.
 */
async function runSuite(h: Hierarchy, args: string[]): Promise<{ results: Results; records: ServedRequest[]; code: number; log: string }> {
  const srv = labCmpServer(h, { [lab.reference]: lab.secret }, random);
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      srv.answer(new Uint8Array(Buffer.concat(chunks))).then((der) => {
        res.writeHead(200, { "Content-Type": "application/pkixcmp", "Content-Length": der.length });
        res.end(Buffer.from(der));
      }, (e: unknown) => res.writeHead(500).end(String(e)));
    });
  });
  const out = mkdtempSync(join(tmpdir(), "cmp-test-suite-"));
  try {
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    const secret = process.env.CMP_TEST_SUITE_SECRET ?? lab.text;
    const child = spawn(PYTHON, ["-I", RUNNER, "--suite", SUITE, "--url", `http://127.0.0.1:${port}`, "--secret", secret, "--out", out, ...args],
      { stdio: ["ignore", "pipe", "pipe"] });
    let log = "";
    child.stdout.on("data", (d: Buffer) => { log += d.toString(); });
    child.stderr.on("data", (d: Buffer) => { log += d.toString(); });
    const code = await new Promise<number>((resolve) => child.on("close", (c) => resolve(c ?? -1)));
    let results: Results;
    try {
      results = JSON.parse(readFileSync(join(out, "results.json"), "utf8")) as Results;
    } catch (e) {
      throw new Error(`run_suite.py wrote no results (exit ${code}): ${(e as Error).message}\n${log}`);
    }
    return { results, records: srv.records, code, log };
  } finally {
    server.close();
    rmSync(out, { recursive: true, force: true });
  }
}

/**
 * What the CA answered the selected tests with, by exchange: the same for both hierarchies, as only their signatures
 * differ. The suite's setup issues itself a certificate once a run (the first file's setup; the others find it), and
 * the CA answers a request the page's CA would stop at without an answer as cmpServer.ts says.
 */
const EXPECTED_TALLY = [
  "1 cr -> ML-KEM exchange: error badMessageCheck (the server's own)",
  "1 ir -> PBMAC1 exchange: error badMessageCheck,wrongIntegrity",
  "1 ir -> PBMAC1 exchange: error badSenderNonce",
  "1 undecodable -> none: error badDataFormat (the server's own)",
  "2 certConf -> ML-KEM exchange: pkiconf",
  "2 ir -> PBMAC1 exchange: error badMessageCheck",
  "3 certConf -> PBMAC1 exchange: pkiconf",
  "3 cr -> ML-KEM exchange: cp",
  "4 ir -> PBMAC1 exchange: error badAlg",
  "5 ir -> PBMAC1 exchange: ip",
];

const HIERARCHIES = [
  { name: "an ML-DSA hierarchy (ML-DSA-65 issuing CA)", make: async () => makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date()) },
  { name: "the page's default composite hierarchy (id-MLDSA65-ECDSA-P384-SHA512 issuing CA)", make: () => makeHierarchy(COMPOSITE_DEFAULT, new Date()) },
] as const;

describe.skipIf(!SUITE || !PYTHON)("Siemens' CMP test suite against /ca's issuing CA, live", () => {
  it("selection.json names every test it runs once, and every other test of the suite's server directories is under a rule", async () => {
    // The considered list comes from the suite itself, parsed by robot: a run of the smallest selection gives it.
    const { results } = await runSuite(makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date()),
      ["--files", "tests/smoke.robot", "--test", "The smoke test must pass"]);
    const considered = results.considered;
    const run = new Set(selection.run.map((t) => `${t.file}\n${t.name}`));
    expect(run.size, "a test named twice").toBe(selection.run.length);
    for (const t of selection.run) expect(considered[t.file] ?? [], `${t.file} has no test "${t.name}"`).toContain(t.name);
    const uncovered: string[] = [];
    const used = new Set<Rule>();
    for (const [file, names] of Object.entries(considered)) {
      for (const name of names) {
        if (run.has(`${file}\n${name}`)) continue;
        const rule = selection.notApplicable.find((r) => r.file === file && (!r.match || name.includes(r.match)));
        if (rule) used.add(rule);
        else uncovered.push(`${file}: ${name}`);
      }
    }
    expect(uncovered, "tests neither run nor under a rule").toEqual([]);
    expect(selection.notApplicable.filter((r) => !used.has(r)).map((r) => `${r.file} ${r.match ?? ""}`), "rules that cover nothing").toEqual([]);
    expect(Object.values(considered).flat().length).toBeGreaterThan(1800);
  }, 600_000);

  for (const hierarchy of HIERARCHIES) {
    describe(`the selected tests, against ${hierarchy.name}`, () => {
      let got: Awaited<ReturnType<typeof runSuite>>;
      beforeAll(async () => {
        got = await runSuite(await hierarchy.make(), ["--selection", SELECTION_FILE]);
      }, 1_800_000);

      it("the suite was told the four things, in both copies of its modules, and ran exactly the selected tests", () => {
        expect(got.results.dialect, got.log).toEqual(expect.arrayContaining([
          "cmputils: cmp2021 where the suite names no pvno", "resources.cmputils: cmp2021 where the suite names no pvno",
          "cmputils: a MAC-protected message's senderKID is its sender's commonName",
          "protectionutils: PBMAC1 with HMAC-SHA-256 where the suite names no hash", "robot's variable file: the first certConf MAC-protected",
        ]));
        expect(got.results.tests.map((t) => `${t.file}\n${t.name}`).sort(), got.log).toEqual(selection.run.map((t) => `${t.file}\n${t.name}`).sort());
      });

      it.each(selection.run.map((t) => [t.name, t] as const))("%s", (_name, t) => {
        const ran = got.results.tests.find((r) => r.file === t.file && r.name === t.name);
        expect(ran, `${t.name} did not run`).toBeDefined();
        expect(ran!.status, `${t.why}\n${ran!.message}`).toBe(t.expect);
        if (t.expect !== "PASS") expect(ran!.message, t.why).toContain(t.message);
      });

      it("the CA answered exactly the requests pinned, by exchange, and every answer decoded", () => {
        expect(tally(got.records), got.log).toEqual(EXPECTED_TALLY);
      });
    });
  }

  describe.each(selection.probes.map((p) => [p.dialect, p] as const))("a probe, %s: the suite's own default given back", (_dialect, p) => {
    it("the CA answers the setup's first ir as pinned, and the setup stops there", async () => {
      const got = await runSuite(makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date()),
        ["--files", p.file, "--test", p.name, ...p.dialect.split(" ")]);
      expect(got.results.tests.map((t) => t.status), got.log).toEqual(["FAIL"]);
      const first = got.records[0];
      if (p.setupFails) {
        // The ir passes, and the setup fails before it sends the certConf.
        expect(got.results.tests[0].message).toContain(p.setupFails);
        expect(got.records.map((r) => `${r.body} -> ${r.answer.body}`)).toEqual(["ir -> ip"]);
        return;
      }
      expect(got.results.tests[0].message).toContain("Parent suite setup failed:\nThe PKIStatus is not as expected. Expected: `accepted`, Got: `rejection`");
      expect(got.records).toHaveLength(1);
      expect([first.body, first.readBy, first.answer.body, first.answer.failInfo, first.checks.filter((c) => !c.ok).map((c) => c.name)])
        .toEqual(["ir", "PBMAC1 exchange", "error", p.failInfo, p.failed]);
    }, 600_000);
  });

});
