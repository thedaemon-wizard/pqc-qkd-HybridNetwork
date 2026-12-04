/**
 * The steps of one `/dnssec` run, from what the run recorded (docs/lab-diagrams-design.md, rules of section 2): the zone
 * makes its keys and signs, its DS becomes the validator's trust anchor, and the validator asks for the keys, an answer,
 * a name that does not exist and a type that does not, checking each as its table does.
 *
 * Only the run's own record decides what is drawn. The validator's checks are the rows of the page's table
 * (`run.validation.steps`), with the names the table gives them; each answer is drawn as a message with the octets the
 * page computed for it, and the 1232 of DNS Flag Day 2020 named where it is over. A cell of the side panel lights at the
 * zone where it signs, and at the validator only where its check of that response passed. A chain of trust that stopped
 * ends at the DNSKEY RRset, with nothing asked after it. The figure says nothing a reader of the table could not.
 */
import { ALGORITHMS } from "../dnssec/algorithms";
import type { DnssecRun } from "../dnssec/lab";
import { EDNS_PAYLOAD } from "../dnssec/message";
import { STEP, type ResponseId } from "../dnssec/validate";
import type { ReplayStep } from "./replay";

export const DNSSEC_LANES = [
  { id: "zone", label: "lab.example." },
  { id: "validator", label: "Validator" },
] as const;

/** What each end holds: the zone signs it, the validator finds it secure. */
export const DNSSEC_ROWS = [
  { id: "dnskeys", label: "DNSKEY RRset" },
  { id: "answer", label: "www A" },
  { id: "nxdomain", label: "missing: NXDOMAIN" },
  { id: "nodata", label: "www: no MX" },
] as const;

/** The names of the response messages, as the figure draws them. */
export const RESPONSE_NAME: Record<ResponseId, string> = {
  dnskeys: "DNSKEY RRset", answer: "A RRset", nxdomain: "NXDOMAIN, NSEC", nodata: "No data, NSEC",
};
const QUESTION_NAME: Record<ResponseId, string> = {
  dnskeys: "lab.example. DNSKEY?", answer: "www A?", nxdomain: "missing A?", nodata: "www MX?",
};

/** The table's row names (src/lib/dnssec/validate.ts), and the few words the figure draws for each. */
const CHECK_LABEL: Record<string, string> = {
  [STEP.ds]: "DS matches a DNSKEY",
  [STEP.dnskeySig]: "DNSKEY RRset's RRSIG",
  [STEP.answerSig]: "A RRset's RRSIG",
  [STEP.nxName]: "NSEC: no such name",
  [STEP.nxWildcard]: "NSEC: no wildcard",
  [STEP.nodataType]: "NSEC: no MX at www",
};

const octets = (n: number) => `${n.toLocaleString("en-US")} B${n > EDNS_PAYLOAD ? `, over ${EDNS_PAYLOAD}` : ""}`;

export function dnssecSteps(run: DnssecRun): ReplayStep[] {
  const steps: ReplayStep[] = [];
  const v = run.validation;
  const a = ALGORITHMS[run.algorithm];
  const z = run.zone;

  steps.push({ label: "KSK and ZSK", actor: "zone", lights: [],
    text: `The zone makes its keys, of algorithm ${a.number} (${a.mnemonic}): a key-signing key (flags 257, key tag ${z.kskTag}) and a `
      + `zone-signing key (flags 256, key tag ${z.zskTag}).` });
  steps.push({ label: "KSK signs DNSKEY RRset", actor: "zone", lights: ["dnskeys:zone"],
    text: "The KSK signs the DNSKEY RRset, both keys (RFC 4035 section 2.2)." });
  steps.push({ label: "ZSK signs the data", actor: "zone", lights: ["answer:zone"],
    text: "The ZSK signs every other RRset: the SOA, NS and TXT at the apex, and the A and AAAA records." });
  steps.push({ label: "NSEC chain, signed", actor: "zone", lights: ["nxdomain:zone", "nodata:zone"],
    text: "The zone links its names in canonical order with NSEC records, each listing the types at its name, and the ZSK signs "
      + "them (RFC 4034 section 4)." });
  const anchorChanged = run.tamper === "ds-digest" || run.tamper === "ds-algorithm";
  steps.push({ label: "DS (trust anchor)", lights: [],
    message: { from: "zone", to: "validator", name: "DS, the trust anchor", detail: `key tag ${run.anchor.keyTag}` },
    text: anchorChanged
      ? `The validator is configured with a DS of key tag ${run.anchor.keyTag}, algorithm ${run.anchor.algorithm}: not the DS of this zone's KSK.`
      : `The KSK's DS (key tag ${run.anchor.keyTag}, SHA-256) goes to the parent, and the validator is configured with it as its trust anchor.` });

  const ask = (id: ResponseId) => {
    steps.push({ label: QUESTION_NAME[id], lights: [], message: { from: "validator", to: "zone", name: QUESTION_NAME[id] },
      text: `The validator asks ${QUESTION_NAME[id].replace("?", "")}, with the DO bit set.` });
    const n = v.sizes[id];
    steps.push({ label: RESPONSE_NAME[id], lights: [], message: { from: "zone", to: "validator", name: RESPONSE_NAME[id], detail: octets(n) },
      text: `The answer comes back: ${n.toLocaleString("en-US")} octets as computed from its records`
        + `${n > EDNS_PAYLOAD ? `, more than the ${EDNS_PAYLOAD} octets of DNS Flag Day 2020, so over UDP a server would set TC and the `
          + "validator ask again over TCP" : `, within the ${EDNS_PAYLOAD} octets of DNS Flag Day 2020`}.` });
  };
  const check = (name: string, lights: string[] = []) => {
    const s = v.steps.find((x) => x.name === name);
    if (!s) return;
    steps.push({ label: `${s.ok ? "✓" : "✗"} ${CHECK_LABEL[name]}`, actor: "validator", lights: s.ok ? lights : [], check: { name, ok: s.ok },
      text: `${name}: ${s.ok ? "it passes" : "it fails"}; ${s.note}.` });
  };

  ask("dnskeys");
  check(STEP.ds);
  check(STEP.dnskeySig, ["dnskeys:validator"]);
  if (v.stopped) {
    const why = v.steps.find((s) => s.name === v.stopped)?.note ?? "";
    steps.push({ label: "✕ bogus", actor: "validator", lights: [],
      text: `The validator stops at the DNSKEY RRset: ${why}. With no key it trusts, every answer below is bogus.`,
      failure: { message: RESPONSE_NAME.dnskeys, from: "zone", by: "validator", alert: "bogus", why } });
    return steps;
  }
  ask("answer");
  check(STEP.answerSig, ["answer:validator"]);
  ask("nxdomain");
  check(STEP.nxName);
  check(STEP.nxWildcard, v.verdicts.nxdomain === "secure" ? ["nxdomain:validator"] : []);
  ask("nodata");
  check(STEP.nodataType, ["nodata:validator"]);
  return steps;
}
