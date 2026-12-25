/**
 * SSHFP records (RFC 4255) of post-quantum SSH host keys in the DNSSEC lab's zone, and the way an SSH client follows one
 * (checklist rows 4.4j.12 to 4.4j.15): www.lab.example. publishes the SHA-256 fingerprint (type 2, RFC 6594) of two host
 * keys, ssh-mldsa44-ed25519 and ssh-mldsa87-p384, the composites of draft-ietf-sshm-composite-sigs-04. A client that is
 * offered a host key hashes its public key blob, looks for an SSHFP of the key's algorithm number with that fingerprint
 * (section 2.3), and may trust it only if DNSSEC authenticates the record (section 2.4): the RRset's RRSIG by the zone's
 * ZSK, and the ZSK by the chain down from the DS.
 *
 * The algorithm numbers 7 and 8 are provisional: IANA registered them as temporary on 23 December 2026, until 23
 * December 2027. OpenSSH's development branch has them since that day (dns.h, commit
 * 0e79d81f133573541b76c7000c3d8468e8d0466e); its releases up to 10.6p2 do not.
 *
 * Only the public half of a host key is made here: no SSH connection is modelled, so nothing is signed with it and its
 * private half is dropped at once.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { p384 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { p384KeyToSsh, pair, SSH_COMPOSITES, type SshCompositeName } from "../pki/sshKeys";
import type { Random } from "./algorithms";
import type { DnssecRun } from "./lab";
import { checkRrsigs, STEP } from "./validate";
import { concat, presentRdata, toBase64, toHex, type DnskeyRdata, type SshfpRdata } from "./wire";
import { ORIGIN, rrset, rrsigsOf } from "./zone";

/** The algorithm numbers of the draft's two host key types, as IANA registered them, temporarily. */
export const SSHFP_ALGORITHM: Record<SshCompositeName, number> = { "ssh-mldsa44-ed25519": 7, "ssh-mldsa87-p384": 8 };
export const HOST_KEY_NAMES = Object.keys(SSHFP_ALGORITHM) as SshCompositeName[];
/** The registration's two days: IANA's registry says "TEMPORARY - registered 2026-12-23, expires 2027-12-23". */
export const SSHFP_NUMBERS_REGISTERED = "23 December 2026";
export const SSHFP_NUMBERS_EXPIRE = "23 December 2027";
/** The name whose host keys the zone publishes. */
export const SSH_HOST = `www.${ORIGIN}`;

/** An SSH host key's public half: its algorithm's name, and the blob of RFC 4253 section 6.6 a server sends and a fingerprint is of. */
export interface HostKey { name: SshCompositeName; blob: Uint8Array }

/** A new host key's public half, its private half dropped. */
export function makeHostKey(name: SshCompositeName, random: Random): HostKey {
  const mldsa = SSH_COMPOSITES[name].mldsa.impl.keygen(random(32)).publicKey;
  const key = name === "ssh-mldsa44-ed25519" ? concat(mldsa, ed25519.getPublicKey(random(32)))
    : p384KeyToSsh(concat(mldsa, p384.getPublicKey(p384.utils.randomSecretKey(random(p384.lengths.seed!)), false)));
  return { name, blob: pair(name, key) };
}

export const fingerprintOf = (key: HostKey) => sha256(key.blob);

/** The key's SSHFP record, SHA-256. */
export const sshfpOf = (key: HostKey): SshfpRdata =>
  ({ type: "SSHFP", algorithm: SSHFP_ALGORITHM[key.name], fingerprintType: 2, fingerprint: fingerprintOf(key) });

/** The key as a line of OpenSSH's public key files, which ssh-keygen reads. */
export const publicKeyLine = (key: HostKey) => `${key.name} ${toBase64(key.blob)}`;

export interface SshfpStep { name: string; how: string; ok: boolean; note: string }

/** What an SSH client makes of `offered`, the host key a server at `SSH_HOST` sends, from the run's published zone and DS. */
export function followSshfp(run: DnssecRun, offered: HostKey): SshfpStep[] {
  const fingerprint = toHex(fingerprintOf(offered));
  const published = rrset(run.published, SSH_HOST, "SSHFP");
  const algorithm = SSHFP_ALGORITHM[offered.name];
  const found = published.map((r) => r.rdata as SshfpRdata).filter((r) => r.algorithm === algorithm && r.fingerprintType === 2);
  const match = found.find((r) => toHex(r.fingerprint) === fingerprint);
  // The validator reached the end of the chain only if every step to the DNSKEY RRset's RRSIG passed.
  const chain = run.validation.steps.find((s) => s.name === STEP.dnskeySig)?.ok === true;
  const keys = rrset(run.published, ORIGIN, "DNSKEY").map((r) => r.rdata as DnskeyRdata);
  const sig = checkRrsigs(published, rrsigsOf(run.published, SSH_HOST, "SSHFP"), keys, ORIGIN, run.now);
  return [
    { name: "The host key's fingerprint", how: "SHA-256 of the public key blob the server sends (RFC 4255 section 3.1.3)", ok: true,
      note: `${offered.name}, ${offered.blob.length.toLocaleString("en-US")} octets: ${fingerprint}` },
    { name: `${SSH_HOST} SSHFP`, how: `an SSHFP record with algorithm ${algorithm} and this fingerprint (RFC 4255 section 2.3)`, ok: !!match,
      note: match ? `SSHFP ${presentRdata(match)}` : `the zone's record of algorithm ${algorithm} has another: ${found.map(presentRdata).join("; ")}` },
    { name: "The SSHFP RRset's RRSIG", how: "a signature by a DNSKEY of the zone over the whole RRset (RFC 4035 section 5.3)", ok: sig.ok, note: sig.note },
    { name: "The DNSKEY RRset, up to the DS", how: "the DNSKEYs signed by the key the DS names, as the validator above checks them (RFC 4035 section 5.2)",
      ok: chain, note: chain ? `the DS with key tag ${run.anchor.keyTag} matches the KSK, which signs the DNSKEY RRset`
        : `the validator stopped at ${run.validation.stopped}, so it trusts none of the zone's keys` },
  ];
}
