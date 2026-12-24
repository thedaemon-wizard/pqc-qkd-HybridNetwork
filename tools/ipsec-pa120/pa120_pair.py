"""A PPK-less IKEv2 pair shaped after ANSSI-PA-120, run beside the lane in CI (VERIFICATION_CHECKLIST row 2.18).

docs/threat-model.md sets the lane, whose purpose is an RFC 8784 PPK, beside ANSSI-PA-120 (2026-11-17), whose rule 25
forbids a pre-shared key for the confidentiality of IKEv2 for Diffusion Restreinte data. This runs, in the lane's own
strongSwan 6.1.0 image, a pair shaped after the guide where strongSwan 6.1.0 can be, and reads from charon's logs what
each rule asks of the exchanges. It is a comparison, not a claim of conformance, and nothing of it is deployed.

  python3 -I pa120_pair.py --image pqcqkd/strongswan:local --out DIR

Three runs, each on its own pair, both nodes on a private bridge (10.120.0.0/24):
  main     both ends propose groups 19 and 28 with ML-KEM-768 and -1024 (rule 32), ECDSA P-256 certificates (rules 34
           and 35, no pre-shared key), fragmentation on (rule 20); the initiator rekeys its IKE SA every 50 s and its
           Child SA every 20 s, the responder only after an hour, so that the two do not rekey at once: with the same
           lifetimes at both ends nearly every rekey collided in a 46-minute run on the development machine
           (2026-12-06), which strongSwan resolved as RFC 7296 section 2.8 and RFC 9370 have it, at the cost of an
           abandoned exchange each time. Required: ECP_256 with KE1_ML_KEM_768 selected, the IKE_INTERMEDIATE carrying
           ML-KEM fragmented (rules 21, 22 and 20), at least two IKE SA and four Child SA rekeys, one IKE_FOLLOWUP_KE
           per rekey and every rekeyed Child SA with the hybrid exchange (rule 23), no collision, no failure, and
           traffic through the Child SA.
  bp1024   the initiator proposes only group 28 (brainpoolP256r1) with ML-KEM-1024, the responder its full list:
           ECP_256_BP with KE1_ML_KEM_1024 selected (rule 32's other half), and a Child SA rekeyed with them.
  no-kem   the responder proposes the groups without ML-KEM: no IKE SA, and the initiator receives
           NO_PROPOSAL_CHOSEN; the hybrid is not negotiated away. This is the run that shows the checks can fail.
It prints one line per run, keeps both nodes' logs in DIR, and exits 1 if any run does not do what it should.

  python3 -I pa120_pair.py --image pqcqkd/strongswan:local --previous IMAGE --out DIR

runs instead the two pairs an operator has while one end is upgraded before the other (row 2.20): the previous strongSwan
release's image initiating to --image, then the reverse, each for 75 s with the lifetimes and checks of the main run, and
at least one IKE SA and two Child SA rekeys. The two ends must log different strongSwan versions. Each pair starts fresh:
no running tunnel is upgraded, and there is no PPK.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
NETWORK, SUBNET, NET = "pa120-net", "10.120.0.0/24", "10.120.0"
FULL_IKE = "aes256gcm16-prfsha384-ecp256-ecp256bp-ke1_mlkem768-ke1_mlkem1024"
FULL_ESP = "aes256gcm16-ecp256-ecp256bp-ke1_mlkem768-ke1_mlkem1024"
BP_IKE = "aes256gcm16-prfsha384-ecp256bp-ke1_mlkem1024"
BP_ESP = "aes256gcm16-ecp256bp-ke1_mlkem1024"
NOKEM_IKE = "aes256gcm16-prfsha384-ecp256-ecp256bp"
NOKEM_ESP = "aes256gcm16-ecp256-ecp256bp"

PKI = r"""
set -e; cd /pki
pki --gen --type ecdsa --size 256 --outform pem > ca.key
pki --self --ca --lifetime 2 --in ca.key --type ecdsa --dn "O=pa120 comparison, CN=pa120 throwaway CA" --outform pem > ca.crt
for n in ini res; do
  pki --gen --type ecdsa --size 256 --outform pem > $n.key
  pki --pub --in $n.key --type ecdsa | pki --issue --cacert ca.crt --cakey ca.key \
    --dn "O=pa120 comparison, CN=$n.pa120.test" --san $n.pa120.test --lifetime 2 --outform pem > $n.crt
done
"""

FAILURE = re.compile(r"AUTH_FAILED|N\(NO_PROP\)|N\(INVAL_KE\)|N\(TEMP_FAIL\)|NO_PROPOSAL_CHOSEN")


def sh(*args: str, check: bool = True, capture: bool = True) -> str:
    r = subprocess.run(list(args), capture_output=capture, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])}...: exit {r.returncode}: {r.stderr.strip()[:300]}")
    return (r.stdout or "") + (r.stderr or "")


def start(image: str, pki: Path, role: str, ike: str, esp: str, ike_rekey: str, child_rekey: str) -> str:
    name = f"pa120-{role[:3]}"
    ip = f"{NET}.10" if role == "initiator" else f"{NET}.20"
    sh("docker", "run", "-d", "--name", name, "--network", NETWORK, "--ip", ip,
       "--cap-add", "NET_ADMIN", "--cap-add", "SYS_MODULE",
       "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv4.conf.all.accept_redirects=0",
       "--sysctl", "net.ipv4.conf.all.send_redirects=0",
       "-e", f"NET={NET}", "-e", f"IKE_PROPOSALS={ike}", "-e", f"ESP_PROPOSALS={esp}",
       "-e", f"IKE_REKEY={ike_rekey}", "-e", f"CHILD_REKEY={child_rekey}",
       "-v", f"{HERE / 'node.sh'}:/pa120/node.sh:ro", "-v", f"{pki}:/pa120/pki:ro",
       "--entrypoint", "/bin/sh", image, "/pa120/node.sh", role)
    for _ in range(100):
        if f"[pa120] {role} loaded" in sh("docker", "logs", name, check=False):
            return name
        time.sleep(0.2)
    raise RuntimeError(f"{name} did not load its configuration")


def established(name: str) -> bool:
    return "ESTABLISHED" in sh("docker", "exec", name, "swanctl", "--list-sas", check=False)


def stop() -> None:
    for name in ("pa120-ini", "pa120-res"):
        sh("docker", "rm", "-f", name, check=False)


def run_pair(images: tuple[str, str], pki: Path, out: Path, label: str, ini: tuple[str, str, str, str], res: tuple[str, str, str, str],
             seconds: int, expect_up: bool) -> tuple[str, str, str]:
    stop()
    start(images[1], pki, "responder", *res)
    start(images[0], pki, "initiator", *ini)
    up = False
    for _ in range(60):
        if established("pa120-ini") and established("pa120-res"):
            up = True
            break
        time.sleep(0.5)
    ping = ""
    if up and expect_up:
        time.sleep(seconds)
        ping = sh("docker", "exec", "pa120-ini", "ping", "-c", "3", "-W", "1", "-q", f"{NET}.20", check=False)
    elif not expect_up:
        time.sleep(seconds)
    logs = {n: sh("docker", "logs", n, check=False) for n in ("pa120-ini", "pa120-res")}
    for n, text in logs.items():
        (out / f"{label}-{n}.log").write_text(text)
    up_now = established("pa120-ini") and established("pa120-res")
    stop()
    return logs["pa120-ini"], logs["pa120-res"], ping if up and up_now else ("" if expect_up else "not up")


def count(pattern: str, text: str) -> int:
    return len(re.findall(pattern, text))


def check_hybrid(label: str, ini: str, res: str, ping: str, group: str, kem: str, min_ike: int, min_child: int) -> list[str]:
    faults = []
    selected = re.findall(r"selected proposal: IKE:\S*?/(ECP_256(?:_BP)?)/(KE1_ML_KEM_\d+)", ini)
    if not selected or selected[0] != (group, kem):
        faults.append(f"IKE_SA_INIT selected {selected[:1]}, not {group} with {kem}")
    if not re.search(r"generating IKE_INTERMEDIATE request \d+ \[ EF\(1/", ini):
        faults.append("no fragmented IKE_INTERMEDIATE from the initiator")
    ike_rekeys = count(r"IKE_SA pa120\[\d+\] rekeyed", ini)
    child_rekeys = count(r"rekeyed CHILD_SA net\{\d+\}", ini)
    followups = count(r"generating IKE_FOLLOWUP_KE request \d+ \[ KE N\(ADD_KE\) \]", ini)
    if ike_rekeys < min_ike or child_rekeys < min_child:
        faults.append(f"{ike_rekeys} IKE and {child_rekeys} Child SA rekeys, fewer than {min_ike} and {min_child}")
    if followups != ike_rekeys + child_rekeys:
        faults.append(f"{followups} IKE_FOLLOWUP_KE for {ike_rekeys + child_rekeys} rekeys")
    # charon names an ESP proposal as AES_GCM_16_256/ECP_256/NO_EXT_SEQ/KE1_ML_KEM_768: the group and the KEM are parts.
    esp = re.findall(r"selected proposal: ESP:(\S+)", ini)
    without = [e for e in esp[1:] if not {group, kem} <= set(e.split("/"))]
    if not esp[1:] or without:
        faults.append(f"rekeyed Child SAs without {group}/{kem}: {without[:2]}")
    collisions = count(r"rekey collision", ini + res)
    if collisions:
        faults.append(f"{collisions} rekey collisions")
    failures = sorted(set(FAILURE.findall(ini + res)))
    if failures:
        faults.append(f"failures in the logs: {failures}")
    if not re.search(r"3 packets transmitted, 3 received", ping):
        faults.append(f"no traffic through the Child SA: {ping.strip()[:80]!r}")
    if faults:
        return [f"FAIL {label}: " + "; ".join(faults)]
    return [f"ok {label}: {group} with {kem}; IKE_INTERMEDIATE fragmented; {ike_rekeys} IKE SA and {child_rekeys} Child SA "
            f"rekeys, each with IKE_FOLLOWUP_KE; no collision; no failure; ping 3 of 3"]


def version(log: str) -> str:
    m = re.search(r"Starting IKE charon daemon \(strongSwan ([\w.]+)", log)
    return m.group(1) if m else "unknown"


def skew(image: str, previous: str, pki: Path, out: Path) -> list[str]:
    lines = []
    for label, images in (("previous-to-current", (previous, image)), ("current-to-previous", (image, previous))):
        ini, res, ping = run_pair(images, pki, out, label, (FULL_IKE, FULL_ESP, "50s", "20s"), (FULL_IKE, FULL_ESP, "1h", "1h"), 75, True)
        ends = version(ini), version(res)
        lines += check_hybrid(f"strongSwan {ends[0]} to {ends[1]}", ini, res, ping, "ECP_256", "KE1_ML_KEM_768", 1, 2)
        if ends[0] == ends[1] or "unknown" in ends:
            lines.append(f"FAIL {label}: the two ends are strongSwan {ends[0]} and {ends[1]}")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="pqcqkd/strongswan:local")
    ap.add_argument("--previous", help="the previous release's image: run the version-skew pairs instead")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seconds", type=int, default=130)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    with tempfile.TemporaryDirectory(prefix="pa120-pki-") as tmp:
        pki = Path(tmp)
        os.chmod(pki, 0o755)
        sh("docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{pki}:/pki",
           "--entrypoint", "sh", a.image, "-c", PKI)
        sh("docker", "network", "rm", NETWORK, check=False)
        sh("docker", "network", "create", "--subnet", SUBNET, NETWORK)
        try:
            if a.previous:
                lines = skew(a.image, a.previous, pki, out)
                print("\n".join(lines))
                return 1 if any(l.startswith("FAIL") for l in lines) else 0
            ini, res, ping = run_pair((a.image, a.image), pki, out, "main", (FULL_IKE, FULL_ESP, "50s", "20s"),
                                      (FULL_IKE, FULL_ESP, "1h", "1h"), a.seconds, True)
            lines += check_hybrid("main", ini, res, ping, "ECP_256", "KE1_ML_KEM_768", 2, 4)
            ini, res, ping = run_pair((a.image, a.image), pki, out, "bp1024", (BP_IKE, BP_ESP, "1h", "15s"),
                                      (FULL_IKE, FULL_ESP, "1h", "1h"), 40, True)
            lines += check_hybrid("bp1024", ini, res, ping, "ECP_256_BP", "KE1_ML_KEM_1024", 0, 1)
            ini, res, state = run_pair((a.image, a.image), pki, out, "no-kem", (FULL_IKE, FULL_ESP, "1h", "1h"),
                                       (NOKEM_IKE, NOKEM_ESP, "1h", "1h"), 15, False)
            refused = "N(NO_PROP)" in ini and state == "not up"
            lines.append("ok no-kem: no IKE SA; the initiator received NO_PROPOSAL_CHOSEN" if refused
                         else f"FAIL no-kem: an IKE SA came up, or NO_PROPOSAL_CHOSEN was not received ({state!r})")
        finally:
            stop()
            sh("docker", "network", "rm", NETWORK, check=False)
    print("\n".join(lines))
    bad = [l for l in lines if l.startswith("FAIL")]
    print(f"PA-120-shaped pair: {len(lines) - len(bad)} of {len(lines)} runs as they should")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
