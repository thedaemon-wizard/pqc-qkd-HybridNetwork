#!/usr/bin/env python3
"""Whom the shipped software trusts: the root certificates of Linux systems and language runtimes, counted by kind of key.

    python3 -I tools/shipped-pairs/trust.py --write FILE    # read the lists and record them
    python3 -I tools/shipped-pairs/trust.py --check FILE    # read them again; fails where an authority with ECDSA P-256 came or went, or one with a new kind of key came

The lists are the ones in the official images, after the system's own package of them is installed where the image has none, and for a runtime
the one that it takes by default there; the package certifi, which many Python programs bring along; and the lists of Mozilla, Chrome and Microsoft
as their makers publish them. Exits with 1 where a list changed, and with 2 where one could not be read. Needs Docker, the network and openssl;
removes what it started. /tls shows the record (checklist row 4.4m.10).
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import csv
import datetime
import io
import json
import re
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measure as shipped  # noqa: E402

shipped.TAG = TAG = "trust-stores"
sh, host = shipped.sh, shipped.host
# Each prints the version of its list as the first line and then the certificates.
APT = "(apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y ca-certificates) >/tmp/apt 2>&1 || { cat /tmp/apt >&2; exit 1; }; dpkg-query -W -f '${Version}\\n' ca-certificates | sed 's/[^0-9].*//'; cat /etc/ssl/certs/ca-certificates.crt"
RPM = "rpm -q --qf '%{VERSION}\\n' ca-certificates; cat /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
ZYPP = "rpm -q --qf '%{VERSION}\\n' ca-certificates-mozilla; cat /var/lib/ca-certificates/ca-bundle.pem"
JAVA = "keytool -list -rfc -cacerts -storepass changeit 2>/dev/null"
NODE = "console.log(require('tls').getCACertificates('default').join('\\n'))"
ROOTS = {"Java": JAVA, "Node.js": f'node -e "{NODE}"', "Bun": f'bun -e "{NODE}"', "Deno": "deno eval \"import tls from 'node:tls'; console.log(tls.getCACertificates('default').join('\\n'))\""}
#: Go and Erlang/OTP have no list of their own and take the system's.
RUNTIMES = {n: x for n, x in shipped.PROGRAMS.items() if n.split()[0] in ROOTS}
SYSTEMS = {n: x[0] for n, x in shipped.SYSTEMS.items() if "DEFAULT:PQ" not in n}
MOZILLA = "https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites"
CHROME = "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT"
MICROSOFT = "https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSV"
NAMES = {"prime256v1": "ECDSA P-256", "secp384r1": "ECDSA P-384", "secp521r1": "ECDSA P-521"}


def again(get, *args):
    """What `get` returns, after up to three tries."""
    for wait in (5, 20, None):
        try:
            return get(*args)
        except (OSError, RuntimeError, subprocess.SubprocessError, SystemExit) as e:
            if wait is None:
                raise SystemExit(f"not read: {args[0]}\n{e}") from e
            time.sleep(wait)


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


def system(name: str) -> str:
    return sh("docker", "run", "--rm", "--platform", "linux/amd64", "--name", host(name), "--entrypoint", "sh", SYSTEMS[name], "-c", APT if name.startswith(("Ubuntu", "Debian")) else ZYPP if "SUSE" in name else RPM, timeout=300)


def runtime(name: str) -> str:
    image, version, *_ = RUNTIMES[name]
    return sh("docker", "run", "--rm", "--platform", "linux/amd64", "--name", host(name), "--entrypoint", "sh", image, "-c", f"({version}) | tail -n 1; {ROOTS[name.split()[0]]}", timeout=300)


def certifi(_: str) -> str:
    about = json.loads(fetch("https://pypi.org/pypi/certifi/json"))
    wheel = next(f["url"] for f in about["urls"] if f["packagetype"] == "bdist_wheel")
    return about["info"]["version"] + "\n" + zipfile.ZipFile(io.BytesIO(fetch(wheel))).read("certifi/cacert.pem").decode()


def browsers(name: str) -> str:
    return "\n" + (fetch(MOZILLA) if name.startswith("Mozilla") else base64.b64decode(fetch(CHROME))).decode()


def microsoft(table: str) -> list[dict[str, str]]:
    """The authorities that Microsoft trusts for servers, from its table: it has no certificates, and the owner of each authority."""
    out = []
    for x in csv.DictReader(io.StringIO(table.lstrip("\ufeff"))):
        if x["Microsoft Status"] != "Disabled" and "Server Authentication" in x["Microsoft EKUs"]:
            kind, size = x["Public Key Algorithm"].split()[:2]
            unit = re.search(r"OU=([^;]* - R\d+)", x["Subject"])
            out.append({"sha256": x["SHA-256 Fingerprint"].lower(), "name": unit[1] if unit else x["CA Common Name or Certificate Name"], "owner": x["CA Owner"],
                        "key": f"RSA {size}" if kind == "RSA" else NAMES.get(size.replace("secp256r1", "prime256v1"), size), "until": datetime.datetime.strptime(x["Valid To [GMT]"], "%Y %b %d").date().isoformat()})
    return out


STORES = {**dict.fromkeys(SYSTEMS, system), **dict.fromkeys(RUNTIMES, runtime), "Python certifi": certifi, "Mozilla's list": browsers, "Chrome's list": browsers}


def read(pem: str) -> dict[str, str]:
    """A root certificate: its digest, its name, the kind of its key and the day on which it ends."""
    said = subprocess.run(["openssl", "x509", "-noout", "-text", "-fingerprint", "-sha256", "-nameopt", "multiline,utf8,-esc_msb"], input=pem, capture_output=True, text=True, check=True).stdout
    kind, curve = re.search(r"Public Key Algorithm: (\S+)", said)[1], re.search(r"ASN1 OID: (\S+)", said)
    subject = said.split("Subject:", 1)[1].split("Subject Public Key Info", 1)[0]
    part = {k: re.search(rf"{k}\s*= (.*)", subject) for k in ("commonName", "organizationalUnitName", "organizationName")}
    key = f"RSA {re.search(r'Public-Key: .(\d+) bit', said)[1]}" if kind == "rsaEncryption" else NAMES.get(curve[1], curve[1]) if curve else kind
    # One authority of GlobalSign has its own name in the unit alone.
    unit = part["organizationalUnitName"]
    name = unit[1] if unit and " - R" in unit[1] else next(p[1] for p in part.values() if p)
    return {"sha256": re.search(r"Fingerprint=(\S+)", said)[1].replace(":", "").lower(), "name": name, "key": key, "until": datetime.datetime.strptime(" ".join(re.search(r"Not After : (.*) GMT", said)[1].split()), "%b %d %H:%M:%S %Y").date().isoformat()}


def measure(pull: bool) -> dict:
    images = sorted({*SYSTEMS.values(), *(x[0] for x in RUNTIMES.values())})
    with cf.ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda i: again(lambda x: sh("docker", "pull", "-q", "--platform", "linux/amd64", x), i), images if pull else []))
        said = dict(zip(STORES, ex.map(lambda n: again(STORES[n], n), STORES)))
        table = ex.submit(again, fetch, MICROSOFT).result().decode()
        lists = {n: sorted(set(re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", "\n".join(x.strip() for x in text.splitlines()), re.S))) for n, text in said.items()}
        every = sorted({p for of in lists.values() for p in of})
        roots = dict(zip(every, ex.map(read, every)))
    return summary({**{n: (said[n].splitlines()[0].strip(), [roots[p] for p in of]) for n, of in lists.items()}, "Microsoft's list": ("", microsoft(table))})


def summary(lists: dict[str, tuple[str, list[dict[str, str]]]]) -> dict:
    """The record: each list by kind of key, and where each authority with P-256 is."""
    stores, weak = {}, {}
    for n, (version, roots) in lists.items():
        if len(roots) < 50:
            raise SystemExit(f"{n}: {len(roots)} certificates, which is no list of public authorities")
        kinds = [r["key"] for r in roots]
        stores[n] = {"version": version, "keys": {k: kinds.count(k) for k in sorted(set(kinds))}}
        for r in roots:
            if r["key"] == "ECDSA P-256":
                x = weak.setdefault(r["sha256"], {"name": r["name"], "owner": "", "until": r["until"], "in": []})
                x["in"].append(n)
                x["owner"] = r.get("owner", x["owner"])
    return {"stores": stores, "p256": dict(sorted(weak.items(), key=lambda x: (-len(x[1]["in"]), x[1]["name"])))}


def outcome(record: dict) -> dict[str, list[str]]:
    """What a new run must find again, for each list: its authorities with P-256 by digest, and the kinds of key that are neither RSA nor ECDSA. The number of the others changes with every update."""
    return {n: sorted(f"{x['name']} until {x['until']}, {digest[:16]}" for digest, x in record["p256"].items() if n in x["in"]) + [k for k in s["keys"] if not k.startswith(("RSA ", "ECDSA "))] for n, s in record["stores"].items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--check", type=Path)
    how.add_argument("--write", type=Path)
    ap.add_argument("--no-pull", action="store_true", help="with the images that this machine has")
    a = ap.parse_args()
    try:
        got = measure(not a.no_pull)
    except SystemExit as e:
        print(f"NOT MEASURED, which says nothing about a change: {e}", file=sys.stderr)
        return 2
    for n, s in got["stores"].items():
        print(f"{n} ({s['version']}): {s['keys']}")
    if a.write:
        a.write.write_text(json.dumps({"measured": datetime.date.today().isoformat(), **got}, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    if a.check:
        then, now = outcome(json.loads(a.check.read_text(encoding="utf-8"))), outcome(got)
        bad = [f"DIFFERS {n}: {now.get(n)}, recorded {then.get(n)}" for n in {**then, **now} if then.get(n) != now.get(n)]
        print("\n".join(bad) or "as recorded")
        return bool(bad)
    return 0


if __name__ == "__main__":
    sys.exit(main())
