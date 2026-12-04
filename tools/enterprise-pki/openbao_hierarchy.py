"""OpenBao 2.7.3's PKI secrets engine makes an ML-DSA hierarchy of /ca's shape, for the page's checks to read (CI job
openbao, checklist row 4.4h.65).

    OPENBAO_DEV_ADDR=http://localhost:8200 OPENBAO_DEV_TOKEN=... python3 -I tools/enterprise-pki/openbao_hierarchy.py <out>

The server must be a `bao server -dev` that this run may change: it is asked first, and refused unless it reports version
2.7.3 and in-memory storage (sys/seal-status), so that a real OpenBao named by mistake is left alone. The run mounts a PKI
engine at a fresh path, and writes, as PEM:
  - 0-root.pem (ML-DSA-87, self-signed, root/generate/internal), 1-intermediate.pem (ML-DSA-65, pathLen 1) and
    2-issuing.pem (ML-DSA-65, pathLen 0), each CA below the root from the request intermediate/generate/internal makes,
    signed by its issuer's sign-intermediate and taken back with intermediate/set-signed, and 3-end-entity.pem
    (ML-DSA-44), issued by a role of the issuing CA whose key_usage is DigitalSignature alone;
  - 1-intermediate-request.pem and 2-issuing-request.pem, the PKCS#10 requests OpenBao made for the two CAs;
  - 3-end-entity-default-usage.pem (ML-DSA-44), issued by a role left with OpenBao's default key_usage
    (DigitalSignature, KeyAgreement and KeyEncipherment), which it writes into an ML-DSA certificate as it is;
  - crl-empty.pem, the issuing CA's CRL before anything is revoked, and crl-revoked.pem, its CRL once the end entity
    is revoked.
The validity periods nest as /ca's do (a year, nine months, six months, a month). Every private key stays in OpenBao
(the internal type), but for the end entities' keys, which `issue` returns and this script drops: nothing of them is
written, and the fixtures keep only what a relying party sees.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "2.7.3"
ORG = "PQC-QKD Hybrid PoC lab (made by OpenBao)"
DOMAIN = "openbao.pqcqkd.local"


class Bao:
    def __init__(self, addr: str, token: str):
        self.addr = addr.rstrip("/")
        self.token = token

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        kind = "application/merge-patch+json" if method == "PATCH" else "application/json"  # as OpenBao asks of a PATCH
        req = urllib.request.Request(f"{self.addr}/v1/{path}", data=data, method=method,
                                     headers={"X-Vault-Token": self.token, "Content-Type": kind})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise SystemExit(f"{method} {path}: HTTP {e.code}: {e.read().decode(errors='replace')[:500]}") from None
        return json.loads(raw) if raw else {}

    def data(self, method: str, path: str, body: dict | None = None) -> dict:
        return self.call(method, path, body).get("data") or {}

    def text(self, path: str) -> str:
        req = urllib.request.Request(f"{self.addr}/v1/{path}", headers={"X-Vault-Token": self.token})
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read().decode()


def refuse_unless_dev(bao: Bao) -> None:
    status = bao.call("GET", "sys/seal-status")
    if status.get("version") != VERSION or status.get("storage_type") != "inmem" or status.get("sealed"):
        raise SystemExit(f"refusing: the server reports version {status.get('version')!r}, storage "
                         f"{status.get('storage_type')!r}, sealed {status.get('sealed')!r}; this script changes only an "
                         f"unsealed in-memory dev server of OpenBao {VERSION}")


def write(out: Path, name: str, text: str) -> None:
    (out / f"{name}.pem").write_text(text.strip() + "\n")


def main(out_dir: str) -> int:
    addr = os.environ.get("OPENBAO_DEV_ADDR", "http://localhost:8200")
    token = os.environ.get("OPENBAO_DEV_TOKEN")
    if not token:
        raise SystemExit("OPENBAO_DEV_TOKEN is not set")
    bao = Bao(addr, token)
    refuse_unless_dev(bao)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    mount = f"lab-pki-{secrets.token_hex(4)}"
    bao.call("POST", f"sys/mounts/{mount}", {"type": "pki", "config": {"max_lease_ttl": "8784h"}})

    root = bao.data("POST", f"{mount}/root/generate/internal", {
        "common_name": "OpenBao lab root CA (simulated)", "organization": ORG, "key_type": "mldsa", "key_bits": 87,
        "ttl": "8760h", "issuer_name": "root", "key_name": "root"})
    write(out, "0-root", root["certificate"])

    # The two CAs below the root: OpenBao makes the key and the request, its issuer signs it, and it is taken back.
    for file, name, issuer, days, path_len in (("1-intermediate", "intermediate", "root", 270, 1),
                                               ("2-issuing", "issuing", "intermediate", 180, 0)):
        cn = f"OpenBao lab {name} CA (simulated)"
        csr = bao.data("POST", f"{mount}/intermediate/generate/internal", {
            "common_name": cn, "organization": ORG, "key_type": "mldsa", "key_bits": 65, "key_name": name})["csr"]
        write(out, f"{file}-request", csr)
        cert = bao.data("POST", f"{mount}/issuer/{issuer}/sign-intermediate", {
            "csr": csr, "common_name": cn, "organization": ORG, "ttl": f"{days * 24}h", "max_path_length": path_len,
            "format": "pem"})["certificate"]
        imported = bao.data("POST", f"{mount}/intermediate/set-signed", {"certificate": cert})["imported_issuers"]
        if len(imported) != 1:
            raise SystemExit(f"set-signed took back {imported!r} for the {name} CA, not one issuer")
        bao.call("PATCH", f"{mount}/issuer/{imported[0]}", {"issuer_name": name})
        write(out, file, cert)

    # Two roles of the issuing CA: one with the key usage RFC 9881 section 5 allows an ML-DSA end entity, and one left
    # with OpenBao's default.
    common = {"issuer_ref": "issuing", "key_type": "mldsa", "key_bits": 44, "allowed_domains": [DOMAIN],
              "allow_subdomains": True, "organization": [ORG], "ttl": "720h", "max_ttl": "720h"}
    bao.call("POST", f"{mount}/roles/end-entity", {**common, "key_usage": ["DigitalSignature"]})
    bao.call("POST", f"{mount}/roles/end-entity-default-usage", common)
    ee = bao.data("POST", f"{mount}/issue/end-entity", {"common_name": f"ee.{DOMAIN}"})
    write(out, "3-end-entity", ee["certificate"])
    default_usage = bao.data("POST", f"{mount}/issue/end-entity-default-usage",
                             {"common_name": f"ee-default-usage.{DOMAIN}"})
    write(out, "3-end-entity-default-usage", default_usage["certificate"])

    # The issuing CA's CRL before anything is revoked, rebuilt so that it is this moment's, and after the end entity is.
    bao.call("GET", f"{mount}/crl/rotate")
    write(out, "crl-empty", bao.text(f"{mount}/issuer/issuing/crl/pem"))
    bao.call("POST", f"{mount}/revoke", {"serial_number": ee["serial_number"]})
    write(out, "crl-revoked", bao.text(f"{mount}/issuer/issuing/crl/pem"))

    print(f"OpenBao {VERSION} made an ML-DSA hierarchy of /ca's shape, two requests, a second end entity with its default "
          f"key usage, and two CRLs of its issuing CA in {out}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: openbao_hierarchy.py <out>")
    sys.exit(main(sys.argv[1]))
