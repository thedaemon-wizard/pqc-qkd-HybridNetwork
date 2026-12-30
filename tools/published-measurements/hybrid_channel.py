#!/usr/bin/env python3
"""Writes the published key rates in "A deployed link of fibre and free space" on /cv-qkd (checklist row 4.4l.68).

    python3 -I tools/published-measurements/hybrid_channel.py --xlsx FILE [--write]

FILE is HBMsummary.xlsx of "Squeezed- and coherent-state CV-QKD over a deployed hybrid fibre-free-space channel" (2026),
https://doi.org/10.5281/zenodo.21933410, CC BY 4.0: 30 clusters of frames with coherent states, each with the modulation
variance, the excess noise, the electronic noise, the means of the transmittance and of its square root, the frames in the cluster
and in all, and the key rate that the authors calculated. It is not in this repository. Its MD5 is checked against the record's.

The article, arXiv:2608.20088v2, has what the file has not: detector efficiency 0.68 and reconciliation 95 % (caption of its
key-rate figure), heterodyne detection with a trusted detector, and that the excess noise is referred to the channel output.
The 22 clusters treated by covariance-matrix averaging (CMA) are kept. For the 8 treated by de-fading (DF) the file does not
say to which transmittance the data were brought, so their rate cannot be calculated from it.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "services/webui-frontend/src/lib/sim/cvHybridChannel.json"
MD5 = "66c78c8faffdfe607f7b5dc4c27126d8"
NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
HEAD = ["Data set", "Channel", "Modulation variance [SNU]", "N", "Mean PDT transmittance [dB]", "Cluster", " [SNU]", "", "Sqr@[]",
        "electronic noise [SNU]", "Frames", "weighed SKR [bits/use]", "Method"]


def sheet(data: bytes) -> list[list[str]]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        texts = ["".join(t.text or "" for t in si.iter(f"{{{NS['m']}}}t")) for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall("m:si", NS)]  # noqa: S314 -- the file is pinned by its hash
        out = []
        for row in ET.fromstring(z.read("xl/worksheets/sheet1.xml")).iter(f"{{{NS['m']}}}row"):  # noqa: S314
            cells = [""] * len(HEAD)
            for c in row.findall("m:c", NS):
                value = c.findtext("m:v", "", NS)
                cells["ABCDEFGHIJKLM".index(re.sub(r"\d", "", c.get("r", "")))] = texts[int(value)] if c.get("t") == "s" else value
            out.append(cells)
    return out


def clusters(file: Path) -> dict:
    data = file.read_bytes()
    if (got := hashlib.md5(data).hexdigest()) != MD5:  # noqa: S324 -- the record publishes MD5 only
        raise SystemExit(f"{file.name}: MD5 {got}, not the pinned {MD5}")
    head, *rows = sheet(data)
    if [re.sub(r"[^ -~]", "", h) for h in head] != HEAD:  # xi, eta and the brackets of a mean are not ASCII
        raise SystemExit(f"{file.name}: the columns are {head}")
    kept = [r for r in rows if r[12] == "CMA"]
    if len(rows) != 30 or len(kept) != 22:
        raise SystemExit(f"{file.name}: {len(rows)} clusters, {len(kept)} by averaging")
    number = lambda s: float(f"{float(s):.10g}")  # noqa: E731
    return {"doi": "10.5281/zenodo.21933410", "arxiv": "2608.20088v2", "licence": "CC BY 4.0", "creators": "I. Derkach, A. A. E. Hajomer, H. Q. Nguyen",
            "changes": "The 22 clusters treated by covariance-matrix averaging, ten digits kept.", "detector_efficiency": 0.68, "beta": 0.95, "left_out": len(rows) - len(kept),
            "left_out_share_percent": round(100 * (1 - sum(float(r[11]) for r in kept) / sum(float(r[11]) for r in rows))),
            "clusters": [{"run": r[0], "cluster": int(r[5]), "path": r[1].lower(), "vm": number(r[2]), "xi_out": number(r[6]), "eta": number(r[7]), "sqrt_eta": number(r[8]),
                          "v_el": number(r[9]), "share": number(str(int(r[10]) / int(r[3]))), "rate": number(r[11])} for r in kept]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xlsx", type=Path, required=True)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    text = json.dumps(clusters(a.xlsx), ensure_ascii=False, separators=(",", ":")) + "\n"
    if a.write:
        OUT.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
