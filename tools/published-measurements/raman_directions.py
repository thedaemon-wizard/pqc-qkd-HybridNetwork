#!/usr/bin/env python3
"""Writes the published counts in "Raman noise with and against the quantum light" on /cv-qkd (checklist row 4.4l.69).

    python3 -I tools/published-measurements/raman_directions.py --notebook FILE [--write]

FILE is Load_and_Plot.ipynb of "Replication Data for: Coexistence of classical and polarization-encoded QKD signals over
deployed fiber", CORA.RDR (2026), https://doi.org/10.34810/data3607, CC BY 4.0. It is not in this repository. Its MD5 is checked
against the record's. Its cell for the article's Fig. 9 (Opt. Express 34, 7566 (2026), doi:10.1364/OE.583877) holds the arrays read here: the counts
in thousands a second and the total optical power in microwatts, with the classical light in the direction of the quantum light
and against it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "services/webui-frontend/src/lib/sim/ramanDirections.json"
MD5 = "fd415310d767767ba46012f05343723a"


def counts(file: Path) -> dict:
    data = file.read_bytes()
    if (got := hashlib.md5(data).hexdigest()) != MD5:  # noqa: S324 -- the record publishes MD5 only
        raise SystemExit(f"{file.name}: MD5 {got}, not the pinned {MD5}")
    code = "\n".join("".join(c["source"]) for c in json.loads(data)["cells"] if c["cell_type"] == "code")

    def array(name: str) -> list[float]:
        found = re.findall(rf"^{name}\s*=\s*np\.array\(\[([^\]]+)\]\)", code, re.M)
        if len(found) != 1:
            raise SystemExit(f"{name}: {len(found)} arrays of this name, not 1")
        return [float(v) for v in found[0].split(",")]

    out = {way: {"uw": array(f"Power_{k}"), "kcps": array(f"Counts_{k}")} for way, k in (("with", "F"), ("against", "B"))}
    if any(len(v["uw"]) != len(v["kcps"]) for v in out.values()):
        raise SystemExit("a power without a count")
    return {"doi": "10.34810/data3607", "licence": "CC BY 4.0", "creators": "N. Linale et al.", "article": "Opt. Express 34, 7566 (2026)", "km": 50.137, "loss_db": 14.7, **out}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--notebook", type=Path, required=True)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    text = json.dumps(counts(a.notebook), ensure_ascii=False, separators=(",", ":")) + "\n"
    if a.write:
        OUT.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
