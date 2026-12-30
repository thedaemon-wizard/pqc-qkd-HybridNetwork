#!/usr/bin/env python3
"""Writes the rows /cv-qkd reports from two published data sets (checklist row 4.4l.16).

services/webui-frontend/src/lib/sim/cvqkdReportedData.json holds a few numbers from two data sets their authors
published under CC BY 4.0, with what that licence asks for: each set's title, creators, source and licence, and what
was changed. The page shows them as reported by their authors and reproduces none of them. This file writes that
JSON from copies of the published files, which are not in this repository: download them from the two DOIs below,
each into a directory of its own, and

    python3 -I tools/cvqkd-oss/reported_data.py --dtu DIR --zenodo DIR [--write]

Each file's SHA-256 is checked against the value pinned here (those of the files as downloaded on 2026-12-13, whose
MD5 sums were the ones the two repositories' own interfaces gave), and every field is parsed as a number or
refused: the files are data and nothing in them is executed. Without --write the JSON is printed.

1. N. Jain, T. Gehring, H.-M. Chin, H. Mani, C. Lupo, D. S. Nikolic, A. Kordts, T. B. Pedersen, S. Pirandola,
   C. Pacher and U. L. Andersen, "Raw data used in Figure 3 of practical continuous-variable quantum key
   distribution with composable security", Technical University of Denmark (2022),
   https://doi.org/10.11583/DTU.20198891.v1, CC BY 4.0. Eight text files without headers and the figure as a PDF.
   What the columns are is the article's Fig. 3 and its caption (Nat. Commun. 13, 4740 (2022),
   doi:10.1038/s41467-022-32161-y): in the fig3a files, the number N of complex symbols and the composable secret
   key fraction in bits per symbol. Taken: five of the 25 experimental points, average case and worst case; the
   simulated asymptotic value; and the one point computed with the confidence intervals of the earlier proof (the
   file named "... Ref 7"; reference 10 of the published article). Not taken: the simulated curves, and Fig. 3b,
   whose noise is in photon number units.

2. I. Derkach and A. Hajomer, 'Data summary for "Chip-based 16 GBaud Continuous-Variable Quantum Key
   Distribution"', Zenodo (2026), https://doi.org/10.5281/zenodo.19698433, CC BY 4.0. One file, data-summary.csv:
   37 rows of 13 columns separated by semicolons. Taken, for every row: the constellation's size, the symbol rate,
   the fibre's length, the number of symbols and the three key rates. Not taken: the modulation variance, the
   detector's efficiency and electronic noise, the column headed "Channel loss", whose values are transmittances,
   and the excess noise, whose header says "% SNU" while its values are those the paper's Table 1
   (arXiv:2504.09308) gives in mSNU, a thousand times larger: a unit this file does not guess.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

OUT = (Path(__file__).resolve().parent.parent.parent
       / "services" / "webui-frontend" / "src" / "lib" / "sim" / "cvqkdReportedData.json")
RETRIEVED = "2026-12-13"
CC_BY_4 = "https://creativecommons.org/licenses/by/4.0/"

DTU_FILES = {
    "fig3a-Experiment_average.txt": "94a82b1613a8c3ea7500b9869ded46de0780b8c343aaa8dd566929d4c7ea92b4",
    "fig3a-Experiment_worst-case.txt": "3a8ac45e818824b87ea42634f966c0c993554532d3ca2781015b406f94797be9",
    "fig3a-Simulation_asymptotic.txt": "de5f60be1c815cf0ef6742a683db83730585f6653209e11ef78d634e042d89a0",
    "fig3a-Experiment_worst-case, Ref 7.txt": "706c0599862cba7e036db0fa63c708afcf48db044497a839f0e0a4b439362674",
}
ZENODO_FILES = {"data-summary.csv": "66048d3327119e421edf83c6965a1466c47791244219411a7fd7fc34d4af5fbe"}
#: The experimental points of Fig. 3a taken: the smallest N with a worst-case key, and every 2e8 symbols after it.
JAIN_SYMBOLS = ("200000000", "400000000", "600000000", "800000000", "1000000000")
ZENODO_HEADER = ("Cardinality M;dispersion \\nu, a.u.;Symbol rate, GB;link, km;V_mod, SNU;Channel loss;Detector efficiency;"
                 "V_{el}, SNU;Excess Noise (channel output), % SNU;Number of symbols;Asymptotic SKR, bits/use;"
                 "Finite SKR, bits/use;Finite SKR, Gbits/sec")

NUMBER = re.compile(r"[0-9]+(\.[0-9]+)?")


def _read(directory: Path, name: str, sha256: str) -> list[str]:
    data = (directory / name).read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise SystemExit(f"{name}: SHA-256 {got}, not the pinned {sha256}")
    return data.decode("ascii").replace("\r\n", "\n").strip("\n").split("\n")


def _number(text: str, where: str) -> str:
    if not NUMBER.fullmatch(text):
        raise SystemExit(f"{where}: {text!r} is not a number")
    return text


def _two_columns(lines: list[str], where: str) -> dict[str, str]:
    """N -> value, the value "NaN" where the file has it; any other field must be a number."""
    out = {}
    for line in lines:
        n, value = line.split(",")
        out[_number(n, where)] = value if value == "NaN" else _number(value, where)
    return out


def jain2022(directory: Path) -> dict:
    files = {name: _two_columns(_read(directory, name, sha), name) for name, sha in DTU_FILES.items()}
    average, worst = files["fig3a-Experiment_average.txt"], files["fig3a-Experiment_worst-case.txt"]
    asymptotic = set(files["fig3a-Simulation_asymptotic.txt"].values())
    earlier = {n: v for n, v in files["fig3a-Experiment_worst-case, Ref 7.txt"].items() if v != "NaN"}
    if len(average) != 25 or len(worst) != 25 or len(asymptotic) != 1 or len(earlier) != 1:
        raise SystemExit("the DTU files are not shaped as they were on 2026-12-13")
    first_with_key = next(n for n in worst if worst[n] != "NaN")
    if first_with_key != JAIN_SYMBOLS[0]:
        raise SystemExit(f"the worst case has its key from N = {first_with_key}, not {JAIN_SYMBOLS[0]}")
    (n_earlier, v_earlier), = earlier.items()
    return {
        "title": "Raw data used in Figure 3 of practical continuous-variable quantum key distribution with composable security",
        "creators": ["Nitin Jain", "Tobias Gehring", "Hou-Man Chin", "Hossein Mani", "Cosmo Lupo", "Dino Solar Nikolic",
                     "Arne Kordts", "Thomas Brochmann Pedersen", "Stefano Pirandola", "Christoph Pacher",
                     "Ulrik Lund Andersen"],
        "publisher": "Technical University of Denmark (DTU Data)", "year": 2022,
        "doi": "10.11583/DTU.20198891.v1", "url": "https://doi.org/10.11583/DTU.20198891.v1",
        "licence": "CC BY 4.0", "licence_url": CC_BY_4,
        "article": {
            "authors": "N. Jain, H.-M. Chin, H. Mani, C. Lupo, D. S. Nikolic, A. Kordts, S. Pirandola, T. B. Pedersen, "
                       "M. Kolb, B. Ömer, C. Pacher, T. Gehring and U. L. Andersen",
            "title": "Practical continuous-variable quantum key distribution with composable security",
            "reference": "Nat. Commun. 13, 4740 (2022)", "doi": "10.1038/s41467-022-32161-y", "arxiv": "2110.09262",
        },
        "files_sha256": DTU_FILES,
        "changes": ("Five of the 25 experimental points of each of two files, the one value of a third and the one "
                    "point of a fourth, the numbers as the files print them. The files have no header: what the "
                    "columns are is the article's Fig. 3a and its caption."),
        "symbol_rate_baud": 100000000,
        "fig3a": [{"symbols": n, "average_case": average[n], "worst_case": worst[n]} for n in JAIN_SYMBOLS],
        "experimental_points": len(average),
        "asymptotic_simulated": asymptotic.pop(),
        "worst_case_with_the_earlier_proofs_intervals": {"symbols": n_earlier, "value": v_earlier},
    }


def hajomer2025(directory: Path) -> dict:
    (name, sha), = ZENODO_FILES.items()
    lines = _read(directory, name, sha)
    if lines[0] != ZENODO_HEADER:
        raise SystemExit("data-summary.csv has another header than on 2026-12-13")
    rows = []
    for i, line in enumerate(lines[1:], 2):
        cells = line.split(";")
        if len(cells) != 13:
            raise SystemExit(f"data-summary.csv line {i}: {len(cells)} fields")
        where = f"data-summary.csv line {i}"
        km = cells[3].removesuffix("*km")
        symbols = _number(cells[9], where)
        if not symbols.endswith(".000000"):
            raise SystemExit(f"{where}: {symbols} symbols")
        rows.append({
            "states": _number(cells[0], where), "symbol_rate_gbaud": _number(cells[2], where),
            "fibre_km": _number(km, where), "symbols": symbols.removesuffix(".000000"),
            "asymptotic_bits_per_use": _number(cells[10], where), "finite_bits_per_use": _number(cells[11], where),
            "finite_gbit_per_s": _number(cells[12], where),
        })
    if len(rows) != 37:
        raise SystemExit(f"data-summary.csv has {len(rows)} rows, not 37")
    return {
        "title": 'Data summary for "Chip-based 16 GBaud Continuous-Variable Quantum Key Distribution"',
        "creators": ["Ivan Derkach", "Adnan Hajomer"],
        "publisher": "Zenodo", "year": 2026,
        "doi": "10.5281/zenodo.19698433", "url": "https://doi.org/10.5281/zenodo.19698433",
        "licence": "CC BY 4.0", "licence_url": CC_BY_4,
        "article": {
            "authors": "A. A. E. Hajomer, A. Bomhals, C. Bruynsteen, A. Sidhique, O. Kovalenko, I. Derkach, V. C. Usenko, "
                       "U. L. Andersen, X. Yin and T. Gehring",
            "title": "Chip-based 16 GBaud continuous-variable quantum key distribution",
            "reference": "Optica 13, 1035 (2026)", "doi": "10.1364/OPTICA.590832", "arxiv": "2504.09308",
        },
        "files_sha256": ZENODO_FILES,
        "changes": ("Seven of the 13 columns of every row, the numbers as the file prints them (the fibre's length "
                    "without its unit, the number of symbols without its decimals). Left out: the modulation "
                    "variance, the detector's efficiency and electronic noise, the column headed \"Channel loss\" and "
                    "the excess noise, whose header gives a unit its values do not have."),
        "rows": rows,
    }


def build(dtu: Path, zenodo: Path) -> dict:
    return {
        "comment": ("Written by tools/cvqkd-oss/reported_data.py from two data sets published under CC BY 4.0 "
                    f"({CC_BY_4}), as downloaded on {RETRIEVED}. Numbers are strings, as their files print them. "
                    "Reported by their authors; nothing here is computed or reproduced by this repository."),
        "retrieved": RETRIEVED,
        "jain2022": jain2022(dtu),
        "hajomer2025": hajomer2025(zenodo),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dtu", required=True, type=Path, help="a directory holding the DTU Data record's files")
    ap.add_argument("--zenodo", required=True, type=Path, help="a directory holding the Zenodo record's data-summary.csv")
    ap.add_argument("--write", action="store_true", help="rewrite the JSON the page reads")
    args = ap.parse_args()
    text = json.dumps(build(args.dtu, args.zenodo), indent=1, ensure_ascii=False) + "\n"
    if args.write:
        OUT.write_text(text, encoding="utf-8")
        print(f"wrote {OUT}")
    else:
        sys.stdout.write(text)
