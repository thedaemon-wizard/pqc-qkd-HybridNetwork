"""Changes one value of what cvqkdOssExport.test.ts wrote, for the controls of the CI job cvqkd-oss.

    python3 -I tools/cvqkd-oss/change_one_value.py IN OUT rate|slope|wigner

"rate" multiplies the page's heterodyne Holevo bound at one point of the grid (V_A = 10, 20 km, xi = 0.01,
eta = 0.6, v_el = 0.01, beta = 0.95) by 1.000001; "slope" does the same to the homodyne slope of the first state;
"wigner" to one value of the first state's Wigner function of one symbol. A checker given the changed file must
fail, and name what was changed and nothing else.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

POINT = {"v_a": 10, "length_km": 20, "xi": 0.01, "eta": 0.6, "v_el": 0.01, "beta": 0.95}
FACTOR = 1.000001


def index_of(grid: dict) -> int:
    i = 0
    for key, values in grid["rates"].items():
        i = i * len(values) + values.index(POINT[key])
    return i


def main() -> int:
    source, target, what = sys.argv[1:4]
    data = json.loads(Path(source).read_text(encoding="utf-8"))
    if what == "rate":
        data["rates"]["heterodyne"]["chi_be"][index_of(data["grid"])] *= FACTOR
    elif what == "slope":
        data["states"][0]["homodyne"]["slope"] *= FACTOR
    elif what == "wigner":
        data["states"][0]["wigner"]["symbol"][4][4] *= FACTOR
    else:
        raise SystemExit("the third argument is rate, slope or wigner")
    Path(target).write_text(json.dumps(data), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
