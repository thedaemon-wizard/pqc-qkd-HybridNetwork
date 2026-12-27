"""Do the two health tests of NIST SP 800-90B notice when a quantum random number generator loses its noise?

One public data set, Zenodo record 7934348 (Koterle et al., CC BY 4.0; EPJ Quantum Technology 11, 11 (2024),
doi:10.1140/epjqt/s40507-024-00221-5): 16-bit detector recordings of a caesium-vapour generator, 10^8 a second, with the spin
noise inside the working band ("on") and moved out of it by a stronger magnetic field ("off"). After the paper's protocol 2:
band-pass 140 to 740 kHz, threshold five standard deviations of the "off" signal, and one 8-bit sample for the time each
excursion beyond the threshold lasts, in samples. The filter's order (4) is chosen here.

    python3 check_7934348.py Dataset.zip      # the record's file, 2.6 GB; numpy and scipy

It says something about these tests on this recording, not about that generator: its fixed threshold is there to keep the
other noise, mostly photon shot noise, out of its output, and the second line printed shows that it does.
"""
import math
import sys
import zipfile

import numpy as np
from scipy.signal import butter, sosfilt
from scipy.stats import binom

RATE, BAND, CLAIM = 100_000_000, (140e3, 740e3), 3.788   # samples a second; Hz; bits of min-entropy per 8-bit sample (paper, 4.2)
SETTLE = 20_000                                          # samples dropped while the filter settles


def filtered(path, state, n):
    with zipfile.ZipFile(path) as z, z.open(f"Dataset/Cs14/noise_{state}_raw.npy") as f:
        np.lib.format.read_magic(f)
        np.lib.format.read_array_header_1_0(f)
        x = np.frombuffer(f.read(2 * n), "<i2").astype(float)
    return sosfilt(butter(4, BAND, "bandpass", fs=RATE, output="sos"), x)[SETTLE:]


def excursions(y, threshold):
    """How long, in samples, each stretch beyond the threshold lasts."""
    edges = np.flatnonzero(np.diff(np.concatenate(([False], np.abs(y) > threshold, [False])).astype(np.int8)))
    return edges[1::2] - edges[::2]


def alarms(s, alpha):
    """(repetition count, adaptive proportion) alarms of SP 800-90B 4.4.1 and 4.4.2 at 2^-alpha, the source left running."""
    c_rep = 1 + math.ceil(alpha / CLAIM)
    c_prop = 1 + int(binom.isf(2.0**-alpha, 512, 2.0**-CLAIM))
    runs = np.diff(np.flatnonzero(np.concatenate(([True], s[1:] != s[:-1], [True]))))
    windows = s[: len(s) // 512 * 512].reshape(-1, 512)
    return int((runs >= c_rep).sum()), int(((windows == windows[:, :1]).sum(1) >= c_prop).sum())


def main():
    on, off = (filtered(sys.argv[1], state, n) for state, n in (("on", 100_000_000), ("off", 10_000_000)))
    threshold = 5 * off.std()
    cases = {"spin noise, threshold of the paper": excursions(on, threshold),
             "no spin noise, the same threshold": excursions(off, threshold),
             "no spin noise, threshold lowered with the signal": excursions(off, threshold * off.std() / on.std())}
    print(f"power in the band, on / off: {on.var() / off.var():.1f}")
    for name, s in cases.items():
        assert s.max(initial=0) < 256
        what = f"alarms (repetition, proportion) at 2^-20 {alarms(s, 20)}, at 2^-30 {alarms(s, 30)}" if len(s) >= 512 else "too few to test"
        print(f"{name}: {len(s)} samples in {(len(on) if 'paper' in name else len(off)) / RATE:.1f} s; {what}")
    planted = np.where(np.arange(5120) % 2 == 0, 7, cases["spin noise, threshold of the paper"][:5120])   # every second sample stuck
    assert alarms(planted, 30)[1] > 0, "the proportion test does not see a planted fault"


if __name__ == "__main__":
    main()
