"""The dead-time share against a published event-by-event simulation (docs/keyrate.md section 3.2).

Data: I. Cvitić, D. Peraković and J. Bošnjak, "Containerized multi-layer QKD network simulation: trusted-node BB84 versus
one shared entangled-photon source", Zenodo 25695147 (2026), CC BY 4.0, file runs/A_full/l1_sweep.csv, columns length_km
and sifted_rate (rounded here to 1 bit/s): BB84 with SeQUeNCe 1.3.1, one intensity, the mean of five seeds of 20 ms.
"""
from __future__ import annotations

import importlib
from types import SimpleNamespace

from conftest import load_service_app

SIFTED = {1: 7931583, 2: 7725468, 5: 7094410, 10: 6060876, 20: 4284993, 30: 2919406, 40: 1923097, 50: 1251487,
          60: 794939, 80: 315157, 100: 123223}


def test_the_share_explains_what_dead_time_costs_the_simulated_links():
    load_service_app("bb84-kme", "bb84_kme_app")
    skr = importlib.import_module("bb84_kme_app.backends._skr")
    with_share, without = [], []
    for km, simulated in SIFTED.items():
        # the settings of their Table 1: 80 MHz, 0.8 and 1 dB of insertion loss, 100 dark counts a second in each of two detectors
        link = SimpleNamespace(
            detector_efficiency=0.8 * 10 ** -0.1, fiber_attenuation_db_per_km=0.2, link_length_km=km,
            dark_count_rate_hz=200.0, pulse_rate_hz=80e6, dead_time_s=20e-9, prob_signal_mu=1.0, intensity_signal_mu=0.5,
            prob_decoy_1_nu1=0.0, intensity_decoy_1_nu1=0.0, prob_decoy_2_nu2=0.0, intensity_decoy_2_nu2=0.0)
        eta = skr.total_transmittance(link.detector_efficiency, 0.2, km)
        sifted = 0.5 * link.pulse_rate_hz * skr.gain_Qmu(200.0 / 80e6, eta, 0.5)
        without.append(simulated / sifted - 1)
        with_share.append(simulated / (sifted * skr.dead_time_share(link)) - 1)
    assert -0.085 < min(with_share) and max(with_share) < 0.03
    assert min(without) < -0.24
