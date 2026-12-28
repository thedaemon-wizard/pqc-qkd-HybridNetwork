"""SimQN backend — wraps submodules/SimQN's BB84SendApp/BB84RecvApp.

SimQN's quantum channel model (`QubitLossChannel`, `drop_rate=...`) covers
fiber attenuation directly. We augment it with our closed-form `drop_rate`
that accounts for detector efficiency + dark counts (the parts SimQN itself
doesn't model). All numbers come from BackendConfig.

Reference: SimQN v0.2.3 (2026-05-25), GPLv3.
"""
from __future__ import annotations

import asyncio
import logging
import math
import os
import sys
import time

import numpy as np

from ._skr import (
    accepts_round,
    drop_rate_for_simulator,
    qber_Emu,
    skr_bps_from_config,
    total_transmittance,
)
from .base import BackendConfig, KeyProducer, RoundOutcome

log = logging.getLogger(__name__)

# Lazy: defer SimQN import to first use so qutip-only deployments don't pay it
_SIMQN_AVAILABLE: bool | None = None


def _ensure_simqn() -> bool:
    global _SIMQN_AVAILABLE
    if _SIMQN_AVAILABLE is not None:
        return _SIMQN_AVAILABLE
    candidate = os.environ.get("SIMQN_PATH", "/submodules/SimQN")
    if os.path.isdir(candidate) and candidate not in sys.path:
        sys.path.insert(0, candidate)
    try:
        import qns  # noqa: F401
        _SIMQN_AVAILABLE = True
    except Exception as e:    # pragma: no cover (env-dep)
        log.warning("SimQN not importable: %s", e)
        _SIMQN_AVAILABLE = False
    return _SIMQN_AVAILABLE


_LIGHT_SPEED_M_PER_S = 299_792_458.0
# The length for which SimQN's QubitWithError turns a polarisation by up to pi/4.
_SIMQN_NOISE_KM = 50.0


def _fibre_km_with_error(error: float) -> float:
    """The length at which SimQN's own fibre noise gives this mean error rate.

    Its `QubitWithError` turns each polarisation by an angle drawn evenly between 0
    and t = pi/4 for every _SIMQN_NOISE_KM. The mean of sin^2 over that range is
    1/2 - sin(2t) / (4t), which rises with t up to an error of 1/2.
    """
    low, high = 0.0, math.pi / 2
    for _ in range(64):
        t = (low + high) / 2
        low, high = (t, high) if 0.5 - math.sin(2 * t) / (4 * t) < error else (low, t)
    return _SIMQN_NOISE_KM * low / (math.pi / 4)


def _run_one_round_sync(cfg: BackendConfig) -> tuple[bytes, float, int, int, bool]:
    """Run one SimQN BB84 round; return (key, qber, n_sifted, n_pulses, synthetic).

    SimQN decides which pulses arrive, which bases match and which bits are wrong.
    Its bit values are not used: they come from NumPy's generator, which is not made
    for keys. `reconciliation.raw_key_bits` gives Alice's bits, and Bob's differ
    from them where SimQN's two bits differ.

    Error correction and privacy amplification are `app/bb84/reconciliation.py`'s.
    SimQN's own take many round trips and take the sifted bits out of its pools, so
    they are kept from starting.
    """
    from qns.entity import QNode
    from qns.entity.cchannel.cchannel import ClassicChannel
    from qns.entity.qchannel.qchannel import QuantumChannel
    from qns.network.protocol.bb84 import BB84RecvApp, BB84SendApp
    from qns.simulator.simulator import Simulator

    from ..bb84 import reconciliation

    Y0 = cfg.dark_count_rate_hz / max(cfg.pulse_rate_hz, 1.0)
    eta_total = total_transmittance(
        cfg.detector_efficiency, cfg.fiber_attenuation_db_per_km, cfg.link_length_km,
    )
    drop_rate = drop_rate_for_simulator(
        Y0=Y0, eta_total=eta_total, mu=cfg.intensity_signal_mu,
    )
    modelled_qber = qber_Emu(Y0, eta_total, cfg.misalignment_error_ed, cfg.intensity_signal_mu)

    # Four sifted bits for each bit of the key; half of the pulses that arrive have matching bases.
    wanted = cfg.out_bits_per_key * 4
    sifted_share = (1.0 - drop_rate) / 2
    synthetic = cfg.simqn_max_pulses * sifted_share < wanted
    if synthetic:
        # Too many pulses to simulate in the time a round may take: the round is drawn
        # from the modelled QBER and is not a SimQN result. The flag goes up to
        # RoundOutcome.backend_meta["synthetic"], because a reader cannot tell the two apart.
        pulses = cfg.bb84_batch_size
        errors = np.random.default_rng(cfg.rng_seed).random(wanted) < modelled_qber
    else:
        pulses = math.ceil(wanted / sifted_share)
        delay_s = cfg.link_length_km * 1000.0 / _LIGHT_SPEED_M_PER_S
        rate = max(int(cfg.bb84_batch_size), 1)
        sim = Simulator(0.0, pulses / rate + 3 * delay_s, accuracy=1_000_000_000)
        alice, bob = QNode(name="alice"), QNode(name="bob")
        # Without a bandwidth SimQN sends one photon a second and queues the rest; 0 is no limit.
        qlink = QuantumChannel(name="ql", bandwidth=0, delay=delay_s, drop_rate=drop_rate,
                               length=_fibre_km_with_error(modelled_qber) * 1000.0)
        clink = ClassicChannel(name="cl", delay=delay_s)
        for node in (alice, bob):
            node.add_qchannel(qlink)
            node.add_cchannel(clink)
        sender = BB84SendApp(bob, qlink, clink, send_rate=rate, length_for_post_processing=sys.maxsize)
        receiver = BB84RecvApp(alice, qlink, clink, length_for_post_processing=sys.maxsize)
        alice.add_apps(sender)
        bob.add_apps(receiver)
        alice.install(sim)
        bob.install(sim)
        sim.run()
        errors = np.array([sender.raw_key_pool[i] != bit for i, bit in receiver.raw_key_pool.items()
                           if i in sender.raw_key_pool], dtype=bool)

    bits = reconciliation.raw_key_bits(errors.size)
    rec = reconciliation.reconcile(
        bits, bits ^ errors.astype(np.uint8),
        qber_threshold=cfg.qber_threshold_abort,
        out_bits=cfg.out_bits_per_key,
    )
    return rec.final_key if rec.accepted else b"", rec.qber, errors.size, pulses, synthetic


class SimQNBackend(KeyProducer):
    backend_name = "simqn"

    def __init__(self, cfg: BackendConfig):
        super().__init__(cfg)
        if not _ensure_simqn():
            raise RuntimeError(
                "SimQN is not available. Install it: `pip install -e submodules/SimQN`",
            )

    async def run_round(self) -> RoundOutcome:
        t0 = time.perf_counter()
        try:
            key, qber, sifted, n, synthetic = await asyncio.to_thread(
                _run_one_round_sync, self.cfg)
        except Exception as e:
            log.warning("SimQN round failed: %s", e)
            return RoundOutcome(
                accepted=False, qber=1.0, key_bytes=b"",
                n_photons=self.cfg.bb84_batch_size, n_sifted=0, intercepted=0,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                backend_meta={"backend": "simqn", "error": str(e)},
            )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        # Was (sifted / batch_size) * pulse_rate -- a SIFTING fraction, which
        # omits error-correction leakage and privacy amplification entirely and
        # so overstates the rate by more than an order of magnitude. The shared
        # GLLP/Lo-Ma model is pinned by tests/test_keyrate_golden_vector.py.
        skr_bps = skr_bps_from_config(self.cfg)
        # `skr_bps > 0`, not just the QBER threshold. See accepts_round() below.
        accepted = bool(key) and accepts_round(qber, skr_bps, self.cfg)
        return RoundOutcome(
            accepted=accepted,
            qber=qber,
            key_bytes=key if accepted else b"",
            n_photons=n,
            n_sifted=sifted,
            intercepted=0,
            elapsed_ms=elapsed_ms,
            skr_bps=skr_bps,
            backend_meta={"backend": "simqn", "blocks": sifted // 512,
                          # True when SimQN under-produced and the stream was
                          # synthesised from the configured physics rather than
                          # measured. Consumers must not treat the two alike.
                          "synthetic": synthetic,
                          **self.eve_meta()},
        )
