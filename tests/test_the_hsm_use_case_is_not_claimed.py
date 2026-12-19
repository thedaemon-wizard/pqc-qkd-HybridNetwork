"""This repository must not claim the QCI-CAT HSM use case it does not implement.

`submodules/arnika`'s README states arnika was developed within EU EUROQCI /
QCI-CAT for the use case "HSM BACKUP USING QKD". This repository vendors arnika
and cites that lineage, so a reader can reasonably assume the use case is
implemented here.

It is not. Reviewed at <https://qci-cat.at/hsm-backup-using-qkd> on 2026-08-28,
the use case is: cryptographic material moved from an HSM to a BACKUP HSM over a
QKD-protected VPN, where the protected link is HA partition synchronisation /
cloning, exercised through the HSMs' PKCS#11 interface.

This project implements the transport half and none of the HSM half. Its claim
is "a WireGuard or IPsec key was rotated from QKD-derived material"; QCI-CAT's
is "HSM key material crossed a QKD-protected link". The first does not imply the
second, and the gap is invisible unless someone states it.

The specific way not to close it: SoftHSM2 emulates a PKCS#11 surface but has no
HA partition cloning and no cross-instance replication -- the actual payload of
the use case. Standing one up and calling the result "HSM backup over QKD" would
manufacture the overstatement this file guards.

Since 2026-12-03 (chosen that day) SoftHSMv2 does run, in CI only, as the
second software token that /ca's model of an issuing CA's key is held to, for
its signing and decapsulation steps alone, beside Kryoptic. It backs no key up,
clones no partition and carries nothing over a QKD link, so it closes nothing
above; the files that may name it are listed below, all of them part of the
CA-key model.
"""
from __future__ import annotations

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parents[1]
DOCS = [REPO / "README.md", REPO / "ARCHITECTURE.md"] + \
       sorted((REPO / "docs").rglob("*.md"))
SCOPE = REPO / "docs" / "threat-model.md"


def _tracked_docs():
    return [f for f in DOCS if f.exists()]


# The one exception, chosen on 2026-12-02: /ca's model of an issuing CA whose ML-DSA key is in a token. It speaks
# PKCS#11 to make a key pair inside a token and sign certificates and CRLs with it -- the model in the tab, and
# Kryoptic and (since 2026-12-03) SoftHSMv2, two software tokens, in CI, and (since 2026-12-04) OpenSSL 4.1.1, through
# pkcs11-provider, as a second consumer of the same Kryoptic token, also in CI. It backs no key up, clones no partition and carries nothing over a QKD link, so
# the use case above is still not implemented. Since 2026-12-11 wolfPKCS11 2.2.0 is a third software token, in the CI
# job wolfssl, for the same steps. Since 2026-12-19 OpenSC 0.27.1's pkcs11-tool, in the CI job opensc, is a client of
# Kryoptic's and SoftHSMv2's tokens, writing and making keys in them and signing and verifying with them; it backs no
# key up either. These files are the whole of it, and the scope statement names them.
CA_KEY_MODEL = {
    "services/webui-frontend/src/lib/pki/pkcs11Model.ts",
    "services/webui-frontend/src/lib/pki/pkcs11Model.test.ts",
    "services/webui-frontend/src/lib/pki/pkcs11Script.ts",
    "services/webui-frontend/src/lib/pki/pkcs11Kryoptic.test.ts",
    "services/webui-frontend/src/lib/pki/pkcs11SoftHsm.test.ts",
    "services/webui-frontend/src/lib/pki/pkcs11WolfPkcs11.test.ts",
    "services/webui-frontend/src/lib/pki/pkcs11Provider.test.ts",
    "services/webui-frontend/src/lib/pki/pkcs11OpenSc.test.ts",
    "services/webui-frontend/src/lib/pki/pkcs11ProcessDriver.ts",
    "tools/enterprise-pki/pkcs11_token.py",
    # and /ca's page, which shows it
    "services/webui-frontend/src/pages/CaLab.tsx",
    "services/webui-frontend/src/pages/caLabIsLabelledASimulation.test.ts",
    "services/webui-frontend/src/components/TokenCaSection.tsx",
    "services/webui-frontend/src/lib/replay/tokenSteps.ts",
    "services/webui-frontend/src/lib/replay/tokenSteps.test.ts",
    # and the CBOM test, which makes the token section's hierarchy to describe it
    "services/webui-frontend/src/lib/cbom/cbom.test.ts",
}


def _first_party_sources():
    # Excluding itself: this file names PKCS#11 in order to bound it, and a guard that counts its own text as the
    # offence can never go green. Third time this trap has appeared in this suite -- see the SELF note in
    # test_every_config_key_is_read_by_something.py.
    SELF = pathlib.Path(__file__).resolve()
    for pat in ("*.py", "*.go", "*.ts", "*.tsx"):
        for f in REPO.rglob(pat):
            if f.resolve() == SELF:
                continue
            if any(x in f.parts for x in ("node_modules", "submodules", ".venv")):
                continue
            if any(part.startswith(".") for part in f.parts):
                continue
            yield f, f.read_text(encoding="utf-8", errors="replace")


def test_only_the_ca_key_model_speaks_pkcs11():
    """The premise, with its one exception. If this fails, the scope statement needs rewriting."""
    hits = {str(f.relative_to(REPO)) for f, text in _first_party_sources() if re.search(r"pkcs.?11", text, re.I)}
    assert hits <= CA_KEY_MODEL, (
        f"something besides /ca's CA-key model now speaks PKCS#11 ({sorted(hits - CA_KEY_MODEL)}) -- update "
        f"docs/threat-model.md section 7, which names the only files that do")
    assert hits == CA_KEY_MODEL, (
        f"the CA-key model's files moved or stopped speaking PKCS#11 ({sorted(CA_KEY_MODEL - hits)}): keep this list "
        f"and the scope statement true")


# The files that may name SoftHSM: the second software token's test, the tool that drives both tokens, the driver the
# two tests share, the test in which OpenSC's pkcs11-tool uses both tokens, and /ca's page, whose footnote names the
# row. All of them are in CA_KEY_MODEL.
SOFTHSM_SECOND_TOKEN = {
    "services/webui-frontend/src/lib/pki/pkcs11SoftHsm.test.ts",
    "services/webui-frontend/src/lib/pki/pkcs11OpenSc.test.ts",
    "services/webui-frontend/src/lib/pki/pkcs11ProcessDriver.ts",
    "tools/enterprise-pki/pkcs11_token.py",
    "services/webui-frontend/src/pages/CaLab.tsx",
}


def test_softhsm_appears_only_as_the_ca_key_models_second_token():
    """SoftHSM2 is the way not to close the gap (the scope statement says why): no source stands one up for it.

    The one use is the second software token of /ca's CA-key model, in CI: only its files may name SoftHSM, and they
    must stay inside the CA-key model, which backs no key up and carries nothing over a QKD link.
    """
    hits = {str(f.relative_to(REPO)) for f, text in _first_party_sources() if re.search(r"SoftHSM", text, re.I)}
    assert hits <= SOFTHSM_SECOND_TOKEN, (
        f"these sources name SoftHSM outside the CA-key model's second token: {sorted(hits - SOFTHSM_SECOND_TOKEN)}")
    assert SOFTHSM_SECOND_TOKEN <= CA_KEY_MODEL, (
        f"a file allowed to name SoftHSM is not part of the CA-key model: {sorted(SOFTHSM_SECOND_TOKEN - CA_KEY_MODEL)}")


def test_the_scope_statement_names_the_ca_key_model():
    """Section 7 must say which files speak PKCS#11, and that they back nothing up over QKD."""
    txt = SCOPE.read_text(encoding="utf-8")
    for f in CA_KEY_MODEL:
        assert pathlib.PurePosixPath(f).name in txt, f"docs/threat-model.md section 7 no longer names {f}"
    low = txt.lower()
    for needed in ("backs no key up", "clones no partition", "nothing over a qkd link"):
        assert needed in low, f"the scope statement no longer says the CA-key model {needed!r}"


# A markdown link TARGET is not a sentence, and upstream filenames are not ours
# to rename. `QCICAT-D6.1-Report-on-HSM-key-wrapping-via-QKD-based-VPN...pdf` put
# "HSM" on a line that could never carry a disclaimer, because the word is inside
# the URL. Strip the target and keep the link TEXT, which is prose and stays
# governed. Scoped deliberately: only `](...)` is removed, so a bare sentence is
# untouched and the guard is no weaker for anything it was written to catch.
_LINK_TARGET = re.compile(r"\]\([^)]*\)")


def test_no_document_claims_this_project_backs_up_an_hsm():
    """A sentence putting HSM and this project's own verb together."""
    offenders = []
    for f in _tracked_docs():
        if f == SCOPE:
            continue           # the scope statement names it in order to deny it
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            low = _LINK_TARGET.sub("]", line.lower())
            if "hsm" not in low:
                continue
            # "out of scope", "not implemented" and the like are the honest uses.
            if any(w in low for w in ("out of scope", "not implement", "none",
                                      "does not", "no hsm", "without")):
                continue
            offenders.append(f"{f.relative_to(REPO)}:{n}: {line.strip()[:90]}")
    assert offenders == [], (
        "these mention HSM without disclaiming it; this project implements no "
        f"HSM, PKCS#11 or partition cloning: {offenders}")


def test_the_scope_boundary_is_written_down():
    """It is only a boundary if someone can read it."""
    assert SCOPE.exists()
    txt = SCOPE.read_text(encoding="utf-8")
    for needed in ("HSM BACKUP USING QKD", "PKCS#11", "partition",
                   "does not imply", "SoftHSM"):
        assert needed in txt, f"the scope section no longer states {needed!r}"


def test_the_licence_position_is_recorded():
    """The position must rest on what we DO, not on a claim about their terms.

    This test used to require the words "no licence terms" or "publishes no
    licence", and so pinned a statement that turned out to be false. Checked in
    a browser 2026-08-28: the footer's *Legal Notice* link points at
    <https://www.ait.ac.at/en/imprint> and returns **200**. The 404 the document
    cited came from `qci-cat.at/legal-notice` -- a path the site does not link
    anywhere, i.e. a guess.

    So the guard was holding a wrong fact in place and would have failed the
    correction. The invariant worth pinning is the one that needs no reading of
    anyone else's terms: nothing is reproduced, the use case is in this
    project's own words, and the source is cited by URL.
    """
    low = SCOPE.read_text(encoding="utf-8").lower()

    assert "cited by url" in low, (
        "the licence paragraph no longer says the source is cited by URL")
    assert "nothing from qci-cat.at is reproduced" in low, (
        "the paragraph must state plainly that nothing is reproduced -- that is "
        "what the position rests on, and the only part under our control")

    for forbidden in ("publishes no licence terms", "publishes no license terms"):
        assert forbidden not in low, (
            f"{forbidden!r} is a claim about someone else's site that was "
            f"measured false once already -- the imprint link resolves. State "
            f"that the terms are unread, not that they are absent.")


def test_the_404_that_was_misattributed_is_recorded_as_such():
    """Keep the correction, not merely the corrected text.

    A reader who curls `qci-cat.at/legal-notice`, gets 404 and concludes "no
    terms published" would repeat the original error exactly. The document has
    to carry why that inference is wrong, not just avoid restating it.
    """
    txt = SCOPE.read_text(encoding="utf-8")
    assert "ait.ac.at/en/imprint" in txt, (
        "the paragraph no longer names the link that actually resolves")
    assert "guessed path" in txt.lower() or "not linked from anywhere" in txt.lower(), (
        "the record of WHY the 404 was misleading is gone; without it the "
        "correction reads as an unexplained change of mind")
