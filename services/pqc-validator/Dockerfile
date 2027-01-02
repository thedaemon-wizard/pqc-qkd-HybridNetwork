# =====================================================================
# pqc-validator — exercises NIST PQC primitives through liboqs.
#
# NOTE ON SCOPE: this header once said the service "runs the same NIST PQC test
# vectors through both liboqs and PQClean and asserts byte-equality". It never
# did -- app/main.py only os.path.isfile()-checked for PQClean test binaries
# that are never built.
#
# That is now resolved, but not by building them. PQClean was archived on
# 2026-08-04 and its retirement notice redirects to mlkem-native, mldsa-native
# and slhdsa-c; taking a correctness claim from an archived project would be a
# step backwards. What exists instead:
#
#   /api/interop/mlkem   liboqs encapsulates to a key the BROWSER generated
#                        with @noble, and both must derive the same shared
#                        secret -- an independent-implementation check rather
#                        than a comparison of byte counts.
#   NIST ACVP KAT        tests/test_mlkem_kat_matches_liboqs.py pins this
#                        image against NIST's own published keyGen vector.
#
# Both run in CI inside this image, where liboqs exists by construction.
#
# liboqs is built HERE, from the vendored submodule, rather than being
# downloaded by liboqs-python at first import.
#
# The previous image installed no C liboqs at all and relied on
# liboqs-python's auto-install fallback, which git-clones and compiles
# liboqs the first time `import oqs` runs. That had three problems:
#
#   1. It made image startup depend on the network and on GitHub being
#      reachable, inside a container that is otherwise self-contained.
#   2. The liboqs version was implicit -- whatever liboqs-python happened
#      to default to -- while the repository separately vendors and
#      documents a pinned liboqs submodule that the image never used.
#   3. It broke. liboqs-python 0.16.0's auto-install fails with
#      "Error installing liboqs / No oqs shared libraries found", so the
#      image could not be built from a clean checkout at all.
#
# liboqs-python loads any liboqs it can already find and only falls back to
# installing one when that load fails (see _load_liboqs in oqs.py). Building
# it here therefore disables the fallback path entirely.
#
# VERSION COUPLING: liboqs-python never refuses a library it finds. It only
# WARNS when major.minor differ (oqs.py, read in the 0.16.0.1 wheel on
# 2026-09-25, unchanged in 0.16.0.2 and in 0.17.0, read 2026-12-18), so any other
# mismatch surfaces as a
# missing ctypes symbol or a
# crash, not a clear error. So the two are pinned together on purpose:
#
#     submodules/liboqs            -> tag 0.17.0 (2026-12-09)
#     liboqs-python (requirements) -> ==0.17.0 (2026-12-12, built for
#                                     liboqs 0.17.0)
#
# One minor version again since 2026-12-18. From 2026-12-10, when the
# submodule moved to 0.17.0, to 2026-12-18 the pair was 0.16.0.2 with liboqs
# 0.17.0, one minor version apart because no liboqs-python release was yet
# built for it; that pair was read and run (the OQS_KEM and OQS_SIG structs as
# in 0.16.0, every function the bindings call exported, the smoke test below
# and CI's in-image tests passing) and `import oqs` warned that 0.17.0 differed.
#
# Bump them together, and re-run the smoke test at the end of this file.
# =====================================================================
FROM python:3.12-slim AS liboqs-build

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build libssl-dev && \
    rm -rf /var/lib/apt/lists/*

# Vendored, pinned, and offline: the build context is the repository root.
COPY submodules/liboqs /src/liboqs

# Shared library, because liboqs-python loads it through ctypes.
# BUILD_TESTING=OFF drops the KAT binaries the validator does not use.
RUN cmake -S /src/liboqs -B /build -GNinja \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_BUILD_ONLY_LIB=ON \
        -DCMAKE_INSTALL_PREFIX=/opt/liboqs && \
    cmake --build /build --parallel && \
    cmake --install /build

# The pinned liboqs 0.17.0 fixes two LMS advisories that 0.16.0, the pin
# before it, was inside: GHSA-wh5q-mpc8-67wf (heap out-of-bounds read in
# LMS/HSS signature verification) and GHSA-xv6c-h66p-6mfq (LMS signing goes
# ahead when the application's lock callback fails, so an LM-OTS one-time key
# can be used twice, and verification accepts a signature of another parameter
# set). This image was not exposed even then, because LMS is not compiled:
# OQS_ENABLE_SIG_STFL_LMS defaults OFF and the cmake line above does not turn
# it on. That is a property of a default, so it is checked rather than assumed:
# the build fails if the installed configuration header enables LMS.
RUN test -f /opt/liboqs/include/oqs/oqsconfig.h \
 && ! grep -q '^#define OQS_ENABLE_SIG_STFL_LMS' /opt/liboqs/include/oqs/oqsconfig.h

# liboqs's install puts no licence file in /opt/liboqs. Its LICENSE.txt is MIT
# for liboqs in general and sends the reader to each third-party subfolder's
# licence; tools/licences/liboqs_licences.sh copies those, the README's list of
# file-level terms, and the header notices of the files that state their own.
COPY tools/licences /tools/licences
RUN sh /tools/licences/liboqs_licences.sh /src/liboqs /out/liboqs-licences

# =====================================================================
FROM python:3.12-slim AS runtime

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

# liboqs-python looks under $OQS_INSTALL_PATH/lib and /lib64 before it
# considers installing anything. Pointing it at the build above is what
# keeps the auto-install path dormant.
ENV OQS_INSTALL_PATH=/opt/liboqs
ENV LD_LIBRARY_PATH=/opt/liboqs/lib:/opt/liboqs/lib64

# curl for HEALTHCHECK; libssl3 is liboqs' only runtime link dependency.
# No compiler or cmake in the final image -- the build stage kept them out.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl libssl3 && rm -rf /var/lib/apt/lists/*

COPY --from=liboqs-build /opt/liboqs /opt/liboqs
COPY --from=liboqs-build /out/liboqs-licences /usr/share/licenses/liboqs/

WORKDIR /app

# Lightweight Python stack. pip is upgraded first, as the other two Python
# images already do: the base image's pip (25.0.1 when checked on 2026-09-25)
# carries published advisories, and it ships in the runtime image.
COPY services/pqc-validator/requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# Fail the BUILD, not the first request, if the bindings cannot reach the
# library or the algorithms the validator needs are missing. Without this the
# image builds cleanly and dies at runtime, which is how the previous
# breakage reached a deployed host.
RUN python -c "\
import oqs;\
kems = oqs.get_enabled_kem_mechanisms();\
sigs = oqs.get_enabled_sig_mechanisms();\
assert 'ML-KEM-768' in kems, 'ML-KEM-768 missing';\
assert 'ML-DSA-65' in sigs, 'ML-DSA-65 missing';\
k = oqs.KeyEncapsulation('ML-KEM-768');\
pk = k.generate_keypair();\
ct, ss1 = k.encap_secret(pk);\
assert k.decap_secret(ct) == ss1, 'ML-KEM-768 roundtrip mismatch';\
s = oqs.Signature('ML-DSA-65');\
spk = s.generate_keypair();\
assert s.verify(b'pqc-validator build check', s.sign(b'pqc-validator build check'), spk), 'ML-DSA-65 verify failed';\
print('liboqs', oqs.oqs_version(), '/ liboqs-python', oqs.oqs_python_version(), '- ML-KEM-768 and ML-DSA-65 OK')"

COPY services/pqc-validator/app /app/app

# Not as root: a user without any rights, which owns what the service writes. A new volume takes the owner over from these folders; for one that
# is there already see docs/BUILD.md, "Volumes from before".
RUN install -d -o 10001 -g 10001 /var/log/pqcqkd
ENV HOME=/tmp
USER 10001:10001
EXPOSE 8090
HEALTHCHECK --interval=10s --timeout=3s --retries=10 \
    CMD curl -sf http://localhost:8090/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8090"]
