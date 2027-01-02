# The `qkdnetsim-kme` container: kme_facade.py, a Flask app that serves the ETSI
# GS QKD 014 GET routes with keys from `secrets.token_bytes`. The
# `composite_sim_to_net` and `qkdnetsim_proxy` backends use it as a second,
# independently written ETSI 014 server, so that bb84-kme's client code meets a
# server it was not written alongside. What that checks is the REST contract,
# never key material.
#
# No NS-3 runs and none is built. Until 2026-12-27 this image also compiled NS-3
# and qkdnetsim, for 10 to 15 minutes, and shipped the result, which nothing
# started.
#
# CI does not build this image, and nothing runs tests/test_etsi014_contract.py
# against it: the facade has only the GET forms, so the suite's POST cases would
# get 405. Whether it builds and answers is checked by hand (last on 2026-12-27:
# /health, status, enc_keys and dec_keys).
FROM python:3.12-slim

COPY services/qkdnetsim-kme/requirements.txt /opt/qkdnetsim-kme/requirements.txt
RUN pip install --no-cache-dir -r /opt/qkdnetsim-kme/requirements.txt

COPY services/qkdnetsim-kme/kme_facade.py /opt/qkdnetsim-kme/kme_facade.py
WORKDIR /opt/qkdnetsim-kme
# Port 80 only. 81 was also exposed for an ETSI 004 endpoint that was
# withdrawn; nothing listens there.
# Not as root; Docker lets any user of a container take port 80.
USER 10001:10001
EXPOSE 80
HEALTHCHECK --interval=5s --timeout=3s --retries=20 --start-period=10s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:80/health', timeout=2)"]

CMD ["python", "kme_facade.py"]
