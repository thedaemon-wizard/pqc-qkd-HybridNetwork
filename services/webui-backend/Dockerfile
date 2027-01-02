FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

# The official python:3.12-slim image can trail Debian's security updates: on 2026-12-10 it was still the
# 2026-11-24 build with OpenSSL 3.5.9, four days after DSA-6682-1 moved trixie to 3.5.10. So the OpenSSL
# packages already in the image are taken up to trixie-security here (--only-upgrade installs nothing new).
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates \
    && apt-get install -y --no-install-recommends --only-upgrade \
        openssl libssl3t64 openssl-provider-legacy \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY app/ ./app/

# Not as root: a user without any rights, which owns what the service writes. A new volume takes the owner over from these folders; for one that
# is there already see docs/BUILD.md, "Volumes from before".
RUN install -d -o 10001 -g 10001 /var/log/pqcqkd /var/lib/pqcqkd-exports
ENV HOME=/tmp
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "info"]
