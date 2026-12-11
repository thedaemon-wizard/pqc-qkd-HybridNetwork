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

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "info"]
