FROM docker.io/library/python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
        libgnutls30t64 libsqlite3-0 libssl3t64 openssl perl-base zlib1g \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.txt
COPY main.py rules.py rate_limit.py ./
COPY clients/ clients/
COPY settings/ settings/
USER 1000:1000
CMD ["python", "main.py"]
