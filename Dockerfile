FROM docker.io/library/python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

RUN apk upgrade --no-cache

COPY requirements.txt .
# The updater needs the installed dependencies only. Remove Python package tooling from the runtime.
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.txt \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip
COPY main.py rules.py rate_limit.py ./
COPY clients/ clients/
COPY settings/ settings/
USER 1000:1000
CMD ["python", "main.py"]
