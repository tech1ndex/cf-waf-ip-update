FROM docker.io/library/python:3.15.3-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

RUN apk upgrade --no-cache

COPY requirements.txt .
# The updater needs the installed dependencies only. Remove Python package tooling from the runtime.
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.txt \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.15/ensurepip
COPY main.py rules.py rate_limit.py ./
COPY clients/ clients/
COPY settings/ settings/
USER 1000:1000
CMD ["python", "main.py"]
