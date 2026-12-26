FROM aquasec/trivy:0.77.0 AS trivy

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SEMGREP_SEND_METRICS=off

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

RUN pip install --no-cache-dir bandit==1.9.4 semgrep==1.190.0

WORKDIR /app

COPY src/ ./src/

# Non-root user with a writable home directory for Trivy and Semgrep caches; /app stays root-owned read-only.
RUN useradd --create-home --shell /usr/sbin/nologin scanner

USER scanner

ENTRYPOINT ["python", "-m", "src.cli"]
