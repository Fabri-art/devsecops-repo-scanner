FROM aquasec/trivy:0.77.0 AS trivy

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*'

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

RUN pip install --no-cache-dir bandit semgrep

WORKDIR /app

COPY src/ ./src/

# Non-root user with a writable home directory for Trivy and Semgrep caches.
RUN useradd --create-home --shell /usr/sbin/nologin scanner \
    && chown -R scanner:scanner /app

USER scanner

ENTRYPOINT ["python", "-m", "src.cli"]
