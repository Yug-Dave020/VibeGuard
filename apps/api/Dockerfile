FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    HOME=/home/appuser \
    TRIVY_CACHE_DIR=/home/appuser/.cache/trivy

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl ca-certificates \
    && curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin v0.74.0 \
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/*

COPY apps/api/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt semgrep

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /tmp/vibeguard /home/appuser/.cache/trivy /home/appuser/.semgrep \
    && chown -R appuser:appuser /app /tmp/vibeguard /home/appuser \
    && chmod 0750 /tmp/vibeguard

COPY --chown=appuser:appuser shared /app/shared
COPY --chown=appuser:appuser services/scanner-static/scanner_static /app/scanner_static
COPY --chown=appuser:appuser services/scanner-static/trivy_scanner.py /app/trivy_scanner.py
COPY --chown=appuser:appuser services/scanner-static/rules /app/rules
COPY --chown=appuser:appuser services/scanner-semantic/scanner_semantic /app/scanner_semantic
COPY --chown=appuser:appuser apps/api/security /app/security
COPY --chown=appuser:appuser apps/api/app /app/app
COPY --chown=appuser:appuser apps/api/start.sh /app/start.sh

# Normalize line endings and executable bit so Windows builds never break Linux shells.
RUN sed -i 's/\r$//' /app/start.sh && chmod 0755 /app/start.sh

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8000') + '/health', timeout=3)"]

USER appuser

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
