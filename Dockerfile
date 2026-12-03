# NOTE: written but not built in the authoring environment (no Docker daemon/network). Test in staging.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 APP_ENV=production
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY run.py .

# Run as an unprivileged user; the only writable path is the data volume.
RUN useradd --system --uid 10001 appuser && mkdir /app/instance && chown appuser /app/instance
USER appuser
VOLUME ["/app/instance"]
EXPOSE 8000

# Put a TLS-terminating reverse proxy (nginx/Caddy) in front - see docs/06_deployment_guide.md
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--access-logfile", "-", "run:app"]
