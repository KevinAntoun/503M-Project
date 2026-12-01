FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY seed.py wsgi.py openapi.yaml ./
RUN groupadd --gid 10001 market && useradd --create-home --uid 10001 --gid 10001 market \
    && mkdir -p /data/logs && chown -R market:market /data
USER market
EXPOSE 5000
# One process owns the audit file and checkout recovery worker.
CMD ["gunicorn", "--no-control-socket", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "8", "--certfile", "/run/mvm-secrets/marketplace/tls.pem", "--access-logfile", "-", "--access-logformat", "%(h)s %(m)s %(U)s %(s)s %(D)s", "wsgi:app"]
