FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY seed.py wsgi.py openapi.yaml ./
RUN useradd --create-home --uid 10001 market && mkdir -p /data/logs && chown -R market /data
USER market
EXPOSE 5000
# One worker process with threads: the in-memory rate-limit counters are
# shared by all requests, and SQLite sees a single writer process.
CMD ["sh", "-c", "python seed.py && exec gunicorn --no-control-socket --bind 0.0.0.0:5000 --workers 1 --threads 8 --access-logfile - wsgi:app"]