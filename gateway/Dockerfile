FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY signing.py gateway_app.py ./
RUN groupadd --gid 10002 gateway && useradd --create-home --uid 10002 --gid 10002 gateway \
    && mkdir -p /data && chown gateway:gateway /data
USER gateway
EXPOSE 6000
CMD ["gunicorn", "--no-control-socket", "--bind", "0.0.0.0:6000", "--workers", "1", "--threads", "4", "--certfile", "/run/mvm-secrets/gateway/tls.pem", "gateway_app:create_app()"]
