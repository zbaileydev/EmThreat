# EmThreat team server: the GUI and API with sign-in, over a shared history.
#   docker compose up -d       (see docker-compose.yml)
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EMTHREAT_HOME=/data \
    MPLCONFIGDIR=/tmp/matplotlib

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir '.[gui,enrich]' \
    && useradd --system --uid 10001 --home-dir /data emthreat \
    && mkdir -p /data && chown emthreat /data

USER emthreat
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/session', timeout=4)"
ENTRYPOINT ["emthreat"]
CMD ["serve"]
