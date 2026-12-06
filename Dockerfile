# Web UI image. Remote mode only: it provisions agent VMs over SSH.
# No Docker socket, no root process, no privileged tooling.
#
# Build:  docker build -t fsoc-agent-provisioner .
# Run:    see README.md ("Quick start: Docker")
#
# Base image pinned by tag (Python 3.12 on Debian 12). Bump it deliberately.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PROVISIONER_MODE=remote \
    PROVISIONER_HOST=0.0.0.0 \
    PROVISIONER_PORT=8080 \
    PROVISIONER_DATA_DIR=/data \
    PROVISION_AGENT_SCRIPT=/app/provision_agent.py

RUN groupadd --system --gid 10001 provisioner \
 && useradd --system --uid 10001 --gid provisioner --home-dir /app --shell /usr/sbin/nologin provisioner \
 && mkdir -p /data \
 && chown provisioner:provisioner /data

WORKDIR /app
COPY web/requirements.txt /app/web/requirements.txt
RUN pip install --no-cache-dir -r /app/web/requirements.txt
COPY provision_agent.py /app/provision_agent.py
COPY web /app/web

USER provisioner
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/session', timeout=3)"
CMD ["python3", "/app/web/server.py"]
