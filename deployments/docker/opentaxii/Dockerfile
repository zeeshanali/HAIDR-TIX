# OpenTAXII 1.1.0 (TAXII 2.1) for HAIDR-TIX.
#
# A separate service: HAIDR-TIX talks to it over HTTP only. Dependencies are
# hash-pinned (requirements.txt); the process runs as an unprivileged user.
#
#   docker build -t haidr-tix-opentaxii deployments/docker/opentaxii
#   docker run --rm -p 127.0.0.1:9000:9000 \
#     -e OPENTAXII_AUTH_SECRET=<random secret> \
#     -e TAXII_WRITER_PASSWORD=<random password> -e TAXII_READER_PASSWORD=<random password> \
#     -v haidr-opentaxii-data:/data haidr-tix-opentaxii
#
# See README.md for bootstrap, TLS and PostgreSQL.

# Pinned by digest (multi-arch index); Dependabot proposes updates.
FROM python:3.12.16-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OPENTAXII_CONFIG=/opt/opentaxii/opentaxii.yml

COPY requirements.txt /opt/opentaxii/requirements.txt
RUN python -m pip install --require-hashes --no-deps -r /opt/opentaxii/requirements.txt \
 && groupadd --system --gid 10001 opentaxii \
 && useradd --system --uid 10001 --gid opentaxii --home-dir /data --shell /usr/sbin/nologin opentaxii \
 && mkdir -p /data \
 && chown opentaxii:opentaxii /data \
 && chmod 0700 /data

COPY --chmod=0644 opentaxii.yml /opt/opentaxii/opentaxii.yml
COPY --chmod=0755 bootstrap.py bootstrap.sh entrypoint.sh /opt/opentaxii/

# Numeric so that Kubernetes runAsNonRoot can verify it.
USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 9000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9000/management/health', timeout=4).status == 200 else 1)"]

# Inside the container the server listens on all interfaces; publish the port on
# 127.0.0.1 only (docker run -p 127.0.0.1:9000:9000) and put a TLS proxy in front
# (deployments/docker/caddy) for anything beyond local staging.
# One process with threads suits the default SQLite volume; with PostgreSQL raise
# the process count through GUNICORN_CMD_ARGS="--workers 4".
ENTRYPOINT ["/opt/opentaxii/entrypoint.sh"]
CMD ["gunicorn", "opentaxii.http:app", \
     "--config", "python:opentaxii.http", \
     "--bind", "0.0.0.0:9000", \
     "--workers", "1", \
     "--threads", "8", \
     "--timeout", "120", \
     "--access-logfile", "-"]
