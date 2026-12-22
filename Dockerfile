# syntax=docker/dockerfile:1.7
#
# HAIDR-TIX container image (part of the HAIDR ecosystem, https://haidr.net).
#
# One image runs every role: API (`serve`), worker (`scheduler run`), one-shot jobs
# (`ingest`, `expire`, `publish`, `db upgrade`). It runs as a non-root user, and the
# root filesystem can be mounted read-only (state lives in /var/lib/haidr-tix).
#
# Reproducible-friendly: base image pinned by digest, wheel built with SOURCE_DATE_EPOCH,
# no build-time network access other than PyPI.

ARG PYTHON_IMAGE=python:3.12.16-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

# --------------------------------------------------------------------------- build
FROM ${PYTHON_IMAGE} AS build

ARG SOURCE_DATE_EPOCH=1767225600
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}

WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src

RUN python -m pip install "build>=1.2,<2" \
 && python -m build --wheel --outdir /dist \
 && python -m venv /opt/haidr-tix \
 && /opt/haidr-tix/bin/pip install --no-compile "$(ls /dist/haidr_tix-*.whl)[postgres]" \
 && /opt/haidr-tix/bin/haidr-tix --version

# ------------------------------------------------------------------------- runtime
FROM ${PYTHON_IMAGE} AS runtime

ARG VERSION=0.1.0
ARG VCS_REF=unknown
LABEL org.opencontainers.image.title="HAIDR-TIX" \
      org.opencontainers.image.description="HAIDR Threat Intelligence Exchange: defensive STIX 2.1 / TAXII 2.1 intelligence and detection-as-code" \
      org.opencontainers.image.url="https://tix.haidr.net" \
      org.opencontainers.image.source="https://github.com/zeeshanali/HAIDR-TIX" \
      org.opencontainers.image.documentation="https://github.com/zeeshanali/HAIDR-TIX/blob/main/INSTALL.md" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="HAIDR" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}"

ENV PATH=/opt/haidr-tix/bin:${PATH} \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HAIDR_TIX_DATA_DIR=/var/lib/haidr-tix \
    HAIDR_TIX_LOG_JSON=true \
    HAIDR_TIX_HEALTHCHECK_URL=http://127.0.0.1:8000/healthz

RUN groupadd --system --gid 10001 haidr \
 && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/haidr-tix --no-create-home \
      --shell /usr/sbin/nologin haidr \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/haidr-tix

COPY --from=build /opt/haidr-tix /opt/haidr-tix

# Runtime configuration (read-only, owned by root). Database migrations ship inside the
# package (haidr_tix/registry/migrations), so `haidr-tix db upgrade` works from any directory.
WORKDIR /app
COPY config ./config
COPY detections ./detections

# Health check: GET $HAIDR_TIX_HEALTHCHECK_URL (the API). Set it to "none" for batch roles.
COPY <<'EOF' /usr/local/bin/haidr-tix-healthcheck
#!/opt/haidr-tix/bin/python
import os, sys, urllib.request
url = os.environ.get("HAIDR_TIX_HEALTHCHECK_URL", "http://127.0.0.1:8000/healthz")
if url.lower() in ("", "none", "off"):
    sys.exit(0)
try:
    with urllib.request.urlopen(url, timeout=4) as r:  # noqa: S310 - fixed local URL
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
EOF
RUN chmod 0755 /usr/local/bin/haidr-tix-healthcheck

USER 10001:10001
EXPOSE 8000
VOLUME ["/var/lib/haidr-tix"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/haidr-tix-healthcheck"]

ENTRYPOINT ["haidr-tix"]
CMD ["--help"]
