# Upgrading HAIDR-TIX (self-hosted)

HAIDR-TIX follows semantic versioning. Read `CHANGELOG.md` for every version between
yours and the target before upgrading.

1. **Back up**: `deployments/linux/backup.sh --mode compose` (or `--mode native`).
2. **Fetch the release**, verify it, and check out the tag:
   ```bash
   git fetch --tags && git verify-tag vX.Y.Z || true   # signed tags when available
   git checkout vX.Y.Z
   ```
   For release artifacts, verify `SHA256SUMS` and the signature as described in
   `docs/RELEASE_PROCESS.md`.
3. **Rebuild and migrate** (migrations run in the one-shot `migrate` service):
   ```bash
   docker compose -f docker-compose.yml -f deployments/linux/docker-compose.prod.yml build
   docker compose -f docker-compose.yml -f deployments/linux/docker-compose.prod.yml up -d
   docker compose logs migrate
   ```
   Native installs: `pip install --upgrade "haidr-tix[postgres] @ git+…@vX.Y.Z"`, then
   `haidr-tix db upgrade`, then `systemctl restart haidr-tix-api`.
4. **Verify**: `/healthz` and `/readyz` return 200, `haidr-tix status` shows sources
   fresh, `haidr-tix audit verify` passes, the next scheduled ingestion succeeds.
5. **Roll back** if needed: check out the previous tag, rebuild, and restore the backup
   taken in step 1 (database migrations are not guaranteed to be reversible).

## Version-specific notes

- **Caddy now runs as an unprivileged user (uid 10001).** If your `caddy-data` and
  `caddy-config` volumes were created by an earlier build, when Caddy ran as root, give
  them to the new user once before starting the upgraded stack:

  ```bash
  docker compose run --rm --no-deps --user 0 --cap-add CHOWN --entrypoint chown caddy -R 10001:10001 /data /config
  ```

  Without this step Caddy cannot write its certificates and logs `permission denied`.
- **Publication is automatic; rescore and audit verification moved into the scheduler.**
  - Compose: the `maintenance` service is gone (the worker runs every job). Remove its
    container with `docker compose ... up -d --remove-orphans`.
  - Native installs: replace the old units, then add the TAXII writer file:

    ```bash
    sudo systemctl disable --now haidr-tix-rescore.timer haidr-tix-audit-verify.timer
    sudo rm /etc/systemd/system/haidr-tix-rescore.* /etc/systemd/system/haidr-tix-audit-verify.*
    sudo cp -r deployments/linux/systemd/. /etc/systemd/system/
    sudo install -m 0600 deployments/linux/taxii-writer.env.example /etc/haidr-tix/taxii-writer.env  # edit it
    sudo systemctl daemon-reload
    sudo systemctl enable --now haidr-tix-job@publish.timer haidr-tix-job@rescore.timer \
      haidr-tix-job@audit-verify.timer
    ```

    Move any `HAIDR_TIX_TAXII_*` lines from `haidr-tix.env` into `taxii-writer.env`.
- **Compose hardening (fixed backend network, least-privilege environment).**
  - The `backend` network now has a fixed subnet (`HAIDR_TIX_BACKEND_SUBNET`, default
    `10.231.47.0/24`), Caddy a fixed address (`HAIDR_TIX_PROXY_IP`, default
    `10.231.47.10`) and OpenTAXII one too (`HAIDR_TIX_OPENTAXII_IP`, default
    `10.231.47.11`). The API trusts `X-Forwarded-For` from Caddy only, and
    `Caddyfile.prod` accepts TAXII writes only from OpenTAXII's address (where the worker
    publishes from) and the admin allow-list. Compose cannot
    change an existing network in place: run `docker compose ... down` (without `-v`)
    once, then `up -d`. Data volumes are kept.
  - `.env` is no longer passed to every container. If you added your own variables to
    `.env` for the application (a source credential named in `config/sources.yaml`,
    `HAIDR_TIX_TAXII_TOKEN`, ...), add them to the right service's `environment:` in a
    `docker-compose.override.yml`. `GITHUB_TOKEN` is still passed to the worker.
  - PostgreSQL now runs as its image user (uid 70) on a read-only root filesystem. A
    data volume created by the official image is already owned by that user. If
    PostgreSQL logs `permission denied`, fix the ownership once:

    ```bash
    docker compose run --rm --no-deps --user 0 --cap-add CHOWN --cap-add FOWNER --entrypoint chown postgres -R 70:70 /var/lib/postgresql/data
    ```
  - The monitoring profile needs `HAIDR_TIX_METRICS_API_KEY` (a reader API key) so that
    Prometheus can scrape the API's `/metrics`; Prometheus refuses to start without it.
    After creating the key, run `docker compose restart api` (keys are read at start-up).
