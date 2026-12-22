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
