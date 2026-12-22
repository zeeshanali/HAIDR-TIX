# Option B: self-hosted Linux server (e.g. Hetzner)

**Status:** templates validated with `docker compose config`; not integration-tested on a
public host. See [../../docs/DEPLOYMENT.md](../../docs/DEPLOYMENT.md).

Two supported layouts:

| Layout | When to use | Files |
|---|---|---|
| **Docker Compose (recommended)** | One server, everything containerised | `../../docker-compose.yml` + `docker-compose.prod.yml`, `Caddyfile.prod` |
| **Native (systemd)** | No container runtime allowed | `systemd/*.service`, `systemd/*.timer`, `haidr-tix.env.example` |

## Compose layout

```bash
# 1. Server prerequisites: Docker Engine + compose plugin, a DNS A/AAAA record for your host.
git clone https://github.com/zeeshanali/HAIDR-TIX.git /opt/haidr-tix && cd /opt/haidr-tix
cp .env.example .env && chmod 600 .env    # set every CHANGE-ME, HAIDR_TIX_SITE_ADDRESS,
                                         # HAIDR_TIX_ADMIN_ALLOWLIST and ACME_EMAIL
# 2. Start
docker compose -f docker-compose.yml -f deployments/linux/docker-compose.prod.yml up -d --build
# 3. Check
docker compose ps
curl -fsS https://$HAIDR_TIX_SITE_ADDRESS/healthz
```

The worker runs `haidr-tix scheduler run` (in-process schedule: indicators every 4 h,
rule releases daily, expiration every 4 h). The single-writer lock (PostgreSQL advisory
lock) guarantees that overlapping runs never write concurrently.

## Native layout (systemd)

```bash
sudo useradd --system --home-dir /var/lib/haidr-tix --shell /usr/sbin/nologin haidr-tix
sudo install -d -o haidr-tix -g haidr-tix -m 0750 /var/lib/haidr-tix
sudo install -d -m 0750 -g haidr-tix /etc/haidr-tix
sudo python3.12 -m venv /opt/haidr-tix/venv
sudo /opt/haidr-tix/venv/bin/pip install "haidr-tix[postgres] @ git+https://github.com/zeeshanali/HAIDR-TIX.git@<tag>"
sudo git clone --depth 1 --branch <tag> https://github.com/zeeshanali/HAIDR-TIX.git /opt/haidr-tix/app
sudo install -m 0640 -g haidr-tix deployments/linux/haidr-tix.env.example /etc/haidr-tix/haidr-tix.env  # edit it
sudo cp deployments/linux/systemd/* /etc/systemd/system/
sudo systemctl daemon-reload
sudo -u haidr-tix bash -c 'set -a; . /etc/haidr-tix/haidr-tix.env; /opt/haidr-tix/venv/bin/haidr-tix db upgrade'
sudo systemctl enable --now haidr-tix-api.service \
  haidr-tix-job@indicators.timer haidr-tix-job@rules.timer haidr-tix-job@expire.timer \
  haidr-tix-rescore.timer haidr-tix-audit-verify.timer
```

| Timer (UTC) | Runs |
|---|---|
| `haidr-tix-job@indicators.timer`, every 4 h at :05 | `scheduler run-once --job indicators` |
| `haidr-tix-job@rules.timer`, daily 03:20 | `scheduler run-once --job rules` |
| `haidr-tix-job@expire.timer`, every 4 h at :35 | `scheduler run-once --job expire` |
| `haidr-tix-rescore.timer`, daily 02:50 | `rescore` (recency decay and policy/exclusion changes take effect only when it runs) |
| `haidr-tix-audit-verify.timer`, daily 05:50 | `audit verify` (hash-chain check, read-only) |

Put Caddy or nginx in front of `127.0.0.1:8000` (see `Caddyfile.prod` for the routing,
headers and admin allow-list to reproduce).

## Backups

```bash
deployments/linux/backup.sh --mode compose --dest /var/backups/haidr-tix --retention-days 14
deployments/linux/restore.sh --mode compose --from /var/backups/haidr-tix/haidr-tix-<stamp>
```

Run backups from a systemd timer or cron, and copy them encrypted to off-host storage.
Test a restore at least once per quarter (restore into a scratch host, then run
`haidr-tix audit verify`).

## Monitoring

- `docker compose --profile monitoring up -d` adds Prometheus, Grafana (dashboard
  "HAIDR-TIX overview") and node-exporter's textfile collector for job metrics.
- Native installs: point node-exporter's textfile collector at the directory of
  `HAIDR_TIX_METRICS_TEXTFILE` and scrape the API's `/metrics` from the loopback interface.
- Alert on: source freshness > 24 h, `haidr_tix_job_last_success == 0`, rising
  `haidr_tix_source_consecutive_failures`, failed publications.

See also [upgrade.md](upgrade.md) and [hardening.md](hardening.md).
