# Install and use HAIDR-TIX on your own Linux server (Hetzner or any VPS)

> **Integration-test status:** partially tested. The image builds and the compose files validate with `docker compose config`; the production stack has not been run on a public host by the project.

> **Cost:** one VPS. 2 vCPU, 4 GB of RAM and 40 GB of disk is enough to start.

Part of HAIDR-TIX (<https://tix.haidr.net>), the open threat intelligence exchange in
the HAIDR ecosystem (<https://haidr.net>). Read [docs/DEPLOYMENT.md](../DEPLOYMENT.md) first for the common
requirements. Every value in `<ANGLE_BRACKETS>` is a placeholder: never commit real
account, subscription, tenant or project identifiers, keys or passwords.

## Prerequisites

- A Linux server (Debian 12 or later, Ubuntu 24.04 LTS, or similar) with a public IP,
  for example a Hetzner Cloud CX-class server or any VPS.
- A DNS name pointing at the server (`<YOUR_DOMAIN>`), and ports 80 and 443 open for
  ACME certificates and HTTPS.
- Docker Engine with the compose plugin (recommended), or Python 3.12, PostgreSQL 16 and
  systemd for the native layout.
- SSH access with keys only; a host firewall (nftables, ufw or the provider's firewall).

## Architecture

```
 Internet ──► :443 Caddy (ACME TLS, rate limit, security headers)
                 │  /taxii2/  ──► OpenTAXII ◄── Sentinel and other readers
                 │  /admin*, review API, /grafana ──► only from HAIDR_TIX_ADMIN_ALLOWLIST
                 ▼
              API + dashboard          worker (`scheduler run`)
                 │                          │
                 └──────► PostgreSQL 16 ◄───┘   (Docker volumes, nightly backups)
   optional --profile monitoring: Prometheus, node-exporter, Grafana
```

Files: [`docker-compose.yml`](../../docker-compose.yml) and
[`deployments/linux/`](../../deployments/linux/).

## 1. Prepare the server

```bash
sudo apt-get update && sudo apt-get -y upgrade
sudo apt-get install -y ca-certificates curl git
curl -fsSL https://get.docker.com -o get-docker.sh   # read it before running
sudo sh get-docker.sh
sudo ufw default deny incoming && sudo ufw allow OpenSSH && sudo ufw allow 80,443/tcp && sudo ufw enable
```

Docker publishes ports directly through iptables, so check that only ports 80 and 443
are reachable from outside (`ss -tlnp` and an external port scan of your own host).
More hardening: [deployments/linux/hardening.md](../../deployments/linux/hardening.md).

## 2. Secrets

```bash
sudo git clone https://github.com/zeeshanali/HAIDR-TIX.git /opt/haidr-tix && cd /opt/haidr-tix
sudo cp .env.example .env && sudo chmod 600 .env
openssl rand -hex 32     # run once per CHANGE-ME value and paste it into .env
```

Set every `CHANGE-ME` value, `HAIDR_TIX_SITE_ADDRESS=<YOUR_DOMAIN>`,
`HAIDR_TIX_ADMIN_ALLOWLIST` (your office or VPN ranges) and `ACME_EMAIL`. `.env` is
ignored by Git; never commit it. Create API keys:

```bash
docker compose run --rm api api-keys create --name admin --role admin --file /var/lib/haidr-tix/api-keys.yaml
```

## 3. Start

```bash
docker compose -f docker-compose.yml -f deployments/linux/docker-compose.prod.yml up -d --build
docker compose ps
curl -fsS https://<YOUR_DOMAIN>/healthz
```

The `migrate` service runs `haidr-tix db upgrade` before the API and worker start.

## 4. Database

PostgreSQL 16 runs in the `postgres` service with its data in the `pg-data` volume. It is
reachable only on the internal Docker network. For the native layout, install PostgreSQL
from your distribution and set `HAIDR_TIX_DATABASE_URL` in `/etc/haidr-tix/haidr-tix.env`.

## 5. Scheduled jobs

The `worker` service runs `haidr-tix scheduler run` (indicators every 4 hours, rule
releases daily, expiry every 4 hours). The `maintenance` service runs `haidr-tix rescore`
and `haidr-tix audit verify` once a day. Native installs use the systemd timers in
`deployments/linux/systemd/`, which treat exit code 75 as success:

| Job | Schedule (UTC) | Command |
|---|---|---|
| `indicators` | every 4 hours at :05 | `haidr-tix scheduler run-once --job indicators` |
| `rules` | daily 03:20 | `haidr-tix scheduler run-once --job rules` |
| `expire` | every 4 hours at :35 | `haidr-tix scheduler run-once --job expire` |
| `rescore` | daily 02:50 | `haidr-tix rescore`: recency decay, policy and exclusion changes take effect only when it runs |
| `audit-verify` | daily 05:50 | `haidr-tix audit verify`: checks the hash-chained audit log (read-only) |

The registry has a **single writer** at any time. Every job that writes takes a
PostgreSQL advisory lock; if another job (or a migration) holds it, the new run stops
at once with exit code **75** ("skipped") and the next scheduled run picks up the work.
The templates treat 75 as success, so a skipped run does not raise a failure alert.
Never disable the lock or run two schedulers against the same database without it.

## 6. API and dashboard behind HTTPS

Caddy obtains certificates automatically and serves everything on port 443:

| Path | Who may reach it |
|---|---|
| `/taxii2/` | TAXII consumers with their own reader credentials (Sentinel, OpenCTI, …) |
| `/healthz`, `/readyz` | load balancer health checks |
| `/api/v1/public/` | anyone, only if you enable `HAIDR_TIX_API_PUBLIC_READ` (public, approved data) |
| `/admin` (dashboard), every other `/api/v1/` path, `/docs`, `/openapi.json` | analysts and administrators only: VPN, private network or an IP allow-list (API keys are still required) |
| `/metrics` | your monitoring system only (it also requires a reader API key) |
| `/management/*` (OpenTAXII) | never exposed |

`Caddyfile.prod` answers 403 for administration paths when the client is not in
`HAIDR_TIX_ADMIN_ALLOWLIST`. Prefer a VPN (WireGuard, Tailscale) and list only its range.

## Staging TAXII server

The compose stack includes OpenTAXII at `https://<YOUR_DOMAIN>/taxii2/`. Publication is
a deliberate, manual step done by the one-shot `publisher` service with the writer
account from `.env` (in production it connects over HTTPS through Caddy). Create one
reader account per consumer. Publish to staging only:

```bash
alias hc='docker compose -f docker-compose.yml -f deployments/linux/docker-compose.prod.yml'
hc run --rm publisher publish --collection staging --dry-run
hc run --rm publisher publish --collection staging
```

## Connect Microsoft Sentinel

Sentinel pulls indicators from your TAXII server with its **Threat Intelligence - TAXII**
data connector. HAIDR-TIX never writes to Sentinel.

1. Create a TAXII **reader** account for Sentinel on your TAXII server, with read access
   to the collection you want it to receive (start with `staging`). Never give
   Sentinel the writer credentials.
2. Find the API root URL and the collection ID:

   ```bash
   curl -fsS -u <SENTINEL_READER>:<PASSWORD> https://<TAXII_HOST>/taxii2/
   python -c "from haidr_tix.taxii.collections import default_collection_id as c; print(c('staging'))"
   ```

3. In Microsoft Sentinel open **Content hub**, install the **Threat Intelligence**
   solution, then open **Data connectors → Threat Intelligence - TAXII**.
4. Enter a friendly name, the API root URL, the collection ID, the reader username and
   password, and a polling frequency (hourly is enough for HAIDR-TIX).
5. After the first poll, check the data:

   ```kusto
   ThreatIntelIndicators
   | where TimeGenerated > ago(1d)
   | summarize count() by SourceSystem
   ```

Sentinel connects from Microsoft's service over the internet, so the TAXII endpoint
needs a publicly trusted TLS certificate and must be reachable from the internet. Protect
it with reader authentication, rate limits and the WAF below rather than an IP
allow-list. See [docs/integrations/SENTINEL.md](../integrations/SENTINEL.md) for the
analytics rules and KQL. The connector has not yet been verified against a live
workspace by the project.

### Host firewall and other WAFs

Use the `generic` package (plain IPv4 and IPv6 lists with checksums) for nftables sets,
Caddy or your provider's firewall, for example:

```bash
sudo nft add set inet filter haidr_tix_block '{ type ipv4_addr; flags interval; }'
sudo nft add element inet filter haidr_tix_block '{ <REVIEWED_ADDRESSES> }'
```

On Hetzner Cloud you can also keep the provider firewall in front of the server.

Firewall and WAF packages are **review-only files**: HAIDR-TIX does not change your
firewall. Inspect the package, check it against your own allow-lists, then apply it with
your normal change process. Build a package from an approved, high-confidence
collection (`haidr-tix adapters list` shows every adapter and its test status):

```bash
haidr-tix adapters build --platform <ADAPTER> --collection haidr-curated-high-confidence --out ./packages/<ADAPTER>
```

Each package contains the artifacts, `REVIEW.md`, `proposal.json` and `SHA256SUMS`.
`haidr-tix adapters diff` compares a proposal with an export of the platform's current
state, and `haidr-tix adapters rollback-plan` writes the inverse change set.

Package names, formats and per-platform limits are listed in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## Backups and upgrades

- **Backups:** `deployments/linux/backup.sh` writes a PostgreSQL custom-format dump and a
  data archive with `SHA256SUMS`, and removes old backups. Run it nightly from cron or a
  systemd timer, copy the files off the server, and test `restore.sh` regularly.
- **Upgrades:** follow [deployments/linux/upgrade.md](../../deployments/linux/upgrade.md):
  back up, `git pull` (or check out the release tag), `docker compose ... up -d --build`.
  The `migrate` service applies new migrations before the API starts.

## Teardown

```bash
docker compose -f docker-compose.yml -f deployments/linux/docker-compose.prod.yml down      # keep data
docker compose -f docker-compose.yml -f deployments/linux/docker-compose.prod.yml down -v   # delete all data
```
