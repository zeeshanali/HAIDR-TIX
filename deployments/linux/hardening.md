# Hardening checklist (self-hosted)

**Network**
- Host firewall (nftables/ufw or the provider's firewall): allow 80/443 inbound only; SSH
  only from a VPN or a fixed admin address. PostgreSQL, the API (8000), OpenTAXII (9000),
  Prometheus and Grafana must never be reachable from the internet. The compose stack
  only publishes Caddy.
- Administration paths (`/admin`, the private `/api/v1/` API except `/api/v1/public/`, API docs, Grafana) are restricted to
  `HAIDR_TIX_ADMIN_ALLOWLIST` in `Caddyfile.prod`. Prefer a VPN (WireGuard/Tailscale)
  and allow-list only the VPN range.
- Restrict egress where possible: the worker needs HTTPS to the hosts listed under
  `allowed_hosts` in `config/sources.yaml`, plus PyPI and GHCR only during builds.

**TLS**
- Caddy obtains and renews public certificates automatically (ACME). Keep HSTS enabled.
- TAXII consumers (e.g. Microsoft Sentinel) require a publicly trusted certificate.

**Identities and secrets**
- Separate TAXII identities: the writer (worker only) and one reader per consumer.
  Never give consumers the writer account; never enable anonymous write.
- Keep `.env` at mode 0600 and out of backups that leave the host unencrypted. Rotate
  `POSTGRES_PASSWORD`, `OPENTAXII_AUTH_SECRET`, TAXII passwords and API keys at least
  yearly and after any staff change.
- The release-signing private key should not live on the server; sign releases in CI
  (see `docs/RELEASE_PROCESS.md`).

**Host**
- Unattended security updates; Docker Engine from the official repository; auditd or
  equivalent; time sync (NTP) for correct STIX timestamps and TLS.
- Run containers as shipped: non-root, read-only root filesystem, `no-new-privileges`,
  all capabilities dropped.

**Logging**
- All services log JSON to stdout. Ship them to your SIEM (e.g. Vector/Fluent Bit to
  Microsoft Sentinel, Elastic, Splunk or Wazuh). Keep the audit trail (database
  `audit_log`) in backups; optionally export it to write-once storage.

**Operations**
- Backups: daily, encrypted, off-host, with quarterly restore tests.
- Monitor source freshness, job failures, publication failures and certificate expiry.
