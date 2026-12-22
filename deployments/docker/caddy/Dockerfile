# Caddy with the caddy-ratelimit module (per-client request rate limiting).
# Versions are pinned; update both together and rebuild.
# Base images pinned by digest (multi-arch index); Dependabot proposes updates.
FROM caddy:2.11.9-builder-alpine@sha256:9b3b78b3c3217d80a9c3b1ed0bef225f88a08b13b6ab49d2acb9c25236ce2d8b AS builder
RUN xcaddy build v2.11.9 \
      --with github.com/mholt/caddy-ratelimit@5625512f24f6f59d6f64fb3aafe5eecff0b286db

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# Run as an unprivileged user (uid 10001), with no Linux capabilities. Ports 80 and 443
# are bound because the container's network namespace sets
# net.ipv4.ip_unprivileged_port_start=0 (Docker's default; set explicitly in
# docker-compose.yml). File capabilities are deliberately not used: they are ignored
# under no-new-privileges and make exec fail when all capabilities are dropped.
RUN setcap -r /usr/bin/caddy \
 && addgroup -S -g 10001 caddy \
 && adduser -S -D -H -u 10001 -G caddy -h /data -s /sbin/nologin caddy \
 && mkdir -p /data/caddy /config/caddy \
 && chown -R 10001:10001 /data /config \
 && chmod 0700 /data/caddy /config/caddy
USER 10001:10001
