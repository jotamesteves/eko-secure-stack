# syntax=docker/dockerfile:1.7
# Database: official Postgres (Alpine) hardened.
# Distroless has no Postgres image and the entrypoint needs a shell, so this image
# keeps one. What we remove instead:
#   - gosu/su-exec: only needed to drop from root, and we never start as root.
#     They are also the usual source of Go stdlib CVEs in this image.
#   - every pending Alpine security update is applied at build time.
FROM postgres:19-alpine@sha256:5ff02674c0b20dbb699e58729e56619dec69c9f3f691f303b629c0326f552c89
RUN apk upgrade --no-cache \
 && rm -f /usr/local/bin/gosu /usr/local/bin/su-exec /sbin/su-exec \
 && rm -rf /var/cache/apk/*
COPY --chown=0:0 --chmod=0555 initdb/ /docker-entrypoint-initdb.d/
ARG VERSION=dev
LABEL org.opencontainers.image.title="eko-db" \
      org.opencontainers.image.description="Hardened PostgreSQL 17 for eko-secure-stack" \
      org.opencontainers.image.version="${VERSION}"
# 70 = postgres user in the Alpine image.
USER 70:70
EXPOSE 5432
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 CMD ["pg_isready", "-h", "127.0.0.1", "-q"]
