# syntax=docker/dockerfile:1.7
# Database: official Postgres (Alpine) hardened.
# Distroless has no Postgres image and the entrypoint needs a shell, so this image
# keeps one. What we remove instead:
#   - gosu/su-exec: only needed to drop from root, and we never start as root.
#     They are also the usual source of Go stdlib CVEs in this image.
#   - every pending Alpine security update is applied at build time.
FROM postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
#   - the postgres user moves from UID/GID 70 to 10070, above the host range, so a
#     container escape never lands on an existing host account (KSV-0020/0021).
RUN apk upgrade --no-cache \
 && rm -f /usr/local/bin/gosu /usr/local/bin/su-exec /sbin/su-exec \
 && rm -rf /var/cache/apk/* \
 && sed -i 's/^postgres:x:70:70:/postgres:x:10070:10070:/' /etc/passwd \
 && sed -i 's/^postgres:x:70:/postgres:x:10070:/' /etc/group \
 && grep -q '^postgres:x:10070:10070:' /etc/passwd \
 && chown -R 10070:10070 /var/lib/postgresql /var/run/postgresql
COPY --chown=0:0 --chmod=0555 initdb/ /docker-entrypoint-initdb.d/
ARG VERSION=dev
LABEL org.opencontainers.image.title="eko-db" \
      org.opencontainers.image.description="Hardened PostgreSQL 17 for eko-secure-stack" \
      org.opencontainers.image.version="${VERSION}"
# 10070 = postgres user, remapped above.
USER 10070:10070
EXPOSE 5432
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 CMD ["pg_isready", "-h", "127.0.0.1", "-q"]
