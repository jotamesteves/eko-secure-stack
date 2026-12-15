# syntax=docker/dockerfile:1.7
# INTENTIONALLY VULNERABLE. Do not use, do not publish.
# Only exists so `ci.yml` (workflow_dispatch, gate_demo=true) can show the Trivy
# gate failing the run. Debian 10 "buster" is end-of-life and ships packages
# with known CRITICAL/HIGH CVEs that will never be fixed.
# The rest of the Dockerfile follows the same rules as the real images, so the
# only reason for the failure is the vulnerable base.
FROM debian:10-slim@sha256:bb3dc79fddbca7e8903248ab916bb775c96ec61014b3d02b4f06043b604726dc
USER 65534:65534
HEALTHCHECK NONE
CMD ["/bin/true"]
