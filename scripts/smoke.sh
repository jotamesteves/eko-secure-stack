#!/usr/bin/env bash
# Functional + security smoke test against a running stack.
#   scripts/smoke.sh                       # docker compose (http://127.0.0.1:8080)
#   BASE_URL=http://127.0.0.1:8081 scripts/smoke.sh   # kind
set -Eeuo pipefail
BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
pass=0; fail=0
ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }
check() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi; }
not() { ! "$@"; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

echo "== $BASE_URL"
check "frontend /healthz responde 200"           test "$(code "$BASE_URL/healthz")" = 200
headers="$(curl -sI "$BASE_URL/")"
for h in content-security-policy x-content-type-options x-frame-options referrer-policy permissions-policy; do
  check "header $h presente" grep -qi "^$h:" <<<"$headers"
done
check "sin header Server"                         bash -c '! grep -qi "^server:" <<<"$0"' "$headers"

body='{"title":"smoke test","body":"creada por scripts/smoke.sh"}'
resp="$(curl -s -X POST -H 'Content-Type: application/json' -d "$body" "$BASE_URL/api/v1/notes")"
id="$(sed -nE 's/.*"id":"([0-9a-f-]{36})".*/\1/p' <<<"$resp")"
check "POST /api/v1/notes crea una nota"          test -n "$id"
check "GET /api/v1/notes/{id} devuelve la nota"   test "$(code "$BASE_URL/api/v1/notes/$id")" = 200
check "GET /api/v1/notes lista"                   test "$(code "$BASE_URL/api/v1/notes?limit=5")" = 200
check "id no-UUID -> 400"                         test "$(code "$BASE_URL/api/v1/notes/1%20OR%201=1")" = 400
check "limit > 100 -> 400"                        test "$(code "$BASE_URL/api/v1/notes?limit=1000")" = 400
check "campo desconocido -> 400"                  test "$(code -X POST -H 'Content-Type: application/json' -d '{"title":"x","isAdmin":true}' "$BASE_URL/api/v1/notes")" = 400
check "body > 8 KiB -> 413"                       test "$(code -X POST -H 'Content-Type: application/json' --data-binary "{\"title\":\"$(head -c 9000 /dev/zero | tr '\0' a)\"}" "$BASE_URL/api/v1/notes")" = 413
check "DELETE -> 405"                             test "$(code -X DELETE "$BASE_URL/api/v1/notes/$id")" = 405
check "POST cross-site -> 403"                    test "$(code -X POST -H 'Sec-Fetch-Site: cross-site' -H 'Content-Type: application/json' -d "$body" "$BASE_URL/api/v1/notes")" = 403
check "error sin stack trace"                     bash -c 'curl -s "$0/api/v1/notes/nope" | grep -q "\"requestId\"" && ! curl -s "$0/api/v1/notes/nope" | grep -qiE "goroutine|panic|\.go:"' "$BASE_URL"

if [[ "${MODE:-compose}" == compose ]] && command -v docker >/dev/null; then
  echo "== runtime (docker compose)"
  # `docker port` lists only host-published ports. (`docker compose port` prints ":0"
  # with exit 0 for an EXPOSEd but unpublished port in Compose v5, so it cannot be used.)
  check "API no publicada en el host (:8080 es solo el front)" bash -c 'c="$(docker compose ps -q api)" && [ -n "$c" ] && p="$(docker port "$c")" && [ -z "$p" ]'
  check "DB no publicada en el host"              bash -c 'c="$(docker compose ps -q db)" && [ -n "$c" ] && p="$(docker port "$c")" && [ -z "$p" ]'
  for s in frontend api db; do
    cid="$(docker compose ps -q "$s")"
    check "$s: rootfs read-only"   test "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$cid")" = true
    check "$s: usuario no root"    bash -c 'u="$(docker inspect -f "{{.Config.User}}" "$0")"; [[ -n "$u" && "$u" != 0* && "$u" != root* ]]' "$cid"
    check "$s: cap_drop ALL"       bash -c 'docker inspect -f "{{.HostConfig.CapDrop}}" "$0" | grep -q ALL' "$cid"
    check "$s: no-new-privileges"  bash -c 'docker inspect -f "{{.HostConfig.SecurityOpt}}" "$0" | grep -q no-new-privileges' "$cid"
  done
  check "front y api sin shell (distroless)"       bash -c '! docker compose exec -T api sh -c true && ! docker compose exec -T frontend sh -c true'

  echo "== segmentación de red (docker compose)"
  # The app images have no shell or nc (distroless), so the probe is a throwaway
  # busybox that joins the *network namespace* of the source container:
  # it sees exactly what that container sees.
  PROBE_IMAGE="${PROBE_IMAGE:-busybox:1.37}"
  reach() {  # reach <service> <host> <port> -> 0 if the TCP connect works
    docker run --rm --network "container:$(docker compose ps -q "$1")" \
      --user 65532 --cap-drop ALL --read-only --security-opt no-new-privileges \
      "$PROBE_IMAGE" nc -z -w 3 "$2" "$3" >/dev/null 2>&1
  }
  check "frontend -> api:8080 permitido"       reach frontend api 8080
  check "frontend -> db:5432 bloqueado"        not reach frontend db 5432
  check "api -> db:5432 permitido"             reach api db 5432
  check "api -> internet bloqueado"            not reach api 1.1.1.1 443
  check "db -> internet bloqueado"             not reach db 1.1.1.1 443
  check "db no está en la red del frontend"    bash -c '! docker inspect -f "{{json .NetworkSettings.Networks}}" "$(docker compose ps -q db)" | grep -qE "_(edge|backend)\""'
  check "frontend no está en la red de la db"  bash -c '! docker inspect -f "{{json .NetworkSettings.Networks}}" "$(docker compose ps -q frontend)" | grep -q "_data\""'
  # Docker networks are not directional: containers that share a network can open
  # connections both ways. The direction is enforced in Kubernetes (NetworkPolicy).
  for pair in "api frontend 8080" "db api 8080"; do
    set -- $pair
    if reach "$1" "$2" "$3"; then
      echo "  INFO  $1 -> $2:$3 llega en Compose (redes no direccionales; en k8s lo bloquea la NetworkPolicy)"
    else
      echo "  INFO  $1 -> $2:$3 no llega"
    fi
  done
fi

echo "== $pass ok, $fail fallidos"
[[ $fail -eq 0 ]]
