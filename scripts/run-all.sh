#!/usr/bin/env bash
# Runs the whole local pipeline and leaves a self-contained record of how it went.
#
#   scripts/run-all.sh              # everything (compose + kind)
#   scripts/run-all.sh --no-kind    # skip Kubernetes
#   scripts/run-all.sh --cluster docker-desktop   # use Docker Desktop's Kubernetes instead of kind
#   scripts/run-all.sh --keep       # leave compose and the kind cluster running
#   scripts/run-all.sh --fail-fast  # stop at the first failure
#   scripts/run-all.sh --check      # only check the prerequisites and exit
#
# Output: reports/runs/<timestamp>/
#   SUMMARY.md     human-readable result (open this first)
#   summary.json   same result, machine-readable
#   logs/NN-step.log  full output of every step
#   artifacts/     Trivy, SBOM and kubescape reports
# plus reports/runs/<timestamp>.tgz with all of the above, ready to share.
#
# Every log is scrubbed of the values in ./secrets before it is written to disk.
# Compatible with the bash 3.2 that ships with macOS.
set -Euo pipefail
cd "$(dirname "$0")/.."

WITH_KIND=1; WITH_COMPOSE=1; KEEP=0; FAIL_FAST=0; CHECK=0
CLUSTER="${CLUSTER:-kind}"
args=("$@"); i=0
while [[ $i -lt ${#args[@]} ]]; do
  a="${args[$i]}"; i=$((i+1))
  case "$a" in
    --cluster) CLUSTER="${args[$i]:-}"; i=$((i+1)) ;;
    --cluster=*) CLUSTER="${a#--cluster=}" ;;
    --no-kind) WITH_KIND=0 ;;
    --no-compose) WITH_COMPOSE=0 ;;
    --keep) KEEP=1 ;;
    --fail-fast) FAIL_FAST=1 ;;
    --check) CHECK=1 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
case "$CLUSTER" in kind|docker-desktop) ;; *) echo "--cluster must be kind or docker-desktop" >&2; exit 2 ;; esac
export CLUSTER

TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN="reports/runs/$TS"
mkdir -p "$RUN/logs" "$RUN/status" "$RUN/artifacts"
STEPS_FILE="$RUN/steps.tsv"; : > "$STEPS_FILE"
N=0; STOP=0
export TAG="${TAG:-1.0.1}" REGISTRY="${REGISTRY:-localhost:5000}"

# ---------- helpers ----------
redact() {  # replace every secret value with <REDACTED>
  local f v
  for f in secrets/*.txt; do
    [[ -s "$f" ]] || continue
    v="$(tr -d '\n' < "$f")"
    [[ ${#v} -ge 8 ]] || continue
    V="$v" perl -pi -e 's/\Q$ENV{V}\E/<REDACTED>/g' "$1"
  done
}
status_of() { cat "$RUN/status/$1" 2>/dev/null || echo NOTRUN; }
status_of_file() { awk -F'\t' -v id="$1" '$2==id{print $4}' "$STEPS_FILE"; }

# step <id> <description> <deps (comma list or ->> <command...>
step() {
  local id=$1 desc=$2 deps=$3; shift 3
  N=$((N+1)); local num; num="$(printf '%02d' "$N")"
  local log="$RUN/logs/$num-$id.log" st start dur d
  if [[ $STOP -eq 1 ]]; then st=SKIP; echo "stopped by --fail-fast" > "$log"
  else
    st=""
    if [[ "$deps" != - ]]; then
      IFS=',' read -r -a dl <<< "$deps"
      for d in "${dl[@]}"; do
        if [[ "$(status_of "$d")" != PASS ]]; then st=SKIP; echo "skipped: depends on '$d' ($(status_of "$d"))" > "$log"; break; fi
      done
    fi
  fi
  start=$(date +%s)
  if [[ -z "$st" ]]; then
    printf '%s %-34s ' "$num" "$desc"
    { echo "\$ $*"; echo; } > "$log"
    if "$@" >> "$log" 2>&1; then st=PASS; else st=FAIL; fi
    redact "$log"
  else
    printf '%s %-34s ' "$num" "$desc"
  fi
  dur=$(( $(date +%s) - start ))
  echo "$st" > "$RUN/status/$id"
  printf '%s\t%s\t%s\t%s\t%s\n' "$num" "$id" "$desc" "$st" "$dur" >> "$STEPS_FILE"
  printf '%-5s %4ss\n' "$st" "$dur"
  if [[ "$st" == FAIL && $FAIL_FAST -eq 1 ]]; then STOP=1; fi
  return 0
}
skip() {  # skip <id> <description> <reason>
  N=$((N+1)); local num; num="$(printf '%02d' "$N")"
  echo "$3" > "$RUN/logs/$num-$1.log"; echo SKIP > "$RUN/status/$1"
  printf '%s\t%s\t%s\t%s\t%s\n' "$num" "$1" "$2" SKIP 0 >> "$STEPS_FILE"
  printf '%s %-34s SKIP  (%s)\n' "$num" "$2" "$3"
}
have() { command -v "$1" >/dev/null 2>&1; }

prereqs() {
  local missing=0 t
  for t in docker make curl openssl perl; do have "$t" || { echo "missing: $t"; missing=1; }; done
  docker info >/dev/null 2>&1 || { echo "docker daemon not reachable (is Docker Desktop running?)"; missing=1; }
  docker compose version >/dev/null 2>&1 || { echo "missing: docker compose v2"; missing=1; }
  if [[ $WITH_KIND -eq 1 ]]; then
    have kubectl || { echo "missing: kubectl (use --no-kind)"; missing=1; }
    if [[ $CLUSTER == kind ]]; then have kind || { echo "missing: kind (use --cluster docker-desktop or --no-kind)"; missing=1; }; fi
  fi
  for t in kubescape cosign gh; do have "$t" || echo "optional, not found: $t (related steps will be skipped)"; done
  return $missing
}

env_info() {
  echo "- Fecha (UTC): $(date -u '+%Y-%m-%d %H:%M:%S')"
  echo "- Commit: $(git rev-parse --short HEAD 2>/dev/null || echo 'sin git')$(git diff --quiet 2>/dev/null || echo ' (con cambios sin commitear)')"
  echo "- SO: $(uname -s) $(uname -r) $(uname -m)"
  echo "- Docker: $(docker version -f '{{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})' 2>/dev/null || echo 'no disponible')"
  echo "- Compose: $(docker compose version --short 2>/dev/null || echo 'no disponible')"
  have kind && echo "- kind: $(kind version 2>/dev/null)"
  have kubectl && echo "- kubectl: $(kubectl version --client 2>/dev/null | head -1)"
  have kubescape && echo "- kubescape: $(kubescape version 2>/dev/null | head -1)"
  echo "- Cluster: $CLUSTER"
  echo "- TAG=$TAG REGISTRY=$REGISTRY"
}

compose_down() { docker compose down -v; }
kind_down() { make kind-down; }
already_pinned() { ! grep -hE '^FROM ' apps/*/Dockerfile | grep -vq '@sha256:'; }
pin_step() {
  if already_pinned; then echo "Dockerfiles already pinned by digest."; else scripts/pin.sh || return 1; fi
  # Re-check the distroless signature on every run, not only when pinning.
  if have cosign; then make verify-base; else echo "cosign not found: distroless signature not re-checked"; fi
}
bootstrap_step() {
  if [[ -s apps/api/go.sum ]]; then echo "apps/api/go.sum present; running go mod verify"; \
    docker run --rm -v "$PWD/apps/api:/src" -w /src golang:1.27-alpine go mod verify; return; fi
  make bootstrap
}

if [[ $CHECK -eq 1 ]]; then
  rm -rf "$RUN"
  if prereqs; then env_info; echo; echo "OK: everything required is installed. Next: make verify"; exit 0; fi
  echo; echo "Install what is missing (see README, Requirements) and run make doctor again."; exit 1
fi

# ---------- pipeline ----------
echo "== eko-secure-stack · corrida $TS"
step prereqs      "Requisitos y entorno"          -              prereqs
step secrets      "Secretos locales"              prereqs        make secrets
step bootstrap    "Dependencias Go (go.sum)"      prereqs        bootstrap_step
step pin          "Pin de digests / firma"        bootstrap      pin_step
step test         "Tests de Go (vet + test)"      bootstrap      make test
step lint         "hadolint"                      prereqs        make lint
step scan-config  "Trivy misconfig"               prereqs        make scan-config
step scan-secrets "Trivy secretos en el repo"     prereqs        make scan-secrets
if have kubectl; then
  step kube-lint  "kube-linter manifiestos"       prereqs        make kube-lint
else skip kube-lint "kube-linter manifiestos" "kubectl no instalado"; fi
if have kubescape && have kubectl; then
  step kubescape  "Kubescape manifiestos"         prereqs        make kubescape
else skip kubescape "Kubescape manifiestos" "kubescape o kubectl no instalados"; fi
step build        "Build de las 3 imágenes"       bootstrap      make build
step scan         "Trivy imágenes (gate HIGH/CRIT)" build        make scan
step report       "Reporte de escaneo"            build          scripts/report.sh

if [[ $WITH_COMPOSE -eq 1 ]]; then
  step up         "Compose up (healthchecks)"     build,secrets  make up
  step smoke      "Smoke + red (compose)"         up             make smoke
  if [[ $KEEP -eq 0 ]]; then step down "Compose down" up compose_down; fi
else skip up "Compose" "--no-compose"; fi

if [[ $WITH_KIND -eq 1 ]]; then
  step kind-up    "k8s: cluster ($CLUSTER)"           prereqs        make kind-up
  step kind-load  "k8s: imágenes"         kind-up,build  make kind-load
  step k8s-apply  "k8s: aplicar manifiestos"     kind-load,secrets make k8s-apply
  step k8s-smoke  "k8s: smoke"                   k8s-apply      make k8s-smoke
  step netpol     "k8s: matriz de red"           k8s-apply      make netpol-test
  if have kubescape; then
    step kubescape-live "k8s: kubescape en vivo" k8s-apply      make kubescape-live
  else skip kubescape-live "k8s: kubescape en vivo" "kubescape no instalado"; fi
  step agent-apply "agente en sandbox"     kind-up        make agent-apply
  step agent-test  "aislamiento del agente" agent-apply,k8s-apply make agent-test
  if [[ $KEEP -eq 0 ]]; then step kind-down "k8s: limpieza" kind-up kind_down; fi
else skip kind "Kubernetes" "--no-kind"; fi

# ---------- collect artifacts ----------
cp reports/eko-*.txt reports/eko-*.html reports/eko-*.sbom.cdx.json reports/REPORTE.md \
   reports/kubescape-*.html "$RUN/artifacts/" 2>/dev/null || true
for f in "$RUN"/artifacts/*; do [[ -f "$f" ]] && redact "$f"; done

# ---------- summary ----------
pass=$(awk -F'\t' '$4=="PASS"' "$STEPS_FILE" | wc -l | tr -d ' ')
fail=$(awk -F'\t' '$4=="FAIL"' "$STEPS_FILE" | wc -l | tr -d ' ')
skipn=$(awk -F'\t' '$4=="SKIP"' "$STEPS_FILE" | wc -l | tr -d ' ')
overall=PASS; [[ $fail -gt 0 ]] && overall=FAIL

{
  echo "# Resultado: $overall"
  echo
  echo "$pass ok · $fail fallidos · $skipn salteados"
  echo
  echo "## Entorno"; env_info; echo
  echo "## Pasos"
  echo "| # | Paso | Resultado | Duración | Log |"
  echo "|---|---|---|---|---|"
  while IFS=$'\t' read -r num id desc st dur; do
    icon="✅"; [[ $st == FAIL ]] && icon="❌"; [[ $st == SKIP ]] && icon="⏭️"
    echo "| $num | $desc | $icon $st | ${dur}s | [log](logs/$num-$id.log) |"
  done < "$STEPS_FILE"
  echo
  echo "## Vulnerabilidades por imagen (Trivy)"
  for d in frontend api db; do
    t="$(grep -hE '^Total:' "reports/eko-$d.txt" 2>/dev/null | paste -sd ';' - || true)"
    if [[ -z "$t" && -s "reports/eko-$d.txt" ]]; then t="0 vulnerabilidades (Trivy no informa hallazgos)"; fi
    echo "- eko-$d: ${t:-sin datos (no corrió el escaneo)}"
  done
  echo
  echo "## Pruebas"
  for id in smoke k8s-smoke netpol agent-test; do
    f="$(ls "$RUN"/logs/*-"$id".log 2>/dev/null | head -1)"
    [[ -n "$f" ]] || continue
    r="$(grep -E '^== [0-9]+ ok' "$f" | tail -1 | sed 's/^== //' || true)"
    echo "- $id: ${r:-sin datos ($(status_of_file "$id"))}"
  done
  if awk -F'\t' '$4=="FAIL"' "$STEPS_FILE" | grep -q .; then
    echo; echo "## Fallas (últimas 25 líneas de cada log)"
    while IFS=$'\t' read -r num id desc st dur; do
      [[ $st == FAIL ]] || continue
      echo; echo "### $num $desc"; echo '```'; tail -25 "$RUN/logs/$num-$id.log"; echo '```'
    done < "$STEPS_FILE"
  fi
} > "$RUN/SUMMARY.md"

{
  printf '{\n  "run": "%s",\n  "overall": "%s",\n  "pass": %s, "fail": %s, "skip": %s,\n  "steps": [\n' "$TS" "$overall" "$pass" "$fail" "$skipn"
  first=1
  while IFS=$'\t' read -r num id desc st dur; do
    [[ $first -eq 1 ]] || printf ',\n'; first=0
    printf '    {"n": %d, "id": "%s", "status": "%s", "seconds": %s, "log": "logs/%s-%s.log"}' "$((10#$num))" "$id" "$st" "$dur" "$num" "$id"
  done < "$STEPS_FILE"
  printf '\n  ]\n}\n'
} > "$RUN/summary.json"

rm -rf "$RUN/status"
tar -czf "reports/runs/$TS.tgz" -C reports/runs "$TS"
echo
echo "== $overall: $pass ok, $fail fallidos, $skipn salteados"
echo "   resumen: $RUN/SUMMARY.md"
echo "   para compartir: reports/runs/$TS.tgz"
[[ $overall == PASS ]]
