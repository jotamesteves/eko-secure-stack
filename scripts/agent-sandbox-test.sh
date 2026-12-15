#!/usr/bin/env bash
# BONUS evidence: runs checks INSIDE the agent pod and prints a pass/fail table.
#   make agent-apply && make agent-test
set -Euo pipefail
# Always target an explicit context (set by the Makefile: kind-eko or docker-desktop),
# never whatever cluster happens to be "current".
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-eko}"
kc() { kubectl --context "$KUBE_CONTEXT" "$@"; }
NS=agent-sandbox
pass=0; fail=0
POD="$(kc -n $NS get pod -l app.kubernetes.io/name=agent -o jsonpath='{.items[0].metadata.name}')"
[[ -n "$POD" ]] || { echo "agent pod not found (make agent-apply)"; exit 2; }
ax() { kc -n $NS exec "$POD" -c agent -- "$@" >/dev/null 2>&1; }
res() { if [[ $1 == "$2" ]]; then printf '  PASS  %-52s %s\n' "$3" "$1"; pass=$((pass+1)); else printf '  FAIL  %-52s want=%s got=%s\n' "$3" "$2" "$1"; fail=$((fail+1)); fi; }
tcp() { if ax nc -z -w 3 "$1" "$2"; then echo allow; else echo deny; fi; }

GW_IP="$(kc -n $NS get pod -l app.kubernetes.io/name=llm-gateway -o jsonpath='{.items[0].status.podIP}')"
API_IP="$(kc -n eko get pod -l app.kubernetes.io/name=api -o jsonpath='{.items[0].status.podIP}' 2>/dev/null || true)"
DB_IP="$(kc -n eko get pod -l app.kubernetes.io/name=db -o jsonpath='{.items[0].status.podIP}' 2>/dev/null || true)"
K8S_API="$(kc get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}')"

echo "== Agente en sandbox ($POD)"
# kindnet applies the egress policy to a freshly started pod after a short delay
# (measured in scripts/netpol-test.sh; on a slow CI runner it is longer). The agent
# pod is long-lived, so wait until the CNI has converged (internet blocked), at
# most ~60s. If it never does, the table below still reports "allow" and fails.
for i in $(seq 1 12); do
  [[ "$(tcp 1.1.1.1 443)" == deny ]] && { echo "   políticas activas (intento $i)"; break; }
  sleep 5
done
echo "-- red"
res "$(tcp "$GW_IP" 8080)"            allow "agent -> llm-gateway:8080 (único destino permitido)"
res "$(tcp 1.1.1.1 443)"              deny  "agent -> internet (1.1.1.1:443)"
res "$(tcp 169.254.169.254 80)"       deny  "agent -> metadata de la nube (169.254.169.254)"
res "$(tcp "$K8S_API" 443)"           deny  "agent -> API de Kubernetes ($K8S_API:443)"
[[ -n "$API_IP" ]] && res "$(tcp "$API_IP" 8080)" deny "agent -> eko api:8080"
[[ -n "$DB_IP"  ]] && res "$(tcp "$DB_IP" 5432)"  deny "agent -> eko db:5432"
echo "-- privilegios"
res "$(ax test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token && echo ok || echo token)" ok "sin token de ServiceAccount montado"
res "$(ax test ! -e /var/run/docker.sock && echo ok || echo socket)"                              ok "sin /var/run/docker.sock"
res "$(kc -n $NS exec "$POD" -c agent -- id -u 2>/dev/null)"                                 65532 "corre como UID no root"
res "$(ax touch /evil && echo writable || echo ro)"                                                ro "filesystem raíz de solo lectura"
res "$(ax sh -c 'grep -q "^CapEff:.0000000000000000" /proc/self/status' && echo none || echo some)" none "sin capabilities efectivas"
res "$(ax sh -c 'grep -q "^NoNewPrivs:.1" /proc/self/status' && echo yes || echo no)"             yes "no_new_privs activo"
echo "-- admisión"
if kc -n $NS run evil --image=busybox:1.37 --restart=Never --overrides='{"spec":{"hostNetwork":true}}' -- true >/dev/null 2>&1; then
  kc -n $NS delete pod evil --wait=false >/dev/null 2>&1; res accepted rejected "pod con hostNetwork rechazado por PSA"
else res rejected rejected "pod con hostNetwork rechazado por PSA"; fi
echo "== $pass ok, $fail fallidos"
[[ $fail -eq 0 ]]
