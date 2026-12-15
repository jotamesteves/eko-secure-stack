#!/usr/bin/env bash
# Network segmentation test for the kind deployment.
#
# For each source role it starts a short-lived probe pod carrying the same
# `netpol.eko/role` label as the real workload (so the same NetworkPolicies
# apply to it) and tries to open a TCP connection with `nc -z`.
# Targets are pod IPs, so a "deny" is the policy and not a DNS failure.
# Probe pods are restricted-PSA compliant and never match a Deployment selector.
#
#   scripts/netpol-test.sh            # needs the stack deployed (make k8s-apply)
set -Eeuo pipefail
# Always target an explicit context (set by the Makefile: kind-eko or docker-desktop),
# never whatever cluster happens to be "current".
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-eko}"
kc() { kubectl --context "$KUBE_CONTEXT" "$@"; }
NS=eko
OUTSIDER_NS="${OUTSIDER_NS:-default}"
IMG="${PROBE_IMAGE:-busybox:1.37}"
INTERNET="${INTERNET_TARGET:-1.1.1.1 443}"
pass=0; fail=0
deny_leaked=0

ip_of() { kc -n "$NS" get pod -l "app.kubernetes.io/name=$1" -o jsonpath='{.items[0].status.podIP}'; }
FRONT_IP="$(ip_of frontend)"; API_IP="$(ip_of api)"; DB_IP="$(ip_of db)"
[[ -n "$FRONT_IP" && -n "$API_IP" && -n "$DB_IP" ]] || { echo "deploy the stack first (make k8s-apply)" >&2; exit 2; }

# probe <namespace> <role|-> <host> <port>  -> prints allow|deny
probe() {
  local ns=$1 role=$2 host=$3 port=$4 name labels phase
  name="np-probe-$RANDOM$RANDOM"
  labels="np-probe: \"true\""
  [[ "$role" != - ]] && labels="$labels, netpol.eko/role: $role"
  kc apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: { name: $name, namespace: $ns, labels: { $labels } }
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext: { runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: probe
      image: $IMG
      # kindnet needs ~1-2 s to apply the policies to a NEW pod: its very first packet
      # can leak (measured: 10/10 leaked at t=0, 10/10 blocked at t=2s). Wait 3 s so the
      # matrix tests the policy, not the CNI start-up window (documented in SECURITY.md).
      command: [sh, -c, "sleep 3; exec nc -z -w 3 $host $port"]
      securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
      resources: { requests: { cpu: 10m, memory: 8Mi }, limits: { cpu: 100m, memory: 32Mi } }
EOF
  for _ in $(seq 1 60); do
    phase="$(kc -n "$ns" get pod "$name" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    [[ "$phase" == Succeeded || "$phase" == Failed ]] && break
    sleep 1
  done
  kc -n "$ns" delete pod "$name" --wait=false >/dev/null 2>&1 || true
  case "$phase" in
    Succeeded) echo allow ;;
    Failed)    echo deny ;;
    *)         echo "error($phase)" ;;
  esac
}

expect() {  # expect <allow|deny> <desc> <ns> <role> <host> <port>
  local want=$1 desc=$2 got
  got="$(probe "$3" "$4" "$5" "$6")"
  if [[ "$got" == "$want" ]]; then
    printf '  PASS  %-46s %s\n' "$desc" "$got"; pass=$((pass+1))
  else
    printf '  FAIL  %-46s want=%s got=%s\n' "$desc" "$want" "$got"; fail=$((fail+1))
    if [[ "$want" == deny && "$got" == allow ]]; then deny_leaked=$((deny_leaked+1)); fi
  fi
}

echo "== Segmentación de red (namespace $NS, contexto $KUBE_CONTEXT)"
echo "   frontend=$FRONT_IP  api=$API_IP  db=$DB_IP"
#       want   description                              ns            role      host         port
expect allow "frontend -> api:8080"                     $NS           frontend  "$API_IP"    8080
expect deny  "frontend -> db:5432"                      $NS           frontend  "$DB_IP"     5432
expect allow "api -> db:5432"                           $NS           api       "$DB_IP"     5432
expect deny  "api -> frontend:8080 (sentido inverso)"   $NS           api       "$FRONT_IP"  8080
expect deny  "db -> api:8080 (sentido inverso)"         $NS           db        "$API_IP"    8080
expect deny  "db -> frontend:8080"                      $NS           db        "$FRONT_IP"  8080
expect deny  "frontend -> internet"                     $NS           frontend  ${INTERNET}
expect deny  "api -> internet"                          $NS           api       ${INTERNET}
expect deny  "db -> internet"                           $NS           db        ${INTERNET}
expect deny  "pod sin rol en eko -> api:8080"           $NS           -         "$API_IP"    8080
expect deny  "otro namespace -> api:8080"               $OUTSIDER_NS  -         "$API_IP"    8080
expect deny  "otro namespace -> db:5432"                $OUTSIDER_NS  -         "$DB_IP"     5432
expect allow "otro namespace -> frontend:8080 (entrada)" $OUTSIDER_NS -         "$FRONT_IP"  8080

echo "== $pass ok, $fail fallidos"
if [[ $deny_leaked -ge 8 ]]; then
  echo
  echo "!! Todos los casos que deberían bloquearse pasaron: este cluster NO aplica NetworkPolicies"
  echo "   (su CNI las acepta pero las ignora). Los manifiestos están bien; el cluster no las hace cumplir."
  echo "   Usá CLUSTER=kind con un kind reciente (v0.33+) o un CNI con NetworkPolicy, p. ej. Calico."
fi
[[ $fail -eq 0 ]]
