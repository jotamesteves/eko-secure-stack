# eko-secure-stack: everything runs locally. `make help` lists the targets.
# Flags go in SHELL itself: macOS ships GNU Make 3.81, which ignores .SHELLFLAGS,
# so a failing gate inside a for loop would otherwise not stop the recipe.
SHELL := /usr/bin/env bash -Eeuo pipefail
.SHELLFLAGS := -c
.DEFAULT_GOAL := help

TAG        ?= 1.0.1
REGISTRY   ?= localhost:5000
IMAGES     := frontend api db
GO_IMAGE   ?= golang:1.27-alpine
TRIVY_IMAGE ?= aquasec/trivy:0.67.2
HADOLINT_IMAGE ?= hadolint/hadolint:v2.12.0
KIND_CLUSTER ?= eko
# Local cluster: kind (default, same as CI) or docker-desktop (Kubernetes built into Docker Desktop).
CLUSTER    ?= kind
ifeq ($(CLUSTER),docker-desktop)
KUBE_CONTEXT ?= docker-desktop
K8S_URL    ?= http://127.0.0.1:8081
else
KUBE_CONTEXT ?= kind-$(KIND_CLUSTER)
K8S_URL    ?= http://127.0.0.1:8081
endif
# Every kubectl call names the context explicitly, so nothing is ever applied
# to whatever cluster happens to be "current" (e.g. a work cluster).
KUBECTL    := kubectl --context $(KUBE_CONTEXT)
export KUBE_CONTEXT CLUSTER
REPORTS    := reports

export TAG REGISTRY

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  \033[1m%-16s\033[0m %s\n", $$1, $$2}'

# ---------- setup ----------
.PHONY: bootstrap secrets pin verify-base
bootstrap: ## Resolve Go deps and write apps/api/go.sum (once, needs network)
	docker run --rm -v "$(CURDIR)/apps/api:/src" -w /src $(GO_IMAGE) go mod tidy

secrets: ## Generate local secrets in ./secrets (gitignored)
	@scripts/gen-secrets.sh

pin: ## Pin base images to digests and Actions to commit SHAs
	@scripts/pin.sh

verify-base: ## Verify the cosign signature of the pinned distroless base image
	for img in $$(grep -hoE 'gcr.io/distroless/[^ ]+@sha256:[0-9a-f]{64}' apps/*/Dockerfile | sort -u); do \
	  cosign verify "$$img" --certificate-oidc-issuer https://accounts.google.com \
	    --certificate-identity keyless@distroless.iam.gserviceaccount.com >/dev/null && echo "OK $$img"; \
	done

# ---------- quality ----------
.PHONY: test lint
test: ## Unit tests (Go, inside a container)
	for d in api frontend; do \
	  docker run --rm -v "$(CURDIR)/apps/$$d:/src" -w /src $(GO_IMAGE) sh -c 'go vet ./... && go test ./...'; \
	done

lint: ## hadolint on the three Dockerfiles
	for d in $(IMAGES); do \
	  echo "== $$d"; docker run --rm -i -v "$(CURDIR)/.hadolint.yaml:/.config/hadolint.yaml:ro" $(HADOLINT_IMAGE) < apps/$$d/Dockerfile; \
	done

# ---------- images ----------
.PHONY: build registry push-local
build: ## Build the three images (REGISTRY/eko-<app>:TAG)
	for d in $(IMAGES); do \
	  docker build --build-arg VERSION=$(TAG) -t $(REGISTRY)/eko-$$d:$(TAG) apps/$$d; \
	done

registry: ## Start a local registry on 127.0.0.1:5000
	docker inspect eko-registry >/dev/null 2>&1 || \
	  docker run -d --name eko-registry --restart unless-stopped -p 127.0.0.1:5000:5000 registry:2

push-local: registry ## Push images to the local registry
	for d in $(IMAGES); do docker push localhost:5000/eko-$$d:$(TAG); done

# ---------- security scans ----------
.PHONY: scan scan-config scan-secrets report
scan: ## Trivy: images must have 0 HIGH/CRITICAL (fails otherwise) + SBOM + HTML/TXT reports
	mkdir -p $(REPORTS)/.tmp
	for d in $(IMAGES); do \
	  img=$(REGISTRY)/eko-$$d:$(TAG); echo "== $$img"; \
	  docker save "$$img" -o $(REPORTS)/.tmp/eko-$$d.tar; \
	  trivy() { docker run --rm --cap-drop ALL --security-opt no-new-privileges \
	    -v "$(CURDIR)/$(REPORTS):/reports" -v trivy-cache:/root/.cache $(TRIVY_IMAGE) "$$@"; }; \
	  in="--input /reports/.tmp/eko-$$d.tar"; \
	  trivy image $$in --scanners vuln,secret -o /reports/eko-$$d.txt; \
	  trivy image $$in --scanners vuln,secret --format template --template "@/contrib/html.tpl" -o /reports/eko-$$d.html; \
	  trivy image $$in --format cyclonedx -o /reports/eko-$$d.sbom.cdx.json; \
	  grep -E '^Total:' $(REPORTS)/eko-$$d.txt || echo "  sin hallazgos"; \
	  trivy image $$in --scanners vuln,secret --severity HIGH,CRITICAL --exit-code 1 --quiet; \
	done
	rm -rf $(REPORTS)/.tmp

scan-config: ## Trivy misconfig scan (Dockerfiles, compose, k8s)
	docker run --rm -v "$(CURDIR):/repo:ro" -v trivy-cache:/root/.cache $(TRIVY_IMAGE) \
	  config --severity HIGH,CRITICAL --exit-code 1 /repo

scan-secrets: ## Trivy secret scan of the repo (./secrets is skipped)
	docker run --rm -v "$(CURDIR):/repo:ro" -v trivy-cache:/root/.cache $(TRIVY_IMAGE) \
	  fs --scanners secret --skip-dirs /repo/secrets --exit-code 1 /repo

report: scan ## Build reports/REPORTE.md with the scan summary (print to PDF for the delivery)
	@scripts/report.sh

# ---------- docker compose ----------
.PHONY: up down logs smoke
up: secrets ## docker compose up (waits for healthchecks) -> http://127.0.0.1:8080
	docker compose up -d --wait

down: ## Stop and delete containers and the DB volume
	docker compose down -v

logs: ## Follow logs
	docker compose logs -f

smoke: ## Functional + security smoke test against compose
	MODE=compose scripts/smoke.sh

# ---------- Kubernetes (CLUSTER=kind | docker-desktop) ----------
.PHONY: kind-up kind-load k8s-secrets k8s-apply k8s-smoke kube-lint netpol-test kubescape kubescape-live kind-test agent-apply agent-test kind-down
kind-up: ## Start/check the local cluster (CLUSTER=kind creates it; CLUSTER=docker-desktop checks it is on)
ifeq ($(CLUSTER),docker-desktop)
	@$(KUBECTL) config get-contexts -o name | grep -qx docker-desktop || { echo "No existe el contexto docker-desktop: activá Kubernetes en Docker Desktop (Settings > Kubernetes)"; exit 1; }
	@$(KUBECTL) get nodes >/dev/null || { echo "El cluster de Docker Desktop no responde: esperá a que Kubernetes esté en verde"; exit 1; }
	@$(KUBECTL) get nodes -o wide
else
	kind get clusters | grep -qx $(KIND_CLUSTER) || kind create cluster --config kind/kind-config.yaml
endif

kind-load: ## Make the local images visible to the cluster
ifeq ($(CLUSTER),docker-desktop)
	@if [ "$$($(KUBECTL) get nodes -o name)" = "node/docker-desktop" ]; then \
	  echo "Docker Desktop (kubeadm) comparte las imágenes con Docker: no hace falta cargarlas"; \
	  for d in $(IMAGES); do docker image inspect $(REGISTRY)/eko-$$d:$(TAG) >/dev/null || { echo "falta la imagen eko-$$d: corré make build"; exit 1; }; done; \
	else \
	  echo "Docker Desktop está en modo kind: no comparte las imágenes con Docker."; \
	  echo "Cambiá a kubeadm (Settings > Kubernetes) o usá CLUSTER=kind."; exit 1; \
	fi
else
	for d in $(IMAGES); do kind load docker-image --name $(KIND_CLUSTER) $(REGISTRY)/eko-$$d:$(TAG); done
endif

k8s-secrets: secrets ## Create the k8s Secrets from ./secrets (never committed)
	$(KUBECTL) apply -f k8s/00-namespace.yaml
	$(KUBECTL) -n eko create secret generic api-token \
	  --from-file=api_token=secrets/api_token.txt --dry-run=client -o yaml | $(KUBECTL) apply -f -
	$(KUBECTL) -n eko create secret generic db-credentials \
	  --from-file=db_owner_password=secrets/db_owner_password.txt \
	  --from-file=app_db_password=secrets/app_db_password.txt --dry-run=client -o yaml | $(KUBECTL) apply -f -

k8s-apply: k8s-secrets ## Apply the manifests and wait for rollout
	$(KUBECTL) apply -k k8s
	$(KUBECTL) -n eko rollout status statefulset/db --timeout=180s
	$(KUBECTL) -n eko rollout status deployment/api --timeout=180s
	$(KUBECTL) -n eko rollout status deployment/frontend --timeout=180s

k8s-smoke: ## Smoke test against the cluster (kind: NodePort 8081; docker-desktop: port-forward 8081)
ifeq ($(CLUSTER),docker-desktop)
	@$(KUBECTL) -n eko port-forward svc/frontend 8081:8080 >/dev/null 2>&1 & pf=$$!; \
	  trap "kill $$pf 2>/dev/null" EXIT; sleep 3; \
	  BASE_URL=$(K8S_URL) MODE=k8s scripts/smoke.sh
else
	BASE_URL=$(K8S_URL) MODE=k8s scripts/smoke.sh
endif

KUBE_LINTER_IMAGE ?= stackrox/kube-linter:v0.8.3
kube-lint: ## kube-linter on the rendered manifests (same config as CI)
	mkdir -p $(REPORTS)
	kubectl kustomize k8s > $(REPORTS)/rendered.yaml
	{ echo "---"; cat k8s-bonus-agent/agent-sandbox.yaml; } >> $(REPORTS)/rendered.yaml
	docker run --rm -v "$(CURDIR):/w:ro" $(KUBE_LINTER_IMAGE) lint --config /w/.kube-linter.yaml /w/$(REPORTS)/rendered.yaml

netpol-test: ## Network segmentation matrix on kind (front->api->db only, reverse blocked)
	scripts/netpol-test.sh

KUBESCAPE_FRAMEWORKS ?= nsa,mitre,cis-v1.10.0
KUBESCAPE_SEVERITY   ?= high
kubescape: ## Kubescape on the rendered manifests (fails on HIGH+) + HTML report
	mkdir -p $(REPORTS)
	kubectl kustomize k8s > $(REPORTS)/rendered.yaml
	{ echo "---"; cat k8s-bonus-agent/agent-sandbox.yaml; } >> $(REPORTS)/rendered.yaml
	kubescape scan framework nsa,mitre $(REPORTS)/rendered.yaml \
	  --exceptions .kubescape/exceptions.json --format html --output $(REPORTS)/kubescape-manifests.html || true
	kubescape scan framework nsa,mitre $(REPORTS)/rendered.yaml \
	  --exceptions .kubescape/exceptions.json --severity-threshold $(KUBESCAPE_SEVERITY)

kubescape-live: ## Kubescape against the running kind cluster (namespace eko) + HTML report
	mkdir -p $(REPORTS)
	kubescape scan framework $(KUBESCAPE_FRAMEWORKS) --kube-context $(KUBE_CONTEXT) --include-namespaces eko \
	  --exceptions .kubescape/exceptions.json --format html --output $(REPORTS)/kubescape-kind.html || true
	# Gate: HIGH/CRITICAL fail unless covered by a scoped exception. kubescape 4.x
	# --severity-threshold also counts excepted resources, so the JSON is checked instead.
	kubescape scan framework $(KUBESCAPE_FRAMEWORKS) --kube-context $(KUBE_CONTEXT) --include-namespaces eko \
	  --exceptions .kubescape/exceptions.json --format json --output $(REPORTS)/kubescape-live.json
	python3 -I scripts/kubescape-gate.py $(REPORTS)/kubescape-live.json

kind-test: k8s-smoke netpol-test kubescape-live ## All kind checks: smoke + network matrix + kubescape

agent-apply: ## Deploy the AI agent sandbox (namespace agent-sandbox)
	$(KUBECTL) apply -f k8s-bonus-agent/agent-sandbox.yaml
	$(KUBECTL) -n agent-sandbox rollout status deployment/llm-gateway --timeout=120s
	$(KUBECTL) -n agent-sandbox rollout status deployment/agent --timeout=120s

agent-test: ## Evidence that the agent's unauthorized egress is blocked
	scripts/agent-sandbox-test.sh

kind-down: ## kind: delete the cluster. docker-desktop: delete only our namespaces (the cluster stays)
ifeq ($(CLUSTER),docker-desktop)
	$(KUBECTL) delete namespace eko agent-sandbox --ignore-not-found --wait=false
else
	kind delete cluster --name $(KIND_CLUSTER)
endif

# ---------- publish (delivery) ----------
.PHONY: publish verify-sign
verify-sign: ## Verify cosign signature + SBOM of the published images: make verify-sign DOCKERHUB_USER=<u> GH_REPO=<u>/<repo>
	@test -n "$(DOCKERHUB_USER)" -a -n "$(GH_REPO)" || { echo "set DOCKERHUB_USER and GH_REPO"; exit 1; }
	for d in $(IMAGES); do \
	  id=https://github.com/$(GH_REPO)/.github/workflows/release.yml@refs/tags/v$(TAG); \
	  cosign verify docker.io/$(DOCKERHUB_USER)/eko-$$d:$(TAG) --certificate-identity $$id \
	    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null && \
	  cosign verify-attestation --type cyclonedx docker.io/$(DOCKERHUB_USER)/eko-$$d:$(TAG) --certificate-identity $$id \
	    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null && echo "OK eko-$$d (firma + SBOM)"; \
	done

publish: ## Manual push WITHOUT signature (fallback; releases go through release.yml): make publish DOCKERHUB_USER=<user>
	@test -n "$(DOCKERHUB_USER)" || { echo "set DOCKERHUB_USER"; exit 1; }
	for d in $(IMAGES); do \
	  docker tag $(REGISTRY)/eko-$$d:$(TAG) docker.io/$(DOCKERHUB_USER)/eko-$$d:$(TAG); \
	  docker push docker.io/$(DOCKERHUB_USER)/eko-$$d:$(TAG); \
	  docker buildx imagetools inspect docker.io/$(DOCKERHUB_USER)/eko-$$d:$(TAG) | awk -v i=docker.io/$(DOCKERHUB_USER)/eko-$$d:$(TAG) '/^Digest:/ && !o {o=i"@"$$2} END {print o}'; \
	done

# ---------- all-in-one ----------
.PHONY: doctor verify
doctor: ## Check that the required tools are installed (run this first)
	@scripts/run-all.sh --check $(ARGS)

verify: ## Run EVERYTHING, keep going on failures, write reports/runs/<ts>/SUMMARY.md + .tgz
	scripts/run-all.sh $(ARGS)

.PHONY: all
all: test lint build scan scan-config scan-secrets up smoke ## Full local pipeline (same gates as CI)
