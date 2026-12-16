# Controles de seguridad

Cada control indica dónde está implementado y qué referencia cubre. Referencias usadas:

- [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html) (reglas D0–D13)
- [OWASP Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
- OWASP Top 10 2025 (A01–A10) y OWASP API Security Top 10 2023 (API1–API10)
- [OWASP Software Component Verification Standard / CI/CD Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html)
- Lo visto en el curso: capítulos 2 (Dockerfile y registries) y 4 (seguridad en k8s)

## 1. Imágenes

| Control | Dónde | Referencia |
|---|---|---|
| Multi-stage: compiladores y código fuente no llegan a la imagen final | `apps/*/Dockerfile` | D13, curso cap. 2 |
| Runtime **distroless** sin shell, sin gestor de paquetes, sin `curl` | `apps/api`, `apps/frontend` | D13, curso cap. 2 |
| Binarios estáticos (`CGO_ENABLED=0`), `-trimpath`, sin info de VCS | Dockerfiles de Go | D13 |
| Usuario no root numérico (`65532`, `10070`) declarado en la imagen | `USER` en los 3 Dockerfiles | D2 |
| Binario propiedad de root y en modo `0555`: el proceso no puede modificarse | `COPY --chown=0:0 --chmod=0555` | D8 |
| Imágenes base fijadas por **digest** | `make pin` / `scripts/pin.sh` | D13, curso cap. 2 |
| Firma de distroless verificada con cosign antes de fijar el digest y en cada build de CI | `scripts/pin.sh`, `make verify-base`, `ci.yml` | D13, curso cap. 2 (cosign verify) |
| Postgres: se quitan `gosu`/`su-exec` y se aplican todos los parches de Alpine | `apps/db/Dockerfile` | D13 |
| `.dockerignore` con lista blanca: solo entra lo necesario al contexto | `apps/*/.dockerignore` | D12, A02 |
| Sin secretos en la imagen; Trivy busca secretos en cada capa | `make scan`, CI | D12, A04 |
| Labels OCI con versión | Dockerfiles | trazabilidad |
| `HEALTHCHECK` sin herramientas externas (flag `-healthcheck` del binario) | Dockerfiles | disponibilidad |

## 2. Runtime con Docker Compose

| Control | Dónde | Referencia |
|---|---|---|
| `read_only: true` + `tmpfs` solo donde Postgres necesita escribir | `docker-compose.yml` | D8 |
| `cap_drop: [ALL]` | `x-hardening` | D3 |
| `no-new-privileges:true` | `x-hardening` | D4 |
| seccomp por defecto de Docker (no se desactiva) | implícito | D6 |
| `mem_limit`, `cpus`, `pids_limit`, rotación de logs | cada servicio | D7 |
| Redes `backend` y `data` con `internal: true`; la DB solo ve a la API | `networks` | D5 |
| Solo el front se publica, y solo en `127.0.0.1` | `ports` | D5, A02 |
| Secretos como archivos en `/run/secrets`, nunca en variables de entorno | `secrets:` | D12 |
| El escáner no monta `docker.sock`: escanea un `docker save` | `Makefile` (`scan`) | D1 |

## 3. Kubernetes

| Control | Dónde | Referencia |
|---|---|---|
| Pod Security Admission `restricted` en modo enforce | `00-namespace.yaml` | K8s CS: Pod security, curso cap. 4 (4) |
| `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `drop: [ALL]`, `seccompProfile: RuntimeDefault` | todos los pods | K8s CS, curso cap. 4 (4) |
| Namespace propio | `eko` | curso cap. 4 (2) |
| ServiceAccount por app con `automountServiceAccountToken: false` | `01-serviceaccounts-rbac.yaml` | K8s CS: RBAC, curso cap. 4 (1) |
| Role de solo lectura sin acceso a Secrets para observar | `eko-viewer` | mínimo privilegio, A01 |
| NetworkPolicy default deny + solo front→api→db y DNS; el sentido inverso no puede iniciar conexiones | `50-networkpolicies.yaml` | curso cap. 4 (3) |
| Matriz de red probada con pods efímeros (13 casos: permitidos, inversos, internet, otro namespace) | `scripts/netpol-test.sh`, CI e2e-kind | curso cap. 4 (3) |
| Kubescape (NSA, MITRE) sobre manifiestos y sobre el cluster, gate en HIGH | `make kubescape`, `make kubescape-live`, CI | K8s CS, curso cap. 4 (8) |
| kube-linter con configuración explícita | `.kube-linter.yaml`, `make kube-lint`, CI | K8s CS |
| La DB no tiene egress | NetworkPolicy `db` | curso cap. 4 (3) |
| Requests/limits, ResourceQuota y LimitRange | manifiestos, `00-namespace.yaml` | curso cap. 4 (6) |
| Secrets fuera de git, montados como archivos `0440`; la API recibe solo su contraseña, nunca la del owner | `make k8s-secrets`, volúmenes `projected` | K8s CS: Secrets |
| Sin `LoadBalancer` (quota en 0) y NodePort solo para kind | `40-frontend.yaml`, quota | A02 |
| `enableServiceLinks: false` (no se inyectan variables de otros servicios) | todos los pods | minimización |
| Rolling update sin indisponibilidad + PDB | Deployments | disponibilidad |
| Imágenes por digest al publicar | `kustomize edit set image ...@sha256` | curso cap. 2 |

## 4. Aplicación (OWASP Top 10 2025 / API Top 10 2023)

| Riesgo | Control | Dónde |
|---|---|---|
| A01 / API1 / API5 Broken access control | Toda ruta `/api/` exige Bearer token; solo `/healthz` y `/readyz` son públicas. IDs UUID, no secuenciales | `apps/api/main.go` (`requireToken`) |
| A01 CSRF | Sin cookies; el front rechaza POST con `Sec-Fetch-Site` distinto de `same-origin` o con `Origin` ajeno | `apps/frontend/main.go` (`sameOrigin`) |
| A02 Security misconfiguration | CSP estricta sin `unsafe-inline`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP; HSTS activable detrás de TLS | `securityHeaders` en ambas apps |
| A04 Cryptographic failures / secretos | Token y contraseñas leídos de archivos; comparación en tiempo constante del token (SHA-256 + `subtle.ConstantTimeCompare`); SCRAM-SHA-256 en Postgres | `main.go`, `docker-compose.yml` |
| A05 Injection | SQL 100% parametrizado (`$1`, `$2`); validación de tipo, largo, rango y caracteres de control; JSON con `DisallowUnknownFields` | `store_pg.go`, `createNote` |
| A05 XSS | El JS solo usa `textContent`, nunca `innerHTML`; CSP sin scripts inline | `static/app.js` |
| API3 Mass assignment | Campos desconocidos rechazados (`isAdmin` → 400) | `createNote` |
| API4 Unrestricted resource consumption | Body máx. 4 KiB (API) / 8 KiB (front); `limit` ≤ 100; `offset` ≤ 10000; rate limit de 30 POST/min por IP; timeouts de servidor; pool de 10 conexiones; `CONNECTION LIMIT` del rol | ambas apps, `01-app-role.sh` |
| A01 Mínimo privilegio en datos | La API usa el rol `app_rw` con solo `SELECT, INSERT` sobre `notes`; el owner solo existe para inicializar | `apps/db/initdb/01-app-role.sh` |
| A09 Logging | Logs JSON estructurados con requestId, método, ruta, status, duración e IP. Sin bodies, query strings, tokens ni `Authorization`. Fallos de auth logueados | `accessLog`, `requireToken` |
| A10 Mishandling of exceptional conditions | Errores al cliente solo `{statusCode, message, requestId}`; detalle en logs; `recover` de pánicos; 5xx genéricos | `writeError`, `recoverer` |
| API8 Security misconfiguration | Métodos permitidos explícitos (405 para el resto); sin listado de directorios | front |
| API10 Unsafe consumption of APIs | El proxy del front no usa proxies del entorno, tiene timeouts y borra `Cookie` y el `Authorization` del cliente | `newHandler` |

## 5. Supply chain y CI/CD

| Control | Dónde |
|---|---|
| Actions fijadas por **commit SHA** (`make pin`) y `harden-runner` en cada job | `.github/workflows/*` |
| `permissions: contents: read` global; cada job pide solo lo que usa | workflows |
| `persist-credentials: false` en checkout | workflows |
| SAST: CodeQL `security-extended` (Go, JS, Actions) y gosec | `codeql.yml`, `ci.yml` |
| SCA: govulncheck (vulnerabilidades alcanzables) y Trivy | `ci.yml` |
| Secretos: gitleaks en todo el historial + Trivy secret en imágenes | `ci.yml` |
| IaC: Trivy misconfig con gate HIGH/CRITICAL, hadolint, kubeconform | `ci.yml` |
| Gate de imágenes: 0 HIGH/CRITICAL o no se mergea / no se publica | `ci.yml`, `release.yml` |
| SBOM CycloneDX por imagen; SBOM + provenance SLSA en el release | `ci.yml`, `release.yml` |
| Firma keyless con cosign (OIDC de GitHub) sobre el digest, SBOM CycloneDX como attestation firmada y verificación dentro del mismo run | `release.yml`, `make verify-sign` |
| Run que falla a propósito para demostrar el gate (imagen con base sin soporte, nunca publicada) | `ci.yml` job `gate-demo`, `apps/gate-demo` |
| Reportes SARIF y JSON guardados como artefacto aunque el gate falle | `ci.yml` (`if: always()`) |
| Environment `release` para exigir aprobación antes de publicar | `release.yml` |
| Token de Docker Hub con scope mínimo; nunca la contraseña | README |
| Dependabot para Go, imágenes base y Actions | `dependabot.yml` |
| Tests e2e que verifican los controles (PSA rechaza un pod root, NetworkPolicy bloquea front→db, sin shell, read-only, no root) | `ci.yml`, `scripts/smoke.sh` |

## 6. Bonus: agente de IA en sandbox

| Control | Dónde |
|---|---|
| Namespace propio con PSA `restricted` y ResourceQuota (sin NodePort ni LoadBalancer) | `k8s-bonus-agent/agent-sandbox.yaml` |
| Sin token de ServiceAccount, sin `hostPath` (no hay forma de montar `docker.sock`), sin host network/PID/IPC | idem |
| No root, filesystem de solo lectura, `drop: [ALL]`, seccomp, límites de recursos | idem |
| Egress del agente solo hacia el `llm-gateway` (y DNS); nadie puede iniciar conexiones hacia el agente | NetworkPolicies `agent-egress` y `llm-gateway` |
| El gateway no tiene egress (en producción: solo hacia el proveedor del modelo) y es el único lugar donde viviría la API key | idem |
| Evidencia: 13 pruebas desde adentro del pod del agente | `scripts/agent-sandbox-test.sh`, CI e2e-kind |

## 7. Riesgos residuales (aceptados para esta entrega)

| Riesgo | Por qué se acepta | Cómo se resolvería en producción |
|---|---|---|
| Tráfico API→DB sin TLS (`DB_SSLMODE=disable`) | Va por red interna de Compose o restringido por NetworkPolicy, dentro de una sola máquina | Certificados con cert-manager y `sslmode=verify-full` |
| Front sin TLS en local | `127.0.0.1` | Ingress con TLS y `ENABLE_HSTS=true` |
| La imagen de DB conserva shell | El entrypoint oficial de Postgres la necesita | Imagen minimal de Postgres (p. ej. Chainguard) o servicio gestionado (Cloud SQL) |
| Token estático entre front y API | Suficiente para servicio a servicio en un solo despliegue | Identidad de workload (mTLS con service mesh u OAuth2 client credentials) y rotación |
| Secrets de k8s en etcd sin cifrado en kind | Cluster local efímero | Encryption at rest + External Secrets con GCP Secret Manager |
| En Compose, api→front y db→api llegan a nivel TCP (las redes Docker no son direccionales) | La API exige token igual, el front no expone nada sensible y en k8s lo bloquea la NetworkPolicy | Desplegar en Kubernetes con NetworkPolicy, o un firewall por contenedor |
| Rate limit en memoria por réplica | Alcanza para dos réplicas | Rate limit en el Ingress / WAF |
| En kind (kindnet), un pod recién creado puede abrir conexiones durante ~1-2 s antes de que se le apliquen las NetworkPolicies (medido: el primer paquete pasa, a los 2 s queda bloqueado) | Cluster local; las apps no abren conexiones salientes al arrancar y la DB no tiene a dónde ir | CNI que aplica la política antes de que el pod arranque (Calico o Cilium) |
| Sin detección en runtime | Fuera del alcance de la consigna | Falco (curso cap. 4, punto 8) |

### Criterio de aceptación y excepciones

Imágenes, manifiestos y cluster no tienen ningún hallazgo CRITICAL ni HIGH sin corregir. Los gates de CI y de `make kubescape-live` fallan ante cualquiera. Los únicos HIGH que quedan vienen del cluster y no de este proyecto. Se aceptan con una excepción acotada a esos sujetos y controles, en `.kubescape/exceptions.json`. El riesgo MEDIUM y LOW se acepta cuando está justificado.

| Hallazgo | Severidad | Decisión | Justificación |
|---|---|---|---|
| Kubescape C-0015 (List Kubernetes secrets) en `system:masters`, `kubeadm:cluster-admins` y `system:kube-controller-manager` | HIGH | Excepción (`alertOnly`), solo en el scan del cluster vivo | Son identidades que kubeadm/kind crea para su propio control plane. Quitarles el acceso rompe el cluster. Cualquier Role o ServiceAccount de este proyecto que lea Secrets sigue fallando el gate |
| Kubescape C-0185 (CIS-5.1.1, uso de cluster-admin) y C-0187 (CIS-5.1.3, wildcards en roles) en `system:masters` y `kubeadm:cluster-admins` | HIGH | Excepción (`alertOnly`), solo en el scan del cluster vivo | Son los bindings de administrador con los que arranca el cluster, y el kubeconfig de admin se autentica con ellos. En EKS/GKE/AKS existen igual y los administra el proveedor. Cualquier binding nuestro a cluster-admin o con wildcards sigue fallando el gate |
| Kubescape: controles del kubelet y del control plane (CIS 1.x, 2.x, 4.x) marcados "Action Required" | CRITICAL/HIGH, 0 recursos fallidos | No aplica | No son hallazgos: requieren el host scanner (node-agent), y kind administra esos componentes. En producción los cubriría el proveedor del cluster gestionado o un scan de nodo |
| Trivy KSV-0039/KSV-0040 (LimitRange / ResourceQuota), 42 alertas | LOW | Falso positivo, descartado en GitHub con justificación | Los dos namespaces tienen LimitRange y ResourceQuota completos. Trivy 0.66 no respeta el selector de kind de la regla y la evalúa en cada manifiesto. Se verificó con un archivo que contenía solo un LimitRange completo y la alerta saltó igual |
| KSV-0020/KSV-0021 (UID/GID ≤ 10000 en la DB) | LOW | **Corregido** | El usuario de Postgres pasó de 70 a 10070 en `eko-db`, k8s y Compose |

## Reportar una vulnerabilidad

Abrí un issue privado (Security → Report a vulnerability) en este repositorio.
