# eko-secure-stack

Una app de notas en tres capas (Front End, API, Base de datos), empaquetada en imágenes endurecidas y desplegable con **Docker Compose** y con **Kubernetes**. Todo corre en local. Los controles de seguridad y su mapeo a OWASP están en [SECURITY.md](SECURITY.md).

| Capa | Imagen | Base | Usuario | Shell |
|---|---|---|---|---|
| Front End | `eko-frontend` | `gcr.io/distroless/static-debian13:nonroot` | 65532 | No |
| API | `eko-api` | `gcr.io/distroless/static-debian13:nonroot` | 65532 | No |
| Database | `eko-db` | `postgres:17-alpine` endurecida | 10070 | Sí (la necesita el entrypoint de Postgres) |

```
 navegador ──► 127.0.0.1:8080 ──► frontend ──(red interna)──► api ──(red interna)──► db
                                  │ sirve HTML/JS             │ valida, autentica      │ rol app_rw:
                                  │ agrega el token           │ SQL parametrizado      │ solo SELECT/INSERT
                                  │ rate limit, CSP           │
```

Solo el front está publicado, y solo en `127.0.0.1`. La API y la base no tienen puertos hacia el host. El navegador nunca ve el token de la API: lo agrega el front del lado del servidor.

## Qué incluye

| Área | Qué incluye | Dónde |
|---|---|---|
| Imágenes | 3 imágenes endurecidas, publicadas con tag y digest | Docker Hub: `eko-frontend`, `eko-api`, `eko-db`. Las publica `release.yml`; tags y digests quedan en el GitHub Release |
| Escaneo | Sin vulnerabilidades HIGH ni CRITICAL; reportes HTML/PDF, SARIF y JSON | Artefactos `scan-report-*` de cada run de `ci`, y `make report` en local (HTML para imprimir a PDF) |
| Docker Compose | Usuarios no root y secretos como archivos, nunca en texto plano | [`docker-compose.yml`](docker-compose.yml) + este README |
| Kubernetes | Pod Security Standards `restricted` y NetworkPolicy | [`k8s/`](k8s) + sección [Kubernetes](#kubernetes-kind) |
| Pipeline DevSecOps | gitleaks, hadolint, kube-linter, gate de Trivy, reportes como artefacto y un run que falla a propósito | [`ci.yml`](.github/workflows/ci.yml), explicado en [docs/PIPELINE.md](docs/PIPELINE.md). El run que falla: *Run workflow* con `gate_demo` |
| Supply chain | SBOM y firma con cosign | [`release.yml`](.github/workflows/release.yml): SBOM CycloneDX, firma keyless y attestation. Comando en el Release y en `make verify-sign` |
| Uso de IA | Bitácora de decisiones | [docs/BITACORA-IA.md](docs/BITACORA-IA.md) |
| Agente de IA | Agente aislado en un sandbox | [`k8s-bonus-agent/`](k8s-bonus-agent) + `make agent-apply agent-test` (evidencia en el run de CI) |

## Requisitos

- Docker 24+ con Compose v2 y BuildKit (Docker Desktop sirve)
- `make`, `openssl`, `curl`
- Para Kubernetes: [`kind`](https://kind.sigs.k8s.io/) v0.33+, `kubectl` y [`kubescape`](https://github.com/kubescape/kubescape) (`brew install kubescape`)
- [`cosign`](https://github.com/sigstore/cosign) para verificar la firma de las imágenes distroless
- Opcional: `gh` (GitHub CLI) para fijar las Actions por SHA

No hace falta tener Go instalado: los builds y tests corren en contenedores.

## Probar todo de una (en cualquier máquina)


```bash
make verify                     # compose + kind
make verify ARGS=--no-kind      # sin Kubernetes
make verify ARGS="--keep"       # deja compose y el cluster levantados
```

Corre todos los pasos en orden, sigue aunque alguno falle (salvo `--fail-fast`) y saltea los que dependen de uno que falló. Al final deja:

| Archivo | Para qué |
|---|---|
| `reports/runs/<fecha>/SUMMARY.md` | Resultado general, entorno (SO, versiones de Docker/kind/kubectl, commit), tabla de pasos con duración, vulnerabilidades por imagen y las últimas líneas de cada falla |
| `reports/runs/<fecha>/summary.json` | Lo mismo para procesar con scripts |
| `reports/runs/<fecha>/logs/` | Salida completa de cada paso |
| `reports/runs/<fecha>/artifacts/` | Reportes de Trivy, SBOM y kubescape |
| `reports/runs/<fecha>.tgz` | Todo lo anterior en un archivo, para compartir |

Antes de escribir cada log se reemplazan por `<REDACTED>` los valores de `./secrets`. El script funciona con el bash 3.2 que trae macOS.

## Primera vez (una sola vez)

```bash
make bootstrap   # resuelve las dependencias de Go y genera apps/api/go.sum
make pin         # fija imágenes base por digest y Actions por commit SHA
git add -A && git commit -m "pin dependencies"
```

`make pin` reemplaza `FROM golang:1.27-alpine` por `FROM golang:1.27-alpine@sha256:…` y `uses: actions/checkout@v5` por `uses: actions/checkout@<sha> # v5`. Antes de fijar el digest de distroless, `make pin` verifica su firma con cosign (firma keyless de Google, identidad `keyless@distroless.iam.gserviceaccount.com`). Revisá el diff antes de commitear. Desde ahí, Dependabot propone las actualizaciones.

## Docker Compose

```bash
make secrets     # genera ./secrets/*.txt con openssl (está en .gitignore)
make build       # construye las 3 imágenes
make up          # levanta todo y espera los healthchecks
open http://127.0.0.1:8080
make smoke       # checks funcionales y de seguridad
make down        # baja todo y borra el volumen de la base
```

Para correr las imágenes publicadas en vez de construirlas:

```bash
REGISTRY=docker.io/<usuario> TAG=1.0.1 docker compose up -d --no-build --wait
```

Qué tiene el compose:

- `read_only: true`, `cap_drop: [ALL]` y `no-new-privileges` en los tres servicios.
- Usuarios no root fijos (`65532` y `10070`).
- Tres redes: `edge` (solo el front), `backend` y `data`, las dos últimas `internal: true` (sin salida a internet).
- Secretos como archivos montados en `/run/secrets`, nunca como variables de entorno.
- Límites de memoria, CPU y PIDs.
- Healthchecks sin `curl`: los binarios tienen `-healthcheck` porque distroless no trae herramientas.
- `depends_on` con `service_healthy` para el orden de arranque.

## Kubernetes (kind)

Funciona con dos clusters locales. Todos los comandos de `kubectl` usan un contexto explícito (`kind-eko` o `docker-desktop`), así que nunca se aplica nada al cluster que tengas como "actual".

| | `CLUSTER=kind` (por defecto, igual que el CI) | `CLUSTER=docker-desktop` |
|---|---|---|
| Qué es | Cluster de 3 nodos creado con `kind` | El Kubernetes que trae Docker Desktop, en modo **kubeadm** |
| Activarlo | `make kind-up` lo crea | Docker Desktop → Settings → Kubernetes → Enable (kubeadm) |
| Imágenes | `make kind-load` las carga | Las comparte con Docker: no hace falta cargarlas |
| Acceso | NodePort en `127.0.0.1:8081` | `port-forward` a `127.0.0.1:8081` (lo hace `make k8s-smoke`) |
| NetworkPolicy | Las aplica con kind v0.33+ (lo prueba `make netpol-test`) | Puede no aplicarlas: `make netpol-test` lo detecta y lo avisa |
| `make kind-down` | Borra el cluster | Borra solo los namespaces `eko` y `agent-sandbox` |

```bash
make verify ARGS="--cluster docker-desktop"
# o paso a paso:
make kind-up kind-load k8s-apply k8s-smoke netpol-test CLUSTER=docker-desktop
```

Para kind:

```bash
make kind-up      # cluster local: 1 control plane + 2 workers
make build kind-load
make k8s-apply    # crea Secrets desde ./secrets, aplica k8s/ y espera el rollout
open http://127.0.0.1:8081
make kind-test    # smoke + matriz de red + kubescape sobre el cluster
make agent-apply agent-test   # agente de IA en sandbox
make kind-down
```

### Segmentación de red

Solo se pueden abrir estas conexiones; todo lo demás está bloqueado:

```
cualquiera ──► frontend:8080 ──► api:8080 ──► db:5432
```

| Origen → destino | kind (NetworkPolicy) | Compose (redes Docker) |
|---|---|---|
| frontend → api | permitido | permitido |
| api → db | permitido | permitido |
| frontend → db | **bloqueado** | **bloqueado** (no comparten red) |
| api → frontend (inverso) | **bloqueado** | llega: Docker no filtra por dirección |
| db → api (inverso) | **bloqueado** | llega: Docker no filtra por dirección |
| api / db → internet | **bloqueado** | **bloqueado** (`internal: true`) |
| otro namespace → api / db | **bloqueado** | n/a |

Las respuestas de una conexión permitida siempre vuelven (las políticas tienen estado); lo que se bloquea es que el destino *inicie* una conexión hacia el origen. Compose no puede expresar dirección, por eso la regla completa se aplica en Kubernetes.

`make netpol-test` lo prueba en kind: levanta pods efímeros con la misma etiqueta `netpol.eko/role` que cada app e intenta conectar con `nc` a las IPs de los pods. `make smoke` hace lo mismo en Compose, entrando al namespace de red de cada contenedor con un busybox descartable (las imágenes distroless no tienen `nc`).

### Kubescape

```bash
make kubescape        # sobre los manifiestos renderizados (no necesita cluster)
make kubescape-live   # sobre el namespace eko del cluster kind
```

Fallan si hay controles HIGH o CRITICAL incumplidos y dejan el detalle en `reports/kubescape-*.html`. Los manifiestos no tienen excepciones. La única, en `.kubescape/exceptions.json`, es solo para el escaneo en vivo: C-0015 sobre tres sujetos que crea el propio cluster (`system:masters`, `kubeadm:cluster-admins`, `system:kube-controller-manager`) y que no son de este proyecto. Como `--severity-threshold` de kubescape 4 cuenta también lo exceptuado, el gate en vivo lo hace `scripts/kubescape-gate.py` sobre el JSON: falla con cualquier HIGH/CRITICAL sin excepción. El reporte HTML del escaneo en vivo incluye además CIS v1.10 (informativo, sin gate). En los namespaces del proyecto quedan dos hallazgos Medium a propósito: C-0053 sobre `eko-viewer`, la ServiceAccount de solo lectura y sin token montado que existe para observar el namespace, y C-0209, que kubescape marca en todo namespace para revisión manual. El resto (cluster-admin, comodines, acceso a secrets, proxy, etc.) son ClusterRoleBindings que trae kind (`system:masters`, `kubeadm:cluster-admins`, `system:kube-controller-manager`, `system:kube-scheduler`, `kube-apiserver-kubelet-client`). Los controles marcados "Action Required" leen el host (kubelet, etcd, PKI) y necesitan el operador de kubescape, que no se instala en este laboratorio. Las rutas de los secretos (`*_PASSWORD_FILE`, `*_TOKEN_FILE`) no van en ConfigMaps: las apps usan `/run/secrets/<nombre>` por defecto y la única que hace falta declarar (`POSTGRES_PASSWORD_FILE`) está en el spec del StatefulSet.

| Archivo | Contenido |
|---|---|
| `00-namespace.yaml` | Namespace `eko` con Pod Security Admission **restricted**, ResourceQuota y LimitRange |
| `01-serviceaccounts-rbac.yaml` | Una ServiceAccount por app sin token montado; Role `eko-viewer` de solo lectura y sin acceso a Secrets |
| `10-configmaps.yaml` | Configuración no sensible de cada app |
| `secrets.example.yaml` | Plantilla. **No** se aplica: los Secrets reales los crea `make k8s-secrets` desde `./secrets` |
| `20-db.yaml` | StatefulSet de Postgres con PVC y Service headless |
| `30-api.yaml` | Deployment (2 réplicas), Service ClusterIP y PodDisruptionBudget |
| `40-frontend.yaml` | Deployment (2 réplicas), Service NodePort 30080 (solo para kind) y PodDisruptionBudget |
| `50-networkpolicies.yaml` | Default deny y solo los saltos front→api→db más DNS |
| `kustomization.yaml` | Junta todo y define registry/tag de las imágenes |

Todos los pods: `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, requests y limits, probes.

Para usar las imágenes publicadas, por digest:

```bash
cd k8s
kustomize edit set image eko-api=docker.io/<usuario>/eko-api@sha256:<digest>
# idem eko-frontend y eko-db
```

## Escaneo de vulnerabilidades

```bash
make scan          # Trivy sobre las 3 imágenes. Falla si hay alguna HIGH o CRITICAL
make report        # arma reports/REPORTE.md
make scan-config   # Trivy misconfig sobre Dockerfiles y manifiestos
make scan-secrets  # busca secretos en el repo
```

Para un informe en PDF, abrí `reports/eko-frontend.html`, `eko-api.html` y `eko-db.html` en el navegador e imprimilos como PDF, o adjuntá `REPORTE.md`.

## Publicar las imágenes

Con un **access token** de Docker Hub (Account settings → Personal access tokens, permiso Read & Write), no con la contraseña:

```bash
docker login -u <usuario>          # pega el token cuando pida password
make publish DOCKERHUB_USER=<usuario>
```

El comando imprime cada imagen con su digest. Verificá que los repositorios estén en **Public** en Docker Hub.

Alternativa automatizada: `git tag v1.0.1 && git push --tags` dispara `release.yml`, que escanea, publica multi-arch (amd64 + arm64), adjunta SBOM y provenance SLSA y firma con cosign. Necesita los secrets `DOCKERHUB_USERNAME` y `DOCKERHUB_TOKEN` en el repo.

## CI (GitHub Actions)

| Workflow | Qué controla |
|---|---|
| `ci.yml` | gofmt, go vet, tests con `-race`, staticcheck, **gosec** (SAST), **govulncheck**, **hadolint**, **gitleaks** en todo el historial, **kube-linter**, **kubescape**, **kubeconform**, **Trivy** config, build de imágenes con verificación de firma de distroless, **Trivy image** con gate HIGH/CRITICAL y reportes SARIF/JSON como artefacto, SBOM CycloneDX, e2e con Compose y en kind (PSA, matriz de red, sandbox del agente). Con `gate_demo` corre además una imagen vulnerable a propósito para mostrar el gate fallando. Explicado en [docs/PIPELINE.md](docs/PIPELINE.md) |
| `codeql.yml` | CodeQL `security-extended` para Go, JavaScript y los propios workflows |
| `release.yml` | Gate de Trivy, push multi-arch, SBOM + provenance, firma keyless con cosign, SBOM firmado como attestation, verificación en el mismo run y GitHub Release con digests y comandos `cosign verify` |
| `dependabot.yml` | Actualizaciones semanales de módulos Go, imágenes base y Actions |

Todos los jobs usan `permissions` mínimas, `persist-credentials: false` y `harden-runner`.

## Estructura

```
apps/
  frontend/   Go + static/ (HTML, JS, CSS) · Dockerfile distroless
  api/        Go + pgx · Dockerfile distroless
  db/         Postgres endurecido + initdb/01-app-role.sh
k8s/          manifiestos + kustomization
kind/         configuración del cluster local
scripts/      gen-secrets, pin, smoke, report
.github/      workflows y dependabot
```

## Problemas comunes

- **`missing go.sum entry`**: falta `make bootstrap`.
- **`permission denied` leyendo `/run/secrets/...`**: corré `make secrets`; los archivos tienen que ser `0644` dentro de la carpeta `secrets/` que es `0700`.
- **El puerto 8080 está ocupado**: cambiá `127.0.0.1:8080:8080` en el compose.
- **`eko-db` falla el gate de Trivy**: reconstruí sin caché (`docker build --pull --no-cache apps/db`) para tomar los últimos parches de Alpine. Si un CVE no tiene fix publicado, documentalo en `.trivyignore` con justificación y fecha de vencimiento.
- **El pod `db` queda en `CrashLoopBackOff` en kind**: `kubectl -n eko logs statefulset/db`. Si cambiaste las contraseñas después del primer arranque, borrá el PVC (`kubectl -n eko delete pvc data-db-0`).
