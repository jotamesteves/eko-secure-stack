# eko-secure-stack

Una app de notas en tres capas (front end, API y base de datos), empaquetada en imágenes endurecidas y desplegable con **Docker Compose** o con **Kubernetes**. Todo corre en local. El repo incluye el pipeline DevSecOps que la construye, la escanea, la firma y la publica.

Los controles de seguridad, su mapeo a OWASP/CIS y los riesgos aceptados están en [SECURITY.md](SECURITY.md).

| Capa | Imagen | Base | Usuario | Shell |
|---|---|---|---|---|
| Front end | `eko-frontend` | `gcr.io/distroless/static-debian13:nonroot` | 65532 | No |
| API | `eko-api` | `gcr.io/distroless/static-debian13:nonroot` | 65532 | No |
| Base de datos | `eko-db` | `postgres:17-alpine` endurecida | 10070 | Sí (la necesita el entrypoint de Postgres) |

```
 navegador ──► 127.0.0.1:8080 ──► frontend ──(red interna)──► api ──(red interna)──► db
                                  │ sirve HTML/JS             │ valida, autentica      │ rol app_rw:
                                  │ agrega el token           │ SQL parametrizado      │ solo SELECT/INSERT
                                  │ rate limit, CSP           │
```

Solo el front está publicado, y solo en `127.0.0.1`. La API y la base no tienen puertos hacia el host. El navegador nunca ve el token de la API, porque lo agrega el front del lado del servidor.

## Contenido

- [Qué incluye](#qué-incluye)
- [Requisitos](#requisitos)
- [Inicio rápido](#inicio-rápido)
- [Secretos](#secretos)
- [Docker Compose](#docker-compose)
- [Kubernetes](#kubernetes)
- [Escaneo de seguridad](#escaneo-de-seguridad)
- [CI/CD y publicación](#cicd-y-publicación)
- [Verificar las imágenes publicadas](#verificar-las-imágenes-publicadas)
- [Estructura del repo](#estructura-del-repo)
- [Problemas comunes](#problemas-comunes)

## Qué incluye

| Área | Qué incluye | Dónde |
|---|---|---|
| Imágenes | 3 imágenes endurecidas, publicadas con tag y digest | Docker Hub: `eko-frontend`, `eko-api` y `eko-db`. Las publica `release.yml`, y los tags y digests quedan en el GitHub Release |
| Escaneo | Sin vulnerabilidades HIGH ni CRITICAL; reportes en HTML/PDF, SARIF y JSON | Artefactos `scan-report-*` de cada run de `ci` y `make report` en local |
| Docker Compose | Usuarios no root y secretos como archivos, nunca en texto plano | [`docker-compose.yml`](docker-compose.yml) |
| Kubernetes | Pod Security Standards `restricted`, NetworkPolicy, RBAC mínimo y cuotas | [`k8s/`](k8s) |
| Pipeline DevSecOps | gitleaks, hadolint, kube-linter, kubescape, gate de Trivy, reportes como artefacto y un run que falla a propósito | [`ci.yml`](.github/workflows/ci.yml), explicado en [docs/PIPELINE.md](docs/PIPELINE.md) |
| Supply chain | SBOM CycloneDX y firma keyless con cosign | [`release.yml`](.github/workflows/release.yml) |
| Agente de IA | Agente aislado en un sandbox: solo puede hablar con su gateway | [`k8s-bonus-agent/`](k8s-bonus-agent) |
| Uso de IA | Bitácora de decisiones tomadas con asistencia de IA | [docs/BITACORA-IA.md](docs/BITACORA-IA.md) |

## Requisitos

| Herramienta | Versión | Para qué | Instalación (macOS) |
|---|---|---|---|
| Docker con Compose v2 y BuildKit | 24+ | Todo: builds, tests y escáneres corren en contenedores | [Docker Desktop](https://docs.docker.com/desktop/) |
| `make`, `curl`, `openssl`, `perl` | — | Orquestación, smoke tests y generación de secretos | Vienen con macOS y con la mayoría de las distros Linux |
| `kind` | 0.33+ | Cluster Kubernetes local | `brew install kind` |
| `kubectl` | 1.33+ | Desplegar y probar en el cluster | `brew install kubectl` |
| `kubescape` | 4.x | Postura de seguridad de Kubernetes | `brew install kubescape` |
| `cosign` | 2.x o 3.x | Verificar firmas de imágenes | `brew install cosign` |
| `gh` (opcional) | — | Fijar las Actions por SHA (`make pin`) | `brew install gh` |

No hace falta tener Go, Trivy, hadolint ni kube-linter: corren en contenedores con versión fija.

En Linux, instalá kind, kubectl, kubescape y cosign desde sus releases oficiales. Los comandos son los mismos.

Para comprobar qué tenés instalado:

```bash
make doctor
```

Dice qué falta. Con `ARGS=--no-kind` solo pide lo necesario para Compose.

## Inicio rápido

```bash
git clone https://github.com/jotamesteves/eko-secure-stack.git
cd eko-secure-stack
make doctor          # 1. revisa los requisitos
make verify          # 2. corre todo: build, escaneos, Compose, kind y tests
```

`make verify` hace todo el ciclo en una sola corrida: genera los secretos, construye las imágenes, las escanea, levanta Compose, crea un cluster kind, despliega y prueba la red y la postura de seguridad. Si un paso falla, sigue con los demás y saltea solo los que dependen de él. Tarda entre 10 y 20 minutos la primera vez.

```bash
make verify ARGS=--no-kind       # solo Compose, sin Kubernetes
make verify ARGS=--keep          # deja Compose y el cluster levantados al terminar
make verify ARGS=--fail-fast     # corta en el primer error
```

El resultado queda en `reports/runs/<fecha>/`:

| Archivo | Contenido |
|---|---|
| `SUMMARY.md` | Resultado general, entorno (SO, versiones, commit), pasos con su duración, vulnerabilidades por imagen y el final del log de cada falla |
| `summary.json` | Lo mismo, para procesar con scripts |
| `logs/` | Salida completa de cada paso |
| `artifacts/` | Reportes de Trivy, SBOM y kubescape |
| `../<fecha>.tgz` | Todo lo anterior en un archivo, para compartir |

Antes de escribir cada log, los valores de `./secrets` se reemplazan por `<REDACTED>`.

**Solo quiero ver la app funcionando** (usa las imágenes publicadas, sin build):

```bash
make secrets
REGISTRY=docker.io/jotaesteves TAG=1.0.1 docker compose up -d --no-build --wait
open http://127.0.0.1:8080
```

## Secretos

No hay que importar nada para correrlo en local. Ningún secreto vive en el repo.

| Dónde | Qué hace falta | Cómo |
|---|---|---|
| Local (Compose) | `secrets/api_token.txt`, `secrets/db_owner_password.txt`, `secrets/app_db_password.txt` | `make secrets` los genera con `openssl rand`. La carpeta está en `.gitignore`, es `0700` y no pisa archivos existentes |
| Local (Kubernetes) | Los mismos valores, como Secrets del cluster | `make k8s-secrets`, que también corre dentro de `make k8s-apply`. `k8s/secrets.example.yaml` es solo una plantilla y no se aplica |
| GitHub Actions: `ci.yml` y `codeql.yml` | Nada | Usan el `GITHUB_TOKEN` automático |
| GitHub Actions: `release.yml` (solo si querés publicar desde tu fork) | `DOCKERHUB_USERNAME` y `DOCKERHUB_TOKEN` | Settings → Secrets and variables → Actions. El token se crea en Docker Hub (Account settings → Personal access tokens) con permiso *Read & Write*. Nunca uses la contraseña de la cuenta |

En un fork público conviene activar además *Secret scanning*, *Dependabot alerts* y *Code scanning* (Settings → Code security), para que los SARIF se vean en la pestaña Security.

## Docker Compose

```bash
make secrets     # genera ./secrets/*.txt
make build       # construye las 3 imágenes
make up          # levanta todo y espera los healthchecks
open http://127.0.0.1:8080
make smoke       # pruebas funcionales, de hardening y de red
make down        # baja todo y borra el volumen de la base
```

Qué tiene el compose:

- `read_only: true`, `cap_drop: [ALL]` y `no-new-privileges` en los tres servicios.
- Usuarios no root fijos (`65532` y `10070`).
- Tres redes: `edge` (solo el front), `backend` y `data`. Las dos últimas son `internal: true`, sin salida a internet.
- Secretos como archivos montados en `/run/secrets`, nunca como variables de entorno.
- Límites de memoria, CPU y PIDs, y rotación de logs.
- Healthchecks sin `curl`: los binarios tienen `-healthcheck`, porque distroless no trae herramientas.

Las variables `REGISTRY` y `TAG` se pueden fijar en un `.env` (ver [`.env.example`](.env.example)).

## Kubernetes

Por defecto usa un cluster **kind** de 3 nodos, igual que el CI. Todos los comandos de `kubectl` usan un contexto explícito (`kind-eko`), así que nunca se aplica nada sobre el cluster que tengas como "actual".

```bash
make kind-up          # crea el cluster: 1 control plane + 2 workers
make build kind-load  # construye las imágenes y las carga en el cluster
make k8s-apply        # crea los Secrets, aplica k8s/ y espera el rollout
open http://127.0.0.1:8081
make kind-test        # smoke + matriz de red + kubescape sobre el cluster
make agent-apply agent-test   # agente de IA en sandbox y sus pruebas de aislamiento
make kind-down        # borra el cluster
```

También funciona con el Kubernetes de Docker Desktop en modo kubeadm (`CLUSTER=docker-desktop`). En ese modo `make kind-down` borra solo los namespaces del proyecto, y `make netpol-test` avisa si el CNI no aplica NetworkPolicies.

| Archivo | Contenido |
|---|---|
| `00-namespace.yaml` | Namespace `eko` con Pod Security Admission **restricted**, ResourceQuota y LimitRange |
| `01-serviceaccounts-rbac.yaml` | Una ServiceAccount por app, sin token montado, y un Role `eko-viewer` de solo lectura sin acceso a Secrets |
| `10-configmaps.yaml` | Configuración no sensible de cada app |
| `20-db.yaml` | StatefulSet de Postgres con PVC y Service headless |
| `30-api.yaml` | Deployment (2 réplicas), Service ClusterIP y PodDisruptionBudget |
| `40-frontend.yaml` | Deployment (2 réplicas), Service NodePort 30080 y PodDisruptionBudget |
| `50-networkpolicies.yaml` | Default deny y solo los saltos front → api → db, más DNS |
| `kustomization.yaml` | Junta todo y define el registry y el tag de las imágenes |

Todos los pods tienen `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, requests y limits, y probes.

Para desplegar las imágenes publicadas, fijadas por digest:

```bash
cd k8s
kustomize edit set image eko-api=docker.io/jotaesteves/eko-api@sha256:<digest>
# idem eko-frontend y eko-db; los digests están en el GitHub Release
```

### Segmentación de red

Solo se pueden abrir estas conexiones. Todo lo demás está bloqueado:

```
cualquiera ──► frontend:8080 ──► api:8080 ──► db:5432
```

| Origen → destino | Kubernetes (NetworkPolicy) | Compose (redes Docker) |
|---|---|---|
| frontend → api | permitido | permitido |
| api → db | permitido | permitido |
| frontend → db | **bloqueado** | **bloqueado** (no comparten red) |
| api → frontend (inverso) | **bloqueado** | llega: Docker no filtra por dirección |
| db → api (inverso) | **bloqueado** | llega: Docker no filtra por dirección |
| api / db → internet | **bloqueado** | **bloqueado** (`internal: true`) |
| otro namespace → api / db | **bloqueado** | n/a |

`make netpol-test` lo comprueba en el cluster con pods efímeros que llevan la misma etiqueta `netpol.eko/role` de cada app. `make smoke` hace lo mismo en Compose, entrando al namespace de red de cada contenedor con un busybox descartable.

## Escaneo de seguridad

```bash
make scan            # Trivy sobre las 3 imágenes: falla con cualquier HIGH o CRITICAL; deja SBOM y reportes HTML/TXT
make report          # arma reports/REPORTE.md con el resumen
make scan-config     # Trivy misconfig sobre Dockerfiles, compose y manifiestos
make scan-secrets    # busca secretos en el repo
make lint            # hadolint sobre los Dockerfiles
make kube-lint       # kube-linter sobre los manifiestos
make kubescape       # kubescape sobre los manifiestos (no necesita cluster)
make kubescape-live  # kubescape (NSA, MITRE y CIS) sobre el cluster
```

Criterio: cero hallazgos HIGH o CRITICAL sin corregir. Las únicas excepciones cubren el RBAC que el propio cluster crea para su control plane, están acotadas en [`.kubescape/exceptions.json`](.kubescape/exceptions.json) y justificadas en [SECURITY.md](SECURITY.md#criterio-de-aceptación-y-excepciones).

## CI/CD y publicación

| Workflow | Qué hace |
|---|---|
| `ci.yml` | gofmt, go vet, tests con `-race`, staticcheck, **gosec**, **govulncheck**, **hadolint**, **gitleaks** sobre todo el historial, **kube-linter**, **kubescape**, **kubeconform**, Trivy config, build con verificación de la firma de distroless, **gate de Trivy** HIGH/CRITICAL, reportes SARIF/JSON como artefacto, SBOM y pruebas e2e en Compose y en kind. *Run workflow* con `gate_demo` construye además una imagen vulnerable a propósito para mostrar que el gate falla |
| `codeql.yml` | CodeQL `security-extended` para Go, JavaScript y los propios workflows |
| `release.yml` | Con un tag `v*.*.*`: gate de Trivy, push multi-arch (amd64 + arm64), SBOM y provenance, firma keyless con cosign, SBOM firmado como attestation, autoverificación y GitHub Release con digests y comandos de verificación |
| `dependabot.yml` | Actualizaciones semanales de módulos Go, imágenes base y Actions |

Todos los jobs usan `permissions` mínimas, `persist-credentials: false` y `harden-runner`. Cada bloque está explicado en [docs/PIPELINE.md](docs/PIPELINE.md).

Para publicar una versión:

```bash
git tag v1.0.2 && git push origin v1.0.2
```

Mantenimiento: `make pin` fija las imágenes base por digest (verificando antes la firma de distroless) y las Actions por commit SHA. Después, Dependabot propone las actualizaciones.

## Verificar las imágenes publicadas

```bash
make verify-sign DOCKERHUB_USER=jotaesteves GH_REPO=jotamesteves/eko-secure-stack
```

Verifica con cosign la firma y el SBOM de las tres imágenes. Para una imagen sola:

```bash
cosign verify docker.io/jotaesteves/eko-api:1.0.1 \
  --certificate-identity https://github.com/jotamesteves/eko-secure-stack/.github/workflows/release.yml@refs/tags/v1.0.1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Estructura del repo

```
apps/
  frontend/        Go + static/ (HTML, JS, CSS) · Dockerfile distroless
  api/             Go + pgx · Dockerfile distroless
  db/              Postgres endurecido + initdb/01-app-role.sh
  gate-demo/       imagen vulnerable a propósito (solo para mostrar el gate del CI)
k8s/               manifiestos + kustomization
k8s-bonus-agent/   sandbox del agente de IA
kind/              configuración del cluster local
scripts/
  run-all.sh             make verify / make doctor: pipeline local completo
  gen-secrets.sh         make secrets
  smoke.sh               make smoke / k8s-smoke: pruebas funcionales y de seguridad
  netpol-test.sh         make netpol-test: matriz de red en el cluster
  agent-sandbox-test.sh  make agent-test: aislamiento del agente
  kubescape-gate.py      gate de kubescape que respeta las excepciones
  report.sh              make report
  pin.sh                 make pin
docs/              PIPELINE.md (el CI explicado) y BITACORA-IA.md
.github/           workflows y dependabot
```

`make help` lista todos los targets.

## Problemas comunes

- **`make doctor` dice que Docker no responde**: abrí Docker Desktop y esperá a que termine de arrancar.
- **`permission denied` leyendo `/run/secrets/...`**: corré `make secrets`. Los archivos tienen que ser `0644` dentro de `secrets/`, que es `0700`.
- **El puerto 8080 u 8081 está ocupado**: cambiá `127.0.0.1:8080:8080` en el compose, o el `hostPort` en `kind/kind-config.yaml`.
- **La base no arranca después de actualizar desde 1.0.0**: desde 1.0.1 Postgres corre con UID 10070 y los datos viejos tienen dueño 70. En Compose: `make down`. En kind: `kubectl --context kind-eko -n eko delete statefulset db && kubectl --context kind-eko -n eko delete pvc data-db-0`, y después `make k8s-apply`.
- **El pod `db` queda en `CrashLoopBackOff`**: `kubectl --context kind-eko -n eko logs statefulset/db`. Si cambiaste las contraseñas después del primer arranque, borrá el PVC como en el punto anterior.
- **`eko-db` falla el gate de Trivy**: reconstruí sin caché (`docker build --pull --no-cache apps/db`) para tomar los últimos parches de Alpine.

## Licencia

[MIT](LICENSE)
