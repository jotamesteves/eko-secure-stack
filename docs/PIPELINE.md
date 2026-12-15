# Pipeline DevSecOps explicado (entregable 5)

La consigna pide poder justificar el workflow línea por línea. Esta guía recorre cada bloque de `.github/workflows/ci.yml` y `release.yml`: qué hace y por qué está ahí.

## Decisiones que aplican a todos los jobs

| Línea | Por qué |
|---|---|
| `permissions: contents: read` (arriba de todo) | Mínimo privilegio: el `GITHUB_TOKEN` solo lee. Cada job pide más solo si lo necesita (`security-events: write` para subir SARIF, `id-token: write` para firmar, `contents: write` solo para crear el Release) |
| `uses: owner/action@<sha> # vX` | Las Actions se fijan por commit SHA con `make pin`. Un tag se puede mover; un SHA no. Así un tag comprometido no cambia el código que corre |
| `step-security/harden-runner` con `egress-policy: audit` | Registra a qué hosts sale cada job. Sirve para detectar una dependencia que exfiltre datos; con esa lista se puede pasar a `block` |
| `actions/checkout` con `persist-credentials: false` | No deja el token en `.git/config`, donde lo podría leer cualquier paso posterior |
| `concurrency` + `cancel-in-progress` | Un push nuevo cancela el run viejo de la misma rama |
| `timeout-minutes` en cada job | Un job colgado no consume minutos indefinidamente |
| `runs-on: ubuntu-24.04` (no `ubuntu-latest`) | Runner reproducible: no cambia de versión sin aviso |

## `ci.yml`

**Disparadores:** push a `main`, pull requests y ejecución manual. La manual tiene la casilla `gate_demo` para el run que falla a propósito.

### Job `go` (matriz: `api`, `frontend`)

| Paso | Qué hace | Por qué |
|---|---|---|
| `setup-go` 1.27 | Instala Go | Misma versión que la imagen de build |
| `gofmt` | Falla si hay archivos sin formatear | Diffs limpios en la revisión |
| `go vet` | Análisis estático del compilador | Errores comunes (formatos, copias de locks) |
| `go test -race -count=1` | Tests unitarios con detector de condiciones de carrera | Los tests cubren auth, validación, headers, rate limit y proxy. `-count=1` evita resultados cacheados |
| `staticcheck` | Linter avanzado de Go | Bugs y código muerto que `vet` no ve |
| `gosec` | **SAST** específico de seguridad en Go | Inyecciones, crypto débil, lecturas de archivos con paths variables, etc. |
| `govulncheck` | Busca vulnerabilidades conocidas **alcanzables** desde nuestro código | A diferencia de un escáner de dependencias, solo reporta lo que realmente se llama |

### Job `dockerfiles` (matriz: `frontend`, `api`, `db`)

| Paso | Por qué |
|---|---|
| `hadolint` con `.hadolint.yaml` y `failure-threshold: warning` | Linter de Dockerfiles. Las únicas excepciones (DL3017/DL3018 en la imagen de la DB) están justificadas en el archivo de configuración |

### Job `iac-and-secrets`

| Paso | Qué hace | Por qué |
|---|---|---|
| Checkout con `fetch-depth: 0` | Trae todo el historial | gitleaks necesita revisar commits viejos, no solo el último |
| Trivy `config` → SARIF | Misconfiguraciones en Dockerfiles y manifiestos, todas las severidades | Se ve en la pestaña Security |
| `upload-sarif` | Sube el SARIF a code scanning | Hallazgos con historial y anotaciones en el PR |
| Trivy `config` gate | Mismo escaneo, falla con HIGH/CRITICAL | El gate |
| **gitleaks** | Detección de secretos en todo el historial de git | Un secreto borrado en un commit posterior sigue estando en el historial |
| `kubectl kustomize` + **kubeconform** | Renderiza los manifiestos (más los del bonus) y los valida contra el esquema de la API de Kubernetes | Errores de tipeo o campos inexistentes antes de llegar al cluster |
| **kubescape** → SARIF | Controles NSA y MITRE sobre los manifiestos | Reporte para la pestaña Security |
| kubescape gate | Falla con controles HIGH incumplidos | Sin excepciones para los manifiestos. La única excepción (C-0015, sujetos built-in del cluster) aplica solo al escaneo en vivo y está justificada en `.kubescape/exceptions.json` |
| **kube-linter** | Buenas prácticas de k8s con `.kube-linter.yaml` | Pedido por la consigna. Complementa a kubescape con chequeos de consistencia (Services sin pods, selectores, ServiceAccounts inexistentes) |
| `docker compose config` | Valida la sintaxis del compose | Con secretos de mentira, porque los reales no existen en CI |

### Job `images` (matriz: `frontend`, `api`, `db`; necesita `go` y `dockerfiles`)

| Paso | Qué hace | Por qué |
|---|---|---|
| `cosign verify` de distroless | Verifica la firma de Google sobre la imagen base | Si alguien reemplazara la base, el build se corta antes de usarla |
| `build-push-action` con `load: true`, `push: false` | Construye la imagen sin publicarla | En CI nada se publica; eso lo hace `release.yml` |
| `cache-from/to: type=gha` | Caché de capas entre runs | Builds más cortos |
| Trivy image → **SARIF** | Vulnerabilidades y secretos de la imagen, todas las severidades | Pestaña Security |
| Trivy image → **JSON** | Mismo escaneo en JSON | **Reporte reproducible** que pide el entregable 2 |
| `upload-artifact` `scan-report-<app>` con `if: always()` | Guarda SARIF y JSON como artefacto del run | `if: always()` hace que el reporte se guarde **aunque el gate falle**: justo en ese caso es el que más se necesita |
| Trivy **gate** `severity: HIGH,CRITICAL`, `exit-code: 1` | Falla el job si hay alguna HIGH o CRITICAL, o algún secreto | El gate que pide la consigna |
| SBOM CycloneDX | Inventario de componentes de la imagen | Entregable 6. Se guarda 90 días como artefacto |
| Check de usuario no root | Lee el `USER` de la imagen y falla si es root | Defensa extra: el Dockerfile podría cambiar sin que nadie lo note |
| `docker save` + artefacto `image-<app>` | Pasa la imagen a los jobs e2e | Se prueba exactamente la imagen escaneada, sin rebuild |

### Job `gate-demo` (solo manual, con `gate_demo` tildado)

Construye `apps/gate-demo`, una imagen sobre Debian 10, sin soporte y con CVEs CRITICAL/HIGH conocidos que nunca se van a corregir. Le aplica **el mismo** gate de Trivy y guarda el JSON como artefacto. **Este job falla a propósito**: es la evidencia de que el gate bloquea. El Dockerfile cumple las demás reglas (usuario no root), así que la única causa del fallo es la base vulnerable. La imagen nunca se publica.

### Job `e2e-compose`

Carga las tres imágenes del artefacto, genera secretos, levanta el compose con `--wait` (espera los healthchecks) y corre `scripts/smoke.sh`. Ese script prueba funcionalidad, headers, validación de entrada, hardening de cada contenedor (read-only, no root, cap_drop, no-new-privileges, sin shell) y la segmentación de red. Si falla, imprime los logs. Siempre limpia con `down -v`.

### Job `e2e-kind`

| Paso | Por qué |
|---|---|
| `kind-action` con `kind/kind-config.yaml` | El mismo cluster que se usa en local |
| `kind-load` + `kustomize edit set image` + `k8s-apply` | Despliega las imágenes recién escaneadas |
| Pod root que **tiene que** ser rechazado | Prueba que Pod Security Admission `restricted` está activo de verdad |
| `make k8s-smoke` | Mismas pruebas funcionales contra el NodePort |
| `make netpol-test` | Matriz de 13 casos de red: front→api y api→db permitidos; sentidos inversos, internet y otros namespaces bloqueados |
| `make agent-apply agent-test` | Bonus: despliega el agente en sandbox y prueba desde adentro que su tráfico saliente no autorizado queda bloqueado |
| Diagnóstico `if: failure()` | Recursos, describe y logs para entender una falla sin reproducirla |

## `codeql.yml`

CodeQL con el set `security-extended` sobre Go, JavaScript (el front) y los propios workflows (`actions`). Corre en cada push, en cada PR y una vez por semana, para que las reglas nuevas de CodeQL revisen también código que no cambió.

## `release.yml` (al pushear un tag `v*.*.*`)

| Paso | Por qué |
|---|---|
| `environment: release` | Permite exigir aprobación manual antes de publicar (Settings → Environments) |
| `id-token: write` solo en este job | Habilita el token OIDC para la firma keyless |
| Build local + gate de Trivy | **Nada sale del runner** con vulnerabilidades HIGH/CRITICAL |
| `docker/login-action` con `DOCKERHUB_TOKEN` | Token de acceso con scope mínimo, guardado como secret. Nunca la contraseña |
| Push multi-arch con `sbom: true` y `provenance: mode=max` | amd64 + arm64. BuildKit adjunta su SBOM y la procedencia SLSA |
| SBOM CycloneDX y reporte JSON **del digest publicado** | Describen exactamente lo que está en el registry, no otra build |
| `cosign sign` sobre el **digest** | El tag se puede mover; el digest no. La firma es keyless: el certificado dice "lo firmó el workflow `release.yml` de este repo en este tag" |
| `cosign attest --type cyclonedx` | El SBOM queda firmado y pegado a la imagen en el registry |
| `cosign verify` y `verify-attestation` | El propio run demuestra que la verificación funciona con la misma identidad que va a usar quien revise |
| Job `github-release` (`contents: write` solo acá) | Publica un Release con tabla de tags y digests, comandos `cosign verify` listos para copiar, SBOMs y reportes JSON |

## Cómo se verifica una imagen publicada

```bash
cosign verify docker.io/<usuario>/eko-api:1.0.0 \
  --certificate-identity https://github.com/<usuario>/<repo>/.github/workflows/release.yml@refs/tags/v1.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

O, para las tres con firma y SBOM: `make verify-sign DOCKERHUB_USER=<usuario> GH_REPO=<usuario>/<repo>`.
