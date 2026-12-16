#!/usr/bin/env bash
# Builds reports/REPORTE.md from the files `make scan` left in ./reports.
# For the delivery: open reports/eko-*.html in a browser and print to PDF,
# or print this markdown (it links each detailed report).
set -Eeuo pipefail
cd "$(dirname "$0")/.."
REGISTRY="${REGISTRY:-localhost:5000}"; TAG="${TAG:-1.0.1}"
out=reports/REPORTE.md
trivy_ver="$(docker run --rm "${TRIVY_IMAGE:-aquasec/trivy:0.67.2}" --version 2>/dev/null | head -1 || echo unknown)"

{
  echo "# Reporte de escaneo de vulnerabilidades"
  echo
  echo "- Fecha: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "- Herramienta: Trivy (${trivy_ver})"
  echo "- Criterio de aprobación: 0 vulnerabilidades HIGH y 0 CRITICAL, 0 secretos en la imagen"
  echo
  echo "| Imagen | Tamaño | Resultado (todas las severidades) |"
  echo "|---|---|---|"
  for d in frontend api db; do
    img="$REGISTRY/eko-$d:$TAG"
    size="$(docker image inspect -f '{{.Size}}' "$img" 2>/dev/null | awk '{printf "%.1f MB", $1/1e6}')"
    totals="$(grep -E '^Total:' "reports/eko-$d.txt" 2>/dev/null | paste -sd ';' - || true)"
    [[ -n "$totals" ]] || totals="Total: 0 (sin hallazgos)"
    echo "| \`$img\` | $size | $totals |"
  done
  echo
  echo "Detalle por imagen: \`reports/eko-<app>.txt\` (tabla), \`reports/eko-<app>.html\` (HTML) y"
  echo "SBOM CycloneDX en \`reports/eko-<app>.sbom.cdx.json\`."
  echo
  echo "## Salida completa"
  for d in frontend api db; do
    echo; echo "### eko-$d"; echo; echo '```'
    cat "reports/eko-$d.txt" 2>/dev/null || echo "(sin reporte: corré make scan)"
    echo '```'
  done
} > "$out"
echo "wrote $out"
