#!/usr/bin/env bash
# Pins every mutable reference to an immutable one:
#   1. FROM image:tag          -> FROM image:tag@sha256:<digest>   (Dockerfiles)
#   2. uses: owner/repo@vX     -> uses: owner/repo@<commit-sha> # vX (GitHub Actions)
# Needs: docker (buildx) and gh (logged in). Run it once, review the diff, commit.
# After that, Dependabot updates the pins.
set -Eeuo pipefail
cd "$(dirname "$0")/.."

echo "== Dockerfile base images"
for f in apps/*/Dockerfile; do
  # image = first token after FROM that is not a --flag; skip already pinned ones
  while read -r img; do
    [[ -z "$img" || "$img" == *@sha256:* || "$img" == scratch ]] && continue
    digest="$(docker buildx imagetools inspect "$img" | awk '/^Digest:/ && !d {d=$2} END {print d}')"
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "could not resolve $img" >&2; exit 1; }
    # Distroless is signed keyless by Google: refuse to pin a digest whose signature does not verify.
    if [[ "$img" == gcr.io/distroless/* ]]; then
      command -v cosign >/dev/null || { echo "cosign is required to verify $img" >&2; exit 1; }
      cosign verify "${img%%:*}@$digest" </dev/null \
        --certificate-oidc-issuer https://accounts.google.com \
        --certificate-identity keyless@distroless.iam.gserviceaccount.com >/dev/null
      echo "  signature OK: $img"
    fi
    IMG="$img" PIN="$img@$digest" perl -pi -e 's/(^FROM\s+(?:--\S+\s+)*)\Q$ENV{IMG}\E(?=\s|$)/$1$ENV{PIN}/' "$f"
    echo "  $f: $img -> $digest"
  done < <(awk '/^FROM /{for(i=2;i<=NF;i++) if ($i !~ /^--/) {print $i; break}}' "$f" | sort -u)
done

echo "== GitHub Actions"
command -v gh >/dev/null || { echo "gh not found: skipping actions" >&2; exit 0; }
for f in .github/workflows/*.yml; do
  while read -r ref; do
    repo="${ref%@*}"; ver="${ref#*@}"
    [[ "$ver" =~ ^[0-9a-f]{40}$ ]] && continue
    owner_repo="$(cut -d/ -f1-2 <<<"$repo")"
    sha="$(gh api "repos/$owner_repo/commits/$ver" --jq .sha)"
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "could not resolve $ref" >&2; exit 1; }
    REF="$ref" PIN="$repo@$sha # $ver" perl -pi -e 's/\Q$ENV{REF}\E(?=\s*$)/$ENV{PIN}/' "$f"
    echo "  $f: $ref -> $sha"
  done < <(grep -oE 'uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[A-Za-z0-9_.-]+\s*$' "$f" | awk '{print $2}' | sort -u)
done
echo "done. Review with: git diff"
