#!/usr/bin/env bash
# Regenerate the committed eBPF objects (bpf/*_bpfel.go, bpf/*_bpfel.o)
# inside the pinned toolchain container (bpf/toolchain/Dockerfile), so local
# runs and CI use the same clang and Go versions.
#
# Usage: scripts/generate-bpf.sh [--check]
#   --check  regenerate, then fail if bpf/ differs from Git or has untracked files.
set -euo pipefail

check=false
case "${1:-}" in
  "") ;;
  --check) check=true ;;
  *)
    echo "usage: $0 [--check]" >&2
    exit 2
    ;;
esac
if [ "$#" -gt 1 ]; then
  echo "usage: $0 [--check]" >&2
  exit 2
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
image=songbird-bpf-toolchain:local

docker build \
  --file "$repo_root/bpf/toolchain/Dockerfile" \
  --tag "$image" \
  "$repo_root/bpf/toolchain"

# Remove old generated files first so that a silent no-op cannot look like
# a successful regeneration.
rm -f "$repo_root"/bpf/*_bpfel.go "$repo_root"/bpf/*_bpfel.o

docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e GOFLAGS=-buildvcs=false \
  -e HOME=/tmp \
  -e GOCACHE=/tmp/go-cache \
  -e GOPATH=/tmp/go \
  -v "$repo_root:/src" \
  -w /src \
  "$image" \
  go generate ./bpf/...

if $check; then
  if ! git -C "$repo_root" diff --exit-code -- bpf; then
    echo "error: the committed eBPF objects do not match their C sources." >&2
    echo "Run scripts/generate-bpf.sh and commit the result." >&2
    exit 1
  fi
  untracked=$(git -C "$repo_root" ls-files --others --exclude-standard -- bpf)
  if [ -n "$untracked" ]; then
    echo "error: regeneration left untracked files in bpf/:" >&2
    echo "$untracked" >&2
    echo "Run scripts/generate-bpf.sh and commit the result, or remove them." >&2
    exit 1
  fi
  echo "bpf objects match their sources."
fi
