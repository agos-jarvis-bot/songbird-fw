# Toolchain for regenerating bpf/*_bpfel.go and bpf/*_bpfel.o.
# Used by scripts/generate-bpf.sh, for developers and CI alike.
# The digest pins the Go image; clang (14.0.6) comes from Debian 12. If a Debian
# update ever changes the output, `scripts/generate-bpf.sh --check` fails in CI:
# regenerate the objects and commit them in a PR of their own.
FROM golang:1.26-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev linux-libc-dev \
 && rm -rf /var/lib/apt/lists/*
