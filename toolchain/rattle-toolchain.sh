#!/usr/bin/env bash
# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
#
# Build Anthropic's Rattle toolchain in a throwaway container, as upstream advises: its tests run
# unverified programs, and its caches must not be shared with anything you don't trust.
#
#   toolchain/rattle-toolchain.sh preflight   # can this machine do it?
#   toolchain/rattle-toolchain.sh image       # build the container image
#   toolchain/rattle-toolchain.sh bootstrap   # 4-10 hours: clone rattle and run ./bootstrap.sh
#   toolchain/rattle-toolchain.sh shell       # a shell with the built compiler
#
# Settings: RATTLE_REF (default main), RATTLE_VOLUME (default rattle-toolchain), IMAGE (default rattle-toolchain).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
image=${IMAGE:-rattle-toolchain}
volume=${RATTLE_VOLUME:-rattle-toolchain}
ref=${RATTLE_REF:-main}

preflight() {
  local ok=1 mem_gib disk_gib
  # Upstream: x86-64 Linux with AVX2; 32 GiB and 4-6 h on 12 cores to bootstrap; about 10 GB to use it.
  [[ $(uname -m) == x86_64 ]] || { echo "FAIL: x86-64 only, this is $(uname -m)"; ok=0; }
  grep -qw avx2 /proc/cpuinfo || { echo "FAIL: the CPU lacks AVX2"; ok=0; }
  mem_gib=$(awk '/MemTotal/ {print int($2 / 1048576)}' /proc/meminfo)
  (( mem_gib >= 31 )) || { echo "FAIL: ${mem_gib} GiB of memory; bootstrapping needs 32"; ok=0; }
  local root
  root=$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || true)
  [[ -d $root ]] || root=/
  disk_gib=$(df -Pk "$root" | awk 'NR == 2 {print int($4 / 1048576)}')
  (( disk_gib >= 40 )) || { echo "FAIL: ${disk_gib} GiB free for Docker; allow 40 (100 to run upstream's tests)"; ok=0; }
  command -v docker >/dev/null || { echo "FAIL: docker not found"; ok=0; }
  echo "cores: $(nproc), memory: ${mem_gib} GiB, docker disk free: ${disk_gib} GiB"
  (( ok )) && echo "preflight: OK" || { echo "preflight: not enough"; return 1; }
}

case ${1:-} in
  preflight) preflight ;;
  image) docker build -t "$image" "$here" ;;
  bootstrap)
    preflight
    docker image inspect "$image" >/dev/null 2>&1 || docker build -t "$image" "$here"
    # The volume holds the checkout, Bazel's cache and build/rattle, so a later `shell` reuses them.
    docker run --rm -v "$volume:/work" -e RATTLE_REF="$ref" "$image" bash -lc '
      set -euo pipefail
      cd /work
      [[ -d rattle/.git ]] || git clone https://github.com/anthropics/rattle.git
      cd rattle && git fetch --depth 1 origin "$RATTLE_REF" && git checkout -q FETCH_HEAD
      echo "rattle at $(git rev-parse HEAD)"
      (cd antt && rustup target add x86_64-unknown-linux-musl)
      cd rattle && time ./bootstrap.sh 2>&1 | tee /work/bootstrap.log
      ./build/rattle --version 2>/dev/null || ls -l build/rattle'
    ;;
  shell) exec docker run --rm -it -v "$volume:/work" -w /work/rattle/rattle "$image" bash -l ;;
  *) sed -n '5,13p' "$0"; exit 2 ;;
esac
