#!/usr/bin/env bash
# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
#
# Build Anthropic's Rattle toolchain in a throwaway container, as upstream advises: its tests run
# unverified programs, and its caches must not be shared with anything you don't trust.
#
#   toolchain/rattle-toolchain.sh preflight   # can this machine do it?
#   toolchain/rattle-toolchain.sh image       # build the container image
#   toolchain/rattle-toolchain.sh bootstrap   # hours: clone rattle and run ./bootstrap.sh
#   toolchain/rattle-toolchain.sh shell       # a shell with the built compiler
#
# Settings: RATTLE_REF (a commit SHA for a reproducible build, which is then verified; default main),
# RATTLE_VOLUME (default rattle-toolchain), IMAGE (default rattle-toolchain),
# DOCKER_RUN_ARGS (extra `docker run` flags, such as --memory=40g --cpus=12).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
image=${IMAGE:-rattle-toolchain}
volume=${RATTLE_VOLUME:-rattle-toolchain}
ref=${RATTLE_REF:-main}
read -r -a run_args <<< "${DOCKER_RUN_ARGS:-}"

preflight() {
  local ok=1 mem_gib disk_gib root
  # Upstream: x86-64 Linux with AVX2; bootstrapping needs 32 GiB and takes 4-6 h on 12 cores.
  [[ $(uname -m) == x86_64 ]] || { echo "FAIL: x86-64 only, this is $(uname -m)"; ok=0; }
  grep -qw avx2 /proc/cpuinfo || { echo "FAIL: the CPU lacks AVX2"; ok=0; }
  if ! docker info >/dev/null 2>&1; then
    echo "FAIL: can't reach the Docker daemon"
    return 1
  fi
  # Docker's own view of memory and disk, which is what the build container gets. A 32 GiB machine
  # reports about 31 GiB after the kernel's share, so the floor is 30.
  mem_gib=$(( $(docker info -f '{{.MemTotal}}') / 1073741824 ))
  (( mem_gib >= 30 )) || { echo "FAIL: Docker sees ${mem_gib} GiB; bootstrapping needs a 32 GiB machine"; ok=0; }
  root=$(docker info -f '{{.DockerRootDir}}')
  if [[ -d $root ]]; then
    disk_gib=$(df -Pk "$root" | awk 'NR == 2 {print int($4 / 1048576)}')
    (( disk_gib >= 40 )) || { echo "FAIL: ${disk_gib} GiB free under ${root}; allow 40 (100 to run upstream's tests)"; ok=0; }
  else
    echo "FAIL: can't see Docker's data folder ${root} from here to check its free space"; ok=0; disk_gib=unknown
  fi
  echo "cores: $(nproc), Docker memory: ${mem_gib} GiB, Docker disk free: ${disk_gib} GiB"
  if (( ok )); then echo "preflight: OK"; else echo "preflight: not enough"; return 1; fi
}

# Runs inside the container. Each step is its own command, so `set -e` stops on the first failure.
# shellcheck disable=SC2016  # expanded by the container's shell, not this one
inner='
set -euo pipefail
cd /work
if [[ ! -d rattle/.git ]]; then git clone https://github.com/anthropics/rattle.git; fi
cd rattle
git fetch --depth 1 origin "$RATTLE_REF"
git checkout -q --detach FETCH_HEAD
head=$(git rev-parse HEAD)
if [[ $RATTLE_REF =~ ^[0-9a-f]{40}$ && $head != "$RATTLE_REF" ]]; then
  echo "checked out $head, not the requested $RATTLE_REF"; exit 1
fi
{
  echo "rattle: $head"
  echo "bazelisk: $(sha256sum /usr/local/bin/bazel | cut -d" " -f1)"
  rustup --version
} | tee /work/versions.txt
cd antt
rustup target add x86_64-unknown-linux-musl
cd ../rattle
time ./bootstrap.sh 2>&1 | tee /work/bootstrap.log
test -x build/rattle
echo "built: $(pwd)/build/rattle"
'

case ${1:-} in
  preflight) preflight ;;
  image) docker build -t "$image" "$here" ;;
  bootstrap)
    preflight
    docker image inspect "$image" >/dev/null 2>&1 || docker build -t "$image" "$here"
    # The volume holds the checkout, Bazel's cache and build/rattle for this machine alone; don't share it.
    docker run --rm "${run_args[@]}" -v "$volume:/work" -e RATTLE_REF="$ref" "$image" bash -c "$inner"
    ;;
  shell) exec docker run --rm -it "${run_args[@]}" -v "$volume:/work" -w /work/rattle/rattle "$image" bash -l ;;
  *) sed -n '5,15p' "$0"; exit 2 ;;
esac
