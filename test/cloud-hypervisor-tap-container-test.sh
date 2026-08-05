#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
IMAGE=iaas-poc-cloud-hypervisor-test:local
CACHE_DIR=${XDG_CACHE_HOME:-$HOME/.cache}/iaas-poc/cloud-hypervisor

command -v docker >/dev/null || { echo "dockerが必要です"; exit 1; }
command -v nix >/dev/null || { echo "nixが必要です"; exit 1; }
[ -c /dev/kvm ] || { echo "/dev/kvmがありません"; exit 1; }
[ -d /nix/store ] || { echo "/nix/storeが必要です"; exit 1; }

cd "$ROOT_DIR"
nix develop --command cargo build --release --locked
docker build -q -f test/Dockerfile.cloud-hypervisor -t "$IMAGE" test >/dev/null
mkdir -p "$CACHE_DIR"

docker run --rm --privileged \
  --device /dev/kvm \
  --mount "type=bind,src=$ROOT_DIR,dst=/work,readonly" \
  --mount type=bind,src=/nix/store,dst=/nix/store,readonly \
  --mount "type=bind,src=$CACHE_DIR,dst=/var/tmp/iaas-poc-cloud-hypervisor" \
  --workdir /work \
  -e BIN=/work/target/release/vmswitch \
  -e WORK_DIR=/var/tmp/iaas-poc-cloud-hypervisor \
  "$IMAGE" \
  /work/test/cloud-hypervisor-tap-test.sh
