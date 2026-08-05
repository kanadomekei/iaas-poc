#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
IMAGE=iaas-poc-cloud-hypervisor-test:local
CACHE_DIR=${XDG_CACHE_HOME:-$HOME/.cache}/iaas-poc/cloud-hypervisor
CONTAINER="iaas-poc-cloud-hypervisor-$PPID-$$"

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

command -v docker >/dev/null || { echo "dockerが必要です"; exit 1; }
command -v nix >/dev/null || { echo "nixが必要です"; exit 1; }
[ -c /dev/kvm ] || { echo "/dev/kvmがありません"; exit 1; }
[ -d /nix/store ] || { echo "/nix/storeが必要です"; exit 1; }

cd "$ROOT_DIR"
nix develop --command cargo build --release --locked
docker build -q -f test/Dockerfile.cloud-hypervisor -t "$IMAGE" test >/dev/null
mkdir -p "$CACHE_DIR"

docker run -d --rm --privileged \
  --name "$CONTAINER" \
  --cgroupns=private \
  --device /dev/kvm \
  --tmpfs /run \
  --tmpfs /run/lock \
  --mount "type=bind,src=$ROOT_DIR,dst=/work,readonly" \
  --mount type=bind,src=/nix/store,dst=/nix/store,readonly \
  --mount "type=bind,src=$CACHE_DIR,dst=/var/tmp/iaas-poc-cloud-hypervisor" \
  "$IMAGE" >/dev/null

ready=false
for _ in $(seq 1 100); do
  if docker exec "$CONTAINER" systemctl is-system-running --wait >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 0.1
done
[ "$ready" = true ] || {
  echo "container内のsystemdが起動しませんでした"
  docker logs "$CONTAINER"
  exit 1
}

docker exec \
  --workdir /work \
  -e BIN=/work/target/release/vmswitch \
  -e WORK_DIR=/var/tmp/iaas-poc-cloud-hypervisor \
  "$CONTAINER" \
  /work/test/cloud-hypervisor-tap-test.sh
