#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# ublk kernel/userspace の最小疎通テスト。
# ホストの /dev にブロックデバイスを作るため root で実行する。

set -euo pipefail

RUBLK=${RUBLK:-rublk}
DEVICE_ID=${DEVICE_ID:-0}
DEVICE="/dev/ublkb${DEVICE_ID}"
PROCESS_PID=""

require_command() {
  command -v "$1" >/dev/null || {
    echo "$1 が必要です。RUBLK=/path/to/rublk で指定できます" >&2
    exit 1
  }
}

cleanup() {
  status=$?
  if [[ -n "$PROCESS_PID" ]] && kill -0 "$PROCESS_PID" 2>/dev/null; then
    kill -TERM "$PROCESS_PID" 2>/dev/null || true
    wait "$PROCESS_PID" 2>/dev/null || true
  fi
  return "$status"
}
trap cleanup EXIT

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }
require_command "$RUBLK"

modprobe ublk_drv 2>/dev/null || true
[[ -c /dev/ublk-control ]] || {
  echo "/dev/ublk-control がありません。ublk_drvを確認してください" >&2
  exit 1
}

echo "null targetを作成: $RUBLK add null --number $DEVICE_ID"
"$RUBLK" add null --number "$DEVICE_ID" --foreground --quiet &
PROCESS_PID=$!

for _ in $(seq 1 50); do
  [[ -b "$DEVICE" ]] && break
  sleep 0.1
done

[[ -b "$DEVICE" ]] || {
  echo "$DEVICE が作成されませんでした" >&2
  exit 1
}
echo "device: $(ls -l "$DEVICE")"

echo "write test"
dd if=/dev/zero of="$DEVICE" bs=4096 count=4 conv=fsync status=none
echo "read test"
dd if="$DEVICE" of=/dev/null bs=4096 count=4 iflag=direct status=none
echo "PASS: ublk null target I/O"
