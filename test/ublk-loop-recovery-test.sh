#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# ublk loop targetのuserspace serverを強制終了し、user recovery後も
# backing fileのデータを読み出せることを確認する。デバイスはマウントしない。

set -euo pipefail

RUBLK=${RUBLK:-rublk}
DEVICE_ID=${DEVICE_ID:-0}
BUFFERED_IO=${BUFFERED_IO:-false}
DEVICE="/dev/ublkb${DEVICE_ID}"
CREATED_WORK_DIR=false
if [[ -z ${WORK_DIR+x} ]]; then
  WORK_DIR=$(mktemp -d /var/tmp/iaas-poc-ublk-recovery.XXXXXX)
  CREATED_WORK_DIR=true
fi
BACKING_FILE=${BACKING_FILE:-$WORK_DIR/backing.raw}
PATTERN_FILE="$WORK_DIR/pattern.bin"
OBSERVED_FILE="$WORK_DIR/observed.bin"
SERVER_PID=""
MANAGED_DEVICE=false

require_command() {
  command -v "$1" >/dev/null || {
    echo "$1 が必要です" >&2
    exit 1
  }
}

cleanup() {
  status=$?
  if $MANAGED_DEVICE; then
    timeout 5 "$RUBLK" del --number "$DEVICE_ID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait_for_server_exit 2>/dev/null || true
  fi
  if $CREATED_WORK_DIR && [[ "$WORK_DIR" == /var/tmp/iaas-poc-ublk-recovery.* ]]; then
    rm -rf "$WORK_DIR"
  fi
  return "$status"
}
trap cleanup EXIT

wait_for_server_exit() {
  for _ in $(seq 1 50); do
    [[ -r "/proc/$SERVER_PID/stat" ]] || return 0
    state=$(awk '{ print $3 }' "/proc/$SERVER_PID/stat")
    [[ "$state" == Z ]] && return 0
    sleep 0.1
  done
  return 1
}

wait_for_device() {
  for _ in $(seq 1 50); do
    [[ -b "$DEVICE" ]] && return 0
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      return 1
    fi
    sleep 0.1
  done
  return 1
}

wait_for_state() {
  expected=$1
  for _ in $(seq 1 50); do
    if "$RUBLK" list --number "$DEVICE_ID" 2>/dev/null | grep -q "state $expected"; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }
[[ "$BUFFERED_IO" == true || "$BUFFERED_IO" == false ]] || {
  echo "BUFFERED_IOはtrueまたはfalseで指定してください" >&2
  exit 1
}
for cmd in "$RUBLK" awk cmp dd fallocate grep modprobe timeout; do
  require_command "$cmd"
done

modprobe ublk_drv 2>/dev/null || true
[[ -c /dev/ublk-control ]] || {
  echo "/dev/ublk-control がありません。ublk_drvを確認してください" >&2
  exit 1
}
[[ ! -e "$DEVICE" ]] || {
  echo "$DEVICE は既に存在します。別のDEVICE_IDを指定してください" >&2
  exit 1
}

mkdir -p "$WORK_DIR"
fallocate -l 64M "$BACKING_FILE"
dd if=/dev/urandom of="$PATTERN_FILE" bs=4096 count=1 status=none

loop_args=(add loop
  --number "$DEVICE_ID"
  --file "$BACKING_FILE"
  --user-recovery
  --foreground)
if [[ "$BUFFERED_IO" == true ]]; then
  loop_args+=(--buffered-io)
fi

echo "user recovery付きloop targetを作成"
"$RUBLK" "${loop_args[@]}" >"$WORK_DIR/rublk-initial.log" 2>&1 &
SERVER_PID=$!
MANAGED_DEVICE=true
if ! wait_for_device; then
  echo "$DEVICE が作成されませんでした" >&2
  cat "$WORK_DIR/rublk-initial.log" >&2
  exit 1
fi

echo "復旧確認用パターンを書き込み"
dd if="$PATTERN_FILE" of="$DEVICE" bs=4096 count=1 oflag=direct conv=fsync status=none

echo "userspace server PID $SERVER_PID をSIGKILL"
kill -KILL "$SERVER_PID"
if ! wait_for_server_exit; then
  echo "userspace serverが5秒以内に終了しませんでした。状態を確認し、必要なら再起動してください" >&2
  ps -o pid,stat,wchan:24,comm,args -p "$SERVER_PID" >&2 || true
  SERVER_PID=""
  exit 1
fi
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""

if ! wait_for_state QUIESCED; then
  echo "デバイスがQUIESCEDへ遷移しませんでした" >&2
  timeout 5 "$RUBLK" list --number "$DEVICE_ID" >&2 || true
  exit 1
fi
echo "device state: QUIESCED"

echo "rublk recoverでuserspace serverを再作成"
timeout 10 "$RUBLK" recover --number "$DEVICE_ID"
if ! wait_for_state LIVE; then
  echo "デバイスがLIVEへ復旧しませんでした" >&2
  timeout 5 "$RUBLK" list --number "$DEVICE_ID" >&2 || true
  exit 1
fi
echo "device state: LIVE"

dd if="$DEVICE" of="$OBSERVED_FILE" bs=4096 count=1 iflag=direct status=none
cmp "$PATTERN_FILE" "$OBSERVED_FILE"

echo "PASS: ublk loop user recovery"
