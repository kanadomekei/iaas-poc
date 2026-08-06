#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# ublk loop targetを削除・再作成してもbacking fileのデータが残ることを確認する。
# ホストの /dev にブロックデバイスを作るためrootで実行する。

set -euo pipefail

RUBLK=${RUBLK:-rublk}
DEVICE_ID=${DEVICE_ID:-0}
BUFFERED_IO=${BUFFERED_IO:-false}
DEVICE="/dev/ublkb${DEVICE_ID}"
CREATED_WORK_DIR=false
if [[ -z ${WORK_DIR+x} ]]; then
  WORK_DIR=$(mktemp -d /var/tmp/iaas-poc-ublk-loop.XXXXXX)
  CREATED_WORK_DIR=true
fi
BACKING_FILE=${BACKING_FILE:-$WORK_DIR/backing.raw}
PATTERN_FILE="$WORK_DIR/pattern.bin"
OBSERVED_FILE="$WORK_DIR/observed.bin"
PROCESS_PID=""

require_command() {
  command -v "$1" >/dev/null || {
    echo "$1 が必要です" >&2
    exit 1
  }
}

stop_target() {
  if [[ -n "$PROCESS_PID" ]] && kill -0 "$PROCESS_PID" 2>/dev/null; then
    "$RUBLK" del --number "$DEVICE_ID" >/dev/null 2>&1 || true
    for _ in $(seq 1 50); do
      kill -0 "$PROCESS_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill -TERM "$PROCESS_PID" 2>/dev/null || true
    wait "$PROCESS_PID" 2>/dev/null || true
  fi
  PROCESS_PID=""
}

cleanup() {
  status=$?
  stop_target
  if $CREATED_WORK_DIR && [[ "$WORK_DIR" == /var/tmp/iaas-poc-ublk-loop.* ]]; then
    rm -rf "$WORK_DIR"
  fi
  return "$status"
}
trap cleanup EXIT

start_target() {
  round=$1
  log_file="$WORK_DIR/rublk-$round.log"
  loop_args=(add loop \
    --number "$DEVICE_ID" \
    --file "$BACKING_FILE" \
    --foreground)
  if [[ "$BUFFERED_IO" == true ]]; then
    loop_args+=(--buffered-io)
  fi
  "$RUBLK" "${loop_args[@]}" >"$log_file" 2>&1 &
  PROCESS_PID=$!

  for _ in $(seq 1 50); do
    [[ -b "$DEVICE" ]] && return 0
    if ! kill -0 "$PROCESS_PID" 2>/dev/null; then
      echo "rublkがデバイス作成前に終了しました" >&2
      cat "$log_file" >&2
      return 1
    fi
    sleep 0.1
  done

  echo "$DEVICE が作成されませんでした" >&2
  cat "$log_file" >&2
  return 1
}

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }
[[ "$BUFFERED_IO" == true || "$BUFFERED_IO" == false ]] || {
  echo "BUFFERED_IOはtrueまたはfalseで指定してください" >&2
  exit 1
}
for cmd in "$RUBLK" blockdev cmp dd fallocate modprobe; do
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
dd if=/dev/urandom of="$PATTERN_FILE" bs=4096 count=5 status=none

echo "1回目: loop targetを作成してsector 0から5 pageを書き込み、block deviceをsync"
start_target first
dd if="$PATTERN_FILE" of="$DEVICE" bs=4096 count=5 conv=fsync status=none
blockdev --flushbufs "$DEVICE"
stop_target

echo "2回目: 同じbacking fileを再接続してパターンを読み込み"
start_target second
dd if="$DEVICE" of="$OBSERVED_FILE" bs=4096 count=5 iflag=direct status=none
cmp "$PATTERN_FILE" "$OBSERVED_FILE"

echo "PASS: ublk loop target persistence"
