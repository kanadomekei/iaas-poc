#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# desired.jsonからtemplateのvolume backing作成、ublk volumeのmissing起動、
# QUIESCED復旧を確認する。
# デバイスはマウントせず、raw I/Oだけを行う。

set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BIN=${BIN:-$ROOT_DIR/target/release/vmswitch}
RUBLK=${RUBLK:-rublk}
DEVICE_ID=${DEVICE_ID:-0}
VOLUME_ID=${VOLUME_ID:-reconcile-test}
DEVICE="/dev/ublkb${DEVICE_ID}"
UNIT="iaas-ublk-${VOLUME_ID}.service"
WORK_DIR=$(mktemp -d /var/tmp/iaas-poc-ublk-reconcile.XXXXXX)
BACKING_FILE="$WORK_DIR/backing.raw"
OWNERSHIP_FILE="$BACKING_FILE.vmswitch-owner.json"
TEMPLATE_FILE="$WORK_DIR/template.raw"
PATTERN_FILE="$WORK_DIR/pattern.bin"
OBSERVED_FILE="$WORK_DIR/observed.bin"
DESIRED="$WORK_DIR/desired.json"
ABSENT_RETAIN_DESIRED="$WORK_DIR/desired-absent-retain.json"
ABSENT_DELETE_DESIRED="$WORK_DIR/desired-absent-delete.json"

cleanup() {
  status=$?
  RUBLK="$RUBLK" "$ROOT_DIR/scripts/stop-ublk-volume.sh" \
    "$VOLUME_ID" "$DEVICE_ID" >/dev/null 2>&1 || true
  if [[ "$WORK_DIR" == /var/tmp/iaas-poc-ublk-reconcile.* ]]; then
    rm -rf "$WORK_DIR"
  fi
  return "$status"
}
trap cleanup EXIT

for cmd in "$BIN" "$RUBLK" cmp dd fallocate grep jq realpath systemctl; do
  command -v "$cmd" >/dev/null || { echo "$cmd が必要です" >&2; exit 1; }
done
[[ ! -e "$DEVICE" ]] || { echo "$DEVICE は既に存在します" >&2; exit 1; }

RUBLK=$(realpath "$(command -v "$RUBLK")")
fallocate -l 64M "$TEMPLATE_FILE"
dd if=/dev/urandom of="$PATTERN_FILE" bs=4096 count=1 status=none

cat >"$DESIRED" <<EOF
{
  "volumes": [
    {
      "volume_id": "$VOLUME_ID",
      "device_id": $DEVICE_ID,
      "rublk": "$RUBLK",
      "backing_file": "$BACKING_FILE",
      "source_template": "$TEMPLATE_FILE",
      "buffered_io": false
    }
  ],
  "vms": []
}
EOF

echo "missing backing fileをtemplateからprovision"
PROVISION_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e '.volume_changes[0].resource == "volume_backing" and .volume_changes[0].applied == true' \
  <<<"$PROVISION_REPORT" >/dev/null
[[ -f "$BACKING_FILE" ]] || { echo "$BACKING_FILE was not provisioned" >&2; exit 1; }
[[ -f "$OWNERSHIP_FILE" ]] || { echo "$OWNERSHIP_FILE was not created" >&2; exit 1; }
jq -e \
  --arg volume_id "$VOLUME_ID" \
  --arg backing_file "$BACKING_FILE" \
  --arg source_template "$TEMPLATE_FILE" \
  '.schema_version == 1 and .resource_type == "volume" and .managed_by == "vmswitch"
   and .volume_id == $volume_id and .backing_file == $backing_file
   and .source_template == $source_template' \
  "$OWNERSHIP_FILE" >/dev/null
cmp "$TEMPLATE_FILE" "$BACKING_FILE"

echo "missing volumeをreconcile --applyで起動"
START_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e '.volume_changes[0].resource == "volume_runtime" and .volume_changes[0].applied == true' \
  <<<"$START_REPORT" >/dev/null
LIVE_REPORT=$("$BIN" reconcile --desired "$DESIRED" --json)
jq -e '.converged == true and (.volume_changes | length == 0)' \
  <<<"$LIVE_REPORT" >/dev/null

dd if="$PATTERN_FILE" of="$DEVICE" bs=4096 count=1 oflag=direct conv=fsync status=none
FIRST_PID=$(systemctl show --property=MainPID --value "$UNIT")
[[ "$FIRST_PID" -gt 0 ]] || { echo "$UNIT has no MainPID" >&2; exit 1; }

echo "MainPID $FIRST_PID をSIGKILLしてQUIESCEDへ遷移"
systemctl kill --kill-whom=main --signal=SIGKILL "$UNIT"
for _ in $(seq 1 50); do
  "$RUBLK" list --number "$DEVICE_ID" 2>/dev/null | grep -q 'state QUIESCED' && break
  sleep 0.1
done
"$RUBLK" list --number "$DEVICE_ID" | grep -q 'state QUIESCED'

echo "QUIESCED volumeをreconcile --applyで復旧"
RECOVER_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e '.volume_changes[0].applied == true' <<<"$RECOVER_REPORT" >/dev/null
RECOVERED_REPORT=$("$BIN" reconcile --desired "$DESIRED" --json)
jq -e '.converged == true and (.volume_changes | length == 0)' \
  <<<"$RECOVERED_REPORT" >/dev/null

SECOND_PID=$(systemctl show --property=MainPID --value "$UNIT")
[[ "$SECOND_PID" -gt 0 && "$SECOND_PID" -ne "$FIRST_PID" ]] || {
  echo "reconcile recovery has no new MainPID" >&2
  exit 1
}
dd if="$DEVICE" of="$OBSERVED_FILE" bs=4096 count=1 iflag=direct status=none
cmp "$PATTERN_FILE" "$OBSERVED_FILE"

echo "state=absent, deletion_policy=retainでvolumeを停止"
jq '.volumes[0].state = "absent" | .volumes[0].deletion_policy = "retain"' \
  "$DESIRED" >"$ABSENT_RETAIN_DESIRED"
STOP_REPORT=$("$BIN" reconcile --desired "$ABSENT_RETAIN_DESIRED" --apply --json)
jq -e '.volume_changes[0].resource == "volume_runtime" and .volume_changes[0].applied == true' \
  <<<"$STOP_REPORT" >/dev/null
[[ ! -e "$DEVICE" ]] || { echo "$DEVICE was not stopped" >&2; exit 1; }
[[ -f "$BACKING_FILE" && -f "$OWNERSHIP_FILE" ]] || {
  echo "retain policy removed volume data" >&2
  exit 1
}
RETAINED_REPORT=$("$BIN" reconcile --desired "$ABSENT_RETAIN_DESIRED" --json)
jq -e '.converged == true and (.volume_changes | length == 0)' \
  <<<"$RETAINED_REPORT" >/dev/null

echo "state=absent, deletion_policy=deleteで所有volumeを削除"
jq '.volumes[0].state = "absent" | .volumes[0].deletion_policy = "delete"' \
  "$DESIRED" >"$ABSENT_DELETE_DESIRED"
DELETE_REPORT=$("$BIN" reconcile --desired "$ABSENT_DELETE_DESIRED" --apply --json)
jq -e '.volume_changes[0].resource == "volume_backing" and .volume_changes[0].applied == true' \
  <<<"$DELETE_REPORT" >/dev/null
[[ ! -e "$BACKING_FILE" && ! -e "$OWNERSHIP_FILE" ]] || {
  echo "delete policy left volume data or ownership metadata" >&2
  exit 1
}
DELETED_REPORT=$("$BIN" reconcile --desired "$ABSENT_DELETE_DESIRED" --json)
jq -e '.converged == true and (.volume_changes | length == 0)' \
  <<<"$DELETED_REPORT" >/dev/null

echo "PASS: desired ublk volume reconcile and lifecycle"
