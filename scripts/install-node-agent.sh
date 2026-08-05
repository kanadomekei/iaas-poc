#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BINARY=${1:-$ROOT_DIR/target/release/vmswitch}
BINARY_DEST=/usr/local/libexec/iaas-poc/vmswitch
BINARY_TEMP="$BINARY_DEST.new.$$"

cleanup() {
  rm -f "$BINARY_TEMP"
}
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "rootで実行してください" >&2; exit 1; }
[ -x "$BINARY" ] || { echo "実行可能なvmswitchがありません: $BINARY" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemctlが必要です" >&2; exit 1; }

# 実行中のbinaryを直接truncateせず、同一directory内のrenameで入れ替える。
install -Dm0755 "$BINARY" "$BINARY_TEMP"
mv -f "$BINARY_TEMP" "$BINARY_DEST"
install -Dm0644 \
  "$ROOT_DIR/systemd/vmswitch-agent.service" \
  /etc/systemd/system/vmswitch-agent.service

mkdir -p /etc/iaas-poc /var/lib/iaas-poc
if [ ! -e /etc/iaas-poc/vmswitch-agent.env ]; then
  install -m0644 \
    "$ROOT_DIR/systemd/vmswitch-agent.env" \
    /etc/iaas-poc/vmswitch-agent.env
fi

systemctl daemon-reload
systemctl enable vmswitch-agent.service >/dev/null

echo "installed vmswitch-agent.service"
echo "write /var/lib/iaas-poc/desired.json, then run: systemctl start vmswitch-agent"
