#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export RECOVERY_MODE=agent
exec "$ROOT_DIR/test/ublk-ubuntu-recovery-test.sh"
