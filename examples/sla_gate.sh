#!/bin/sh
# Run a bounded WirePulse SLA gate and fail on threshold breach.
# Pass `--offline --dry-run` to preview the exact budget without sending traffic.
set -eu

BIN="${WIREPULSE_BIN:-wirepulse}"
MIN_DOWN="${MIN_DOWN:-100}"
MIN_UP="${MIN_UP:-20}"
MAX_PING="${MAX_PING:-40}"
SIZE_MB="${SIZE_MB:-25}"

"$BIN" run \
  --size "$SIZE_MB" \
  --json \
  --min-down "$MIN_DOWN" \
  --min-up "$MIN_UP" \
  --max-ping "$MAX_PING" \
  "$@"
