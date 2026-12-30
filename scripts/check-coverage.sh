#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

#
# The coverage floor: every crate keeps at least 60% of its lines under test.
#
# Per crate, not per workspace, on purpose: a workspace average lets a large
# well-tested crate hide an untested one. The floor is a floor — the numbers
# above it are quality, the number below it is a failure.
#
# What is kept on PostgreSQL and S3 is proved against real servers, by tests that skip without one:
# the measure is the workspace's tests and those too, each server started and removed by its script.
#
#   scripts/check-coverage.sh            # measure and gate
#   scripts/check-coverage.sh --measure  # measure alone, for `cargo llvm-cov report` to read
#   scripts/check-coverage.sh --report   # gate an existing measurement (fast)
#
# Needs `cargo llvm-cov` and `cargo nextest` (cargo install cargo-llvm-cov cargo-nextest), and Docker.

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

FLOOR=60

# A subshell: the instrumented build's environment stays out of the report's, and out of the
# ordinary `target`, which it would build again.
measure() (
  export CARGO_TARGET_DIR="${PWD}/target/llvm-cov-target"
  environment="$(cargo llvm-cov show-env --sh)"
  eval "${environment}"
  cargo llvm-cov clean --workspace
  cargo test --workspace --all-features
  ./scripts/test-s3.sh --then ./scripts/test-postgres.sh
)

case "${1:-}" in
  "") measure ;;
  --measure)
    measure
    exit 0
    ;;
  --report) ;;
  *)
    echo "usage: scripts/check-coverage.sh [--measure | --report]" >&2
    exit 2
    ;;
esac

report="$(cargo llvm-cov report)"

gate="$(echo "$report" | awk -v floor="$FLOOR" '
  $1 ~ /^permguard-[a-z0-9-]+\// {
    split($1, parts, "/")
    lines[parts[1]] += $8
    missed[parts[1]] += $9
  }
  END {
    failed = 0
    for (name in lines) {
      covered = 100 * (lines[name] - missed[name]) / lines[name]
      mark = covered < floor ? "FAIL" : "ok  "
      if (covered < floor) failed = 1
      printf "%s %-32s %6.1f%%  (floor %d%%)\n", mark, name, covered, floor
    }
  }
')"

echo "$gate" | sort -k2

if echo "$gate" | grep -q '^FAIL'; then
  echo "coverage: at least one crate is under the ${FLOOR}% line floor" >&2
  exit 1
fi
echo "coverage: every crate is at or above the ${FLOOR}% line floor"
