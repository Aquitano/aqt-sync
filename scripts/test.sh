#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# test.sh — run the Go suite, reusing Go's cached result for every package whose
# code, dependencies and inputs did not change.
#
# cmd/aqt's tests change process-wide state (HOME, stdout), so they cannot use
# t.Parallel. They run as several processes instead. The last cmd/aqt line skips
# exactly what the lines above it run, so a new test always lands in one of them.
#
# Usage:  scripts/test.sh [go test flags]     add -count=1 to ignore the cache.
#                                             -run and -skip belong to this script:
#                                             call go test directly for one test
#         SHUFFLE=on scripts/test.sh          also shuffle the small packages, which
#                                             then always run: Go never caches -shuffle
set -euo pipefail
cd "$(dirname "$0")/.."

sim='^TestMultiDeviceSim$'
sim_half="$sim/^seed-[12]\$"
first='^Test[A-G]'
second='^Test[H-R]'
sync='^TestSync'
others="$(go list ./... | grep -vE '/(cmd/aqt|internal/server)$')"

pids=()
run() {
	go test "$@" &
	pids+=("$!")
}

run "$@" -run "$sim_half" ./cmd/aqt
run "$@" -run "$sim" -skip "$sim_half" ./cmd/aqt
run "$@" -run "$first" ./cmd/aqt
run "$@" -run "$second" -skip "$sim" ./cmd/aqt
run "$@" -run "$sync" ./cmd/aqt
run "$@" -skip "$sim|$first|$second|$sync" ./cmd/aqt
run "$@" ./internal/server
# shellcheck disable=SC2086 # one argument per package
run "$@" ${SHUFFLE:+"-shuffle=$SHUFFLE"} $others

status=0
for pid in "${pids[@]}"; do
	wait "$pid" || status=1
done
exit "$status"
