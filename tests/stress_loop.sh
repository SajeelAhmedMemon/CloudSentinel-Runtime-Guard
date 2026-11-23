#!/bin/bash
# Repeated-run stress test (proposal: 1000 runs, no deadlock or hang).
# Usage: bash tests/stress_loop.sh [RUNS]      Default 1000.
cd "$(dirname "$0")/.." || exit 1
RUNS=${1:-1000}; BAD=0
for i in $(seq 1 "$RUNS"); do
    out=$(timeout 20 ./runtimeguard --bench 2000 --consumers 4 --queue 4 2>/dev/null); rc=$?
    if [ $rc -ne 0 ] || ! echo "$out" | grep -q 'generated=2000 counted=2000'; then
        BAD=$((BAD+1)); echo "run $i FAILED (exit $rc): $out"
    fi
    [ $((i % 100)) -eq 0 ] && echo "$i runs done, $BAD failures"
done
echo "Finished: $RUNS runs, $BAD failures (0 = no lost events, no deadlock, no hang)"
[ $BAD -eq 0 ]
