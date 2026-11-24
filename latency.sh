#!/bin/bash
# A4: detection latency of polling (several intervals) versus inotify.
# Usage: ./latency.sh [TRIALS]      Output: latency_results.csv
T=${1:-20}
echo "mode,interval_ms,trials,avg_ms,min_ms,p95_ms,max_ms,failed" > latency_results.csv
parse() {
    sed -E 's/latency: mode=([a-z]+) interval=([0-9]+) trials=([0-9]+) avg=([0-9.]+) min=([0-9.]+) p95=([0-9.]+) max=([0-9.]+) failed=([0-9]+)/\1,\2,\3,\4,\5,\6,\7,\8/'
}
for iv in 250 500 1000 2000; do
    echo "polling, interval $iv ms ..." >&2
    ./runtimeguard --latency "$T" --interval "$iv" 2>/dev/null | parse >> latency_results.csv
done
echo "inotify ..." >&2
./runtimeguard --latency "$T" --inotify 2>/dev/null | parse >> latency_results.csv
echo "Done: latency_results.csv"
(column -s, -t latency_results.csv 2>/dev/null || cat latency_results.csv)
