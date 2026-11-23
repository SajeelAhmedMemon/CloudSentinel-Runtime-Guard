#!/bin/bash
# A4 benchmarks: throughput vs number of consumers, and vs queue capacity.
# Output: bench_results.csv (open it in Excel/LibreOffice or plot with matplotlib).
N=${1:-200000}
echo "experiment,consumers,queue,events,seconds,events_per_sec" > bench_results.csv
run() {   # $1=consumers $2=queue
    for rep in 1 2 3 4 5; do
        ./runtimeguard --bench $N --consumers $1 --queue $2 2>/dev/null | \
        sed -E 's/.*consumers=([0-9]+) queue=([0-9]+) generated=([0-9]+) counted=[0-9]+ time=([0-9.]+)s throughput=([0-9]+).*/\1,\2,\3,\4,\5/'
    done
}
for c in 1 2 4 8; do run $c 64  | sed "s/^/consumers,/" >> bench_results.csv; done
for q in 4 16 64 256; do run 4 $q | sed "s/^/queue,/" >> bench_results.csv; done
echo "Done: bench_results.csv"
