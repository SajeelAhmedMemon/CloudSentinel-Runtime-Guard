# CloudSentinel RuntimeGuard

A multithreaded runtime security monitor for Linux, written in C with POSIX
threads, semaphores, mutexes and a reader-writer lock.
Course project for CS-2006 Operating Systems.

It watches protected files (SHA-256 baseline, permissions), watched processes
(/proc) and system CPU/memory. Events go through a bounded queue to consumer
threads (rule engine, statistics) and a single writer thread (log, CSV, JSON).
It only reports; it never kills processes or changes the system.

## Build
    sudo apt install build-essential libssl-dev libncurses-dev valgrind
    make

## Run
    mkdir -p ~/rgtest; echo v1 > ~/rgtest/secret.txt; echo v1 > ~/rgtest/app.conf
    ./runtimeguard --dashboard          # ncurses dashboard, press q to quit

Options: --watch PATH, --proc NAME, --rules FILE (alias --config), --consumers N,
--queue N, --interval MS, --inotify, --cpu PCT, --mem PCT, --duration SEC,
--dashboard, --dashboard-text, --json, --bench N, --latency N

## Reload rules while running
    pkill -HUP runtimeguard

## Tests
    bash tests/run_tests.sh             # 14 checks (T1-T9)
    bash tests/stress_loop.sh 1000      # 1000 repeated stress runs
    make tsan && ./runtimeguard_tsan --duration 5
    gcc -O0 -pthread tests/race_demo.c -o race_demo
    ./race_demo nolock; ./race_demo mutex     # counter race demo (A3)
    make norace && ./runtimeguard_nolock --bench 200000 --consumers 8   # needs 2+ cores

## Benchmarks (A4)
    ./bench.sh 200000      # writes bench_results.csv
    ./latency.sh 20        # writes latency_results.csv (polling vs inotify)

The synchronization design (shared data, protection, deadlock and starvation
analysis) is described in the final report, section 3.
