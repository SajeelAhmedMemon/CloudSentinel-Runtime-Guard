# CloudSentinel RuntimeGuard

A multithreaded runtime security monitor for Linux, written in C with POSIX
threads, semaphores, mutexes and a reader-writer lock.
Course project for CS-2006 Operating Systems.

## Build
    sudo apt install build-essential libssl-dev
    make

## Run
    mkdir -p ~/rgtest; echo v1 > ~/rgtest/secret.txt; echo v1 > ~/rgtest/app.conf
    ./runtimeguard --dashboard

Options: --watch PATH, --proc NAME, --rules FILE, --consumers N, --queue N,
--interval MS, --cpu PCT, --mem PCT, --duration SEC, --dashboard, --bench N

## Reload rules while running
    pkill -HUP runtimeguard

## Tests and benchmarks
    gcc -Wall -g -pthread -Isrc tests/queue_test.c src/queue.c -o queue_test && ./queue_test
    make tsan && ./runtimeguard_tsan --duration 5
    ./bench.sh 200000
