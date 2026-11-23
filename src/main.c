#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include "common.h"
#include "rules.h"

atomic_int g_stop = 0, g_reload = 0, g_prod_done = 0, g_cons_done = 0;
evqueue_t g_events, g_report;
stats_t   g_stats;
sem_t     g_disk_sem;
int g_interval_ms = 1000, g_dashboard = 0, g_bench = 0, g_consumers = 3, g_consumer_delay_ms = 0;
static atomic_int bench_done = 0;

static void on_stop(int s)   { (void)s; g_stop = 1; }
static void on_reload(int s) { (void)s; g_reload = 1; }

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Benchmark producer: pushes N fake events as fast as possible. */
static long bench_total = 0;
static void *bench_producer(void *arg) {
    (void)arg;
    tctx_init("bench");
    for (long i = 0; i < bench_total; i++) {
        snprintf(tctx.scratch, sizeof tctx.scratch, "fake event %ld", i);
        push_event(EV_FILE, i % 2 ? "FILE_MODIFIED" : "PROC_SUSPICIOUS");
    }
    bench_done = 1;
    return NULL;
}

static void usage(const char *p) {
    printf("Usage: %s [options]\n"
           "  --watch PATH      file to monitor (repeatable; default ~/rgtest/*)\n"
           "  --proc NAME       extra process name to watch (repeatable)\n"
           "  --rules FILE      rules file (default rules.conf), alias --config\n"
           "  --consumer-delay MS  make every consumer slow (testing)\n"
           "  --consumers N     consumer threads (default 3)\n"
           "  --queue N         queue capacity (default 16)\n"
           "  --interval MS     polling interval (default 1000)\n"
           "  --cpu PCT --mem PCT   resource thresholds (default 80 / 90)\n"
           "  --duration SEC    stop automatically after SEC seconds\n"
           "  --dashboard       show the live text dashboard\n"
           "  --bench N         benchmark: push N fake events and report throughput\n", p);
}

int main(int argc, char **argv) {
    int consumers = 3, qcap = 16, duration = 0, nwatch = 0;
    const char *rules_path = "rules.conf";

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--watch") && i + 1 < argc)      { file_monitor_add(argv[++i]); nwatch++; }
        else if (!strcmp(argv[i], "--proc") && i + 1 < argc)  proc_monitor_add(argv[++i]);
        else if ((!strcmp(argv[i], "--rules") || !strcmp(argv[i], "--config")) && i + 1 < argc) rules_path = argv[++i];
        else if (!strcmp(argv[i], "--consumer-delay") && i + 1 < argc) g_consumer_delay_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--consumers") && i + 1 < argc) consumers = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--queue") && i + 1 < argc)     qcap = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--interval") && i + 1 < argc)  g_interval_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--cpu") && i + 1 < argc)       g_cpu_threshold = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--mem") && i + 1 < argc)       g_mem_threshold = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc)  duration = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--bench") && i + 1 < argc)     { g_bench = 1; bench_total = atol(argv[++i]); }
        else if (!strcmp(argv[i], "--dashboard"))                 g_dashboard = 1;
        else { usage(argv[0]); return 1; }
    }
    if (consumers < 1) consumers = 1;
    if (qcap < 1) qcap = 1;
    if (consumers > 64) consumers = 64;
    g_consumers = consumers;

    if (!g_bench && nwatch == 0) {                    /* default test files */
        const char *home = getenv("HOME");
        char p[256];
        snprintf(p, sizeof p, "%s/rgtest/secret.txt", home ? home : ".");  file_monitor_add(p);
        snprintf(p, sizeof p, "%s/rgtest/app.conf",   home ? home : ".");  file_monitor_add(p);
    }

    /* signals: handlers only set flags (async-signal-safe) */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;   sigaction(SIGINT, &sa, NULL);  sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = on_reload; sigaction(SIGHUP, &sa, NULL);

    rules_init();
    int nr = rules_load(rules_path);
    if (nr < 0) fprintf(stderr, "warning: cannot read %s, all events will be LOW\n", rules_path);
    else if (!g_bench) printf("Loaded %d rules from %s\n", nr, rules_path);

    q_init(&g_events, qcap);
    q_init(&g_report, qcap);
    stats_init(&g_stats);
    sem_init(&g_disk_sem, 0, 2);                      /* at most 2 concurrent disk reads */

    pthread_t writer, dash, prod[3], cons[64], bench;
    int ids[64];
    if (consumers > 64) consumers = 64;
    double t0 = now_sec();
    int reloads = 0;

    pthread_create(&writer, NULL, writer_thread, NULL);
    for (int i = 0; i < consumers; i++) { ids[i] = i + 1; pthread_create(&cons[i], NULL, consumer_thread, &ids[i]); }
    if (g_dashboard && !g_bench) pthread_create(&dash, NULL, dashboard_thread, NULL);

    if (g_bench) {
        pthread_create(&bench, NULL, bench_producer, NULL);
        while (!bench_done) {                         /* main thread still serves SIGHUP under load */
            nap(50);
            if (g_reload) { g_reload = 0; rules_load(rules_path); reloads++; }
        }
        pthread_join(bench, NULL);
    } else {
        pthread_create(&prod[0], NULL, file_monitor, NULL);
        pthread_create(&prod[1], NULL, proc_monitor, NULL);
        pthread_create(&prod[2], NULL, res_monitor, NULL);
        printf("RuntimeGuard running (%d consumers, queue %d). Ctrl+C to stop.\n", consumers, qcap);

        /* main thread: wait for Ctrl+C, handle SIGHUP reloads */
        while (!g_stop) {
            nap(100);
            if (g_reload) {
                g_reload = 0;
                int n = rules_load(rules_path);
                printf("[main] SIGHUP: reloaded rules (%d rules)\n", n);
            }
            if (duration > 0 && now_sec() - t0 >= duration) g_stop = 1;
        }
        for (int i = 0; i < 3; i++) pthread_join(prod[i], NULL);
    }

    /* orderly shutdown: producers -> consumers -> writer, each drains its queue first */
    g_prod_done = 1;
    for (int i = 0; i < consumers; i++) pthread_join(cons[i], NULL);
    g_cons_done = 1;
    pthread_join(writer, NULL);
    g_stop = 1;
    if (g_dashboard && !g_bench) pthread_join(dash, NULL);
    double elapsed = now_sec() - t0;

    if (g_bench) {
        printf("bench: consumers=%d queue=%d generated=%ld counted=%ld time=%.3fs throughput=%.0f ev/s reloads=%d\n",
               consumers, qcap, bench_total, g_stats.total, elapsed, bench_total / elapsed, reloads);
    } else {
        printf("\n=== Summary ===\nTotal events: %ld\n", g_stats.total);
        printf("PROCESS=%ld FILE=%ld RESOURCE=%ld\n",
               g_stats.by_type[EV_PROCESS], g_stats.by_type[EV_FILE], g_stats.by_type[EV_RESOURCE]);
        printf("LOW=%ld MEDIUM=%ld HIGH=%ld CRITICAL=%ld\n",
               g_stats.by_sev[SEV_LOW], g_stats.by_sev[SEV_MEDIUM], g_stats.by_sev[SEV_HIGH], g_stats.by_sev[SEV_CRITICAL]);
    }

    q_destroy(&g_events);
    q_destroy(&g_report);
    pthread_mutex_destroy(&g_stats.lock);
    rules_destroy();
    sem_destroy(&g_disk_sem);
    return 0;
}
