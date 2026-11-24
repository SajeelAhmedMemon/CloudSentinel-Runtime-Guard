#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include <sys/stat.h>
#include "common.h"
#include "rules.h"

atomic_int g_stop = 0, g_reload = 0, g_prod_done = 0, g_cons_done = 0;
evqueue_t g_events, g_report;
stats_t   g_stats;
sem_t     g_disk_sem;
int g_interval_ms = 1000, g_dashboard = 0, g_bench = 0, g_consumers = 3, g_consumer_delay_ms = 0;
int g_json = 0, g_use_inotify = 0, g_dashboard_text = 0;
time_t g_start_time;
static atomic_int bench_done = 0;

static void on_stop(int s)   { (void)s; g_stop = 1; }
static void on_reload(int s) { (void)s; g_reload = 1; }

static double now_sec(void) { return mono_ns() / 1e9; }

static void sleep_ms(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

/* ---------------- benchmark: push N fake events as fast as possible ---------------- */
static long bench_total = 0;
static void *bench_producer(void *arg) {
    (void)arg;
    tctx_init("bench");
    for (long i = 0; i < bench_total; i++) {
        snprintf(tctx.scratch, sizeof tctx.scratch, "fake event %ld", i);
        push_event(EV_FILE, i % 2 ? "FILE_MODIFIED" : "PROC_SUSPICIOUS");
    }
    bench_done = 1;
    tctx_done();
    return NULL;
}

/* ---------------- A4 latency test: how long until a file change is noticed? ---------------- */
#define MAX_TRIALS 1000
static int latency_trials = 0;
static double lat_ms[MAX_TRIALS];
static const char *probe_path = "/tmp/rg_latency_probe.txt";

static void *latency_tester(void *arg) {
    (void)arg;
    tctx_init("latency");
    unsigned seed = 12345;
    sleep_ms(700);                                    /* let the monitor take its baseline */
    for (int i = 0; i < latency_trials && !g_stop; i++) {
        int span = g_use_inotify ? 400 : (g_interval_ms > 0 ? g_interval_ms : 100);
        sleep_ms(100 + (int)(rand_r(&seed) % span));  /* random phase relative to the polling tick */
        int seq = g_detect_seq;
        long long t0 = mono_ns();
        FILE *f = fopen(probe_path, "a");             /* the "attack": modify the file */
        if (f) { fputc('x', f); fclose(f); }
        while (g_detect_seq == seq && mono_ns() - t0 < 8000000000LL) {
            struct timespec ts = { 0, 100000L };      /* 0.1 ms resolution */
            nanosleep(&ts, NULL);
        }
        lat_ms[i] = (g_detect_seq == seq) ? -1.0 : (double)(g_detect_ns - t0) / 1e6;
    }
    tctx_done();
    return NULL;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void print_latency(void) {
    double ok[MAX_TRIALS];
    int n = 0, failed = 0;
    for (int i = 0; i < latency_trials; i++) {
        if (lat_ms[i] < 0) failed++; else ok[n++] = lat_ms[i];
    }
    if (n == 0) { printf("latency: no detections\n"); return; }
    qsort(ok, n, sizeof ok[0], cmp_double);
    double sum = 0;
    for (int i = 0; i < n; i++) sum += ok[i];
    int p95 = (int)(0.95 * n + 0.999999) - 1;
    if (p95 < 0) p95 = 0;
    printf("latency: mode=%s interval=%d trials=%d avg=%.2f min=%.2f p95=%.2f max=%.2f failed=%d\n",
           g_use_inotify ? "inotify" : "poll", g_use_inotify ? 0 : g_interval_ms, n,
           sum / n, ok[0], ok[p95], ok[n - 1], failed);
}

/* ---------------- A5: JSON summary written at shutdown ---------------- */
static void write_summary_json(void) {
    mkdir("logs", 0755);
    FILE *f = fopen("logs/summary.json", "w");
    if (!f) return;
    char iso[40];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(iso, sizeof iso, "%Y-%m-%dT%H:%M:%S%z", &tm);
    fprintf(f, "{\n  \"generated\": \"%s\",\n  \"uptime_seconds\": %ld,\n", iso, (long)(now - g_start_time));
    fprintf(f, "  \"settings\": {\"consumers\": %d, \"queue_capacity\": %d, \"interval_ms\": %d, \"file_monitor\": \"%s\"},\n",
            g_consumers, g_events.cap, g_interval_ms, g_use_inotify ? "inotify" : "polling");
    fprintf(f, "  \"total_events\": %ld,\n", g_stats.total);
    fprintf(f, "  \"by_type\": {\"PROCESS\": %ld, \"FILE\": %ld, \"RESOURCE\": %ld},\n",
            g_stats.by_type[EV_PROCESS], g_stats.by_type[EV_FILE], g_stats.by_type[EV_RESOURCE]);
    fprintf(f, "  \"by_severity\": {\"LOW\": %ld, \"MEDIUM\": %ld, \"HIGH\": %ld, \"CRITICAL\": %ld},\n",
            g_stats.by_sev[SEV_LOW], g_stats.by_sev[SEV_MEDIUM], g_stats.by_sev[SEV_HIGH], g_stats.by_sev[SEV_CRITICAL]);
    fprintf(f, "  \"threads\": [");
    int nthr = g_nthr < MAX_THR ? g_nthr : MAX_THR, first = 1;
    for (int i = 0; i < nthr; i++) {
        if (g_thr[i].alive == 0) continue;
        fprintf(f, "%s{\"name\": \"%s\", \"events\": %ld}", first ? "" : ", ", g_thr[i].name, (long)g_thr[i].count);
        first = 0;
    }
    fprintf(f, "]\n}\n");
    fclose(f);
}

static void usage(const char *p) {
    printf("Usage: %s [options]\n"
           "  --watch PATH      file to monitor (repeatable; default ~/rgtest/*)\n"
           "  --proc NAME       extra process name to watch (repeatable)\n"
           "  --rules FILE      rules file (default rules.conf), alias --config\n"
           "  --consumers N     consumer threads (default 3)\n"
           "  --queue N         queue capacity (default 16)\n"
           "  --interval MS     polling interval (default 1000)\n"
           "  --inotify         file monitor uses inotify instead of polling\n"
           "  --cpu PCT --mem PCT   resource thresholds (default 80 / 90)\n"
           "  --duration SEC    stop automatically after SEC seconds\n"
           "  --dashboard       live ncurses dashboard (q quits); text fallback if not a terminal\n"
           "  --dashboard-text  force the plain-text dashboard\n"
           "  --json            also write logs/events.jsonl and logs/summary.json\n"
           "  --bench N         benchmark: push N fake events and report throughput\n"
           "  --latency N       measure detection latency over N file changes (A4)\n"
           "  --consumer-delay MS  make every consumer slow (testing)\n", p);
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
        else if (!strcmp(argv[i], "--latency") && i + 1 < argc)   { g_bench = 1; latency_trials = atoi(argv[++i]); }
        else if (!strcmp(argv[i], "--dashboard"))                 g_dashboard = 1;
        else if (!strcmp(argv[i], "--dashboard-text"))            { g_dashboard = 1; g_dashboard_text = 1; }
        else if (!strcmp(argv[i], "--inotify"))                   g_use_inotify = 1;
        else if (!strcmp(argv[i], "--json"))                      g_json = 1;
        else { usage(argv[0]); return 1; }
    }
    if (consumers < 1) consumers = 1;
    if (consumers > 64) consumers = 64;
    if (qcap < 1) qcap = 1;
    if (latency_trials > MAX_TRIALS) latency_trials = MAX_TRIALS;
    g_consumers = consumers;
    g_start_time = time(NULL);

    if (latency_trials > 0) {                         /* latency mode watches only its own probe file */
        FILE *f = fopen(probe_path, "w");
        if (f) { fputs("probe\n", f); fclose(f); }
        file_monitor_add(probe_path);
    } else if (!g_bench && nwatch == 0) {             /* default test files */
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

    pthread_t writer, dash, prod[3], cons[64], aux;
    int ids[64];
    int nprod = 0;
    double t0 = now_sec();
    int reloads = 0;

    pthread_create(&writer, NULL, writer_thread, NULL);
    for (int i = 0; i < consumers; i++) { ids[i] = i + 1; pthread_create(&cons[i], NULL, consumer_thread, &ids[i]); }
    int has_dash = g_dashboard && !g_bench;
    if (has_dash) pthread_create(&dash, NULL, dashboard_thread, NULL);

    if (latency_trials > 0) {
        pthread_create(&prod[0], NULL, file_monitor, NULL);
        nprod = 1;
        pthread_create(&aux, NULL, latency_tester, NULL);
        pthread_join(aux, NULL);
        g_stop = 1;
    } else if (g_bench) {
        pthread_create(&aux, NULL, bench_producer, NULL);
        while (!bench_done) {                         /* main thread still serves SIGHUP under load */
            nap(50);
            if (g_reload) { g_reload = 0; rules_load(rules_path); reloads++; }
        }
        pthread_join(aux, NULL);
    } else {
        pthread_create(&prod[0], NULL, file_monitor, NULL);
        pthread_create(&prod[1], NULL, proc_monitor, NULL);
        pthread_create(&prod[2], NULL, res_monitor, NULL);
        nprod = 3;
        if (!has_dash)
            printf("RuntimeGuard running (%d consumers, queue %d, files: %s). Ctrl+C to stop.\n",
                   consumers, qcap, g_use_inotify ? "inotify" : "polling");

        /* main thread: wait for Ctrl+C / q, handle SIGHUP reloads */
        while (!g_stop) {
            nap(100);
            if (g_reload) {
                g_reload = 0;
                int n = rules_load(rules_path);
                if (!has_dash) printf("[main] SIGHUP: reloaded rules (%d rules)\n", n);
            }
            if (duration > 0 && now_sec() - t0 >= duration) g_stop = 1;
        }
    }
    for (int i = 0; i < nprod; i++) pthread_join(prod[i], NULL);

    /* orderly shutdown: producers -> consumers -> writer, each drains its queue first */
    g_prod_done = 1;
    for (int i = 0; i < consumers; i++) pthread_join(cons[i], NULL);
    g_cons_done = 1;
    pthread_join(writer, NULL);
    g_stop = 1;
    if (has_dash) pthread_join(dash, NULL);
    double elapsed = now_sec() - t0;

    if (latency_trials > 0) {
        print_latency();
    } else if (g_bench) {
        printf("bench: consumers=%d queue=%d generated=%ld counted=%ld time=%.3fs throughput=%.0f ev/s reloads=%d\n",
               consumers, qcap, bench_total, g_stats.total, elapsed, bench_total / elapsed, reloads);
    } else {
        printf("\n=== Summary ===\nTotal events: %ld\n", g_stats.total);
        printf("PROCESS=%ld FILE=%ld RESOURCE=%ld\n",
               g_stats.by_type[EV_PROCESS], g_stats.by_type[EV_FILE], g_stats.by_type[EV_RESOURCE]);
        printf("LOW=%ld MEDIUM=%ld HIGH=%ld CRITICAL=%ld\n",
               g_stats.by_sev[SEV_LOW], g_stats.by_sev[SEV_MEDIUM], g_stats.by_sev[SEV_HIGH], g_stats.by_sev[SEV_CRITICAL]);
        if (g_json) { write_summary_json(); printf("JSON report: logs/events.jsonl, logs/summary.json\n"); }
    }

    q_destroy(&g_events);
    q_destroy(&g_report);
    pthread_mutex_destroy(&g_stats.lock);
    rules_destroy();
    sem_destroy(&g_disk_sem);
    return 0;
}
