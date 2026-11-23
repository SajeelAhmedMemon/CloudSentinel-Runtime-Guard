#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include "common.h"
#include "rules.h"

/* Consumer: take an event, let the rules decide its severity, count it, pass it on. */
void *consumer_thread(void *arg) {
    int id = *(int *)arg;
    char name[16];
    snprintf(name, sizeof name, "consumer-%d", id);
    tctx_init(name);

    event_t e;
    for (;;) {
        if (q_pop(&g_events, &e, 200) != 0) {          /* timed out: queue is empty */
            if (g_prod_done) break;                    /* producers finished -> we are done */
            continue;
        }
        if (g_consumer_delay_ms > 0) {                 /* test option: simulate a slow consumer */
            struct timespec d = { 0, (long)g_consumer_delay_ms * 1000000L };
            nanosleep(&d, NULL);
        }
        rules_apply(&e);
        stats_add(&g_stats, &e);
        q_push(&g_report, &e, -1);
        tctx.count++;
    }
    fprintf(stderr, "[%s] stopped, handled %ld events\n", tctx.name, tctx.count);
    return NULL;
}

/* Writer: the ONLY thread that touches the log files, so lines never get mixed up. */
void *writer_thread(void *arg) {
    (void)arg;
    tctx_init("writer");

    FILE *log = NULL, *csv = NULL;
    if (!g_bench) {
        mkdir("logs", 0755);
        log = fopen("logs/runtimeguard.log", "a");
        csv = fopen("logs/events.csv", "a");
        if (csv && ftell(csv) == 0)
            fprintf(csv, "timestamp,type,severity,kind,evidence,recommended_action\n");
    }

    event_t e;
    for (;;) {
        if (q_pop(&g_report, &e, 200) != 0) {
            if (g_cons_done) break;
            continue;
        }
        tctx.count++;
        if (g_bench) continue;                         /* benchmark: discard output */

        char when[32];
        struct tm tm;
        localtime_r(&e.ts, &tm);
        strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", &tm);

        /* build one line in the thread-local scratch buffer */
        snprintf(tctx.scratch, sizeof tctx.scratch, "%s | %-8s | %-8s | %s | %.150s",
                 when, sev_name(e.sev), type_name(e.type), e.kind, e.evidence);
        if (log) { fprintf(log, "%s\n", tctx.scratch); fflush(log); }
        if (csv) {
            for (char *p = e.evidence; *p; p++) if (*p == '"' || *p == ',') *p = ';';
            fprintf(csv, "%s,%s,%s,%s,%s,%s\n", when, type_name(e.type),
                    sev_name(e.sev), e.kind, e.evidence, e.action);
            fflush(csv);
        }
        if (!g_dashboard)
            printf("[ALERT] %s\n        -> %s\n", tctx.scratch, e.action);
        fflush(stdout);
    }
    if (log) fclose(log);
    if (csv) fclose(csv);
    fprintf(stderr, "[%s] stopped, wrote %ld events\n", tctx.name, tctx.count);
    return NULL;
}

/* Text dashboard: redraws every second from a consistent snapshot of the stats. */
void *dashboard_thread(void *arg) {
    (void)arg;
    tctx_init("dashboard");
    while (!g_stop) {
        stats_t s;
        stats_snapshot(&g_stats, &s);              /* lock only while copying, then draw */
        printf("\033[H\033[2J");
        printf("=== CloudSentinel RuntimeGuard ===  (Ctrl+C to stop)\n\n");
        printf("Threads      : file-mon, proc-mon, res-mon (producers) | %d consumers | writer | dashboard  [%s]\n",
               g_consumers, g_stop ? "STOPPING" : "RUNNING");
        printf("Queue        : %d / %d filled\n", q_depth(&g_events), g_events.cap);
        printf("System       : CPU %d%%   memory %d%%\n", (int)g_sys_cpu, (int)g_sys_mem);
        printf("Total events : %ld\n", s.total);
        printf("By type      : PROCESS=%ld  FILE=%ld  RESOURCE=%ld\n",
               s.by_type[EV_PROCESS], s.by_type[EV_FILE], s.by_type[EV_RESOURCE]);
        printf("By severity  : LOW=%ld  MEDIUM=%ld  HIGH=%ld  CRITICAL=%ld\n\n",
               s.by_sev[SEV_LOW], s.by_sev[SEV_MEDIUM], s.by_sev[SEV_HIGH], s.by_sev[SEV_CRITICAL]);
        procinfo_t pi[16];
        int np = proc_snapshot(pi, 16);
        printf("Watched processes running: %d\n", np);
        for (int i = 0; i < np; i++)
            printf("  pid %-7d %-12s CPU %5.1f%%  mem %ld kB\n", pi[i].pid, pi[i].name, pi[i].cpu, pi[i].rss_kb);
        printf("\nLast %d alerts:\n", RECENT_N);
        for (int i = 0; i < RECENT_N; i++)
            if (s.recent[i][0]) printf("  %s\n", s.recent[i]);
        fflush(stdout);
        nap(1000);
    }
    return NULL;
}
