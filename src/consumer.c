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
        tctx_bump();
    }
    tctx_done();
    fprintf(stderr, "[%s] stopped, handled %ld events\n", tctx.name, tctx.count);
    return NULL;
}

/* Write a C string as a JSON string: escape quotes, backslashes and control characters;
   bytes >= 0x80 become '?' so the output is always valid UTF-8 JSON. */
static void json_str(FILE *f, const char *s) {
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
            case '"':  fputs("\\\"", f); break;
            case '\\': fputs("\\\\", f); break;
            case '\n': fputs("\\n", f);  break;
            case '\r': fputs("\\r", f);  break;
            case '\t': fputs("\\t", f);  break;
            default:
                if (c < 0x20)       fprintf(f, "\\u%04x", c);
                else if (c >= 0x80) fputc('?', f);
                else                fputc(c, f);
        }
    }
    fputc('"', f);
}

/* Writer: the ONLY thread that touches the log files, so lines never get mixed up. */
void *writer_thread(void *arg) {
    (void)arg;
    tctx_init("writer");

    FILE *log = NULL, *csv = NULL, *js = NULL;
    if (!g_bench) {
        mkdir("logs", 0755);
        log = fopen("logs/runtimeguard.log", "a");
        csv = fopen("logs/events.csv", "a");
        if (csv && ftell(csv) == 0)
            fprintf(csv, "timestamp,type,severity,kind,evidence,recommended_action\n");
        if (g_json) js = fopen("logs/events.jsonl", "a");   /* JSON Lines: one object per line */
    }

    event_t e;
    for (;;) {
        if (q_pop(&g_report, &e, 200) != 0) {
            if (g_cons_done) break;
            continue;
        }
        tctx_bump();
        if (g_bench) continue;                         /* benchmark: discard output */

        char when[32], iso[40];
        struct tm tm;
        localtime_r(&e.ts, &tm);
        strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", &tm);
        strftime(iso, sizeof iso, "%Y-%m-%dT%H:%M:%S%z", &tm);

        /* build one line in the thread-local scratch buffer */
        snprintf(tctx.scratch, sizeof tctx.scratch, "%s | %-8s | %-8s | %s | %.150s",
                 when, sev_name(e.sev), type_name(e.type), e.kind, e.evidence);
        if (log) { fprintf(log, "%s\n", tctx.scratch); fflush(log); }

        if (js) {                                      /* JSON first: it needs the original text */
            fputs("{\"timestamp\":", js);   json_str(js, iso);
            fputs(",\"type\":", js);        json_str(js, type_name(e.type));
            fputs(",\"severity\":", js);    json_str(js, sev_name(e.sev));
            fputs(",\"kind\":", js);        json_str(js, e.kind);
            fputs(",\"source\":", js);      json_str(js, e.source);
            fputs(",\"evidence\":", js);    json_str(js, e.evidence);
            fputs(",\"recommended_action\":", js); json_str(js, e.action);
            fputs("}\n", js);
            fflush(js);
        }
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
    if (js)  fclose(js);
    tctx_done();
    fprintf(stderr, "[%s] stopped, wrote %ld events\n", tctx.name, tctx.count);
    return NULL;
}
