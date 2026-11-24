#include <stdio.h>
#include <string.h>
#include <time.h>
#include "common.h"

__thread tctx_t tctx;
static __thread int tslot = -1;
thrslot_t g_thr[MAX_THR];
atomic_int g_nthr = 0;
atomic_llong g_detect_ns = 0;
atomic_int g_detect_seq = 0;

long long mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

void tctx_init(const char *name) {
    snprintf(tctx.name, sizeof tctx.name, "%s", name);
    tctx.count = 0;
    tctx.scratch[0] = '\0';
    int i = atomic_fetch_add(&g_nthr, 1);
    if (i < MAX_THR) {                       /* fill the slot first, publish it last */
        snprintf(g_thr[i].name, sizeof g_thr[i].name, "%s", name);
        atomic_store(&g_thr[i].count, 0);
        atomic_store(&g_thr[i].alive, 1);
        tslot = i;
    }
}

void tctx_bump(void) {
    tctx.count++;
    if (tslot >= 0) atomic_fetch_add(&g_thr[tslot].count, 1);
}

void tctx_done(void) {
    if (tslot >= 0) atomic_store(&g_thr[tslot].alive, 2);
}

/* Sleep in 100 ms slices so a Ctrl+C is noticed quickly. */
void nap(int ms) {
    while (ms > 0 && !g_stop) {
        int slice = ms > 100 ? 100 : ms;
        struct timespec ts = { 0, (long)slice * 1000000L };
        nanosleep(&ts, NULL);
        ms -= slice;
    }
}

void push_event(ev_type_t type, const char *kind) {
    event_t e;
    memset(&e, 0, sizeof e);
    e.ts = time(NULL);
    e.type = type;
    snprintf(e.source, sizeof e.source, "%s", tctx.name);
    snprintf(e.kind, sizeof e.kind, "%s", kind);
    snprintf(e.evidence, sizeof e.evidence, "%s", tctx.scratch);
    while (!g_stop) {                       /* retry on timeout so we can notice shutdown */
        if (q_push(&g_events, &e, 200) == 0) { tctx_bump(); return; }
    }
}
