#include <stdio.h>
#include <string.h>
#include <time.h>
#include "common.h"

__thread tctx_t tctx;

void tctx_init(const char *name) {
    snprintf(tctx.name, sizeof tctx.name, "%s", name);
    tctx.count = 0;
    tctx.scratch[0] = '\0';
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
        if (q_push(&g_events, &e, 200) == 0) { tctx.count++; return; }
    }
}
