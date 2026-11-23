#include <stdio.h>
#include <string.h>
#include "stats.h"

static const char *SEV[]  = { "LOW", "MEDIUM", "HIGH", "CRITICAL" };
static const char *TYPE[] = { "PROCESS", "FILE", "RESOURCE" };
const char *sev_name(severity_t s)  { return SEV[s]; }
const char *type_name(ev_type_t t)  { return TYPE[t]; }

void stats_init(stats_t *s) {
    memset(s, 0, sizeof *s);
    pthread_mutex_init(&s->lock, NULL);
}

/* Compile with -DNO_LOCK to REMOVE the mutex: that is the race condition demo. */
void stats_add(stats_t *s, const event_t *e) {
#ifndef NO_LOCK
    pthread_mutex_lock(&s->lock);
#endif
    s->by_type[e->type]++;
    s->by_sev[e->sev]++;
    s->total++;
    memmove(s->recent[1], s->recent[0], sizeof s->recent[0] * (RECENT_N - 1));
    snprintf(s->recent[0], sizeof s->recent[0], "%s %-8s %.150s",
             sev_name(e->sev), type_name(e->type), e->evidence);
#ifndef NO_LOCK
    pthread_mutex_unlock(&s->lock);
#endif
}

void stats_snapshot(stats_t *s, stats_t *out) {
    pthread_mutex_lock(&s->lock);
    memcpy(out->by_type, s->by_type, sizeof s->by_type);
    memcpy(out->by_sev,  s->by_sev,  sizeof s->by_sev);
    memcpy(out->recent,  s->recent,  sizeof s->recent);
    out->total = s->total;
    pthread_mutex_unlock(&s->lock);
}
