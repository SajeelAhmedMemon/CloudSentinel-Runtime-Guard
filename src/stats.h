#ifndef STATS_H
#define STATS_H
#include <pthread.h>
#include "event.h"

#define RECENT_N 10

typedef struct {
    long by_type[EV_TYPE_COUNT];
    long by_sev[SEV_COUNT];
    long total;
    char recent[RECENT_N][200];     /* last alerts, newest at recent[0] */
    pthread_mutex_t lock;
} stats_t;

void stats_init(stats_t *s);
void stats_add(stats_t *s, const event_t *e);
void stats_snapshot(stats_t *s, stats_t *out);   /* consistent copy taken under the lock */
const char *sev_name(severity_t s);
const char *type_name(ev_type_t t);

#endif
