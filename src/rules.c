#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include "rules.h"

#define MAX_RULES 64

typedef struct { char kind[24]; severity_t sev; char action[96]; } rule_t;

static rule_t rules[MAX_RULES];
static int nrules = 0;
static pthread_rwlock_t rules_lock;

/* Writer-preferring rwlock: once a reload is waiting, new readers queue behind it,
   so continuous readers (consumers) cannot starve the reload. */
void rules_init(void) {
    pthread_rwlockattr_t a;
    pthread_rwlockattr_init(&a);
    pthread_rwlockattr_setkind_np(&a, PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP);
    pthread_rwlock_init(&rules_lock, &a);
    pthread_rwlockattr_destroy(&a);
}
void rules_destroy(void) { pthread_rwlock_destroy(&rules_lock); }

static int parse_sev(const char *s, severity_t *out) {
    if (!strcmp(s, "LOW"))      { *out = SEV_LOW;      return 0; }
    if (!strcmp(s, "MEDIUM"))   { *out = SEV_MEDIUM;   return 0; }
    if (!strcmp(s, "HIGH"))     { *out = SEV_HIGH;     return 0; }
    if (!strcmp(s, "CRITICAL")) { *out = SEV_CRITICAL; return 0; }
    return -1;
}

/* Format of each line:  KIND SEVERITY recommended action text...   ('#' = comment) */
int rules_load(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    rule_t tmp[MAX_RULES];
    int n = 0;
    char line[256];
    while (n < MAX_RULES && fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        char kind[24], sev[16], action[96] = "";
        int got = sscanf(line, "%23s %15s %95[^\n]", kind, sev, action);
        severity_t s;
        if (got < 2 || parse_sev(sev, &s) != 0) continue;   /* skip malformed lines */
        snprintf(tmp[n].kind, sizeof tmp[n].kind, "%s", kind);
        tmp[n].sev = s;
        snprintf(tmp[n].action, sizeof tmp[n].action, "%s", action);
        n++;
    }
    fclose(f);

    pthread_rwlock_wrlock(&rules_lock);     /* exclusive: no consumer reads while we swap */
    memcpy(rules, tmp, sizeof(rule_t) * n);
    nrules = n;
    pthread_rwlock_unlock(&rules_lock);
    return n;
}

void rules_apply(event_t *e) {
    e->sev = SEV_LOW;
    snprintf(e->action, sizeof e->action, "Review this event");
    pthread_rwlock_rdlock(&rules_lock);     /* shared: many consumers can read at once */
    for (int i = 0; i < nrules; i++) {
        if (!strcmp(rules[i].kind, e->kind)) {
            e->sev = rules[i].sev;
            snprintf(e->action, sizeof e->action, "%s", rules[i].action);
            break;
        }
    }
    pthread_rwlock_unlock(&rules_lock);
}

void rules_free(void) { /* static storage: nothing to free */ }
