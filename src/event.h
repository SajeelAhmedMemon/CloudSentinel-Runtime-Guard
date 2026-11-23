#ifndef EVENT_H
#define EVENT_H
#include <time.h>

typedef enum { EV_PROCESS, EV_FILE, EV_RESOURCE, EV_TYPE_COUNT } ev_type_t;
typedef enum { SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL, SEV_COUNT } severity_t;

typedef struct {
    time_t     ts;
    ev_type_t  type;
    severity_t sev;          /* set by the rule engine (consumer) */
    char       source[32];   /* producer thread name */
    char       kind[24];     /* e.g. FILE_MODIFIED (used to look up a rule) */
    char       evidence[256];
    char       action[96];   /* recommended step, set by the rule engine */
} event_t;

#endif
