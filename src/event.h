#ifndef EVENT_H
#define EVENT_H
#include <time.h>

typedef enum { EV_PROCESS, EV_FILE, EV_RESOURCE, EV_TYPE_COUNT } ev_type_t;
typedef enum { SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL, SEV_COUNT } severity_t;

typedef struct {
    time_t     ts;
    ev_type_t  type;
    severity_t sev;
    char       source[32];
    char       evidence[256];
} event_t;

#endif
