#ifndef RULES_H
#define RULES_H
#include "event.h"

void rules_init(void);              /* call once before any thread starts */
void rules_destroy(void);
int  rules_load(const char *path);   /* returns number of rules, or -1 on error */
void rules_apply(event_t *e);        /* sets e->sev and e->action               */
void rules_free(void);

#endif
