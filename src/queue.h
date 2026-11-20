#ifndef QUEUE_H
#define QUEUE_H
#include <pthread.h>
#include <semaphore.h>
#include "event.h"

typedef struct {
    event_t *buf;
    int cap, head, tail;
    pthread_mutex_t lock;
    sem_t empty;   /* free slots   */
    sem_t full;    /* filled slots */
} evqueue_t;

int  q_init(evqueue_t *q, int cap);
void q_destroy(evqueue_t *q);
/* ms < 0 means wait forever. Return 0 on success, -1 on timeout. */
int  q_push(evqueue_t *q, const event_t *e, int ms);
int  q_pop(evqueue_t *q, event_t *out, int ms);
int  q_depth(evqueue_t *q);

#endif
