#include <stdlib.h>
#include <errno.h>
#include <time.h>
#include "queue.h"

/* Wait on a semaphore with an optional timeout in milliseconds. */
static int sem_get(sem_t *s, int ms) {
    if (ms < 0) {
        while (sem_wait(s) == -1 && errno == EINTR) { }
        return 0;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += (long)ms * 1000000L;
    ts.tv_sec  += ts.tv_nsec / 1000000000L;
    ts.tv_nsec %= 1000000000L;
    int r;
    while ((r = sem_timedwait(s, &ts)) == -1 && errno == EINTR) { }
    return r;                         /* 0 = got it, -1 = timed out */
}

int q_init(evqueue_t *q, int cap) {
    q->buf = malloc(sizeof(event_t) * cap);
    if (!q->buf) return -1;
    q->cap = cap;
    q->head = q->tail = 0;
    pthread_mutex_init(&q->lock, NULL);
    sem_init(&q->empty, 0, cap);      /* all slots free  */
    sem_init(&q->full,  0, 0);        /* nothing to read */
    return 0;
}

void q_destroy(evqueue_t *q) {
    sem_destroy(&q->empty);
    sem_destroy(&q->full);
    pthread_mutex_destroy(&q->lock);
    free(q->buf);
}

int q_push(evqueue_t *q, const event_t *e, int ms) {
    if (sem_get(&q->empty, ms) != 0) return -1;   /* 1. wait for a free slot */
    pthread_mutex_lock(&q->lock);                 /* 2. lock briefly         */
    q->buf[q->tail] = *e;
    q->tail = (q->tail + 1) % q->cap;
    pthread_mutex_unlock(&q->lock);               /* 3. unlock               */
    sem_post(&q->full);                           /* 4. announce an item     */
    return 0;
}

int q_pop(evqueue_t *q, event_t *out, int ms) {
    if (sem_get(&q->full, ms) != 0) return -1;
    pthread_mutex_lock(&q->lock);
    *out = q->buf[q->head];
    q->head = (q->head + 1) % q->cap;
    pthread_mutex_unlock(&q->lock);
    sem_post(&q->empty);
    return 0;
}

int q_depth(evqueue_t *q) {
    int v;
    sem_getvalue(&q->full, &v);
    return v;
}
