#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "queue.h"

#define PRODUCERS 8
#define PER_PROD  1000
#define CONSUMERS 2

static evqueue_t q;
static int seen[PRODUCERS][PER_PROD];
static pthread_mutex_t seen_lock = PTHREAD_MUTEX_INITIALIZER;

static void *producer(void *arg) {
    int id = *(int *)arg;
    for (int i = 0; i < PER_PROD; i++) {
        event_t e;
        memset(&e, 0, sizeof e);
        e.type = EV_PROCESS;
        e.ts = i;                               /* sequence number */
        snprintf(e.source, sizeof e.source, "%d", id);
        q_push(&q, &e, -1);
    }
    return NULL;
}

static void *consumer(void *arg) {
    (void)arg;
    event_t e;
    for (;;) {
        q_pop(&q, &e, -1);
        if (e.type == EV_TYPE_COUNT) break;     /* sentinel: stop */
        int id = atoi(e.source);
        pthread_mutex_lock(&seen_lock);
        seen[id][e.ts]++;
        pthread_mutex_unlock(&seen_lock);
    }
    return NULL;
}

int main(void) {
    q_init(&q, 4);
    pthread_t p[PRODUCERS], c[CONSUMERS];
    int ids[PRODUCERS];

    for (int i = 0; i < CONSUMERS; i++) pthread_create(&c[i], NULL, consumer, NULL);
    for (int i = 0; i < PRODUCERS; i++) { ids[i] = i; pthread_create(&p[i], NULL, producer, &ids[i]); }

    for (int i = 0; i < PRODUCERS; i++) pthread_join(p[i], NULL);

    event_t stop; memset(&stop, 0, sizeof stop); stop.type = EV_TYPE_COUNT;
    for (int i = 0; i < CONSUMERS; i++) q_push(&q, &stop, -1);   /* one sentinel each */
    for (int i = 0; i < CONSUMERS; i++) pthread_join(c[i], NULL);

    int bad = 0;
    for (int i = 0; i < PRODUCERS; i++)
        for (int j = 0; j < PER_PROD; j++)
            if (seen[i][j] != 1) bad++;

    printf("%s: %d events wrong (lost or duplicated)\n", bad ? "FAIL" : "PASS", bad);
    q_destroy(&q);
    return bad != 0;
}
