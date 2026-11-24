/* Counter race demo (A3, part 1).
 * Four threads each add 1 to a shared counter one million times.
 *   ./race_demo nolock   -> no protection: total is usually below 4,000,000
 *   ./race_demo mutex    -> pthread mutex: total is always 4,000,000
 * Build: gcc -O0 -pthread tests/race_demo.c -o race_demo
 * (-O0 keeps the compiler from turning the loop into one add; use 2+ cores.)
 */
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#define THREADS 4
#define ITERS   1000000L

static long counter;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int use_mutex;

static void *worker(void *arg) {
    (void)arg;
    for (long i = 0; i < ITERS; i++) {
        if (use_mutex) pthread_mutex_lock(&lock);
        counter++;                       /* load, add, store */
        if (use_mutex) pthread_mutex_unlock(&lock);
    }
    return NULL;
}

int main(int argc, char **argv) {
    use_mutex = (argc > 1 && strcmp(argv[1], "mutex") == 0);
    pthread_t t[THREADS];
    for (int i = 0; i < THREADS; i++) pthread_create(&t[i], NULL, worker, NULL);
    for (int i = 0; i < THREADS; i++) pthread_join(t[i], NULL);
    long expected = THREADS * ITERS;
    printf("mode=%s expected=%ld got=%ld lost=%ld\n",
           use_mutex ? "mutex" : "nolock", expected, counter, expected - counter);
    return 0;
}
