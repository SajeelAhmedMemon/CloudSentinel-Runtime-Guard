#include <stdio.h>
#include <pthread.h>
#include <openssl/evp.h>
#include <ncurses.h>

static void *worker(void *arg) {
    (void)arg;
    printf("hello from a thread\n");
    return NULL;
}

int main(void) {
    pthread_t t;
    pthread_create(&t, NULL, worker, NULL);
    pthread_join(t, NULL);

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_MD_CTX_free(ctx);

    printf("ncurses version: %s\n", curses_version());
    printf("toolchain OK\n");
    return 0;
}
