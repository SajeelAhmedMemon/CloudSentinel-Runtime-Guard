#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <openssl/evp.h>
#include "common.h"

#define MAX_FILES 16

typedef struct {
    char   path[256];
    char   hash[65];
    mode_t mode;
    int    exists;
} watch_t;

static watch_t files[MAX_FILES];
static int nfiles = 0;

void file_monitor_add(const char *path) {
    if (nfiles >= MAX_FILES) return;
    snprintf(files[nfiles].path, sizeof files[nfiles].path, "%s", path);
    nfiles++;
}

/* SHA-256 of a file as 64 hex chars. The semaphore limits concurrent disk reads. */
static int sha256_file(const char *path, char out[65]) {
    sem_wait(&g_disk_sem);
    FILE *f = fopen(path, "rb");
    if (!f) { sem_post(&g_disk_sem); return -1; }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    unsigned char buf[4096], md[EVP_MAX_MD_SIZE];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        EVP_DigestUpdate(ctx, buf, n);
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx, md, &len);
    EVP_MD_CTX_free(ctx);
    fclose(f);
    sem_post(&g_disk_sem);
    for (unsigned i = 0; i < len; i++) sprintf(out + 2 * i, "%02x", md[i]);
    out[2 * len] = '\0';
    return 0;
}

/* Read the current state of one file into w. Returns 1 if it exists. */
static int snapshot(watch_t *w) {
    struct stat st;
    if (stat(w->path, &st) != 0) return 0;
    w->mode = st.st_mode & 07777;
    if (sha256_file(w->path, w->hash) != 0) return 0;
    return 1;
}

void *file_monitor(void *arg) {
    (void)arg;
    tctx_init("file-mon");

    for (int i = 0; i < nfiles; i++)               /* baseline: remember the "good" state */
        files[i].exists = snapshot(&files[i]);

    while (!g_stop) {
        nap(g_interval_ms);
        if (g_stop) break;
        for (int i = 0; i < nfiles; i++) {
            watch_t *w = &files[i];
            watch_t now;
            memcpy(&now, w, sizeof now);
            int exists = snapshot(&now);

            if (w->exists && !exists) {
                snprintf(tctx.scratch, sizeof tctx.scratch, "file deleted: %.200s", w->path);
                push_event(EV_FILE, "FILE_DELETED");
                w->exists = 0;
            } else if (!w->exists && exists) {
                snprintf(tctx.scratch, sizeof tctx.scratch, "file (re)created: %.200s", w->path);
                push_event(EV_FILE, "FILE_CREATED");
                memcpy(w, &now, sizeof *w);
                w->exists = 1;
            } else if (exists) {
                if (strcmp(w->hash, now.hash) != 0) {
                    snprintf(tctx.scratch, sizeof tctx.scratch,
                             "hash changed: %.200s (%.8s -> %.8s)", w->path, w->hash, now.hash);
                    push_event(EV_FILE, "FILE_MODIFIED");
                    snprintf(w->hash, sizeof w->hash, "%s", now.hash);
                }
                if (w->mode != now.mode) {
                    snprintf(tctx.scratch, sizeof tctx.scratch,
                             "permissions changed: %.200s (%04o -> %04o)", w->path,
                             (unsigned)w->mode, (unsigned)now.mode);
                    push_event(EV_FILE, "FILE_PERM_CHANGED");
                    w->mode = now.mode;
                }
            }
        }
    }
    fprintf(stderr, "[%s] stopped, produced %ld events\n", tctx.name, tctx.count);
    return NULL;
}
