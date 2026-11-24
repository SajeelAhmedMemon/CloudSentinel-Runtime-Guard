#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/inotify.h>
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

/* Compare one file with its baseline and raise events for every difference. */
static void check_file(watch_t *w) {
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
            g_detect_ns = mono_ns();            /* A4: remember WHEN the change was noticed */
            g_detect_seq++;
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

static void check_all(void) {
    for (int i = 0; i < nfiles; i++) check_file(&files[i]);
}

/* ---- mode 1: polling. Detection latency is up to one interval. ---- */
static void run_polling(void) {
    while (!g_stop) {
        nap(g_interval_ms);
        if (g_stop) break;
        check_all();
    }
}

/* ---- mode 2: inotify. The kernel tells us the moment something changes. ----
   We watch the parent DIRECTORY (not the file) so that editors which replace a file
   by renaming a new one over it are still noticed. The comparison itself is the same
   idempotent check_file(), so duplicate kernel events never cause duplicate alerts. */
static int is_watched_name(const char *name) {
    for (int i = 0; i < nfiles; i++) {
        const char *slash = strrchr(files[i].path, '/');
        const char *base = slash ? slash + 1 : files[i].path;
        if (!strcmp(base, name)) return 1;
    }
    return 0;
}

static void run_inotify(void) {
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[%s] inotify_init1 failed (%s), falling back to polling\n",
                tctx.name, strerror(errno));
        run_polling();
        return;
    }
    char dirs[MAX_FILES][256];
    int ndirs = 0;
    for (int i = 0; i < nfiles; i++) {
        char dir[256];
        snprintf(dir, sizeof dir, "%s", files[i].path);
        char *slash = strrchr(dir, '/');
        if (slash == dir) dir[1] = '\0'; else if (slash) *slash = '\0'; else snprintf(dir, sizeof dir, ".");
        int seen = 0;
        for (int j = 0; j < ndirs; j++) if (!strcmp(dirs[j], dir)) seen = 1;
        if (seen) continue;
        snprintf(dirs[ndirs++], sizeof dirs[0], "%s", dir);
        inotify_add_watch(fd, dir, IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_CREATE |
                                   IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO);
    }

    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    while (!g_stop) {
        struct pollfd p = { fd, POLLIN, 0 };
        int r = poll(&p, 1, 100);                 /* wake every 100 ms to notice g_stop */
        if (r <= 0 || !(p.revents & POLLIN)) continue;
        int relevant = 0;
        ssize_t n;
        while ((n = read(fd, buf, sizeof buf)) > 0) {
            for (char *ptr = buf; ptr < buf + n; ) {
                struct inotify_event *ev = (struct inotify_event *)ptr;
                if (ev->len > 0 && is_watched_name(ev->name)) relevant = 1;
                ptr += sizeof(struct inotify_event) + ev->len;
            }
        }
        if (relevant) check_all();
    }
    close(fd);
}

void *file_monitor(void *arg) {
    (void)arg;
    tctx_init("file-mon");

    for (int i = 0; i < nfiles; i++)               /* baseline: remember the "good" state */
        files[i].exists = snapshot(&files[i]);

    if (g_use_inotify) run_inotify(); else run_polling();

    tctx_done();
    fprintf(stderr, "[%s] stopped, produced %ld events\n", tctx.name, tctx.count);
    return NULL;
}
