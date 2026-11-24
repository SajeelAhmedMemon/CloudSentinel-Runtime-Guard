#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <dirent.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include "common.h"

#define MAX_PID   4194304          /* Linux default pid_max on 64-bit */
#define MAX_WATCH 32
#define MAX_TRACK 32

static char watch[MAX_WATCH][32] = { "nc", "ncat", "netcat", "nmap", "hydra",
                                     "john", "xmrig", "evilproc" };
static int nwatch = 8;

static unsigned char known[MAX_PID / 8];     /* bitmap: PIDs seen in the previous scan */
static unsigned char cur[MAX_PID / 8];       /* bitmap: PIDs seen in this scan         */
#define BIT_GET(a, i) ((a)[(i) >> 3] &  (1u << ((i) & 7)))
#define BIT_SET(a, i) ((a)[(i) >> 3] |= (1u << ((i) & 7)))

/* Table of watched processes that are running right now (shared with the dashboard). */
typedef struct { procinfo_t info; unsigned long long ticks; } track_t;
static track_t table[MAX_TRACK];             /* owned by the proc monitor thread       */
static int ntable = 0;
static procinfo_t shared[MAX_TRACK];         /* copy read by the dashboard              */
static int nshared = 0;
static pthread_mutex_t shared_lock = PTHREAD_MUTEX_INITIALIZER;

void proc_monitor_add(const char *name) {
    if (nwatch < MAX_WATCH) snprintf(watch[nwatch++], sizeof watch[0], "%s", name);
}

int proc_snapshot(procinfo_t *out, int max) {
    pthread_mutex_lock(&shared_lock);
    int n = nshared < max ? nshared : max;
    memcpy(out, shared, sizeof(procinfo_t) * n);
    pthread_mutex_unlock(&shared_lock);
    return n;
}

static int is_watched(const char *comm) {
    for (int i = 0; i < nwatch; i++)
        if (!strcmp(comm, watch[i])) return 1;
    return 0;
}

static int read_comm(int pid, char *out, size_t n) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/comm", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(out, (int)n, f)) { fclose(f); return -1; }
    fclose(f);
    out[strcspn(out, "\n")] = '\0';
    return 0;
}

/* /proc/[pid]/stat: utime and stime are fields 14 and 15. The name (field 2) is in
   parentheses and may contain spaces, so we parse AFTER the last ')'. */
static int read_ticks(int pid, unsigned long long *ticks) {
    char path[64], buf[1024];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';
    char *p = strrchr(buf, ')');
    if (!p) return -1;
    unsigned long long ut, st;
    if (sscanf(p + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu", &ut, &st) != 2)
        return -1;
    *ticks = ut + st;
    return 0;
}

/* /proc/[pid]/status: resident memory in kB. */
static long read_rss_kb(int pid) {
    char path[64], line[128];
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    long kb = 0;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "VmRSS: %ld kB", &kb) == 1) break;
    fclose(f);
    return kb;
}

/* /proc/[pid]/cmdline: arguments are separated by NUL bytes. */
static void read_cmdline(int pid, char *out, size_t n) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/cmdline", pid);
    out[0] = '\0';
    FILE *f = fopen(path, "r");
    if (!f) return;
    size_t got = fread(out, 1, n - 1, f);
    fclose(f);
    out[got] = '\0';
    for (size_t i = 0; i < got; i++) if (out[i] == '\0') out[i] = ' ';
    out[got] = '\0';
}

/* One scan of /proc. report=1: raise an event for each NEW watched process. */
static void scan(int report, double elapsed) {
    track_t fresh[MAX_TRACK];
    int nfresh = 0;
    long hz = sysconf(_SC_CLK_TCK);

    memset(cur, 0, sizeof cur);
    DIR *d = opendir("/proc");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;      /* only PID folders */
        int pid = atoi(de->d_name);
        if (pid <= 0 || pid >= MAX_PID) continue;
        BIT_SET(cur, pid);

        char comm[64];
        if (read_comm(pid, comm, sizeof comm) != 0 || !is_watched(comm)) continue;

        unsigned long long ticks = 0;
        long rss = read_rss_kb(pid);
        if (read_ticks(pid, &ticks) != 0 || nfresh >= MAX_TRACK) continue;

        track_t *t = &fresh[nfresh++];
        t->info.pid = pid;
        snprintf(t->info.name, sizeof t->info.name, "%.31s", comm);
        t->info.rss_kb = rss;
        t->ticks = ticks;
        t->info.cpu = 0.0;
        for (int i = 0; i < ntable; i++)                           /* CPU% since last scan */
            if (table[i].info.pid == pid && elapsed > 0 && ticks >= table[i].ticks)
                t->info.cpu = 100.0 * (double)(ticks - table[i].ticks) / (double)hz / elapsed;

        if (report && !BIT_GET(known, pid)) {                      /* a NEW watched process */
            char cmd[96];
            read_cmdline(pid, cmd, sizeof cmd);
            snprintf(tctx.scratch, sizeof tctx.scratch,
                     "watched process started: %s (pid %d) mem=%ld kB cmd='%.80s'",
                     comm, pid, rss, cmd);
            push_event(EV_PROCESS, "PROC_SUSPICIOUS");
        }
    }
    closedir(d);
    memcpy(known, cur, sizeof known);

    memcpy(table, fresh, sizeof(track_t) * nfresh);
    ntable = nfresh;

    pthread_mutex_lock(&shared_lock);                              /* publish for the dashboard */
    nshared = nfresh;
    for (int i = 0; i < nfresh; i++) shared[i] = fresh[i].info;
    pthread_mutex_unlock(&shared_lock);
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

void *proc_monitor(void *arg) {
    (void)arg;
    tctx_init("proc-mon");
    double last = now_sec();
    scan(0, 0);                           /* baseline: everything already running is ignored */
    while (!g_stop) {
        nap(g_interval_ms);
        if (g_stop) break;
        double t = now_sec();
        scan(1, t - last);
        last = t;
    }
    tctx_done();
    fprintf(stderr, "[%s] stopped, produced %ld events\n", tctx.name, tctx.count);
    return NULL;
}
