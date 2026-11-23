#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <dirent.h>
#include "common.h"

#define MAX_PID   4194304          /* Linux default pid_max on 64-bit */
#define MAX_WATCH 32

static char watch[MAX_WATCH][32] = { "nc", "ncat", "netcat", "nmap", "hydra",
                                     "john", "xmrig", "evilproc" };
static int nwatch = 8;

static unsigned char known[MAX_PID / 8];     /* bitmap: PIDs seen in the previous scan */
static unsigned char cur[MAX_PID / 8];       /* bitmap: PIDs seen in this scan         */

#define BIT_GET(a, i) ((a)[(i) >> 3] &  (1u << ((i) & 7)))
#define BIT_SET(a, i) ((a)[(i) >> 3] |= (1u << ((i) & 7)))

void proc_monitor_add(const char *name) {
    if (nwatch < MAX_WATCH) snprintf(watch[nwatch++], sizeof watch[0], "%s", name);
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

/* Scan /proc. If report is 1, raise events for new watched processes. */
static void scan(int report) {
    memset(cur, 0, sizeof cur);
    DIR *d = opendir("/proc");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;   /* only PID folders */
        int pid = atoi(de->d_name);
        if (pid <= 0 || pid >= MAX_PID) continue;
        BIT_SET(cur, pid);
        if (report && !BIT_GET(known, pid)) {                   /* a NEW process */
            char comm[64];
            if (read_comm(pid, comm, sizeof comm) == 0 && is_watched(comm)) {
                snprintf(tctx.scratch, sizeof tctx.scratch,
                         "watched process started: %s (pid %d)", comm, pid);
                push_event(EV_PROCESS, "PROC_SUSPICIOUS");
            }
        }
    }
    closedir(d);
    memcpy(known, cur, sizeof known);
}

void *proc_monitor(void *arg) {
    (void)arg;
    tctx_init("proc-mon");
    scan(0);                              /* baseline: everything already running is ignored */
    while (!g_stop) {
        nap(g_interval_ms);
        if (g_stop) break;
        scan(1);
    }
    fprintf(stderr, "[%s] stopped, produced %ld events\n", tctx.name, tctx.count);
    return NULL;
}
