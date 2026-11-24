#include <stdio.h>
#include <string.h>
#include "common.h"

atomic_int g_sys_cpu = 0, g_sys_mem = 0;
int g_cpu_threshold = 80;
int g_mem_threshold = 90;

/* Returns total and idle jiffies from the first line of /proc/stat. */
static int read_cpu(unsigned long long *total, unsigned long long *idle) {
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return -1;
    unsigned long long u, n, s, i, w, irq, sirq, st;
    int got = fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                     &u, &n, &s, &i, &w, &irq, &sirq, &st);
    fclose(f);
    if (got < 8) return -1;
    *idle  = i + w;
    *total = u + n + s + i + w + irq + sirq + st;
    return 0;
}

/* Memory used in percent, from MemTotal and MemAvailable. */
static int read_mem_pct(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return -1;
    char line[128];
    long total = 0, avail = 0;
    while (fgets(line, sizeof line, f)) {
        sscanf(line, "MemTotal: %ld kB", &total);
        sscanf(line, "MemAvailable: %ld kB", &avail);
    }
    fclose(f);
    if (total <= 0) return -1;
    return (int)(100 - (avail * 100) / total);
}

void *res_monitor(void *arg) {
    (void)arg;
    tctx_init("res-mon");
    unsigned long long t0 = 0, i0 = 0, t1, i1;
    int cpu_high = 0, mem_high = 0;          /* only report when a threshold is CROSSED */
    read_cpu(&t0, &i0);

    while (!g_stop) {
        nap(g_interval_ms);
        if (g_stop) break;

        if (read_cpu(&t1, &i1) == 0 && t1 > t0) {
            int cpu = (int)(100 - (100 * (i1 - i0)) / (t1 - t0));
            t0 = t1; i0 = i1;
            g_sys_cpu = cpu;
            if (cpu >= g_cpu_threshold && !cpu_high) {
                snprintf(tctx.scratch, sizeof tctx.scratch,
                         "CPU usage %d%% (threshold %d%%)", cpu, g_cpu_threshold);
                push_event(EV_RESOURCE, "CPU_HIGH");
                cpu_high = 1;
            } else if (cpu < g_cpu_threshold) {
                cpu_high = 0;
            }
        }
        int mem = read_mem_pct();
        if (mem >= 0) g_sys_mem = mem;
        if (mem >= g_mem_threshold && !mem_high) {
            snprintf(tctx.scratch, sizeof tctx.scratch,
                     "memory usage %d%% (threshold %d%%)", mem, g_mem_threshold);
            push_event(EV_RESOURCE, "MEM_HIGH");
            mem_high = 1;
        } else if (mem >= 0 && mem < g_mem_threshold) {
            mem_high = 0;
        }
    }
    tctx_done();
    fprintf(stderr, "[%s] stopped, produced %ld events\n", tctx.name, tctx.count);
    return NULL;
}
