#ifndef COMMON_H
#define COMMON_H
#include <signal.h>
#include <stdatomic.h>
#include <semaphore.h>
#include "event.h"
#include "queue.h"
#include "stats.h"

/* ---- shared state (defined in main.c) ---- */
extern atomic_int g_stop;      /* set by SIGINT/SIGTERM: producers stop      */
extern atomic_int g_reload;      /* set by SIGHUP: reload rules                */
extern atomic_int g_prod_done;   /* producers finished: consumers may drain+exit */
extern atomic_int g_cons_done;   /* consumers finished: writer may drain+exit  */
extern evqueue_t g_events;                  /* producers -> consumers                     */
extern evqueue_t g_report;                  /* consumers -> report writer                 */
extern stats_t   g_stats;
extern sem_t     g_disk_sem;                /* limits concurrent disk reads               */
extern int       g_interval_ms;
extern int       g_dashboard;
extern int       g_bench;
extern int       g_consumers;
extern int       g_consumer_delay_ms;       /* test option: make consumers slow  */
extern atomic_int g_sys_cpu;                /* latest system CPU %  (res monitor) */
extern atomic_int g_sys_mem;                /* latest system memory % (res monitor) */

/* ---- thread-local storage: every thread has its own copy ---- */
typedef struct {
    char name[16];
    long count;          /* events produced / handled by this thread */
    char scratch[256];   /* private buffer for building evidence strings */
} tctx_t;
extern __thread tctx_t tctx;

void tctx_init(const char *name);
void nap(int ms);                                   /* sleep, but wake early on g_stop */
void push_event(ev_type_t type, const char *kind);  /* uses tctx.scratch as evidence   */

/* ---- thread entry points ---- */
void *file_monitor(void *arg);
void *proc_monitor(void *arg);
void *res_monitor(void *arg);
void *consumer_thread(void *arg);
void *writer_thread(void *arg);
void *dashboard_thread(void *arg);

/* ---- watched-process table (written by proc monitor, read by dashboard; mutex inside) ---- */
typedef struct { int pid; char name[32]; double cpu; long rss_kb; } procinfo_t;
int proc_snapshot(procinfo_t *out, int max);   /* returns number of entries */

/* ---- monitor configuration ---- */
void file_monitor_add(const char *path);
void proc_monitor_add(const char *name);
extern int g_cpu_threshold;
extern int g_mem_threshold;

#endif
