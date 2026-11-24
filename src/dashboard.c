#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <ncurses.h>
#include "common.h"

#define P_LOW   1
#define P_MED   2
#define P_HIGH  3
#define P_CRIT  4
#define P_HEAD  5
#define P_OK    6

/* ---------- helpers ---------- */
static void put(int y, int x, int rows, int cols, const char *fmt, ...) {
    if (y < 0 || y >= rows || x >= cols - 1) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    mvaddnstr(y, x, buf, cols - x - 1);            /* clipped: never wraps to the next line */
}

static int sev_pair(const char *line) {
    if (!strncmp(line, "CRITICAL", 8)) return P_CRIT;
    if (!strncmp(line, "HIGH", 4))     return P_HIGH;
    if (!strncmp(line, "MEDIUM", 6))   return P_MED;
    return P_LOW;
}

/* [#####.....] value/max, coloured by how full it is */
static void bar(int y, int x, int rows, int cols, int w, int val, int max) {
    if (max < 1) max = 1;
    if (val > max) val = max;
    int filled = (int)((long)val * w / max);
    int pair = val * 100 / max >= 80 ? P_CRIT : val * 100 / max >= 50 ? P_MED : P_OK;
    put(y, x, rows, cols, "[");
    attron(COLOR_PAIR(pair));
    for (int i = 0; i < w; i++) put(y, x + 1 + i, rows, cols, i < filled ? "#" : ".");
    attroff(COLOR_PAIR(pair));
    put(y, x + w + 1, rows, cols, "]");
}

static void draw(void) {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    erase();

    time_t up = time(NULL) - g_start_time;
    attron(COLOR_PAIR(P_HEAD) | A_BOLD);
    mvhline(0, 0, ' ', cols);
    put(0, 1, rows, cols, "CloudSentinel RuntimeGuard | uptime %02d:%02d:%02d | files: %s | %d consumers | q = quit",
        (int)(up / 3600), (int)(up / 60 % 60), (int)(up % 60),
        g_use_inotify ? "inotify" : "polling", g_consumers);
    attroff(COLOR_PAIR(P_HEAD) | A_BOLD);

    stats_t s;
    stats_snapshot(&g_stats, &s);                  /* lock only while copying, then draw */
    int y = 2;
    put(y, 0, rows, cols, "Event queue  ");
    bar(y, 13, rows, cols, 24, q_depth(&g_events), g_events.cap);
    put(y, 40, rows, cols, "%d / %d", q_depth(&g_events), g_events.cap);
    y++;
    put(y, 0, rows, cols, "System CPU   ");
    bar(y, 13, rows, cols, 24, g_sys_cpu, 100);
    put(y, 40, rows, cols, "%d%%", (int)g_sys_cpu);
    y++;
    put(y, 0, rows, cols, "System mem   ");
    bar(y, 13, rows, cols, 24, g_sys_mem, 100);
    put(y, 40, rows, cols, "%d%%", (int)g_sys_mem);
    y += 2;

    put(y, 0, rows, cols, "Total events: %ld    PROCESS=%ld  FILE=%ld  RESOURCE=%ld",
        s.total, s.by_type[EV_PROCESS], s.by_type[EV_FILE], s.by_type[EV_RESOURCE]);
    y++;
    put(y, 0, rows, cols, "Severity:");
    int x = 10;
    const int pairs[SEV_COUNT] = { P_LOW, P_MED, P_HIGH, P_CRIT };
    for (int i = 0; i < SEV_COUNT; i++) {
        attron(COLOR_PAIR(pairs[i]) | A_BOLD);
        put(y, x, rows, cols, "%s=%ld", sev_name((severity_t)i), s.by_sev[i]);
        attroff(COLOR_PAIR(pairs[i]) | A_BOLD);
        x += 14;
    }
    y += 2;

    put(y++, 0, rows, cols, "THREAD          STATE      EVENTS");
    int nthr = g_nthr < MAX_THR ? g_nthr : MAX_THR;
    int reserve = 8 + RECENT_N;                    /* keep room for processes and alerts */
    for (int i = 0; i < nthr && y < rows - reserve; i++) {
        int alive = g_thr[i].alive;
        if (alive == 0) continue;
        put(y++, 0, rows, cols, "%-15s %-9s  %ld", g_thr[i].name,
            alive == 1 ? "RUNNING" : "STOPPED", (long)g_thr[i].count);
    }
    y++;

    procinfo_t pi[16];
    int np = proc_snapshot(pi, 16);
    put(y++, 0, rows, cols, "WATCHED PROCESSES RUNNING: %d", np);
    for (int i = 0; i < np && y < rows - RECENT_N - 3; i++)
        put(y++, 0, rows, cols, "  pid %-7d %-12s CPU %5.1f%%   mem %ld kB",
            pi[i].pid, pi[i].name, pi[i].cpu, pi[i].rss_kb);
    y++;

    put(y++, 0, rows, cols, "LAST %d ALERTS", RECENT_N);
    for (int i = 0; i < RECENT_N && y < rows; i++) {
        if (!s.recent[i][0]) continue;
        attron(COLOR_PAIR(sev_pair(s.recent[i])));
        put(y++, 1, rows, cols, "%s", s.recent[i]);
        attroff(COLOR_PAIR(sev_pair(s.recent[i])));
    }
    refresh();
}

/* ---------- plain-text fallback (used when stdout is not a terminal, or --dashboard-text) ---------- */
static void text_frame(void) {
    stats_t s;
    stats_snapshot(&g_stats, &s);
    printf("\033[H\033[2J");
    printf("=== CloudSentinel RuntimeGuard ===  (Ctrl+C to stop)\n\n");
    printf("Threads      : file-mon, proc-mon, res-mon (producers) | %d consumers | writer | dashboard  [%s]\n",
           g_consumers, g_stop ? "STOPPING" : "RUNNING");
    printf("Queue        : %d / %d filled\n", q_depth(&g_events), g_events.cap);
    printf("System       : CPU %d%%   memory %d%%\n", (int)g_sys_cpu, (int)g_sys_mem);
    printf("Total events : %ld\n", s.total);
    printf("By type      : PROCESS=%ld  FILE=%ld  RESOURCE=%ld\n",
           s.by_type[EV_PROCESS], s.by_type[EV_FILE], s.by_type[EV_RESOURCE]);
    printf("By severity  : LOW=%ld  MEDIUM=%ld  HIGH=%ld  CRITICAL=%ld\n\n",
           s.by_sev[SEV_LOW], s.by_sev[SEV_MEDIUM], s.by_sev[SEV_HIGH], s.by_sev[SEV_CRITICAL]);
    procinfo_t pi[16];
    int np = proc_snapshot(pi, 16);
    printf("Watched processes running: %d\n", np);
    for (int i = 0; i < np; i++)
        printf("  pid %-7d %-12s CPU %5.1f%%  mem %ld kB\n", pi[i].pid, pi[i].name, pi[i].cpu, pi[i].rss_kb);
    printf("\nLast %d alerts:\n", RECENT_N);
    for (int i = 0; i < RECENT_N; i++)
        if (s.recent[i][0]) printf("  %s\n", s.recent[i]);
    fflush(stdout);
}

void *dashboard_thread(void *arg) {
    (void)arg;
    tctx_init("dashboard");

    if (g_dashboard_text || !isatty(STDOUT_FILENO)) {   /* fallback: no terminal features needed */
        while (!g_stop) { text_frame(); nap(1000); }
        tctx_done();
        return NULL;
    }

    initscr();                  /* only this thread ever calls ncurses */
    cbreak();                   /* keep Ctrl+C working (raw() would disable it) */
    noecho();
    curs_set(0);
    keypad(stdscr, TRUE);
    timeout(500);               /* getch() waits at most 500 ms, so we redraw twice a second */
    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(P_LOW,  COLOR_GREEN,  -1);
        init_pair(P_MED,  COLOR_YELLOW, -1);
        init_pair(P_HIGH, COLOR_MAGENTA, -1);
        init_pair(P_CRIT, COLOR_RED,    -1);
        init_pair(P_HEAD, COLOR_BLACK,  COLOR_CYAN);
        init_pair(P_OK,   COLOR_GREEN,  -1);
    }
    while (!g_stop) {
        int ch = getch();                                  /* also handles KEY_RESIZE */
        if (ch == 'q' || ch == 'Q') { g_stop = 1; break; }
        draw();
    }
    endwin();                   /* restore the terminal */
    tctx_done();
    return NULL;
}
