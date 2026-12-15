/*
 * gap_sampler.c - Layer 3 canary that runs INSIDE the Realm.
 *
 * Spins reading the virtual counter and records the largest jump between two
 * consecutive reads (max_gap). A large jump means this vCPU was not executing.
 * Between spin windows it sleeps; `wake_late` is how late it woke, which exposes
 * delayed timer/interrupt delivery. All values are counter ticks, not seconds.
 *
 * Output (one line per event, easy to grep out of a noisy console):
 *   HCJ {"type":"hdr","freq":...,"period_ticks":...,"spin_ticks":...,"cpu":...}
 *   HCJ {"type":"win","seq":N,"tick":T,"samples":K,"max_gap":G,"wake_late":W}
 *
 * Build (native, for testing):  cc -O2 -o gap_sampler gap_sampler.c
 * Build (Realm guest):          aarch64-linux-gnu-gcc -O2 -static -o gap_sampler gap_sampler.c
 * Run:  ./gap_sampler -n 200 -s 5 -p 100 -C 0
 *   -n windows (0 = forever)  -s spin ms  -p period ms  -C pin to CPU
 *
 * On non-aarch64 builds it falls back to CLOCK_MONOTONIC so the logic can be tested anywhere.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
static inline uint64_t ticks(void) { uint64_t v; __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(v) :: "memory"); return v; }
static uint64_t counter_freq(void) { uint64_t f; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f)); return f; }
#else
static inline uint64_t ticks(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec; }
static uint64_t counter_freq(void) { return 1000000000ull; }
#endif

int main(int argc, char **argv) {
    long windows = 200, spin_ms = 5, period_ms = 100;
    int cpu = -1, opt;
    while ((opt = getopt(argc, argv, "n:s:p:C:")) != -1) {
        switch (opt) {
        case 'n': windows = atol(optarg); break;
        case 's': spin_ms = atol(optarg); break;
        case 'p': period_ms = atol(optarg); break;
        case 'C': cpu = atoi(optarg); break;
        default: fprintf(stderr, "usage: %s [-n windows] [-s spin_ms] [-p period_ms] [-C cpu]\n", argv[0]); return 2;
        }
    }
    if (period_ms <= spin_ms) { fprintf(stderr, "period must exceed spin\n"); return 2; }
    if (cpu >= 0) {
        cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu, &set);
        if (sched_setaffinity(0, sizeof set, &set) != 0) perror("sched_setaffinity");
    }

    uint64_t freq = counter_freq();
    uint64_t spin_ticks = freq * spin_ms / 1000, sleep_ms = period_ms - spin_ms;
    uint64_t sleep_ticks = freq * sleep_ms / 1000;
    printf("HCJ {\"type\":\"hdr\",\"freq\":%llu,\"period_ticks\":%llu,\"spin_ticks\":%llu,\"cpu\":%d}\n",
           (unsigned long long)freq, (unsigned long long)(freq * period_ms / 1000),
           (unsigned long long)spin_ticks, cpu);
    fflush(stdout);

    uint64_t wake_late = 0;
    for (long seq = 0; windows == 0 || seq < windows; seq++) {
        uint64_t prev = ticks(), end = prev + spin_ticks, now = prev, max_gap = 0, n = 0;
        do {
            now = ticks();
            if (now - prev > max_gap) max_gap = now - prev;
            prev = now; n++;
        } while (now < end);
        printf("HCJ {\"type\":\"win\",\"seq\":%ld,\"tick\":%llu,\"samples\":%llu,\"max_gap\":%llu,\"wake_late\":%llu}\n",
               seq, (unsigned long long)now, (unsigned long long)n,
               (unsigned long long)max_gap, (unsigned long long)wake_late);
        fflush(stdout);

        struct timespec req = { sleep_ms / 1000, (sleep_ms % 1000) * 1000000L };
        uint64_t before = ticks();
        nanosleep(&req, NULL);
        uint64_t slept = ticks() - before;
        wake_late = slept > sleep_ticks ? slept - sleep_ticks : 0;
    }
    return 0;
}
