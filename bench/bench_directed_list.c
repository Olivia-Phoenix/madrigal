/* bench_directed_list.c — black-box-ish benchmark for the directed-presence
 * target list helpers in src/mdg_presence.c.
 *
 * Compiles the live source file directly and forces section GC so only the
 * directed-list helpers are kept; a no-op mdg_log stub avoids pulling in the
 * rest of madrigal_core. This lets the same harness measure the baseline and
 * a modified representation.
 *
 * Build with -DMDG_BUILD_BENCHMARKS=ON (GCC/Clang linkers):
 *   cmake --preset linux-release -DMDG_BUILD_BENCHMARKS=ON
 *   cmake --build --preset linux-release --target bench_directed_list
 *   ./build/linux-release/bench_directed_list --target-ms 100
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "../src/mdg_presence.c"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

void mdg_log(mdg_log_level level, const char *component, const char *fmt, ...)
{
    (void)level;
    (void)component;
    (void)fmt;
}

static uint64_t now_ns(void)
{
#if defined(_WIN32)
    LARGE_INTEGER freq, ctr;

    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&ctr);
    return (uint64_t)((double)ctr.QuadPart * 1e9 / (double)freq.QuadPart);
#else
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
#endif
}

static size_t iters_for(uint64_t target_ns, uint64_t elapsed_ns, size_t calls)
{
    double per = (double)elapsed_ns / (double)calls;
    double it;

    if (per < 1.0) {
        per = 1.0;
    }
    it = (double)target_ns / per;
    if (it > 10000000.0) {
        it = 10000000.0;
    }
    if (it < 1.0) {
        it = 1.0;
    }
    return (size_t)it;
}

static int build_directed(const mdg_presence *p, char (*targets)[32], size_t n)
{
    mdg_presence_entry e;
    size_t i;

    memset(&e, 0, sizeof e);
    for (i = 0; i < n; i++) {
        if (directed_add((mdg_presence *)p, &e, targets[i]) != 0) {
            entry_clear_directed(&e);
            return -1;
        }
    }
    if (e.directed_count != n) {
        entry_clear_directed(&e);
        return -1;
    }
    entry_clear_directed(&e);
    return 0;
}

int main(int argc, char **argv)
{
    static const size_t sizes[] = { 16, 64, 256, 1024 };
    uint64_t target_ms = 100;
    uint64_t target_ns;
    int i;
    size_t s;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--target-ms") == 0 && i + 1 < argc) {
            target_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--help") == 0) {
            printf("usage: bench_directed_list [--target-ms MS]\n");
            return 0;
        } else {
            fprintf(stderr, "bench_directed_list: unknown argument %s\n",
                    argv[i]);
            return 2;
        }
    }
    if (target_ms == 0) {
        target_ms = 1;
    }
    target_ns = target_ms * 1000000ull;

    printf("mdg_presence directed_list bench  sizeof(mdg_presence_entry)=%zu"
           "  target_ms=%llu\n",
           sizeof(mdg_presence_entry), (unsigned long long)target_ms);
    printf("%-8s %12s %12s %12s %12s  %s\n", "targets", "build_ns",
           "dup_ns", "miss_ns", "churn_ns", "checksum");

    for (s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        size_t n = sizes[s];
        mdg_presence p;
        mdg_presence_entry e;
        char (*targets)[32];
        const char *missing = "missing@example.test";
        uint64_t t0, t1, sink = 0;
        size_t idx, iters, iter;
        double ns_build, ns_dup, ns_miss, ns_churn;
        int (*volatile add_fn)(mdg_presence *, mdg_presence_entry *,
                               const char *) = directed_add;
        void (*volatile remove_fn)(mdg_presence_entry *, const char *) =
            directed_remove;

        memset(&p, 0, sizeof p);
        p.directed_max = MDG_PRESENCE_DIRECTED_MAX;
        targets = (char (*)[32])calloc(n, sizeof *targets);
        if (!targets) {
            return 1;
        }
        for (idx = 0; idx < n; idx++) {
            snprintf(targets[idx], sizeof targets[idx],
                     "user%04zu@example.test", idx);
        }

        if (build_directed(&p, targets, n) != 0) {
            free(targets);
            return 1;
        }

        /* build: empty list + n directed_add calls, then clear. */
        t0 = now_ns();
        for (iter = 0; iter < 100; iter++) {
            if (build_directed(&p, targets, n) != 0) {
                free(targets);
                return 1;
            }
        }
        t1 = now_ns();
        iters = iters_for(target_ns, t1 - t0, 100);
        t0 = now_ns();
        for (iter = 0; iter < iters; iter++) {
            if (build_directed(&p, targets, n) != 0) {
                free(targets);
                return 1;
            }
        }
        t1 = now_ns();
        ns_build = (double)(t1 - t0) / (double)iters;

        memset(&e, 0, sizeof e);
        for (idx = 0; idx < n; idx++) {
            if (add_fn(&p, &e, targets[idx]) != 0) {
                entry_clear_directed(&e);
                free(targets);
                return 1;
            }
        }
        if (e.directed_count != n) {
            entry_clear_directed(&e);
            free(targets);
            return 1;
        }

        /* dup: add an existing target (full scan on the baseline). */
        t0 = now_ns();
        for (iter = 0; iter < 1000; iter++) {
            sink ^= (uint64_t)add_fn(&p, &e, targets[n - 1]);
        }
        t1 = now_ns();
        iters = iters_for(target_ns, t1 - t0, 1000);
        t0 = now_ns();
        for (iter = 0; iter < iters; iter++) {
            sink ^= (uint64_t)add_fn(&p, &e, targets[n - 1]);
        }
        t1 = now_ns();
        ns_dup = (double)(t1 - t0) / (double)iters;
        if (e.directed_count != n) {
            entry_clear_directed(&e);
            free(targets);
            return 1;
        }

        /* miss: remove a non-member (full scan on the baseline). */
        t0 = now_ns();
        for (iter = 0; iter < 1000; iter++) {
            remove_fn(&e, missing);
        }
        t1 = now_ns();
        iters = iters_for(target_ns, t1 - t0, 1000);
        t0 = now_ns();
        for (iter = 0; iter < iters; iter++) {
            remove_fn(&e, missing);
        }
        t1 = now_ns();
        ns_miss = (double)(t1 - t0) / (double)iters;
        if (e.directed_count != n) {
            entry_clear_directed(&e);
            free(targets);
            return 1;
        }

        /* churn: remove a member and re-add it. */
        t0 = now_ns();
        for (iter = 0; iter < 100; iter++) {
            const char *t = targets[(iter * 7) % n];

            remove_fn(&e, t);
            if (add_fn(&p, &e, t) != 0) {
                entry_clear_directed(&e);
                free(targets);
                return 1;
            }
        }
        t1 = now_ns();
        iters = iters_for(target_ns, t1 - t0, 100);
        t0 = now_ns();
        for (iter = 0; iter < iters; iter++) {
            const char *t = targets[(iter * 7) % n];

            remove_fn(&e, t);
            if (add_fn(&p, &e, t) != 0) {
                entry_clear_directed(&e);
                free(targets);
                return 1;
            }
            sink ^= (uint64_t)(uintptr_t)e.directed[0];
        }
        t1 = now_ns();
        ns_churn = (double)(t1 - t0) / (double)iters;
        if (e.directed_count != n) {
            entry_clear_directed(&e);
            free(targets);
            return 1;
        }

        printf("%-8zu %12.1f %12.1f %12.1f %12.1f  0x%016llx\n", n, ns_build,
               ns_dup, ns_miss, ns_churn,
               (unsigned long long)(sink & 0xffffffffffffffffull));

        entry_clear_directed(&e);
        free(targets);
    }
    return 0;
}
