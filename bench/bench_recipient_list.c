/* bench_recipient_list.c — black-box-ish benchmark for the presence
 * recipient_list helpers in src/mdg_presence.c.
 *
 * Compiles the live source file directly and forces section GC so only the
 * recipient_list helpers are kept (no duplicate dependency symbols). This
 * lets the same harness measure the baseline and a modified struct layout.
 *
 * Build with -DMDG_BUILD_BENCHMARKS=ON (GCC/Clang linkers):
 *   cmake --preset linux-release -DMDG_BUILD_BENCHMARKS=ON
 *   cmake --build --preset linux-release --target bench_recipient_list
 *   ./build/linux-release/bench_recipient_list --target-ms 100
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

static int build_list(mdg_session *sessions, char (*jids)[32], size_t n,
                      size_t *cap_out)
{
    recipient_list list;
    size_t i;

    memset(&list, 0, sizeof list);
    for (i = 0; i < n; i++) {
        if (recipient_list_add(&list, &sessions[i], jids[i]) != 0) {
            recipient_list_free(&list);
            return -1;
        }
    }
    /* A duplicate session must be rejected without growing the list. */
    if (list.count != n ||
        recipient_list_add(&list, &sessions[0], jids[0]) != 0 ||
        list.count != n) {
        recipient_list_free(&list);
        return -1;
    }
    if (cap_out) {
        *cap_out = list.cap;
    }
    recipient_list_free(&list);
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
            printf("usage: bench_recipient_list [--target-ms MS]\n");
            return 0;
        } else {
            fprintf(stderr, "bench_recipient_list: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (target_ms == 0) {
        target_ms = 1;
    }
    target_ns = target_ms * 1000000ull;

    printf("mdg_presence recipient_list bench  sizeof(recipient)=%zu  target_ms=%llu\n",
           sizeof(recipient), (unsigned long long)target_ms);
    printf("%-8s %12s %12s %10s   %s\n", "sessions", "ns/list", "ns/item",
           "array_B", "checksum");

    for (s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        size_t n = sizes[s];
        mdg_session *sessions;
        char (*jids)[32];
        size_t idx;
        uint64_t t0, t1, single_ns, sink = 0;
        size_t iters, cap = 0, iter;
        double ns_list, ns_item;

        sessions = (mdg_session *)calloc(n, sizeof *sessions);
        jids = (char (*)[32])calloc(n, sizeof *jids);
        if (!sessions || !jids) {
            free(sessions);
            free(jids);
            return 1;
        }
        for (idx = 0; idx < n; idx++) {
            snprintf(jids[idx], sizeof jids[idx], "user%04zu@example.test", idx);
        }

        if (build_list(sessions, jids, n, &cap) != 0) {
            free(sessions);
            free(jids);
            return 1;
        }

        t0 = now_ns();
        if (build_list(sessions, jids, n, NULL) != 0) {
            free(sessions);
            free(jids);
            return 1;
        }
        t1 = now_ns();
        single_ns = t1 - t0;
        if (single_ns == 0) {
            single_ns = 1;
        }
        iters = (size_t)(target_ns / single_ns);
        if (iters < 1) {
            iters = 1;
        }
        if (iters > 10000000u) {
            iters = 10000000u;
        }

        {
            int (*volatile add_fn)(recipient_list *, mdg_session *,
                                   const char *) = recipient_list_add;
            void (*volatile free_fn)(recipient_list *) = recipient_list_free;

            t0 = now_ns();
            for (iter = 0; iter < iters; iter++) {
                recipient_list list;
                memset(&list, 0, sizeof list);
                for (idx = 0; idx < n; idx++) {
                    if (add_fn(&list, &sessions[idx], jids[idx]) != 0) {
                        free_fn(&list);
                        free(sessions);
                        free(jids);
                        return 1;
                    }
                }
                /* Consume the allocation so neither function can be elided. */
                sink ^= list.count;
                sink ^= (uint64_t)(uintptr_t)list.items[0].session;
                free_fn(&list);
            }
            t1 = now_ns();
        }
        ns_list = (double)(t1 - t0) / (double)iters;
        ns_item = ns_list / (double)n;
        printf("%-8zu %12.1f %12.1f %10zu   0x%016llx\n", n, ns_list,
               ns_item, cap * sizeof(recipient),
               (unsigned long long)(sink & 0xffffffffffffffffull));

        free(sessions);
        free(jids);
    }
    return 0;
}
