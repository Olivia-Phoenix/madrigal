/* bench_out.c — black-box-ish benchmark for the mdg_out output list helpers
 * in src/mdg_out.c.
 *
 * Compiles the live source file directly and provides a no-op mdg_sg_free so
 * the harness does not pull in the rest of madrigal_core. This lets the same
 * harness measure the baseline and a modified mdg_out implementation.
 *
 * Build with -DMDG_BUILD_BENCHMARKS=ON (GCC/Clang linkers):
 *   cmake --preset linux-release -DMDG_BUILD_BENCHMARKS=ON
 *   cmake --build --preset linux-release --target bench_out
 *   ./build/linux-release/bench_out --target-ms 100
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "../src/mdg_out.c"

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

#if defined(_WIN32)
static uint64_t now_ns(void)
{
    LARGE_INTEGER freq, ctr;

    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&ctr);
    return (uint64_t)((double)ctr.QuadPart * 1e9 / (double)freq.QuadPart);
}
#else
static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
#endif

/* mdg_out_free() calls mdg_sg_free() for each stanza; the harness owns the
 * dummy nodes directly, so freeing them here is a no-op. */
void mdg_sg_free(sg_node *node)
{
    (void)node;
}

static int build_out(sg_node *nodes, size_t n)
{
    mdg_out out;
    size_t i;

    memset(&out, 0, sizeof out);
    for (i = 0; i < n; i++) {
        if (mdg_out_add(&out, &nodes[i], &nodes[i]) != 0) {
            mdg_out_free(&out);
            return -1;
        }
    }
    if (out.count != n || out.items[0].conn != &nodes[0] ||
        out.items[n - 1].stanza != &nodes[n - 1]) {
        mdg_out_free(&out);
        return -1;
    }
    mdg_out_free(&out);
    return 0;
}

int main(int argc, char **argv)
{
    static const size_t sizes[] = { 16, 64, 256, 1024, 4096 };
    uint64_t target_ms = 100;
    uint64_t target_ns;
    int i;
    size_t s;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--target-ms") == 0 && i + 1 < argc) {
            target_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--help") == 0) {
            printf("usage: bench_out [--target-ms MS]\n");
            return 0;
        } else {
            fprintf(stderr, "bench_out: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (target_ms == 0) {
        target_ms = 1;
    }
    target_ns = target_ms * 1000000ull;

    printf("mdg_out bench  sizeof(mdg_out_item)=%zu  target_ms=%llu\n",
           sizeof(mdg_out_item), (unsigned long long)target_ms);
    printf("%-8s %12s %12s   %s\n", "items", "ns/list", "ns/item", "checksum");

    for (s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        size_t n = sizes[s];
        sg_node *nodes;
        uint64_t t0, t1, single_ns, sink = 0;
        size_t iters, iter;
        double ns_list, ns_item;

        nodes = (sg_node *)calloc(n, sizeof *nodes);
        if (!nodes) {
            return 1;
        }

        if (build_out(nodes, n) != 0) {
            free(nodes);
            return 1;
        }

        t0 = now_ns();
        if (build_out(nodes, n) != 0) {
            free(nodes);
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
            int (*volatile add_fn)(mdg_out *, void *, sg_node *) =
                mdg_out_add;
            void (*volatile free_fn)(mdg_out *) = mdg_out_free;

            t0 = now_ns();
            for (iter = 0; iter < iters; iter++) {
                mdg_out out;
                size_t idx;

                memset(&out, 0, sizeof out);
                for (idx = 0; idx < n; idx++) {
                    if (add_fn(&out, &nodes[idx], &nodes[idx]) != 0) {
                        free_fn(&out);
                        free(nodes);
                        return 1;
                    }
                }
                /* Consume the list so neither function can be elided. */
                sink ^= out.count;
                sink ^= (uint64_t)(uintptr_t)out.items[0].conn;
                sink ^= (uint64_t)(uintptr_t)out.items[n - 1].stanza;
                free_fn(&out);
            }
            t1 = now_ns();
        }
        ns_list = (double)(t1 - t0) / (double)iters;
        ns_item = ns_list / (double)n;
        printf("%-8zu %12.1f %12.1f   0x%016llx\n", n, ns_list, ns_item,
               (unsigned long long)(sink & 0xffffffffffffffffull));

        free(nodes);
    }
    return 0;
}
