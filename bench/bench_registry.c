/* bench_registry.c — black-box benchmark for mdg_registry.
 *
 * Build with -DMDG_BUILD_BENCHMARKS=ON:
 *   cmake --preset linux-release -DMDG_BUILD_BENCHMARKS=ON
 *   cmake --build --preset linux-release
 *   ./build/linux-release/bench_registry --n 10000 --contacts 100
 *
 * Measures the registry operations that scale with the number of bound
 * sessions: bare-JID visits (single account and a contact fan-out broadcast),
 * full-JID lookups, binding and release. Each measurement is calibrated to
 * run for about --target-ms milliseconds so both O(N) and O(1) paths get
 * meaningful samples.
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "mdg_registry.h"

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

#define MDG_BENCH_DOMAIN "example.test"

typedef struct {
    mdg_session *session;
    char bare[32];
} bench_slot;

typedef struct {
    size_t count;
    uint64_t sink;
} visit_counter;

typedef struct {
    uint64_t state;
} bench_rng;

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

static uint64_t rng_next(bench_rng *rng)
{
    uint64_t x = rng->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng->state = x;
    return x * 2685821657736338717ull;
}

static int rnd_cb(void *ctx, unsigned char *buf, size_t len)
{
    bench_rng *rng = (bench_rng *)ctx;
    size_t i;

    for (i = 0; i < len; i++) {
        buf[i] = (unsigned char)(rng_next(rng) >> 24);
    }
    return 0;
}

static int count_visit(void *ctx, mdg_session *session)
{
    visit_counter *vc = (visit_counter *)ctx;

    (void)session;
    vc->count++;
    return 0;
}

static void make_bare(char *buf, size_t cap, size_t index)
{
    snprintf(buf, cap, "u%zu@" MDG_BENCH_DOMAIN, index);
}

static int bind_one(mdg_registry *r, bench_rng *rng, bench_slot *slot,
                    size_t index)
{
    char localpart[32];
    mdg_session *superseded = NULL;
    mdg_bind_status st;

    snprintf(localpart, sizeof localpart, "u%zu", index);
    st = mdg_registry_bind(r, localpart, MDG_BENCH_DOMAIN, NULL,
                           (void *)(uintptr_t)(index + 1), rnd_cb, rng,
                           &slot->session, &superseded);
    if (st != MDG_BIND_OK || !slot->session || superseded) {
        return -1;
    }
    mdg_session_activate(slot->session);
    make_bare(slot->bare, sizeof slot->bare, index);
    return 0;
}

static void free_registry(mdg_registry *r, bench_slot *slots, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++) {
        mdg_session_free(slots[i].session);
    }
    mdg_registry_destroy(r);
}

static int prepare(mdg_registry **out_r, bench_slot **out_slots, size_t n)
{
    mdg_registry *r;
    bench_slot *slots;
    bench_rng rng = { 0x9e3779b97f4a7c15ull };
    size_t i;

    r = mdg_registry_create();
    slots = (bench_slot *)calloc(n ? n : 1, sizeof *slots);
    if (!r || !slots) {
        mdg_registry_destroy(r);
        free(slots);
        return -1;
    }
    for (i = 0; i < n; i++) {
        if (bind_one(r, &rng, &slots[i], i) != 0) {
            free_registry(r, slots, i);
            free(slots);
            return -1;
        }
    }
    *out_r = r;
    *out_slots = slots;
    return 0;
}

static size_t calibrated_iters(uint64_t single_ns, uint64_t target_ns,
                               size_t max_iters)
{
    uint64_t iters;

    if (single_ns == 0) {
        single_ns = 1;
    }
    iters = target_ns / single_ns;
    if (iters < 1) {
        iters = 1;
    }
    if (iters > max_iters) {
        iters = max_iters;
    }
    return (size_t)iters;
}

static void report(const char *name, size_t ops, uint64_t ns, uint64_t sink)
{
    double nsop = ops ? (double)ns / (double)ops : 0.0;
    double mops = ns ? (double)ops * 1000.0 / (double)ns : 0.0;
    printf("%-14s %12zu %12.1f %10.2f   0x%016llx\n", name, ops, nsop, mops,
           (unsigned long long)sink);
}

/* Visit one bare JID with `resources` bound sessions (1 for the common case,
   4 for multi-resource accounts). Returns 0 on success. */
static int run_visit(size_t n, size_t resources, uint64_t target_ns,
                     uint64_t *sink_out)
{
    mdg_registry *r = NULL;
    bench_slot *slots = NULL;
    bench_slot extra[3];
    bench_rng rng = { 0x123456789abcdef1ull };
    size_t total = n + (resources > 1 ? resources - 1 : 0);
    char bare[32];
    size_t target = n / 2;
    visit_counter vc;
    uint64_t t0, t1, single_ns;
    size_t iters, i, errors = 0;
    uint64_t sink = 0;

    slots = (bench_slot *)calloc(total ? total : 1, sizeof *slots);
    if (!slots) {
        return -1;
    }
    r = mdg_registry_create();
    if (!r) {
        free(slots);
        return -1;
    }
    for (i = 0; i < n; i++) {
        if (bind_one(r, &rng, &slots[i], i) != 0) {
            free_registry(r, slots, i);
            free(slots);
            return -1;
        }
    }
    /* Extra resources are added to the target account by binding its bare JID
       again with generated resources. bind_one would format a different
       localpart, so call the API directly here. */
    if (resources > 1) {
        char localpart[32];
        size_t k;
        snprintf(localpart, sizeof localpart, "u%zu", target);
        for (k = 1; k < resources; k++) {
            mdg_session *superseded = NULL;
            bench_slot *es = &extra[k - 1];
            if (mdg_registry_bind(r, localpart, MDG_BENCH_DOMAIN, NULL,
                                  (void *)(uintptr_t)(k + 7), rnd_cb, &rng,
                                  &es->session, &superseded) != MDG_BIND_OK ||
                !es->session || superseded) {
                free_registry(r, slots, n);
                free(slots);
                return -1;
            }
            mdg_session_activate(es->session);
            es->bare[0] = '\0';
        }
    }
    make_bare(bare, sizeof bare, target);

    vc.count = 0;
    vc.sink = 0;
    (void)mdg_registry_visit_bare(r, bare, count_visit, &vc);
    if (vc.count != resources) {
        errors++;
    }

    t0 = now_ns();
    (void)mdg_registry_visit_bare(r, bare, count_visit, &vc);
    t1 = now_ns();
    single_ns = t1 - t0;
    iters = calibrated_iters(single_ns, target_ns, 50000000u);

    t0 = now_ns();
    for (i = 0; i < iters; i++) {
        vc.count = 0;
        if (mdg_registry_visit_bare(r, bare, count_visit, &vc) != 0 ||
            vc.count != resources) {
            errors++;
        }
        sink ^= vc.count;
    }
    t1 = now_ns();
    report(resources > 1 ? "visit_multi" : "visit", iters, t1 - t0, sink);

    if (resources > 1) {
        for (i = 0; i < resources - 1; i++) {
            mdg_session_free(extra[i].session);
        }
    }
    free_registry(r, slots, n);
    free(slots);
    if (errors) {
        fprintf(stderr, "bench_registry: %zu visit verification errors\n", errors);
        return -1;
    }
    *sink_out ^= sink;
    return 0;
}

static int run_broadcast(size_t n, size_t contacts, uint64_t target_ns,
                         uint64_t *sink_out)
{
    mdg_registry *r = NULL;
    bench_slot *slots = NULL;
    visit_counter vc;
    uint64_t t0, t1, single_ns;
    size_t iters, round, c, errors = 0;
    uint64_t sink = 0;

    if (contacts == 0 || contacts > n) {
        return -1;
    }
    if (prepare(&r, &slots, n) != 0) {
        return -1;
    }

    /* One broadcast visits every online contact's bare JID. */
    for (c = 0; c < contacts; c++) {
        vc.count = 0;
        vc.sink = 0;
        (void)mdg_registry_visit_bare(r, slots[c + 1 < n ? c + 1 : 0].bare,
                                      count_visit, &vc);
        if (vc.count != 1) {
            errors++;
        }
    }
    t0 = now_ns();
    for (c = 0; c < contacts; c++) {
        vc.count = 0;
        vc.sink = 0;
        (void)mdg_registry_visit_bare(r, slots[c + 1 < n ? c + 1 : 0].bare,
                                      count_visit, &vc);
    }
    t1 = now_ns();
    single_ns = t1 - t0;
    iters = calibrated_iters(single_ns, target_ns, 10000000u);

    t0 = now_ns();
    for (round = 0; round < iters; round++) {
        size_t total = 0;
        for (c = 0; c < contacts; c++) {
            vc.count = 0;
            if (mdg_registry_visit_bare(r, slots[c + 1 < n ? c + 1 : 0].bare,
                                        count_visit, &vc) != 0) {
                errors++;
            }
            total += vc.count;
        }
        if (total != contacts) {
            errors++;
        }
        sink ^= total;
    }
    t1 = now_ns();
    report("broadcast", iters, t1 - t0, sink);

    free_registry(r, slots, n);
    free(slots);
    if (errors) {
        fprintf(stderr, "bench_registry: %zu broadcast verification errors\n",
                errors);
        return -1;
    }
    *sink_out ^= sink;
    return 0;
}

static int run_find(size_t n, uint64_t target_ns, uint64_t *sink_out)
{
    mdg_registry *r = NULL;
    bench_slot *slots = NULL;
    uint64_t t0, t1, single_ns;
    size_t iters, i, errors = 0;
    uint64_t sink = 0;

    if (n == 0 || prepare(&r, &slots, n) != 0) {
        return -1;
    }
    if (mdg_registry_find_active(r, slots[0].session->full) != slots[0].session) {
        errors++;
    }
    t0 = now_ns();
    (void)mdg_registry_find_active(r, slots[0].session->full);
    t1 = now_ns();
    single_ns = t1 - t0;
    iters = calibrated_iters(single_ns, target_ns, 50000000u);

    t0 = now_ns();
    for (i = 0; i < iters; i++) {
        mdg_session *s = mdg_registry_find_active(r,
            slots[i % n].session->full);
        if (s != slots[i % n].session) {
            errors++;
        }
        sink ^= (uint64_t)(uintptr_t)s;
    }
    t1 = now_ns();
    report("find_active", iters, t1 - t0, sink);

    free_registry(r, slots, n);
    free(slots);
    if (errors) {
        fprintf(stderr, "bench_registry: %zu find verification errors\n", errors);
        return -1;
    }
    *sink_out ^= sink;
    return 0;
}

static int run_bind_release(size_t n, uint64_t *sink_out)
{
    mdg_registry *r;
    bench_slot *slots;
    bench_rng rng = { 0x0ddc0ffee1234567ull };
    uint64_t t0, t1;
    size_t i;
    uint64_t sink = 0;

    r = mdg_registry_create();
    slots = (bench_slot *)calloc(n ? n : 1, sizeof *slots);
    if (!r || !slots) {
        mdg_registry_destroy(r);
        free(slots);
        return -1;
    }

    t0 = now_ns();
    for (i = 0; i < n; i++) {
        if (bind_one(r, &rng, &slots[i], i) != 0) {
            free_registry(r, slots, i);
            free(slots);
            return -1;
        }
    }
    t1 = now_ns();
    report("bind", n, t1 - t0, 0);

    t0 = now_ns();
    for (i = 0; i < n; i++) {
        mdg_registry_release(r, slots[i].session);
        mdg_session_free(slots[i].session);
        slots[i].session = NULL;
    }
    t1 = now_ns();
    report("release", n, t1 - t0, 0);
    if (mdg_registry_count(r) != 0) {
        fprintf(stderr, "bench_registry: registry not empty after release\n");
        mdg_registry_destroy(r);
        free(slots);
        return -1;
    }
    mdg_registry_destroy(r);
    free(slots);
    (void)sink;
    (void)sink_out;
    return 0;
}

static void usage(FILE *out)
{
    fprintf(out,
            "usage: bench_registry [--n N] [--contacts C] [--target-ms MS]\n"
            "defaults: n=10000 contacts=100 target-ms=100\n");
}

int main(int argc, char **argv)
{
    size_t n = 10000;
    size_t contacts = 100;
    uint64_t target_ms = 100;
    uint64_t target_ns;
    uint64_t sink = 0;
    int i;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        char *end = NULL;
        if (strcmp(a, "--help") == 0) {
            usage(stdout);
            return 0;
        }
        if (i + 1 >= argc) {
            usage(stderr);
            return 2;
        }
        if (strcmp(a, "--n") == 0) {
            n = (size_t)strtoull(argv[++i], &end, 10);
        } else if (strcmp(a, "--contacts") == 0) {
            contacts = (size_t)strtoull(argv[++i], &end, 10);
        } else if (strcmp(a, "--target-ms") == 0) {
            target_ms = strtoull(argv[++i], &end, 10);
        } else {
            usage(stderr);
            return 2;
        }
        if (!end || *end != '\0') {
            usage(stderr);
            return 2;
        }
    }
    if (n == 0 || contacts == 0 || contacts > n || target_ms == 0) {
        usage(stderr);
        return 2;
    }
    target_ns = target_ms * 1000000ull;
    if (target_ns > 2000000000ull) {
        target_ns = 2000000000ull;
    }

    printf("mdg_registry bench  n=%zu contacts=%zu target_ms=%llu\n", n,
           contacts, (unsigned long long)target_ms);
    printf("%-14s %12s %12s %10s   %s\n", "workload", "ops", "ns/op", "Mops/s",
           "checksum");
    if (run_visit(n, 1, target_ns, &sink) != 0 ||
        run_visit(n, 4, target_ns, &sink) != 0 ||
        run_broadcast(n, contacts, target_ns, &sink) != 0 ||
        run_find(n, target_ns, &sink) != 0 ||
        run_bind_release(n, &sink) != 0) {
        return 1;
    }
    return 0;
}
