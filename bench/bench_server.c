/* bench_server.c — basic black-box benchmark for a real madrigald process.
 *
 * Spawns the built madrigald on a temporary config/database, provisions test
 * accounts, and drives real TLS/SCRAM clients through the existing test
 * client helper. Scenarios: login/bind churn, sequential and pipelined 1:1
 * messaging (archived), presence fan-out over subscribed contacts, offline
 * queue drain, and per-connection memory reservation.
 *
 * Build with -DMDG_BUILD_BENCHMARKS=ON and run from the build tree:
 *   cmake --preset linux-release -DMDG_BUILD_BENCHMARKS=ON
 *   cmake --build --preset linux-release --target bench_server
 *   ./build/linux-release/bench_server [options]
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "mdg_test_client.h"
#include "mdg_test_support.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#include <unistd.h>
#endif

#define BENCH_DOMAIN "example.test"
#define BENCH_ADMIN "admin@example.test"
#define BENCH_ADMIN_PW "adminpw"
#define BENCH_USER_PW "benchpw"
#define BENCH_RESOURCE "bench"

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_auth[MDG_TEST_PATH_MAX];
static char g_mdb[MDG_TEST_PATH_MAX];
static char g_log[MDG_TEST_PATH_MAX];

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

static const char *attr_local(const sp_node *n, const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->attr_count; i++) {
        if (n->attrs[i].local && strcmp(n->attrs[i].local, local) == 0) {
            return n->attrs[i].value;
        }
    }
    return NULL;
}

static int parse_port_after(const char *text, const char *marker,
                            unsigned *out)
{
    const char *p = strstr(text, marker);
    char *end = NULL;
    unsigned long v;

    if (!p) {
        return -1;
    }
    p += strlen(marker);
    v = strtoul(p, &end, 10);
    if (end == p || v == 0 || v > 65535) {
        return -1;
    }
    *out = (unsigned)v;
    return 0;
}

static int run_cli(const char *jid, const char *password)
{
    const char *argv_boot[] = { MDG_BINARY, "bootstrap", "--config", g_cfg,
                                "--jid", BENCH_ADMIN, NULL };
    const char *argv_user[] = { MDG_BINARY, "account", "add", "--config",
                                g_cfg, "--actor", BENCH_ADMIN, "--jid", jid,
                                NULL };
    char stdin_text[64];
    mdg_test_process_result res;
    int rc;

    snprintf(stdin_text, sizeof stdin_text, "%s\n", password);
    if (strcmp(jid, BENCH_ADMIN) == 0) {
        rc = mdg_test_run(argv_boot, stdin_text, &res);
    } else {
        rc = mdg_test_run(argv_user, stdin_text, &res);
    }
    if (rc != 0 || res.exit_code != 0) {
        fprintf(stderr, "bench_server: provisioning %s failed (rc=%d exit=%d): %s\n",
                jid, rc, res.exit_code, res.err ? res.err : "");
        mdg_test_process_result_free(&res);
        return -1;
    }
    mdg_test_process_result_free(&res);
    return 0;
}

static int setup_env(unsigned clients, unsigned login_batch,
                     unsigned *port_out, mdg_test_child *child)
{
    char cert[MDG_TEST_PATH_MAX + 32];
    char key[MDG_TEST_PATH_MAX + 32];
    char ca[MDG_TEST_PATH_MAX + 32];
    char text[4096];
    char *log = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    unsigned i;
    int n;
    const char *argv[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };

    if (mdg_test_make_temp_dir(g_dir, sizeof g_dir) != 0 ||
        mdg_test_path_join(g_cfg, sizeof g_cfg, g_dir, "madrigal.conf") != 0 ||
        mdg_test_path_join(g_auth, sizeof g_auth, g_dir, "auth.sqlite") != 0 ||
        mdg_test_path_join(g_mdb, sizeof g_mdb, g_dir, "madrigal.sqlite") != 0 ||
        mdg_test_path_join(g_log, sizeof g_log, g_dir, "server.log") != 0) {
        fprintf(stderr, "bench_server: cannot create temporary paths\n");
        return -1;
    }
    snprintf(cert, sizeof cert, "%s/server.pem", MDG_TEST_CERT_DIR);
    snprintf(key, sizeof key, "%s/server.key", MDG_TEST_CERT_DIR);
    snprintf(ca, sizeof ca, "%s/ca.pem", MDG_TEST_CERT_DIR);
    n = snprintf(text, sizeof text,
                 "domain = %s\n"
                 "listen = *:0\n"
                 "cert = %s\n"
                 "key = %s\n"
                 "ca = %s\n"
                 "auth_db = %s\n"
                 "madrigal_db = %s\n"
                 "log_level = info\n",
                 BENCH_DOMAIN, cert, key, ca, g_auth, g_mdb);
    if (n < 0 || (size_t)n >= sizeof text ||
        mdg_test_write_file(g_cfg, text) != 0) {
        fprintf(stderr, "bench_server: cannot write config\n");
        return -1;
    }
    if (run_cli(BENCH_ADMIN, BENCH_ADMIN_PW) != 0) {
        return -1;
    }
    for (i = 1; i <= clients; i++) {
        char jid[128];

        snprintf(jid, sizeof jid, "bench%u@%s", i, BENCH_DOMAIN);
        if (run_cli(jid, BENCH_USER_PW) != 0) {
            return -1;
        }
    }
    for (i = 1; i <= login_batch; i++) {
        char jid[128];

        snprintf(jid, sizeof jid, "batch%u@%s", i, BENCH_DOMAIN);
        if (run_cli(jid, BENCH_USER_PW) != 0) {
            return -1;
        }
    }
    if (run_cli("churn@" BENCH_DOMAIN, BENCH_USER_PW) != 0 ||
        run_cli("offline@" BENCH_DOMAIN, BENCH_USER_PW) != 0) {
        return -1;
    }
    if (mdg_test_spawn_bg(argv, g_log, child) != 0) {
        fprintf(stderr, "bench_server: cannot spawn server\n");
        return -1;
    }
    if (mdg_test_wait_log(g_log, "listening on 0.0.0.0:", 5000) != 1 ||
        mdg_test_wait_log(g_log, "listening on [::]:", 5000) != 1 ||
        mdg_test_read_log(g_log, &log) != 0 || !log ||
        parse_port_after(log, "listening on 0.0.0.0:", &v4) != 0 ||
        parse_port_after(log, "listening on [::]:", &v6) != 0) {
        fprintf(stderr, "bench_server: server did not start\n");
        free(log);
        return -1;
    }
    free(log);
    (void)v6;
    *port_out = v4;
    return 0;
}

static void stop_server(mdg_test_child *child)
{
    int code = -1;

    if (child->running) {
        (void)mdg_test_child_stop(child);
        (void)mdg_test_wait_exit(child, 5000, &code);
    }
    mdg_test_child_cleanup(child);
}

static mdg_tc *new_client(xp_io *loop, const char *who)
{
    char ca_path[MDG_TEST_PATH_MAX + 32];
    char err[256];
    mdg_tc *tc;

    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    tc = mdg_tc_create(loop, ca_path, err, sizeof err);
    if (!tc) {
        fprintf(stderr, "bench_server: cannot create client %s: %s\n", who,
                err);
    }
    return tc;
}

static int pump_until_ready(xp_io *loop, mdg_tc **clients, size_t n,
                            int timeout_ms)
{
    uint64_t deadline = xp_io_now_ms(loop) + (uint64_t)timeout_ms;

    for (;;) {
        size_t i;
        int all = 1;

        for (i = 0; i < n; i++) {
            if (!mdg_tc_is_ready(clients[i])) {
                all = 0;
                if (mdg_tc_is_closed(clients[i]) ||
                    mdg_tc_had_error(clients[i])) {
                    return -1;
                }
            }
        }
        if (all) {
            return 0;
        }
        if (xp_io_now_ms(loop) >= deadline) {
            return -1;
        }
        if (mdg_tc_pump(clients[0], 1) != 0) {
            return -1;
        }
    }
}

static size_t drain_all(xp_io *loop, mdg_tc **clients, size_t n,
                        int quiet_ms)
{
    uint64_t start = xp_io_now_ms(loop);
    uint64_t last = start;
    size_t total = 0;

    for (;;) {
        size_t i;
        int got = 0;

        for (i = 0; i < n; i++) {
            for (;;) {
                sp_node *s = NULL;
                int r = mdg_tc_collect_stanza(clients[i], 0, &s);

                if (r != 1) {
                    break;
                }
                mdg_tc_stanza_free(s);
                got = 1;
                total++;
            }
        }
        if (got) {
            last = xp_io_now_ms(loop);
        } else if (xp_io_now_ms(loop) - last >= (uint64_t)quiet_ms) {
            break;
        }
        if (xp_io_now_ms(loop) - start > (uint64_t)quiet_ms + 5000) {
            break;
        }
        if (mdg_tc_pump(clients[0], 1) != 0) {
            break;
        }
    }
    return total;
}

static int send_presence(mdg_tc *tc, const char *type, const char *id,
                         const char *to, const char *status)
{
    sg_attr attrs[4];
    sg_node kids[1];
    sg_node p;
    size_t na = 0;

    memset(attrs, 0, sizeof attrs);
    if (type) {
        attrs[na].local = "type";
        attrs[na].value = type;
        na++;
    }
    if (id) {
        attrs[na].local = "id";
        attrs[na].value = id;
        na++;
    }
    if (to) {
        attrs[na].local = "to";
        attrs[na].value = to;
        na++;
    }
    memset(&p, 0, sizeof p);
    p.ns = "jabber:client";
    p.local = "presence";
    p.attrs = attrs;
    p.attr_count = na;
    if (status) {
        memset(kids, 0, sizeof kids);
        kids[0].ns = "jabber:client";
        kids[0].local = "status";
        kids[0].text = status;
        p.children = kids;
        p.child_count = 1;
    }
    return mdg_tc_send_stanza(tc, &p);
}

static int send_chat(mdg_tc *tc, const char *id, const char *to,
                     const char *body)
{
    sg_attr attrs[3];
    sg_node body_node;
    sg_node msg;

    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "chat";
    attrs[1].local = "id";
    attrs[1].value = id;
    attrs[2].local = "to";
    attrs[2].value = to;
    memset(&body_node, 0, sizeof body_node);
    body_node.ns = "jabber:client";
    body_node.local = "body";
    body_node.text = body;
    memset(&msg, 0, sizeof msg);
    msg.ns = "jabber:client";
    msg.local = "message";
    msg.attrs = attrs;
    msg.attr_count = 3;
    msg.children = &body_node;
    msg.child_count = 1;
    return mdg_tc_send_stanza(tc, &msg);
}

static int send_chat_retry(xp_io *loop, mdg_tc *tc, const char *id,
                           const char *to, const char *body)
{
    uint64_t deadline = xp_io_now_ms(loop) + 10000;

    for (;;) {
        if (send_chat(tc, id, to, body) == 0) {
            return 0;
        }
        if (xp_io_now_ms(loop) >= deadline) {
            return -1;
        }
        if (mdg_tc_pump(tc, 0) != 0) {
            return -1;
        }
    }
}

static int send_roster_get(mdg_tc *tc, const char *id)
{
    sg_attr attrs[2];
    sg_node query;
    sg_node iq;

    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "get";
    attrs[1].local = "id";
    attrs[1].value = id;
    memset(&query, 0, sizeof query);
    query.ns = "jabber:iq:roster";
    query.local = "query";
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = 2;
    iq.children = &query;
    iq.child_count = 1;
    return mdg_tc_send_stanza(tc, &iq);
}

static int wait_presence_type(xp_io *loop, mdg_tc *pump_tc, mdg_tc *tc,
                              const char *type, size_t want, int timeout_ms)
{
    uint64_t deadline = xp_io_now_ms(loop) + (uint64_t)timeout_ms;
    size_t got = 0;

    while (got < want) {
        int progressed = 0;

        for (;;) {
            sp_node *s = NULL;
            int r = mdg_tc_collect_stanza(tc, 0, &s);

            if (r == 1) {
                const char *t = attr_local(s, "type");
                const char *from = attr_local(s, "from");

                if (s->local && strcmp(s->local, "presence") == 0 &&
                    type && t && strcmp(t, type) == 0 && from) {
                    got++;
                    progressed = 1;
                }
                mdg_tc_stanza_free(s);
                if (got >= want) {
                    return 0;
                }
            } else if (r == 0) {
                break;
            } else {
                return -1;
            }
        }
        if (!progressed && xp_io_now_ms(loop) >= deadline) {
            return -1;
        }
        if (xp_io_now_ms(loop) >= deadline) {
            return -1;
        }
        if (mdg_tc_pump(pump_tc, 0) != 0) {
            return -1;
        }
    }
    return 0;
}

static int wait_presence_id(xp_io *loop, mdg_tc *pump_tc, mdg_tc **recips,
                            size_t rn, const char *id)
{
    unsigned char *got = (unsigned char *)calloc(rn > 0 ? rn : 1, 1);
    uint64_t deadline = now_ns() + 5000000000ull;
    int rc = 1;

    (void)loop;
    if (!got) {
        return -1;
    }
    for (;;) {
        size_t i;
        size_t done = 0;

        for (i = 0; i < rn; i++) {
            if (got[i]) {
                done++;
                continue;
            }
            for (;;) {
                sp_node *s = NULL;
                int r = mdg_tc_collect_stanza(recips[i], 0, &s);

                if (r == 1) {
                    const char *sid = attr_local(s, "id");

                    if (s->local && strcmp(s->local, "presence") == 0 &&
                        sid && strcmp(sid, id) == 0) {
                        got[i] = 1;
                        done++;
                        mdg_tc_stanza_free(s);
                        break;
                    }
                    mdg_tc_stanza_free(s);
                } else if (r == 0) {
                    break;
                } else {
                    rc = -1;
                    goto out;
                }
            }
        }
        if (done == rn) {
            rc = 0;
            goto out;
        }
        if (now_ns() >= deadline) {
            rc = -1;
            goto out;
        }
        if (mdg_tc_pump(pump_tc, 0) != 0) {
            rc = -1;
            goto out;
        }
    }
out:
    free(got);
    return rc;
}

static int wait_message_id(xp_io *loop, mdg_tc *pump_tc, mdg_tc *tc,
                           const char *id)
{
    uint64_t deadline = xp_io_now_ms(loop) + 5000;

    for (;;) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, 0, &s);

        if (r == 1) {
            const char *sid = attr_local(s, "id");
            int match = s->local && strcmp(s->local, "message") == 0 && sid &&
                        strcmp(sid, id) == 0;

            mdg_tc_stanza_free(s);
            if (match) {
                return 0;
            }
        } else if (r < 0) {
            return -1;
        }
        if (xp_io_now_ms(loop) >= deadline) {
            return -1;
        }
        if (mdg_tc_pump(pump_tc, 0) != 0) {
            return -1;
        }
    }
}

static int wait_message_prefix(xp_io *loop, mdg_tc *pump_tc, mdg_tc *tc,
                               const char *prefix, size_t want, int timeout_ms)
{
    uint64_t deadline = xp_io_now_ms(loop) + (uint64_t)timeout_ms;
    size_t plen = strlen(prefix);
    size_t got = 0;

    while (got < want) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, 0, &s);

        if (r == 1) {
            const char *sid = attr_local(s, "id");

            if (s->local && strcmp(s->local, "message") == 0 && sid &&
                strncmp(sid, prefix, plen) == 0) {
                got++;
            }
            mdg_tc_stanza_free(s);
            continue;
        }
        if (r < 0) {
            return -1;
        }
        if (xp_io_now_ms(loop) >= deadline) {
            return -1;
        }
        if (mdg_tc_pump(pump_tc, 0) != 0) {
            return -1;
        }
    }
    return 0;
}

static int wait_iq_id(xp_io *loop, mdg_tc *pump_tc, mdg_tc *tc,
                      const char *id)
{
    uint64_t deadline = xp_io_now_ms(loop) + 5000;

    for (;;) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, 0, &s);

        if (r == 1) {
            const char *sid = attr_local(s, "id");
            int match = s->local && strcmp(s->local, "iq") == 0 && sid &&
                        strcmp(sid, id) == 0;

            mdg_tc_stanza_free(s);
            if (match) {
                return 0;
            }
        } else if (r < 0) {
            return -1;
        }
        if (xp_io_now_ms(loop) >= deadline) {
            return -1;
        }
        if (mdg_tc_pump(pump_tc, 0) != 0) {
            return -1;
        }
    }
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;

    return x < y ? -1 : (x > y ? 1 : 0);
}

static void print_latency(const char *name, uint64_t *samples, size_t n,
                          uint64_t total_ns, double cpu_ms)
{
    uint64_t p50 = 0, p99 = 0;
    double ms_total = (double)total_ns / 1e6;
    double ops = ms_total > 0 ? (double)n * 1000.0 / ms_total : 0.0;

    if (n > 0) {
        qsort(samples, n, sizeof *samples, cmp_u64);
        p50 = samples[(n - 1) * 50 / 100];
        p99 = samples[(n - 1) * 99 / 100];
    }
    printf("%s count=%zu total_ms=%.2f ops_per_s=%.1f p50_ms=%.3f "
           "p99_ms=%.3f server_cpu_ms=%.1f\n",
           name, n, ms_total, ops, (double)p50 / 1e6, (double)p99 / 1e6,
           cpu_ms);
}

#if defined(__linux__)
static double read_server_cpu_ms(long pid)
{
    char path[64];
    char line[1024];
    char *close_paren;
    char *save = NULL;
    char *tok;
    unsigned long long utime = 0, stime = 0;
    FILE *f;
    int field;

    snprintf(path, sizeof path, "/proc/%ld/stat", pid);
    f = fopen(path, "r");
    if (!f) {
        return -1.0;
    }
    if (!fgets(line, sizeof line, f)) {
        fclose(f);
        return -1.0;
    }
    fclose(f);
    close_paren = strrchr(line, ')');
    if (!close_paren || close_paren[1] == '\0') {
        return -1.0;
    }
    /* Fields after ") ": 0=state ... 11=utime, 12=stime. */
    tok = strtok_r(close_paren + 1, " ", &save);
    for (field = 0; tok && field <= 12; field++) {
        if (field == 11) {
            utime = strtoull(tok, NULL, 10);
        } else if (field == 12) {
            stime = strtoull(tok, NULL, 10);
        }
        tok = strtok_r(NULL, " ", &save);
    }
    {
        long hz = sysconf(_SC_CLK_TCK);

        if (hz <= 0) {
            hz = 100;
        }
        return (double)(utime + stime) * 1000.0 / (double)hz;
    }
}

static int read_server_mem(long pid, unsigned long long *vmsize,
                           unsigned long long *rss)
{
    char path[64];
    char line[256];
    FILE *f;

    *vmsize = 0;
    *rss = 0;
    snprintf(path, sizeof path, "/proc/%ld/status", pid);
    f = fopen(path, "r");
    if (!f) {
        return -1;
    }
    while (fgets(line, sizeof line, f)) {
        unsigned long long kb;

        if (sscanf(line, "VmSize: %llu kB", &kb) == 1) {
            *vmsize = kb * 1024ull;
        } else if (sscanf(line, "VmRSS: %llu kB", &kb) == 1) {
            *rss = kb * 1024ull;
        }
    }
    fclose(f);
    return 0;
}
#else
static double read_server_cpu_ms(long pid)
{
    (void)pid;
    return -1.0;
}

static int read_server_mem(long pid, unsigned long long *vmsize,
                           unsigned long long *rss)
{
    (void)pid;
    (void)vmsize;
    (void)rss;
    return -1;
}
#endif

static int run_login_batch(xp_io *loop, unsigned port, unsigned count,
                           uint64_t *samples, mdg_test_child *child)
{
    mdg_tc *batch[64];
    unsigned char *ready;
    unsigned i;
    size_t got = 0;
    uint64_t t0, wall;
    double cpu0, cpu1;
    int rc = -1;

    if (count == 0) {
        return 0;
    }
    if (count > 64) {
        fprintf(stderr, "bench_server: login batch must be at most 64\n");
        return -1;
    }
    memset(batch, 0, sizeof batch);
    ready = (unsigned char *)calloc(count, 1);
    if (!ready) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        batch[i] = new_client(loop, "login_batch");
        if (!batch[i]) {
            goto out;
        }
    }
    t0 = now_ns();
    cpu0 = read_server_cpu_ms((long)child->pid);
    for (i = 0; i < count; i++) {
        char user[32];
        char err[256];

        snprintf(user, sizeof user, "batch%u", i + 1);
        if (mdg_tc_connect(batch[i], "127.0.0.1", port, BENCH_DOMAIN, user,
                           BENCH_USER_PW, "batch", err, sizeof err) != 0) {
            fprintf(stderr, "bench_server: batch connect %u failed: %s\n", i,
                    err);
            goto out;
        }
    }
    {
        uint64_t deadline = now_ns() + 15000000000ull;

        while (got < count) {
            for (i = 0; i < count; i++) {
                if (ready[i]) {
                    continue;
                }
                if (mdg_tc_is_ready(batch[i])) {
                    ready[i] = 1;
                    samples[i] = now_ns() - t0;
                    got++;
                } else if (mdg_tc_is_closed(batch[i]) ||
                           mdg_tc_had_error(batch[i])) {
                    fprintf(stderr,
                            "bench_server: batch login %u closed early\n", i);
                    goto out;
                }
            }
            if (got >= count) {
                break;
            }
            if (now_ns() >= deadline) {
                fprintf(stderr, "bench_server: batch login timed out\n");
                goto out;
            }
            if (mdg_tc_pump(batch[0], 0) != 0) {
                goto out;
            }
        }
    }
    wall = now_ns() - t0;
    cpu1 = read_server_cpu_ms((long)child->pid);
    print_latency("login_batch", samples, count, wall,
                  cpu1 > cpu0 ? cpu1 - cpu0 : 0.0);
    rc = 0;
out:
    for (i = 0; i < count; i++) {
        if (batch[i]) {
            mdg_tc_destroy(batch[i]);
        }
    }
    free(ready);
    return rc;
}

static int run_benchmark(unsigned port, mdg_test_child *child,
                         unsigned nclients, unsigned login_iters,
                         unsigned login_batch_count, unsigned msg_iters,
                         unsigned pipe_iters, unsigned multi_iters,
                         unsigned opt_pairs, unsigned window,
                         unsigned presence_iters, unsigned offline_iters,
                         unsigned payload_len)
{
    xp_io *loop = NULL;
    mdg_tc *clients[64];
    mdg_tc *offline_tc = NULL;
    char **jids = NULL;
    char *payload = NULL;
    uint64_t *samples = NULL;
    size_t max_samples = login_iters + login_batch_count + msg_iters +
                         presence_iters + 16;
    unsigned long long base_vm = 0, base_rss = 0;
    unsigned i;
    int rc = 1;

    if (nclients < 2 || nclients > 64) {
        fprintf(stderr, "bench_server: clients must be between 2 and 64\n");
        return 1;
    }
    memset(clients, 0, sizeof clients);
    loop = xp_io_create();
    if (!loop) {
        fprintf(stderr, "bench_server: cannot create client loop\n");
        return 1;
    }
    payload = (char *)malloc(payload_len + 1);
    jids = (char **)calloc(nclients, sizeof *jids);
    samples = (uint64_t *)calloc(max_samples, sizeof *samples);
    if (!payload || !jids || !samples) {
        fprintf(stderr, "bench_server: out of memory\n");
        goto cleanup;
    }
    memset(payload, 'x', payload_len);
    payload[payload_len] = '\0';
    for (i = 0; i < nclients; i++) {
        jids[i] = (char *)malloc(64);
        if (!jids[i]) {
            goto cleanup;
        }
        snprintf(jids[i], 64, "bench%u@%s", i + 1, BENCH_DOMAIN);
    }

    /* Baseline before any connection so the per-connection figure is clean. */
#if defined(__linux__)
    (void)read_server_mem((long)child->pid, &base_vm, &base_rss);
#endif

    /* Persistent clients for the remaining scenarios. */
    for (i = 0; i < nclients; i++) {
        char user[32];
        char err[256];

        snprintf(user, sizeof user, "bench%u", i + 1);
        clients[i] = new_client(loop, jids[i]);
        if (!clients[i]) {
            goto cleanup;
        }
        if (mdg_tc_connect(clients[i], "127.0.0.1", port, BENCH_DOMAIN, user,
                           BENCH_USER_PW, BENCH_RESOURCE, err, sizeof err) !=
            0) {
            fprintf(stderr, "bench_server: connect %s failed: %s\n", jids[i],
                    err);
            goto cleanup;
        }
    }
    if (pump_until_ready(loop, clients, nclients, 15000) != 0) {
        fprintf(stderr, "bench_server: clients did not all become ready\n");
        goto cleanup;
    }
#if defined(__linux__)
    {
        unsigned long long after_vm = 0, after_rss = 0;

        if (read_server_mem((long)child->pid, &after_vm, &after_rss) == 0) {
            printf("memory clients=%u vmsize_before=%llu "
                   "vmsize_after=%llu vmsize_per_conn=%llu "
                   "rss_before=%llu rss_after=%llu rss_per_conn=%llu\n",
                   nclients, base_vm, after_vm,
                   after_vm > base_vm ? (after_vm - base_vm) / nclients
                                      : 0ull,
                   base_rss, after_rss,
                   after_rss > base_rss ? (after_rss - base_rss) / nclients
                                        : 0ull);
        }
    }
#else
    (void)base_vm;
    (void)base_rss;
    printf("memory clients=%u n/a\n", nclients);
#endif

    /* Login/bind churn on a dedicated account. */
    {
        size_t idx;
        unsigned iter;
        double cpu_start = read_server_cpu_ms((long)child->pid);
        double cpu_end;

        for (iter = 0; iter < login_iters; iter++) {
            mdg_tc *tc = new_client(loop, "churn");
            char err[256];
            uint64_t t0;

            if (!tc) {
                goto cleanup;
            }
            t0 = now_ns();
            if (mdg_tc_connect(tc, "127.0.0.1", port, BENCH_DOMAIN, "churn",
                               BENCH_USER_PW, BENCH_RESOURCE, err,
                               sizeof err) != 0) {
                fprintf(stderr, "bench_server: churn connect failed: %s\n",
                        err);
                mdg_tc_destroy(tc);
                goto cleanup;
            }
            if (mdg_tc_wait_ready(tc, 10000) != 1) {
                fprintf(stderr,
                        "bench_server: churn login %u did not become ready\n",
                        iter);
                mdg_tc_destroy(tc);
                goto cleanup;
            }
            samples[iter] = now_ns() - t0;
            mdg_tc_destroy(tc);
        }
        {
            uint64_t total = 0;

            for (idx = 0; idx < login_iters; idx++) {
                total += samples[idx];
            }
            cpu_end = read_server_cpu_ms((long)child->pid);
            print_latency("login", samples, login_iters, total,
                          cpu_end > cpu_start ? cpu_end - cpu_start : 0.0);
        }
    }

    if (run_login_batch(loop, port, login_batch_count, samples, child) != 0) {
        goto cleanup;
    }

    /* Initial available presence on every client. */
    for (i = 0; i < nclients; i++) {
        if (send_presence(clients[i], NULL, "init", NULL, "init") != 0) {
            fprintf(stderr, "bench_server: initial presence failed\n");
            goto cleanup;
        }
    }
    drain_all(loop, clients, nclients, 100);

    /* Presence fan-out setup: bench2..N subscribe to bench1, bench1 approves. */
    for (i = 1; i < nclients; i++) {
        if (send_presence(clients[i], "subscribe", NULL, jids[0], NULL) != 0) {
            fprintf(stderr, "bench_server: subscribe failed\n");
            goto cleanup;
        }
    }
    if (wait_presence_type(loop, clients[0], clients[0], "subscribe",
                           nclients - 1, 10000) != 0) {
        fprintf(stderr, "bench_server: broadcaster missed subscribe requests\n");
        goto cleanup;
    }
    for (i = 1; i < nclients; i++) {
        if (send_presence(clients[0], "subscribed", NULL, jids[i], NULL) != 0) {
            fprintf(stderr, "bench_server: subscribed failed\n");
            goto cleanup;
        }
    }
    drain_all(loop, clients, nclients, 200);

    /* Presence fan-out latency: one update to all N-1 recipients. */
    {
        uint64_t total = 0;
        unsigned iter;
        double cpu_start = read_server_cpu_ms((long)child->pid);
        double cpu_end;

        for (iter = 0; iter < presence_iters; iter++) {
            char id[32];
            uint64_t t0;

            snprintf(id, sizeof id, "p%u", iter);
            t0 = now_ns();
            if (send_presence(clients[0], NULL, id, NULL, "fanout") != 0 ||
                wait_presence_id(loop, clients[0], &clients[1],
                                 nclients - 1, id) != 0) {
                fprintf(stderr,
                        "bench_server: presence fan-out iteration %u failed\n",
                        iter);
                goto cleanup;
            }
            samples[iter] = now_ns() - t0;
            total += samples[iter];
        }
        cpu_end = read_server_cpu_ms((long)child->pid);
        print_latency("presence_fanout", samples, presence_iters, total,
                      cpu_end > cpu_start ? cpu_end - cpu_start : 0.0);
        printf("presence_fanout_recipients=%u deliveries=%llu\n",
               nclients - 1,
               (unsigned long long)presence_iters * (nclients - 1));
    }

    /* Sequential 1:1 message round trips (archived before delivery). */
    {
        uint64_t total = 0;
        unsigned iter;
        double cpu_start = read_server_cpu_ms((long)child->pid);
        double cpu_end;

        for (iter = 0; iter < msg_iters; iter++) {
            char id[32];
            uint64_t t0;

            snprintf(id, sizeof id, "s%u", iter);
            t0 = now_ns();
            if (send_chat(clients[0], id, jids[1], payload) != 0 ||
                wait_message_id(loop, clients[0], clients[1], id) != 0) {
                fprintf(stderr,
                        "bench_server: sequential message %u failed\n", iter);
                goto cleanup;
            }
            samples[iter] = now_ns() - t0;
            total += samples[iter];
        }
        cpu_end = read_server_cpu_ms((long)child->pid);
        print_latency("message_seq", samples, msg_iters, total,
                      cpu_end > cpu_start ? cpu_end - cpu_start : 0.0);
    }

    /* Pipelined 1:1 message throughput in bursts of `window`. */
    {
        uint64_t start = now_ns(), elapsed;
        double cpu_start = read_server_cpu_ms((long)child->pid);
        double cpu_end;
        unsigned sent = 0;
        unsigned w = window ? window : 1;

        while (sent < pipe_iters) {
            unsigned burst = pipe_iters - sent < w ? pipe_iters - sent : w;
            unsigned j;

            for (j = 0; j < burst; j++) {
                char id[32];

                snprintf(id, sizeof id, "p%u", sent + j);
                if (send_chat(clients[0], id, jids[1], payload) != 0) {
                    fprintf(stderr,
                            "bench_server: pipelined send %u failed\n",
                            sent + j);
                    goto cleanup;
                }
            }
            if (wait_message_prefix(loop, clients[0], clients[1], "p", burst,
                                    10000) != 0) {
                fprintf(stderr, "bench_server: pipelined receive failed\n");
                goto cleanup;
            }
            sent += burst;
        }
        elapsed = now_ns() - start;
        cpu_end = read_server_cpu_ms((long)child->pid);
        printf("message_pipe count=%u window=%u total_ms=%.2f msgs_per_s=%.1f "
               "server_cpu_ms=%.1f\n",
               pipe_iters, w, (double)elapsed / 1e6,
               elapsed > 0 ? (double)pipe_iters * 1e9 / (double)elapsed
                           : 0.0,
               cpu_end > cpu_start ? cpu_end - cpu_start : 0.0);
    }

    /* Concurrent 1:1 archived messages across pairs of clients. */
    if (multi_iters > 0 && nclients >= 2) {
        unsigned pairs = opt_pairs ? opt_pairs : nclients / 2;
        unsigned sent[32];
        unsigned w = window ? window : 1;
        unsigned p;
        size_t total = 0;
        uint64_t start, elapsed;
        double cpu_start, cpu_end;

        if (pairs > nclients / 2) {
            pairs = nclients / 2;
        }
        if (pairs > 32) {
            pairs = 32;
        }
        memset(sent, 0, sizeof sent);
        total = (size_t)pairs * multi_iters;
        start = now_ns();
        cpu_start = read_server_cpu_ms((long)child->pid);
        for (;;) {
            unsigned burst[32];
            int any = 0;

            memset(burst, 0, sizeof burst);
            for (p = 0; p < pairs; p++) {
                unsigned j;

                if (sent[p] >= multi_iters) {
                    continue;
                }
                any = 1;
                burst[p] = multi_iters - sent[p] < w ? multi_iters - sent[p]
                                                     : w;
                for (j = 0; j < burst[p]; j++) {
                    char id[32];

                    snprintf(id, sizeof id, "q%u_%u", p, sent[p] + j);
                    if (send_chat(clients[p], id, jids[pairs + p],
                                  payload) != 0) {
                        fprintf(stderr,
                                "bench_server: multi send pair %u failed\n", p);
                        goto cleanup;
                    }
                }
            }
            if (!any) {
                break;
            }
            for (p = 0; p < pairs; p++) {
                char prefix[16];

                if (burst[p] == 0) {
                    continue;
                }
                snprintf(prefix, sizeof prefix, "q%u_", p);
                if (wait_message_prefix(loop, clients[0], clients[pairs + p],
                                        prefix, burst[p], 10000) != 0) {
                    fprintf(stderr,
                            "bench_server: multi receive pair %u failed\n", p);
                    goto cleanup;
                }
                sent[p] += burst[p];
            }
        }
        elapsed = now_ns() - start;
        cpu_end = read_server_cpu_ms((long)child->pid);
        printf("message_multi pairs=%u count=%zu window=%u total_ms=%.2f "
               "msgs_per_s=%.1f server_cpu_ms=%.1f\n",
               pairs, total, w, (double)elapsed / 1e6,
               elapsed > 0 ? (double)total * 1e9 / (double)elapsed : 0.0,
               cpu_end > cpu_start ? cpu_end - cpu_start : 0.0);
    }

    /* Offline queue: store M messages, then connect target and drain. */
    {
        unsigned iter;
        uint64_t start, elapsed;

        for (iter = 0; iter < offline_iters; iter++) {
            char id[32];

            snprintf(id, sizeof id, "o%u", iter);
            if (send_chat_retry(loop, clients[0], id,
                                "offline@" BENCH_DOMAIN, payload) != 0) {
                fprintf(stderr, "bench_server: offline store send %u failed\n",
                        iter);
                goto cleanup;
            }
        }
        if (send_roster_get(clients[0], "offline-flush") != 0 ||
            wait_iq_id(loop, clients[0], clients[0], "offline-flush") != 0) {
            fprintf(stderr, "bench_server: offline flush barrier failed\n");
            goto cleanup;
        }
        offline_tc = new_client(loop, "offline@" BENCH_DOMAIN);
        if (!offline_tc) {
            goto cleanup;
        }
        {
            char err[256];

            if (mdg_tc_connect(offline_tc, "127.0.0.1", port, BENCH_DOMAIN,
                               "offline", BENCH_USER_PW, BENCH_RESOURCE, err,
                               sizeof err) != 0) {
                fprintf(stderr, "bench_server: offline client connect: %s\n",
                        err);
                goto cleanup;
            }
        }
        if (mdg_tc_wait_ready(offline_tc, 10000) != 1) {
            fprintf(stderr, "bench_server: offline client not ready\n");
            goto cleanup;
        }
        {
            double cpu_start = read_server_cpu_ms((long)child->pid);
            double cpu_end;

            start = now_ns();
            if (send_presence(offline_tc, NULL, "drain", NULL, "drain") !=
                0) {
                fprintf(stderr,
                        "bench_server: offline presence send failed\n");
                goto cleanup;
            }
            if (wait_message_prefix(loop, clients[0], offline_tc, "o",
                                    offline_iters, 30000) != 0) {
                fprintf(stderr,
                        "bench_server: offline drain incomplete/timed out\n");
                goto cleanup;
            }
            elapsed = now_ns() - start;
            cpu_end = read_server_cpu_ms((long)child->pid);
            printf("offline_drain count=%u total_ms=%.2f msgs_per_s=%.1f "
                   "server_cpu_ms=%.1f\n",
                   offline_iters, (double)elapsed / 1e6,
                   elapsed > 0 ? (double)offline_iters * 1e9 / (double)elapsed
                               : 0.0,
                   cpu_end > cpu_start ? cpu_end - cpu_start : 0.0);
        }
    }

    rc = 0;

cleanup:
    if (offline_tc) {
        mdg_tc_destroy(offline_tc);
    }
    for (i = 0; i < nclients; i++) {
        if (clients[i]) {
            mdg_tc_destroy(clients[i]);
        }
    }
    if (jids) {
        for (i = 0; i < nclients; i++) {
            free(jids[i]);
        }
        free(jids);
    }
    free(payload);
    free(samples);
    if (loop) {
        xp_io_destroy(loop);
    }
    return rc;
}

int main(int argc, char **argv)
{
    unsigned clients = 8;
    unsigned login_iters = 30;
    unsigned login_batch = 8;
    unsigned msg_iters = 100;
    unsigned pipe_iters = 200;
    unsigned multi_iters = 100;
    unsigned pairs = 0;
    unsigned window = 32;
    unsigned presence_iters = 50;
    unsigned offline_iters = 100;
    unsigned payload_len = 128;
    unsigned port = 0;
    mdg_test_child child;
    int i;
    int rc;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--clients") == 0 && i + 1 < argc) {
            clients = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--login-iters") == 0 && i + 1 < argc) {
            login_iters = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--login-batch") == 0 && i + 1 < argc) {
            login_batch = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--msg-iters") == 0 && i + 1 < argc) {
            msg_iters = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--pipe-iters") == 0 && i + 1 < argc) {
            pipe_iters = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--multi-iters") == 0 && i + 1 < argc) {
            multi_iters = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--pairs") == 0 && i + 1 < argc) {
            pairs = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--window") == 0 && i + 1 < argc) {
            window = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--presence-iters") == 0 && i + 1 < argc) {
            presence_iters = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--offline-iters") == 0 && i + 1 < argc) {
            offline_iters = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc) {
            payload_len = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--help") == 0) {
            printf("usage: bench_server [--clients N] [--login-iters N]\n"
                   "                   [--login-batch N] [--msg-iters N]\n"
                   "                   [--pipe-iters N] [--multi-iters N]\n"
                   "                   [--pairs N] [--window N]\n"
                   "                   [--presence-iters N]\n"
                   "                   [--offline-iters N] [--payload N]\n");
            return 0;
        } else {
            fprintf(stderr, "bench_server: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (clients < 2 || clients > 64) {
        fprintf(stderr, "bench_server: clients must be between 2 and 64\n");
        return 2;
    }
    if (login_batch > 64) {
        fprintf(stderr, "bench_server: login batch must be at most 64\n");
        return 2;
    }
    if (pairs > 32) {
        fprintf(stderr, "bench_server: pairs must be at most 32\n");
        return 2;
    }
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "bench_server: cannot initialize sockets\n");
        return 1;
    }
    memset(&child, 0, sizeof child);
    if (setup_env(clients, login_batch, &port, &child) != 0) {
        stop_server(&child);
        if (g_dir[0]) {
            mdg_test_remove_dir(g_dir);
        }
        xp_io_global_cleanup();
        return 1;
    }
    printf("madrigal server benchmark binary=%s clients=%u login_batch=%u "
           "port=%u\n",
           MDG_BINARY, clients, login_batch, port);
    rc = run_benchmark(port, &child, clients, login_iters, login_batch,
                       msg_iters, pipe_iters, multi_iters, pairs, window,
                       presence_iters, offline_iters, payload_len);
    stop_server(&child);
    if (g_dir[0]) {
        mdg_test_remove_dir(g_dir);
    }
    xp_io_global_cleanup();
    if (rc != 0) {
        fprintf(stderr, "bench_server: FAILED\n");
        return 1;
    }
    return 0;
}
