#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_auth_sqlite.h"
#include "xmpp_i18n.h"
#include "xmpp_io.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
#include "xmpp_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

#define DISCO_NS "http://jabber.org/protocol/disco#info"
#define TEST_WRITE_NS "urn:mdg:test-write"

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_db[MDG_TEST_PATH_MAX];
static char g_madrigal_db[MDG_TEST_PATH_MAX];
static char g_log[MDG_TEST_PATH_MAX];

static int seed_admin(xa_db *db, void *ctx)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;

    (void)ctx;
    if (xi_opaque_prepare("adminpw", pw, sizeof pw) != XI_OK)
        return -1;
    xa_error_clear(&err);
    if (xa_bootstrap(db, "admin@example.test", pw,
                     (int64_t)xp_wall_ms(), &err) != XA_OK) {
        memset(pw, 0, sizeof pw);
        return -1;
    }
    memset(pw, 0, sizeof pw);
    return 0;
}

static int setup_dirs(unsigned workers)
{
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char cert_path[MDG_TEST_PATH_MAX + 16];
    char key_path[MDG_TEST_PATH_MAX + 16];
    char text[8192];
    int n;

    if (mdg_test_make_temp_dir(g_dir, sizeof g_dir) != 0)
        return -1;
    if (mdg_test_path_join(g_cfg, sizeof g_cfg, g_dir, "madrigal.conf") != 0 ||
        mdg_test_path_join(g_db, sizeof g_db, g_dir, "auth.sqlite") != 0 ||
        mdg_test_path_join(g_madrigal_db, sizeof g_madrigal_db, g_dir,
                           "madrigal.sqlite") != 0 ||
        mdg_test_path_join(g_log, sizeof g_log, g_dir, "server.log") != 0)
        return -1;
    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    snprintf(cert_path, sizeof cert_path, "%s/server.pem", MDG_TEST_CERT_DIR);
    snprintf(key_path, sizeof key_path, "%s/server.key", MDG_TEST_CERT_DIR);
    n = snprintf(text, sizeof text,
                 "domain = example.test\n"
                 "listen = 127.0.0.1:0\n"
                 "cert = %s\n"
                 "key = %s\n"
                 "ca = %s\n"
                 "auth_db = %s\n"
                 "madrigal_db = %s\n"
                 "log_level = debug\n"
                 "workers = %u\n",
                 cert_path, key_path, ca_path, g_db, g_madrigal_db, workers);
    if (n < 0 || (size_t)n >= sizeof text ||
        mdg_test_write_file(g_cfg, text) != 0)
        return -1;
    if (mdg_test_template_auth_copy("async-writes-admin", g_db, seed_admin,
                                    NULL) != 0)
        return -1;
    return 0;
}

static void set_env(const char *name, const char *value)
{
#ifdef _WIN32
    _putenv_s(name, value ? value : "");
#else
    if (value)
        setenv(name, value, 1);
    else
        unsetenv(name);
#endif
}

static int parse_port_after(const char *text, const char *marker,
                            unsigned *port)
{
    const char *p = strstr(text, marker);
    unsigned long v;
    char *end = NULL;

    if (!p)
        return -1;
    p += strlen(marker);
    v = strtoul(p, &end, 10);
    if (end == p || v == 0 || v > 65535)
        return -1;
    *port = (unsigned)v;
    return 0;
}

static int start_server(mdg_test_child *child, unsigned *port,
                        const char *gate)
{
    const char *argv[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };
    char *log = NULL;
    int rc = -1;

    set_env("MDG_TEST_ASYNC_GATE", gate);
    set_env("MDG_TEST_ASYNC_GATE_OP", "test_write");
    set_env("MDG_TEST_ASYNC_SYNTHETIC_WRITE", "1");
    if (mdg_test_write_file(g_log, "") != 0) {
        set_env("MDG_TEST_ASYNC_GATE", NULL);
        set_env("MDG_TEST_ASYNC_GATE_OP", NULL);
        set_env("MDG_TEST_ASYNC_SYNTHETIC_WRITE", NULL);
        return -1;
    }
    if (mdg_test_spawn_bg(argv, g_log, child) != 0) {
        set_env("MDG_TEST_ASYNC_GATE", NULL);
        set_env("MDG_TEST_ASYNC_GATE_OP", NULL);
        set_env("MDG_TEST_ASYNC_SYNTHETIC_WRITE", NULL);
        return -1;
    }
    set_env("MDG_TEST_ASYNC_GATE", NULL);
    set_env("MDG_TEST_ASYNC_GATE_OP", NULL);
    set_env("MDG_TEST_ASYNC_SYNTHETIC_WRITE", NULL);
    if (mdg_test_wait_log(g_log, "listening on 127.0.0.1:", 10000) != 1)
        goto done;
    if (mdg_test_read_log(g_log, &log) != 0 || !log ||
        parse_port_after(log, "listening on 127.0.0.1:", port) != 0)
        goto done;
    rc = 0;
done:
    free(log);
    return rc;
}

static void stop_server(mdg_test_child *child, const char *label)
{
    int code = -1;

    if (child->running) {
        if (mdg_test_child_stop(child) != 0) {
            fprintf(stderr, "FAIL %s: cannot signal server\n", label);
            g_failures++;
        } else if (mdg_test_wait_exit(child, 10000, &code) != 1 ||
                   code != 0) {
            fprintf(stderr, "FAIL %s: exit code %d\n", label, code);
            g_failures++;
        }
    }
    mdg_test_child_cleanup(child);
}

static mdg_tc *new_client(xp_io *loop)
{
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char err[256];

    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    return mdg_tc_create(loop, ca_path, err, sizeof err);
}

static int connect_login(mdg_tc *tc, unsigned port, const char *resource)
{
    char err[256];

    if (!tc)
        return -1;
    if (mdg_tc_connect(tc, "127.0.0.1", port, "example.test", "admin",
                       "adminpw", resource, err, sizeof err) != 0)
        return -1;
    return mdg_tc_wait_ready(tc, 5000) == 1 ? 0 : -1;
}

static void send_synthetic_write(mdg_tc *tc, const char *id)
{
    sg_attr attrs[2];
    sg_node query;
    sg_node iq;

    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "set";
    attrs[1].local = "id";
    attrs[1].value = (char *)id;
    memset(&query, 0, sizeof query);
    query.ns = TEST_WRITE_NS;
    query.local = "query";
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = 2;
    iq.children = &query;
    iq.child_count = 1;
    CHECK(mdg_tc_send_stanza(tc, &iq) == 0);
}

static void send_disco_get(mdg_tc *tc, const char *id)
{
    sg_attr attrs[2];
    sg_node query;
    sg_node iq;

    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "get";
    attrs[1].local = "id";
    attrs[1].value = (char *)id;
    memset(&query, 0, sizeof query);
    query.ns = DISCO_NS;
    query.local = "query";
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = 2;
    iq.children = &query;
    iq.child_count = 1;
    CHECK(mdg_tc_send_stanza(tc, &iq) == 0);
}

static char *gate_path(void)
{
    static char path[MDG_TEST_PATH_MAX];

    if (mdg_test_path_join(path, sizeof path, g_dir, "async_gate") != 0)
        return NULL;
    return path;
}

static char *gate_suffix(const char *base, const char *suffix)
{
    static char path[MDG_TEST_PATH_MAX];

    if (!base)
        return NULL;
    if (snprintf(path, sizeof path, "%s.%s", base, suffix) >=
        (int)sizeof path)
        return NULL;
    return path;
}

static int file_exists(const char *path)
{
    FILE *f;

    if (!path)
        return 0;
    f = fopen(path, "rb");
    if (!f)
        return 0;
    fclose(f);
    return 1;
}

static int wait_file_pump(mdg_tc *tc, const char *path, int timeout_ms)
{
    uint64_t deadline;

    if (!path)
        return 0;
    deadline = xp_wall_ms() + (uint64_t)timeout_ms;
    for (;;) {
        if (file_exists(path))
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        if (tc)
            (void)mdg_tc_pump(tc, 1);
        else
            mdg_thread_sleep_ms(1);
    }
}

static sp_node *collect_stanza(mdg_tc *tc, const char *label, int timeout_ms)
{
    sp_node *s = NULL;
    int r;

    if (!tc) {
        fprintf(stderr, "FAIL [%s]: no client\n", label);
        g_failures++;
        return NULL;
    }
    r = mdg_tc_collect_stanza(tc, timeout_ms, &s);
    if (r == 1 && s)
        return s;
    fprintf(stderr, "FAIL [%s]: collect=%d (no stanza)\n", label, r);
    g_failures++;
    mdg_tc_stanza_free(s);
    return NULL;
}

static void expect_no_stanza(mdg_tc *tc, const char *label, int timeout_ms)
{
    sp_node *s = NULL;
    int r;

    if (!tc) {
        fprintf(stderr, "FAIL [%s]: no client\n", label);
        g_failures++;
        return;
    }
    r = mdg_tc_collect_stanza(tc, timeout_ms, &s);
    if (r == 0)
        return;
    fprintf(stderr, "FAIL [%s]: expected silence, got r=%d local='%s'\n",
            label, r, s && s->local ? s->local : "");
    g_failures++;
    mdg_tc_stanza_free(s);
}

static int expect_result_id(mdg_tc *tc, const char *label, const char *id,
                            const char *child_ns)
{
    sp_node *s = collect_stanza(tc, label, 4000);
    const char *type;
    const char *gid;

    if (!s)
        return -1;
    type = mdg_sp_attr(s, "type");
    gid = mdg_sp_attr(s, "id");
    if (!type || strcmp(type, "result") != 0) {
        fprintf(stderr, "FAIL [%s]: type='%s' want result\n", label,
                type ? type : "");
        g_failures++;
    }
    if (!gid || strcmp(gid, id) != 0) {
        fprintf(stderr, "FAIL [%s]: id='%s' want '%s'\n", label,
                gid ? gid : "", id);
        g_failures++;
    }
    if (child_ns) {
        if (s->child_count < 1 || !s->children ||
            !s->children[0].ns ||
            strcmp(s->children[0].ns, child_ns) != 0) {
            fprintf(stderr, "FAIL [%s]: unexpected result child\n", label);
            g_failures++;
        }
    }
    mdg_tc_stanza_free(s);
    return 0;
}

static int log_pos(const char *needle)
{
    char *log = NULL;
    char *p;
    int pos = -1;

    if (mdg_test_read_log(g_log, &log) != 0 || !log)
        return -1;
    p = strstr(log, needle);
    if (p)
        pos = (int)(p - log);
    free(log);
    return pos;
}

static int log_contains(const char *needle)
{
    return log_pos(needle) >= 0;
}

static void test_mailbox_gate_blocks_and_replays(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;
    int cont_pos;
    int replay_pos;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server(&child, &port, gate) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c && connect_login(a, port, "r1") == 0 &&
                connect_login(b, port, "r2") == 0 &&
                connect_login(c, port, "r3") == 0) {
                send_synthetic_write(a, "hold1");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* Conn B stanza is deferred by the global write gate. */
                send_disco_get(b, "b1");
                expect_no_stanza(b, "B deferred while write pending", 150);

                /* Conn C close event is deferred too (state close log absent). */
                CHECK(mdg_tc_close(c) == 0);
                (void)mdg_tc_pump(c, 100);
                CHECK(mdg_test_wait_log(g_log, "connection closed 3",
                                        3000) == 1);
                CHECK(!log_contains("state close event for connection 3"));

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);

                expect_result_id(a, "held synthetic write result", "hold1",
                                 TEST_WRITE_NS);
                expect_result_id(b, "deferred B disco result", "b1",
                                 DISCO_NS);
                CHECK(mdg_test_wait_log(
                          g_log, "state close event for connection 3",
                          3000) == 1);
                cont_pos = log_pos("test write continuation delivered");
                replay_pos = log_pos("write gate replay event");
                CHECK(cont_pos >= 0);
                CHECK(replay_pos >= 0);
                if (cont_pos >= 0 && replay_pos >= 0)
                    CHECK(cont_pos < replay_pos);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "mailbox write gate scenario");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_direct_mode_not_gated(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(1) != 0)
        return;
    gate = gate_path();
    if (start_server(&child, &port, gate) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_login(a, port, "r1") == 0 &&
                connect_login(b, port, "r2") == 0) {
                send_synthetic_write(a, "d1");
                expect_result_id(a, "direct synthetic write result", "d1",
                                 TEST_WRITE_NS);
                CHECK(!file_exists(gate_suffix(gate, "reached")));
                CHECK(log_contains(
                    "test synthetic write completed synchronously (direct mode)"));

                send_disco_get(b, "d2");
                expect_result_id(b, "direct B disco result", "d2", DISCO_NS);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "direct mode scenario");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "FAIL: socket init failed\n");
        return 1;
    }
    test_mailbox_gate_blocks_and_replays();
    test_direct_mode_not_gated();
    xp_io_global_cleanup();
    if (g_failures) {
        fprintf(stderr, "mdg_it_async_writes: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("mdg_it_async_writes: all checks passed\n");
    return 0;
}
