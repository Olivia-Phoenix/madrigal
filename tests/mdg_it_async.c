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

#define ROSTER_NS "jabber:iq:roster"
#define DISCO_NS "http://jabber.org/protocol/disco#info"
#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"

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

static int seed_roster(void)
{
    xmp_persistence *store = NULL;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item item;
    const char *groups[1] = { "Friends" };
    int rc = -1;

    xmp_error_clear(&err);
    if (xmp_sqlite_open(g_madrigal_db, &store, &err) != XMP_OK || !store)
        return -1;
    memset(&item, 0, sizeof item);
    if (xmp_write_begin(store, &tx, &err) == XMP_OK && tx) {
        if (xmp_roster_set(tx, "admin@example.test", "bob@example.test",
                           "Bob", groups, 1, &item, &err) == XMP_OK) {
            xmp_roster_item_free(&item);
            if (xmp_commit(tx, &err) == XMP_OK)
                rc = 0;
            else
                tx = NULL;
        } else {
            xmp_rollback(tx);
        }
    }
    xmp_close(store);
    return rc;
}

static int setup_dirs(void)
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
                 "workers = 2\n",
                 cert_path, key_path, ca_path, g_db, g_madrigal_db);
    if (n < 0 || (size_t)n >= sizeof text ||
        mdg_test_write_file(g_cfg, text) != 0)
        return -1;
    if (mdg_test_template_auth_copy("async-it-admin", g_db, seed_admin,
                                    NULL) != 0)
        return -1;
    if (seed_roster() != 0)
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
                        const char *gate, const char *timeout_ms)
{
    const char *argv[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };
    char *log = NULL;
    int rc = -1;

    set_env("MDG_TEST_ASYNC_GATE", gate);
    set_env("MDG_TEST_ASYNC_TIMEOUT_MS", timeout_ms);
    if (mdg_test_write_file(g_log, "") != 0) {
        set_env("MDG_TEST_ASYNC_GATE", NULL);
        set_env("MDG_TEST_ASYNC_TIMEOUT_MS", NULL);
        return -1;
    }
    if (mdg_test_spawn_bg(argv, g_log, child) != 0) {
        set_env("MDG_TEST_ASYNC_GATE", NULL);
        set_env("MDG_TEST_ASYNC_TIMEOUT_MS", NULL);
        return -1;
    }
    set_env("MDG_TEST_ASYNC_GATE", NULL);
    set_env("MDG_TEST_ASYNC_TIMEOUT_MS", NULL);
    if (mdg_test_wait_log(g_log, "listening on 127.0.0.1:", 10000) != 1) {
        fprintf(stderr, "FAIL: server did not listen\n");
        goto done;
    }
    if (mdg_test_read_log(g_log, &log) != 0 || !log ||
        parse_port_after(log, "listening on 127.0.0.1:", port) != 0) {
        fprintf(stderr, "FAIL: cannot parse listening port\n");
        goto done;
    }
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

static void send_roster_get(mdg_tc *tc, const char *id)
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
    query.ns = ROSTER_NS;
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
    fprintf(stderr, "FAIL [%s]: expected silence, got r=%d local='%s' id='%s'\n",
            label, r, s && s->local ? s->local : "",
            s ? (mdg_sp_attr(s, "id") ? mdg_sp_attr(s, "id") : "") : "");
    g_failures++;
    mdg_tc_stanza_free(s);
}

static int expect_iq_result(mdg_tc *tc, const char *label, const char *id,
                            const char *from, const char *to,
                            const char **child_ns, const char **child_local,
                            sp_node **out_stanza)
{
    sp_node *s = collect_stanza(tc, label, 4000);
    const char *type;
    const char *gid;
    const char *gfrom;
    const char *gto;

    if (!s)
        return -1;
    type = mdg_sp_attr(s, "type");
    gid = mdg_sp_attr(s, "id");
    gfrom = mdg_sp_attr(s, "from");
    gto = mdg_sp_attr(s, "to");
    if (!s->local || strcmp(s->local, "iq") != 0)
        CHECK(0);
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
    if (from && (!gfrom || strcmp(gfrom, from) != 0)) {
        fprintf(stderr, "FAIL [%s]: from='%s' want '%s'\n", label,
                gfrom ? gfrom : "", from);
        g_failures++;
    }
    if (to && (!gto || strcmp(gto, to) != 0)) {
        fprintf(stderr, "FAIL [%s]: to='%s' want '%s'\n", label,
                gto ? gto : "", to);
        g_failures++;
    }
    if (child_ns && child_local) {
        if (s->child_count < 1 || !s->children) {
            fprintf(stderr, "FAIL [%s]: missing result child\n", label);
            g_failures++;
        } else {
            const sp_node *c = &s->children[0];

            if (!c->ns || strcmp(c->ns, *child_ns) != 0 || !c->local ||
                strcmp(c->local, *child_local) != 0) {
                fprintf(stderr, "FAIL [%s]: child {%s}%s\n", label,
                        c->ns ? c->ns : "", c->local ? c->local : "");
                g_failures++;
            }
        }
    }
    if (out_stanza)
        *out_stanza = s;
    else
        mdg_tc_stanza_free(s);
    return 0;
}

static void expect_roster_result_item(mdg_tc *tc, const char *label,
                                      const char *id)
{
    static const char *rns = ROSTER_NS;
    static const char *rlocal = "query";
    sp_node *s = NULL;

    if (expect_iq_result(tc, label, id, "admin@example.test",
                         "admin@example.test/r1", &rns, &rlocal, &s) != 0)
        return;
    if (s) {
        const sp_node *q = &s->children[0];

        CHECK(q->child_count == 1);
        if (q->child_count == 1) {
            const sp_node *item = &q->children[0];
            const char *jid = mdg_sp_attr(item, "jid");
            const char *name = mdg_sp_attr(item, "name");

            CHECK(item->local && strcmp(item->local, "item") == 0);
            CHECK(jid && strcmp(jid, "bob@example.test") == 0);
            CHECK(name && strcmp(name, "Bob") == 0);
        }
    }
    mdg_tc_stanza_free(s);
}

static void expect_disco_result(mdg_tc *tc, const char *label,
                                const char *id, const char *to)
{
    static const char *dns = DISCO_NS;
    static const char *dlocal = "query";
    sp_node *s = NULL;

    if (expect_iq_result(tc, label, id, "admin@example.test", to, &dns,
                         &dlocal, &s) != 0)
        return;
    mdg_tc_stanza_free(s);
}

static void expect_roster_error(mdg_tc *tc, const char *label, const char *id)
{
    sp_node *s = collect_stanza(tc, label, 4000);
    const char *type;
    const char *gid;
    const char *gfrom;
    const char *gto;
    const sp_node *q;
    const sp_node *err;
    const sp_node *cond;

    if (!s)
        return;
    type = mdg_sp_attr(s, "type");
    gid = mdg_sp_attr(s, "id");
    gfrom = mdg_sp_attr(s, "from");
    gto = mdg_sp_attr(s, "to");
    CHECK(type && strcmp(type, "error") == 0);
    CHECK(gid && strcmp(gid, id) == 0);
    CHECK(gfrom && strcmp(gfrom, "admin@example.test") == 0);
    CHECK(gto && strcmp(gto, "admin@example.test/r1") == 0);
    CHECK(s->child_count == 2);
    if (s->child_count == 2) {
        q = &s->children[0];
        err = &s->children[1];
        CHECK(q->ns && strcmp(q->ns, ROSTER_NS) == 0);
        CHECK(q->local && strcmp(q->local, "query") == 0);
        CHECK(q->child_count == 0);
        CHECK(err->local && strcmp(err->local, "error") == 0);
        {
            const char *et = mdg_sp_attr(err, "type");

            CHECK(et && strcmp(et, "wait") == 0);
        }
        CHECK(err->child_count == 1);
        if (err->child_count == 1) {
            cond = &err->children[0];
            CHECK(cond->ns && strcmp(cond->ns, STANZAS_NS) == 0);
            CHECK(cond->local &&
                  strcmp(cond->local, "internal-server-error") == 0);
        }
    }
    mdg_tc_stanza_free(s);
}

static char *gate_path(const char *name)
{
    static char path[MDG_TEST_PATH_MAX];
    char base[MDG_TEST_PATH_MAX];

    if (mdg_test_path_join(base, sizeof base, g_dir, name) != 0)
        return NULL;
    if (snprintf(path, sizeof path, "%s", base) >= (int)sizeof path)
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

static int wait_file_pump(mdg_tc *tc, const char *path, int timeout_ms)
{
    uint64_t deadline;

    if (!path)
        return 0;
    deadline = xp_wall_ms() + (uint64_t)timeout_ms;
    for (;;) {
        FILE *f = fopen(path, "rb");

        if (f) {
            fclose(f);
            return 1;
        }
        if (xp_wall_ms() >= deadline)
            return 0;
        if (tc)
            (void)mdg_tc_pump(tc, 1);
        else
            mdg_thread_sleep_ms(1);
    }
}

static int touch_file(const char *path)
{
    return path ? mdg_test_write_file(path, "1") : -1;
}

static void test_no_response_before_completion(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0)
        return;
    gate = gate_path("gate1");
    if (start_server(&child, &port, gate, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 && connect_login(r1, port, "r1") == 0) {
                send_roster_get(r1, "g1");
                CHECK(wait_file_pump(r1, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_no_stanza(r1, "before async release", 150);
                CHECK(touch_file(gate_suffix(gate, "release")) == 0);
                expect_roster_result_item(r1, "after async release", "g1");
                expect_no_stanza(r1, "no duplicate", 100);
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "no-response scenario");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_pipeline_order_and_nonblocking(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    mdg_tc *r2 = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0)
        return;
    gate = gate_path("gate2");
    if (start_server(&child, &port, gate, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            r2 = new_client(loop);
            if (r1 && r2 && connect_login(r1, port, "r1") == 0 &&
                connect_login(r2, port, "r2") == 0) {
                send_roster_get(r1, "p1");
                send_roster_get(r1, "p2");
                send_disco_get(r1, "p3");
                CHECK(wait_file_pump(r1, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* Other connections stay responsive while r1 is gated. */
                send_disco_get(r2, "q1");
                expect_disco_result(r2, "r2 disco while r1 gated", "q1",
                                    "admin@example.test/r2");
                expect_no_stanza(r1, "r1 pipeline held", 100);

                CHECK(touch_file(gate_suffix(gate, "release")) == 0);
                expect_roster_result_item(r1, "pipeline first result", "p1");
                expect_roster_result_item(r1, "pipeline second result", "p2");
                expect_disco_result(r1, "pipeline third disco", "p3",
                                    "admin@example.test/r1");
                expect_no_stanza(r1, "pipeline no extras", 100);
            }
        }
    }
    mdg_tc_destroy(r1);
    mdg_tc_destroy(r2);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "pipeline scenario");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_error_completion(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0)
        return;
    gate = gate_path("gate3");
    if (start_server(&child, &port, gate, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 && connect_login(r1, port, "r1") == 0) {
                send_roster_get(r1, "e1");
                CHECK(wait_file_pump(r1, gate_suffix(gate, "reached"),
                                     3000) == 1);
                CHECK(touch_file(gate_suffix(gate, "fail")) == 0);
                CHECK(touch_file(gate_suffix(gate, "release")) == 0);
                expect_roster_error(r1, "async error completion", "e1");

                remove(gate_suffix(gate, "fail"));
                send_roster_get(r1, "e2");
                expect_roster_result_item(r1, "after async error", "e2");
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "error scenario");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_timeout_completion(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0)
        return;
    gate = gate_path("gate4");
    if (start_server(&child, &port, gate, "150") == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 && connect_login(r1, port, "r1") == 0) {
                send_roster_get(r1, "t1");
                CHECK(wait_file_pump(r1, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_roster_error(r1, "async timeout error", "t1");
                CHECK(touch_file(gate_suffix(gate, "release")) == 0);
                CHECK(mdg_test_wait_log(
                          g_log, "dropping unknown async completion token",
                          3000) == 1);
                expect_no_stanza(r1, "no late timeout response", 150);
                send_roster_get(r1, "t2");
                expect_roster_result_item(r1, "after async timeout", "t2");
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "timeout scenario");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_closed_session_drop(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    mdg_tc *r2 = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0)
        return;
    gate = gate_path("gate5");
    if (start_server(&child, &port, gate, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 && connect_login(r1, port, "r1") == 0) {
                send_roster_get(r1, "c1");
                CHECK(wait_file_pump(r1, gate_suffix(gate, "reached"),
                                     3000) == 1);
                CHECK(mdg_tc_close(r1) == 0);
                CHECK(mdg_tc_wait_closed(r1, 3000) == 1);
                CHECK(mdg_test_wait_log(g_log, "state close event", 3000) ==
                      1);
                CHECK(touch_file(gate_suffix(gate, "release")) == 0);
                CHECK(mdg_test_wait_log(
                          g_log, "dropping unknown async completion token",
                          3000) == 1);
                CHECK(child.running != 0);
            }
            if (loop) {
                r2 = new_client(loop);
                if (r2 && connect_login(r2, port, "r2") == 0) {
                    send_roster_get(r2, "c2");
                    /* r2 expected from/to differ; check generically. */
                    {
                        sp_node *s = collect_stanza(r2, "after closed", 4000);
                        const char *id = s ? mdg_sp_attr(s, "id") : NULL;
                        const char *type = s ? mdg_sp_attr(s, "type") : NULL;

                        CHECK(s && type && strcmp(type, "result") == 0);
                        CHECK(id && strcmp(id, "c2") == 0);
                        mdg_tc_stanza_free(s);
                    }
                }
            }
        }
    }
    mdg_tc_destroy(r1);
    mdg_tc_destroy(r2);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "closed session scenario");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_superseded_session_drop(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *oldc = NULL;
    mdg_tc *newc = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0)
        return;
    gate = gate_path("gate6");
    if (start_server(&child, &port, gate, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            oldc = new_client(loop);
            newc = new_client(loop);
            if (oldc && connect_login(oldc, port, "r1") == 0) {
                send_roster_get(oldc, "s1");
                CHECK(wait_file_pump(oldc, gate_suffix(gate, "reached"),
                                     3000) == 1);
                if (newc && connect_login(newc, port, "r1") == 0) {
                    CHECK(mdg_test_wait_log(g_log, "superseding session",
                                            3000) == 1);
                    CHECK(mdg_test_wait_log(g_log, "state close event",
                                            3000) == 1);
                    CHECK(touch_file(gate_suffix(gate, "release")) == 0);
                    CHECK(mdg_test_wait_log(
                              g_log, "dropping unknown async completion token",
                              3000) == 1);
                    {
                        sp_node *late = NULL;
                        int rr = mdg_tc_collect_stanza(oldc, 100, &late);

                        CHECK(rr != 1);
                        mdg_tc_stanza_free(late);
                    }
                    CHECK(child.running != 0);
                    send_roster_get(newc, "s2");
                    expect_roster_result_item(newc,
                                              "new session after supersede",
                                              "s2");
                }
            }
        }
    }
    mdg_tc_destroy(oldc);
    mdg_tc_destroy(newc);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "superseded session scenario");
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
    test_no_response_before_completion();
    test_pipeline_order_and_nonblocking();
    test_error_completion();
    test_timeout_completion();
    test_closed_session_drop();
    test_superseded_session_drop();
    xp_io_global_cleanup();
    if (g_failures) {
        fprintf(stderr, "mdg_it_async: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("mdg_it_async: all checks passed\n");
    return 0;
}
