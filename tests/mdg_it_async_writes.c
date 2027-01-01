#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_roster.h"
#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "sqlite3.h"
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

#define CHECK_STR(actual, expected)                                           \
    do {                                                                      \
        const char *a_ = (actual);                                            \
        const char *e_ = (expected);                                          \
        if (!a_ || strcmp(a_, e_) != 0) {                                     \
            fprintf(stderr,                                                   \
                    "FAIL %s:%d: %s == \"%s\", expected \"%s\"\n", __FILE__,  \
                    __LINE__, #actual, a_ ? a_ : "(null)", e_);               \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

#define DISCO_NS "http://jabber.org/protocol/disco#info"
#define TEST_WRITE_NS "urn:mdg:test-write"
#define MAM_NS "urn:xmpp:mam:2"
#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_db[MDG_TEST_PATH_MAX];
static char g_madrigal_db[MDG_TEST_PATH_MAX];
static char g_log[MDG_TEST_PATH_MAX];

static int seed_admin(xa_db *db, void *ctx)
{
    static const char *const jids[] = { "alice@example.test",
                                        "bob@example.test" };
    char pw[MDG_RESOURCE_MAX];
    char userpw[MDG_RESOURCE_MAX];
    xa_error err;
    size_t i;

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
    if (xi_opaque_prepare("secret", userpw, sizeof userpw) != XI_OK)
        return -1;
    for (i = 0; i < sizeof jids / sizeof jids[0]; i++) {
        xa_error_clear(&err);
        if (xa_account_create(db, "admin@example.test", jids[i], NULL,
                              userpw, (int64_t)xp_wall_ms(), &err) !=
            XA_OK) {
            memset(userpw, 0, sizeof userpw);
            return -1;
        }
    }
    memset(userpw, 0, sizeof userpw);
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
                 "muc_domain = conference.example.test\n"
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

static void clear_server_env(void)
{
    set_env("MDG_TEST_ASYNC_GATE", NULL);
    set_env("MDG_TEST_ASYNC_GATE_OP", NULL);
    set_env("MDG_TEST_ASYNC_SYNTHETIC_WRITE", NULL);
    set_env("MDG_TEST_ASYNC_TIMEOUT_MS", NULL);
}

static int start_server_ex(mdg_test_child *child, unsigned *port,
                           const char *gate, const char *gate_op,
                           const char *synthetic, const char *timeout_ms)
{
    const char *argv[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };
    char *log = NULL;
    int rc = -1;

    set_env("MDG_TEST_ASYNC_GATE", gate);
    set_env("MDG_TEST_ASYNC_GATE_OP", gate_op);
    set_env("MDG_TEST_ASYNC_SYNTHETIC_WRITE", synthetic);
    set_env("MDG_TEST_ASYNC_TIMEOUT_MS", timeout_ms);
    if (mdg_test_write_file(g_log, "") != 0) {
        clear_server_env();
        return -1;
    }
    if (mdg_test_spawn_bg(argv, g_log, child) != 0) {
        clear_server_env();
        return -1;
    }
    clear_server_env();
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

static int start_server(mdg_test_child *child, unsigned *port,
                        const char *gate)
{
    return start_server_ex(child, port, gate, "test_write", "1", NULL);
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
            char *log = NULL;

            fprintf(stderr, "FAIL %s: exit code %d\n", label, code);
            if (mdg_test_read_log(g_log, &log) == 0 && log)
                fprintf(stderr, "--- stop server log ---\n%s\n--- end ---\n",
                        log);
            free(log);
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

static int connect_account(mdg_tc *tc, unsigned port, const char *user,
                           const char *password, const char *resource)
{
    char err[256];

    if (!tc)
        return -1;
    if (mdg_tc_connect(tc, "127.0.0.1", port, "example.test", user, password,
                       resource, err, sizeof err) != 0)
        return -1;
    return mdg_tc_wait_ready(tc, 5000) == 1 ? 0 : -1;
}

static int connect_login(mdg_tc *tc, unsigned port, const char *resource)
{
    return connect_account(tc, port, "admin", "adminpw", resource);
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
    mdg_tc *d = NULL;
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
            d = new_client(loop);
            if (a && b && c && d &&
                connect_login(a, port, "r1") == 0 &&
                connect_login(b, port, "r2") == 0 &&
                connect_login(c, port, "r3") == 0 &&
                connect_account(d, port, "alice", "secret", "r4") == 0) {
                send_synthetic_write(a, "hold1");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* Unrelated alice account is not blocked while admin's
                 * write holds its key and no action is queued yet. */
                send_disco_get(d, "d1");
                expect_result_id(d, "unrelated D disco result", "d1",
                                 DISCO_NS);

                /* Same-account conn B stanza is deferred by keyed gate. */
                send_disco_get(b, "b1");
                expect_no_stanza(b, "B deferred while write pending", 150);

                /* Once B is queued, same-account conn C close waits too. */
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
    mdg_tc_destroy(d);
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

static void send_prefs_set(mdg_tc *tc, const char *id, const char *def,
                           const char *always_jid, const char *never_jid);
static void expect_prefs_result(mdg_tc *tc, const char *label, const char *id,
                                const char *resource, const char *def,
                                const char *always_jid, const char *never_jid);
static void check_db_prefs(const char *owner, const char *def,
                           int always_n, int never_n);

static void muc_join_creator(mdg_tc *tc, const char *room,
                             const char *nick);
static void muc_owner_send(mdg_tc *tc, const char *id, const char *room,
                           const char *fields);
static int wait_db_muc_text(const char *kind, const char *room,
                            const char *arg, const char *want,
                            int timeout_ms);
static void muc_subject_send(mdg_tc *tc, const char *id, const char *room,
                             const char *subject);
static void expect_muc_subject_broadcast(mdg_tc *tc, const char *label,
                                         const char *subject,
                                         const char *from_prefix);
static void expect_muc_leave_presence(mdg_tc *tc, const char *label,
                                      int want_110, int want_destroy);
static void send_presence_msg(mdg_tc *tc, const char *id, const char *type,
                              const char *to, const char *status);
static void send_message_body(mdg_tc *tc, const char *id, const char *to,
                              const char *type, const char *body);
static int sp_tree_has_text(const sp_node *n, const char *want);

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
                send_prefs_set(b, "d3", "roster", "bob@example.test",
                               "carol@example.test");
                expect_prefs_result(b, "direct prefs set result", "d3", "r2",
                                    "roster", "bob@example.test",
                                    "carol@example.test");
                check_db_prefs("admin@example.test", "roster", 1, 1);
                {
                    const char *room =
                        "directmuc@conference.example.test";

                    muc_join_creator(a, room, "n1");
                    muc_owner_send(a, "d4", room, NULL);
                    expect_result_id(a, "direct muc activate result", "d4",
                                     NULL);
                    CHECK(wait_db_muc_text("state", room, NULL, "active",
                                           3000) == 1);
                    muc_subject_send(a, "d5", room, "Direct");
                    expect_muc_subject_broadcast(
                        a, "direct muc subject", "Direct",
                        "directmuc@conference.example.test");
                    send_message_body(a, "d5b", room, "groupchat",
                                      "Direct body");
                    {
                        sp_node *gs = collect_stanza(
                            a, "direct muc groupchat", 4000);

                        if (gs) {
                            CHECK(gs->local &&
                                  strcmp(gs->local, "message") == 0);
                            CHECK(sp_tree_has_text(gs, "Direct body"));
                            mdg_tc_stanza_free(gs);
                        }
                    }
                    send_presence_msg(a, "d6", "unavailable",
                                      "directmuc@conference.example.test/n1",
                                      NULL);
                    expect_muc_leave_presence(a, "direct muc leave", 1, 0);
                }
                CHECK(!file_exists(gate_suffix(gate, "reached")));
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

static int log_count(const char *needle)
{
    char *log = NULL;
    const char *p;
    int count = 0;
    size_t nlen;

    if (mdg_test_read_log(g_log, &log) != 0 || !log)
        return -1;
    nlen = strlen(needle);
    p = log;
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += nlen;
    }
    free(log);
    return count;
}

static int db_prefs_snapshot(const char *owner, char *def, size_t def_cap,
                             int *always_n, int *never_n)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int rc;

    if (def && def_cap > 0)
        def[0] = '\0';
    if (always_n)
        *always_n = 0;
    if (never_n)
        *never_n = 0;
    rc = sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL);
    if (rc != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    rc = sqlite3_prepare_v2(db,
                            "SELECT default_pref FROM mam_prefs "
                            "WHERE owner=?1",
                            -1, &st, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(st, 1, owner, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *txt = sqlite3_column_text(st, 0);

        if (def && def_cap > 0)
            snprintf(def, def_cap, "%s", txt ? (const char *)txt : "");
    } else if (rc != SQLITE_DONE) {
        sqlite3_finalize(st);
        sqlite3_close(db);
        return -1;
    }
    sqlite3_finalize(st);
    st = NULL;
    rc = sqlite3_prepare_v2(db,
                            "SELECT COUNT(*) FROM mam_pref_jids "
                            "WHERE owner=?1 AND list='always'",
                            -1, &st, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(st, 1, owner, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW && always_n)
            *always_n = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
        st = NULL;
    }
    rc = sqlite3_prepare_v2(db,
                            "SELECT COUNT(*) FROM mam_pref_jids "
                            "WHERE owner=?1 AND list='never'",
                            -1, &st, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(st, 1, owner, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW && never_n)
            *never_n = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return 0;
}

static int wait_db_default(const char *owner, const char *want,
                           int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        char def[64];

        if (db_prefs_snapshot(owner, def, sizeof def, NULL, NULL) == 0 &&
            strcmp(def, want) == 0)
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(10);
    }
}

static void check_db_prefs(const char *owner, const char *def,
                           int always_n, int never_n)
{
    char got_def[64];
    int got_always = -1;
    int got_never = -1;

    CHECK(db_prefs_snapshot(owner, got_def, sizeof got_def, &got_always,
                            &got_never) == 0);
    CHECK_STR(got_def, def);
    CHECK(got_always == always_n);
    CHECK(got_never == never_n);
}

static void send_prefs_set(mdg_tc *tc, const char *id, const char *def,
                           const char *always_jid, const char *never_jid)
{
    sg_attr iq_attrs[2];
    sg_attr def_attr;
    sg_node always_list;
    sg_node never_list;
    sg_node always_jid_node;
    sg_node never_jid_node;
    sg_node prefs;
    sg_node prefs_children[2];
    sg_node iq;

    memset(&always_list, 0, sizeof always_list);
    always_list.ns = MAM_NS;
    always_list.local = "always";
    if (always_jid) {
        memset(&always_jid_node, 0, sizeof always_jid_node);
        always_jid_node.ns = MAM_NS;
        always_jid_node.local = "jid";
        always_jid_node.text = always_jid;
        always_list.children = &always_jid_node;
        always_list.child_count = 1;
    }
    memset(&never_list, 0, sizeof never_list);
    never_list.ns = MAM_NS;
    never_list.local = "never";
    if (never_jid) {
        memset(&never_jid_node, 0, sizeof never_jid_node);
        never_jid_node.ns = MAM_NS;
        never_jid_node.local = "jid";
        never_jid_node.text = never_jid;
        never_list.children = &never_jid_node;
        never_list.child_count = 1;
    }
    memset(&def_attr, 0, sizeof def_attr);
    def_attr.local = "default";
    def_attr.value = def;
    memset(&prefs, 0, sizeof prefs);
    prefs.ns = MAM_NS;
    prefs.local = "prefs";
    prefs.attrs = &def_attr;
    prefs.attr_count = 1;
    prefs_children[0] = always_list;
    prefs_children[1] = never_list;
    prefs.children = prefs_children;
    prefs.child_count = 2;
    memset(iq_attrs, 0, sizeof iq_attrs);
    iq_attrs[0].local = "type";
    iq_attrs[0].value = "set";
    iq_attrs[1].local = "id";
    iq_attrs[1].value = (char *)id;
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = iq_attrs;
    iq.attr_count = 2;
    iq.children = &prefs;
    iq.child_count = 1;
    CHECK(mdg_tc_send_stanza(tc, &iq) == 0);
}

static void send_prefs_get(mdg_tc *tc, const char *id)
{
    sg_attr iq_attrs[2];
    sg_node prefs;
    sg_node iq;

    memset(&prefs, 0, sizeof prefs);
    prefs.ns = MAM_NS;
    prefs.local = "prefs";
    memset(iq_attrs, 0, sizeof iq_attrs);
    iq_attrs[0].local = "type";
    iq_attrs[0].value = "get";
    iq_attrs[1].local = "id";
    iq_attrs[1].value = (char *)id;
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = iq_attrs;
    iq.attr_count = 2;
    iq.children = &prefs;
    iq.child_count = 1;
    CHECK(mdg_tc_send_stanza(tc, &iq) == 0);
}

static void check_prefs_list(const char *label, const sp_node *prefs,
                             const char *name, const char *jid)
{
    const sp_node *list = mdg_sp_child(prefs, MAM_NS, name);

    if (!jid) {
        CHECK(list != NULL);
        if (list)
            CHECK(list->child_count == 0);
        return;
    }
    if (!list) {
        fprintf(stderr, "FAIL [%s]: missing %s list\n", label, name);
        g_failures++;
        return;
    }
    CHECK(list->child_count == 1);
    if (list->child_count == 1) {
        const sp_node *j = &list->children[0];

        CHECK(j->ns && strcmp(j->ns, MAM_NS) == 0);
        CHECK(j->local && strcmp(j->local, "jid") == 0);
        CHECK_STR(j->text, jid);
    }
}

static void expect_prefs_result(mdg_tc *tc, const char *label, const char *id,
                                const char *resource, const char *def,
                                const char *always_jid, const char *never_jid)
{
    sp_node *s = collect_stanza(tc, label, 5000);
    const sp_node *prefs;
    char want_to[128];

    if (!s)
        return;
    snprintf(want_to, sizeof want_to, "admin@example.test/%s", resource);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "result") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), "admin@example.test") == 0);
    CHECK(mdg_sp_attr(s, "to") &&
          strcmp(mdg_sp_attr(s, "to"), want_to) == 0);
    prefs = mdg_sp_child(s, MAM_NS, "prefs");
    CHECK(prefs != NULL);
    if (prefs) {
        CHECK(mdg_sp_attr(prefs, "default") &&
              strcmp(mdg_sp_attr(prefs, "default"), def) == 0);
        check_prefs_list(label, prefs, "always", always_jid);
        check_prefs_list(label, prefs, "never", never_jid);
    }
    mdg_tc_stanza_free(s);
}

static void expect_prefs_error(mdg_tc *tc, const char *label, const char *id,
                               const char *resource, const char *err_type,
                               const char *condition)
{
    sp_node *s = collect_stanza(tc, label, 5000);
    const sp_node *err;
    const sp_node *cond;
    char want_to[128];

    if (!s)
        return;
    snprintf(want_to, sizeof want_to, "admin@example.test/%s", resource);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "error") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), "admin@example.test") == 0);
    CHECK(mdg_sp_attr(s, "to") &&
          strcmp(mdg_sp_attr(s, "to"), want_to) == 0);
    err = mdg_sp_child(s, "jabber:client", "error");
    CHECK(err != NULL);
    if (err) {
        CHECK(mdg_sp_attr(err, "type") &&
              strcmp(mdg_sp_attr(err, "type"), err_type) == 0);
        cond = mdg_sp_child(err, STANZAS_NS, condition);
        CHECK(cond != NULL);
    }
    CHECK(mdg_sp_child(s, MAM_NS, "prefs") != NULL);
    mdg_tc_stanza_free(s);
}

static void test_prefs_set_commit_before_emit(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "mam_prefs_set", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && connect_login(a, port, "r1") == 0) {
                send_prefs_set(a, "pc1", "roster", "bob@example.test",
                               "carol@example.test");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_no_stanza(a, "prefs result held by gate", 150);
                check_db_prefs("admin@example.test", "", 0, 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_prefs_result(a, "prefs result after release", "pc1",
                                    "r1", "roster", "bob@example.test",
                                    "carol@example.test");
                check_db_prefs("admin@example.test", "roster", 1, 1);
                send_prefs_get(a, "pg1");
                expect_prefs_result(a, "prefs get after commit", "pg1", "r1",
                                    "roster", "bob@example.test",
                                    "carol@example.test");
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "prefs commit before emit");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_prefs_set_rollback(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char *p = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "mam_prefs_set", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && connect_login(a, port, "r1") == 0) {
                p = gate_suffix(gate, "release");
                CHECK(p && mdg_test_write_file(p, "1") == 0);
                p = gate_suffix(gate, "fail");
                CHECK(p && mdg_test_write_file(p, "1") == 0);
                send_prefs_set(a, "pr1", "never", "bob@example.test", NULL);
                expect_prefs_error(a, "prefs rollback error", "pr1", "r1",
                                   "wait", "internal-server-error");
                expect_no_stanza(a, "prefs rollback no duplicate", 150);
                check_db_prefs("admin@example.test", "", 0, 0);
                send_prefs_get(a, "pr2");
                expect_prefs_result(a, "prefs unchanged after rollback",
                                    "pr2", "r1", "always", NULL, NULL);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "prefs rollback");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_prefs_set_timeout_late(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "mam_prefs_set", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && connect_login(a, port, "r1") == 0) {
                send_prefs_set(a, "pt1", "never", "bob@example.test",
                               "carol@example.test");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_prefs_error(a, "prefs timeout error", "pt1", "r1",
                                   "wait", "internal-server-error");
                expect_no_stanza(a, "prefs timeout single error", 150);
                CHECK(log_count("async mam prefs set timed out") == 1);
                check_db_prefs("admin@example.test", "", 0, 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_db_default("admin@example.test", "never", 3000) ==
                      1);
                CHECK(mdg_test_wait_log(
                          g_log, "mam prefs set completion suppressed",
                          3000) == 1);
                expect_no_stanza(a, "prefs timeout late no duplicate", 150);
                check_db_prefs("admin@example.test", "never", 1, 1);
                send_prefs_get(a, "pt2");
                expect_prefs_result(a, "prefs committed after timeout",
                                    "pt2", "r1", "never", "bob@example.test",
                                    "carol@example.test");
                CHECK(log_count("async mam prefs set timed out") == 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "prefs timeout late");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_prefs_set_closed_drops_output(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "mam_prefs_set", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_login(a, port, "r1") == 0) {
                send_prefs_set(a, "pcl1", "never", "bob@example.test", NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                CHECK(mdg_tc_close(a) == 0);
                (void)mdg_tc_pump(a, 100);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate deferred event kind 3 conn 1",
                          3000) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_db_default("admin@example.test", "never", 3000) ==
                      1);
                CHECK(mdg_test_wait_log(
                          g_log, "mam prefs set completion suppressed",
                          3000) == 1);
                CHECK(!log_contains("updated mam prefs for "
                                    "admin@example.test/r1"));
                CHECK(connect_login(b, port, "r2") == 0);
                send_prefs_get(b, "pcl2");
                expect_prefs_result(b, "prefs get after closed requester",
                                    "pcl2", "r2", "never",
                                    "bob@example.test", NULL);
                check_db_prefs("admin@example.test", "never", 1, 0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "prefs closed requester");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_prefs_set_superseded_drops_output(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char err[256];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "mam_prefs_set", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_login(a, port, "r1") == 0) {
                uint64_t deadline;
                int got_result = 0;
                sp_node *s = NULL;

                send_prefs_set(a, "psp1", "never", "bob@example.test", NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                CHECK(mdg_tc_connect(b, "127.0.0.1", port, "example.test",
                                     "admin", "adminpw", "r1", err,
                                     sizeof err) == 0);
                deadline = xp_wall_ms() + 3000u;
                while (xp_wall_ms() < deadline &&
                       !(log_contains(
                             "write gate deferred event kind 4") &&
                         log_contains(
                             "write gate detaching superseded connection")))
                    (void)mdg_tc_pump(b, 2);
                CHECK(log_contains("write gate deferred event kind 4"));
                CHECK(log_contains(
                    "write gate detaching superseded connection"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(mdg_tc_wait_ready(b, 5000) == 1);
                CHECK(mdg_tc_wait_closed(a, 5000) == 1);
                CHECK(mdg_test_wait_log(
                          g_log, "mam prefs set completion suppressed",
                          3000) == 1);
                check_db_prefs("admin@example.test", "never", 1, 0);
                while (mdg_tc_collect_stanza(a, 10, &s) == 1) {
                    if (mdg_sp_attr(s, "id") &&
                        strcmp(mdg_sp_attr(s, "id"), "psp1") == 0 &&
                        mdg_sp_attr(s, "type") &&
                        strcmp(mdg_sp_attr(s, "type"), "result") == 0)
                        got_result = 1;
                    mdg_tc_stanza_free(s);
                    s = NULL;
                }
                CHECK(!got_result);
                send_prefs_get(b, "psp2");
                expect_prefs_result(b, "prefs get after supersede", "psp2",
                                    "r1", "never", "bob@example.test", NULL);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "prefs superseded requester");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void send_roster_set(mdg_tc *tc, const char *id, const char *contact,
                            const char *name, const char *sub,
                            const char *const *groups, size_t group_count)
{
    sg_attr iq_attrs[2];
    sg_attr item_attrs[3];
    sg_node group_nodes[12];
    sg_node item;
    sg_node query;
    sg_node iq;
    size_t ac = 0;
    size_t i;

    CHECK(group_count <= 12);
    if (group_count > 12)
        return;
    memset(item_attrs, 0, sizeof item_attrs);
    item_attrs[ac].local = "jid";
    item_attrs[ac].value = (char *)contact;
    ac++;
    if (name) {
        item_attrs[ac].local = "name";
        item_attrs[ac].value = (char *)name;
        ac++;
    }
    if (sub) {
        item_attrs[ac].local = "subscription";
        item_attrs[ac].value = (char *)sub;
        ac++;
    }
    memset(group_nodes, 0, sizeof group_nodes);
    for (i = 0; i < group_count; i++) {
        group_nodes[i].ns = "jabber:iq:roster";
        group_nodes[i].local = "group";
        group_nodes[i].text = groups[i];
    }
    memset(&item, 0, sizeof item);
    item.ns = "jabber:iq:roster";
    item.local = "item";
    item.attrs = item_attrs;
    item.attr_count = ac;
    item.children = group_nodes;
    item.child_count = group_count;
    memset(&query, 0, sizeof query);
    query.ns = "jabber:iq:roster";
    query.local = "query";
    query.children = &item;
    query.child_count = 1;
    memset(iq_attrs, 0, sizeof iq_attrs);
    iq_attrs[0].local = "type";
    iq_attrs[0].value = "set";
    iq_attrs[1].local = "id";
    iq_attrs[1].value = (char *)id;
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = iq_attrs;
    iq.attr_count = 2;
    iq.children = &query;
    iq.child_count = 1;
    CHECK(mdg_tc_send_stanza(tc, &iq) == 0);
}

static void send_roster_get(mdg_tc *tc, const char *id)
{
    sg_attr iq_attrs[2];
    sg_node query;
    sg_node iq;

    memset(&query, 0, sizeof query);
    query.ns = "jabber:iq:roster";
    query.local = "query";
    memset(iq_attrs, 0, sizeof iq_attrs);
    iq_attrs[0].local = "type";
    iq_attrs[0].value = "get";
    iq_attrs[1].local = "id";
    iq_attrs[1].value = (char *)id;
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = iq_attrs;
    iq.attr_count = 2;
    iq.children = &query;
    iq.child_count = 1;
    CHECK(mdg_tc_send_stanza(tc, &iq) == 0);
}

static int db_roster_snapshot(const char *owner, const char *contact,
                              int *exists, char *name, size_t name_cap,
                              char *sub, size_t sub_cap, int *ask,
                              int *group_count)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int rc;

    if (exists)
        *exists = 0;
    if (name && name_cap)
        name[0] = '\0';
    if (sub && sub_cap)
        sub[0] = '\0';
    if (ask)
        *ask = 0;
    if (group_count)
        *group_count = 0;
    rc = sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL);
    if (rc != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    rc = sqlite3_prepare_v2(
        db,
        "SELECT name, subscription, ask_subscribe FROM roster_items "
        "WHERE owner=?1 AND contact=?2",
        -1, &st, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(st, 1, owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, contact, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *n = sqlite3_column_text(st, 0);
        const unsigned char *s = sqlite3_column_text(st, 1);

        if (exists)
            *exists = 1;
        if (name && name_cap)
            snprintf(name, name_cap, "%s", n ? (const char *)n : "");
        if (sub && sub_cap)
            snprintf(sub, sub_cap, "%s", s ? (const char *)s : "");
        if (ask)
            *ask = sqlite3_column_int(st, 2);
    } else if (rc != SQLITE_DONE) {
        sqlite3_finalize(st);
        sqlite3_close(db);
        return -1;
    }
    sqlite3_finalize(st);
    st = NULL;
    rc = sqlite3_prepare_v2(db,
                            "SELECT COUNT(*) FROM roster_groups "
                            "WHERE owner=?1 AND contact=?2",
                            -1, &st, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(st, 1, owner, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, contact, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW && group_count)
            *group_count = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return 0;
}

static void check_db_roster(const char *owner, const char *contact,
                            int want_exists, const char *want_name,
                            const char *want_sub, int want_ask,
                            int want_groups)
{
    int exists = -1;
    int ask = -1;
    int groups = -1;
    char name[64];
    char sub[32];

    CHECK(db_roster_snapshot(owner, contact, &exists, name, sizeof name, sub,
                             sizeof sub, &ask, &groups) == 0);
    CHECK(exists == want_exists);
    if (!want_exists)
        return;
    if (want_name) {
        CHECK_STR(name, want_name);
    }
    if (want_sub) {
        CHECK_STR(sub, want_sub);
    }
    CHECK(ask == want_ask);
    CHECK(groups == want_groups);
}

static int wait_db_roster_name(const char *owner, const char *contact,
                               const char *want_name, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        int exists = 0;
        char name[64];

        if (db_roster_snapshot(owner, contact, &exists, name, sizeof name,
                               NULL, 0, NULL, NULL) == 0 &&
            exists && strcmp(name, want_name) == 0)
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(10);
    }
}

static void expect_roster_result(mdg_tc *tc, const char *label,
                                 const char *id, const char *resource)
{
    sp_node *s = collect_stanza(tc, label, 5000);
    const sp_node *q;
    char want_to[128];

    if (!s)
        return;
    snprintf(want_to, sizeof want_to, "admin@example.test/%s", resource);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "result") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), "admin@example.test") == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), want_to) == 0);
    q = mdg_sp_child(s, "jabber:iq:roster", "query");
    CHECK(q != NULL && q->child_count == 0);
    mdg_tc_stanza_free(s);
}

static void expect_roster_result_generic(mdg_tc *tc, const char *label,
                                         const char *id, const char *owner,
                                         const char *resource)
{
    sp_node *s = collect_stanza(tc, label, 5000);
    const sp_node *q;
    char want_to[128];

    if (!s)
        return;
    snprintf(want_to, sizeof want_to, "%s/%s", owner, resource);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "result") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), owner) == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), want_to) == 0);
    q = mdg_sp_child(s, "jabber:iq:roster", "query");
    CHECK(q != NULL && q->child_count == 0);
    mdg_tc_stanza_free(s);
}

static void expect_roster_push(mdg_tc *tc, const char *label,
                               const char *resource, const char *contact,
                               const char *name, const char *sub,
                               int want_groups)
{
    sp_node *s = collect_stanza(tc, label, 5000);
    const sp_node *q;
    const sp_node *item;
    const char *gid;
    const char *gfrom;
    const char *gto;
    char want_to[128];

    if (!s)
        return;
    snprintf(want_to, sizeof want_to, "admin@example.test/%s", resource);
    gid = mdg_sp_attr(s, "id");
    gfrom = mdg_sp_attr(s, "from");
    gto = mdg_sp_attr(s, "to");
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "set") == 0);
    CHECK(gid && strncmp(gid, "mdg-roster-push-", 16) == 0);
    CHECK_STR(gfrom, "admin@example.test");
    CHECK_STR(gto, want_to);
    q = mdg_sp_child(s, "jabber:iq:roster", "query");
    CHECK(q != NULL);
    item = q ? mdg_sp_child(q, "jabber:iq:roster", "item") : NULL;
    CHECK(item != NULL);
    if (item) {
        CHECK(mdg_sp_attr(item, "jid") &&
              strcmp(mdg_sp_attr(item, "jid"), contact) == 0);
        if (name) {
            CHECK(mdg_sp_attr(item, "name") &&
                  strcmp(mdg_sp_attr(item, "name"), name) == 0);
        } else {
            CHECK(mdg_sp_attr(item, "name") == NULL);
        }
        CHECK(mdg_sp_attr(item, "subscription") &&
              strcmp(mdg_sp_attr(item, "subscription"), sub) == 0);
        CHECK(item->child_count == (size_t)want_groups);
    }
    mdg_tc_stanza_free(s);
}

static void expect_roster_get_item(mdg_tc *tc, const char *label,
                                   const char *id, const char *resource,
                                   const char *contact, const char *name,
                                   int want_groups)
{
    sp_node *s = collect_stanza(tc, label, 5000);
    const sp_node *q;
    const sp_node *item;
    char want_to[128];

    if (!s)
        return;
    snprintf(want_to, sizeof want_to, "admin@example.test/%s", resource);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "result") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), "admin@example.test") == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), want_to) == 0);
    q = mdg_sp_child(s, "jabber:iq:roster", "query");
    CHECK(q != NULL);
    item = q ? mdg_sp_child(q, "jabber:iq:roster", "item") : NULL;
    CHECK(item != NULL);
    if (item) {
        CHECK(mdg_sp_attr(item, "jid") &&
              strcmp(mdg_sp_attr(item, "jid"), contact) == 0);
        CHECK(mdg_sp_attr(item, "name") &&
              strcmp(mdg_sp_attr(item, "name"), name) == 0);
        CHECK(item->child_count == (size_t)want_groups);
    }
    mdg_tc_stanza_free(s);
}

static void expect_roster_error(mdg_tc *tc, const char *label,
                                const char *id, const char *resource,
                                const char *err_type, const char *condition)
{
    sp_node *s = collect_stanza(tc, label, 5000);
    const sp_node *err;
    const sp_node *cond;
    const sp_node *q;
    char want_to[128];

    if (!s)
        return;
    snprintf(want_to, sizeof want_to, "admin@example.test/%s", resource);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "error") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), "admin@example.test") == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), want_to) == 0);
    err = mdg_sp_child(s, "jabber:client", "error");
    CHECK(err != NULL);
    if (err) {
        CHECK(mdg_sp_attr(err, "type") &&
              strcmp(mdg_sp_attr(err, "type"), err_type) == 0);
        cond = mdg_sp_child(err, "urn:ietf:params:xml:ns:xmpp-stanzas",
                            condition);
        CHECK(cond != NULL);
    }
    q = mdg_sp_child(s, "jabber:iq:roster", "query");
    CHECK(q != NULL);
    mdg_tc_stanza_free(s);
}

static void test_roster_set_commit_before_emit(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned port = 0;
    char *gate = NULL;
    static const char *const groups[2] = { "Work", "Friends" };
    static const char *const groups2[1] = { "NewGroup" };

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "roster_set", NULL, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && connect_login(a, port, "r1") == 0) {
                send_roster_set(a, "rs1", "bob@example.test", "Bob", NULL,
                                groups, 2);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_no_stanza(a, "roster set held by gate", 150);
                check_db_roster("admin@example.test", "bob@example.test",
                                0, NULL, NULL, 0, 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_roster_result(a, "roster set result after release",
                                     "rs1", "r1");
                expect_roster_push(a, "roster set push after release", "r1",
                                   "bob@example.test", "Bob", "none", 2);
                check_db_roster("admin@example.test", "bob@example.test",
                                1, "Bob", "none", 0, 2);

                /* Retry identical set, then update replacing the groups. */
                send_roster_set(a, "rs2", "bob@example.test", "Bob", NULL,
                                groups, 2);
                expect_roster_result(a, "roster retry result", "rs2", "r1");
                expect_roster_push(a, "roster retry push", "r1",
                                   "bob@example.test", "Bob", "none", 2);
                check_db_roster("admin@example.test", "bob@example.test",
                                1, "Bob", "none", 0, 2);

                send_roster_set(a, "rs3", "bob@example.test", "Bob2", NULL,
                                groups2, 1);
                expect_roster_result(a, "roster update result", "rs3", "r1");
                expect_roster_push(a, "roster update push", "r1",
                                   "bob@example.test", "Bob2", "none", 1);
                check_db_roster("admin@example.test", "bob@example.test",
                                1, "Bob2", "none", 0, 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "roster commit before emit");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_roster_set_rollback_and_budget(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char *p = NULL;
    static char longname[1025];
    static char groupbufs[12][1025];
    const char *groups12[12];
    int j;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "roster_set", NULL, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && connect_login(a, port, "r1") == 0) {
                p = gate_suffix(gate, "release");
                CHECK(p && mdg_test_write_file(p, "1") == 0);
                p = gate_suffix(gate, "fail");
                CHECK(p && mdg_test_write_file(p, "1") == 0);
                send_roster_set(a, "rb1", "bob@example.test", "Bob", NULL,
                                NULL, 0);
                expect_roster_error(a, "roster rollback error", "rb1", "r1",
                                    "wait", "internal-server-error");
                expect_no_stanza(a, "roster rollback no push", 150);
                check_db_roster("admin@example.test", "bob@example.test",
                                0, NULL, NULL, 0, 0);

                p = gate_suffix(gate, "fail");
                CHECK(p && remove(p) == 0);
                memset(longname, 'n', 1024);
                longname[1024] = '\0';
                for (j = 0; j < 12; j++) {
                    memset(groupbufs[j], 'a' + j, 1024);
                    groupbufs[j][1024] = '\0';
                    groups12[j] = groupbufs[j];
                }
                send_roster_set(a, "rb2", "bob@example.test", longname,
                                NULL, groups12, 12);
                expect_roster_error(a, "roster budget error", "rb2", "r1",
                                    "wait", "resource-constraint");
                expect_no_stanza(a, "roster budget no push", 150);
                check_db_roster("admin@example.test", "bob@example.test",
                                0, NULL, NULL, 0, 0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "roster rollback budget");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_roster_set_timeout_late(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "roster_set", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_login(a, port, "r1") == 0 &&
                connect_login(b, port, "r2") == 0) {
                send_roster_set(a, "to1", "bob@example.test", "Bob", NULL,
                                NULL, 0);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_no_stanza(b, "roster no push before release", 150);
                expect_roster_error(a, "roster timeout error", "to1", "r1",
                                    "wait", "internal-server-error");
                expect_no_stanza(a, "roster timeout single error", 150);
                check_db_roster("admin@example.test", "bob@example.test",
                                0, NULL, NULL, 0, 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_roster_push(b, "roster late push to r2", "r2",
                                   "bob@example.test", "Bob", "none", 0);
                CHECK(wait_db_roster_name("admin@example.test",
                                          "bob@example.test", "Bob",
                                          3000) == 1);
                expect_no_stanza(a, "roster timeout late no duplicate", 150);
                send_roster_get(a, "to2");
                expect_roster_get_item(a, "roster get after timeout", "to2",
                                       "r1", "bob@example.test", "Bob", 0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "roster timeout late");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_roster_set_closed_and_superseded(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "roster_set", NULL, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_login(a, port, "r1") == 0 &&
                connect_login(b, port, "r2") == 0) {
                send_roster_set(a, "cl1", "bob@example.test", "Bob", NULL,
                                NULL, 0);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                CHECK(mdg_tc_close(a) == 0);
                (void)mdg_tc_pump(a, 100);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate deferred event kind 3 conn 1",
                          3000) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_roster_push(b, "roster closed push to r2", "r2",
                                   "bob@example.test", "Bob", "none", 0);
                CHECK(wait_db_roster_name("admin@example.test",
                                          "bob@example.test", "Bob",
                                          3000) == 1);
                CHECK(mdg_test_wait_log(
                          g_log, "roster set completion suppressed", 3000) ==
                      1);
                CHECK(!log_contains("stored roster item bob@example.test "
                                    "for admin@example.test"));
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "roster closed requester");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_roster_set_superseded_drops_output(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char err[256];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "roster_set", NULL, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c && connect_login(a, port, "r1") == 0 &&
                connect_login(b, port, "r2") == 0) {
                uint64_t deadline;
                int got_result = 0;
                sp_node *s = NULL;

                send_roster_set(a, "sp1", "carol@example.test", "Carol",
                                NULL, NULL, 0);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                memset(err, 0, sizeof err);
                CHECK(mdg_tc_connect(c, "127.0.0.1", port, "example.test",
                                     "admin", "adminpw", "r1", err,
                                     sizeof err) == 0);
                deadline = xp_wall_ms() + 3000u;
                while (xp_wall_ms() < deadline &&
                       !(log_contains(
                             "write gate deferred event kind 4") &&
                         log_contains(
                             "write gate detaching superseded connection")))
                    (void)mdg_tc_pump(c, 2);
                CHECK(log_contains("write gate deferred event kind 4"));
                CHECK(log_contains(
                    "write gate detaching superseded connection"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(mdg_tc_wait_ready(c, 5000) == 1);
                CHECK(mdg_tc_wait_closed(a, 5000) == 1);
                expect_roster_push(b, "roster superseded push to r2", "r2",
                                   "carol@example.test", "Carol", "none", 0);
                CHECK(mdg_test_wait_log(
                          g_log, "roster set completion suppressed", 3000) ==
                      1);
                CHECK(wait_db_roster_name("admin@example.test",
                                          "carol@example.test", "Carol",
                                          3000) == 1);
                while (mdg_tc_collect_stanza(a, 10, &s) == 1) {
                    if (mdg_sp_attr(s, "id") &&
                        strcmp(mdg_sp_attr(s, "id"), "sp1") == 0 &&
                        mdg_sp_attr(s, "type") &&
                        strcmp(mdg_sp_attr(s, "type"), "result") == 0)
                        got_result = 1;
                    mdg_tc_stanza_free(s);
                    s = NULL;
                }
                CHECK(!got_result);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "roster superseded requester");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_roster_remove_ordered_behind_set(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    static const char *const groups[1] = { "Work" };

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "roster_set", NULL, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_login(a, port, "r1") == 0 &&
                connect_login(b, port, "r2") == 0) {
                send_roster_set(a, "ord1", "bob@example.test", "New", NULL,
                                groups, 1);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                send_roster_set(b, "ord2", "bob@example.test", NULL, "remove",
                                NULL, 0);
                expect_no_stanza(b, "remove held behind pending set", 150);
                expect_no_stanza(a, "no set result before release", 100);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_roster_result(a, "ordered set result", "ord1", "r1");
                expect_roster_push(a, "ordered set push", "r1",
                                   "bob@example.test", "New", "none", 1);
                expect_roster_push(b, "ordered B set push", "r2",
                                   "bob@example.test", "New", "none", 1);
                expect_roster_result(b, "ordered remove result", "ord2",
                                     "r2");
                expect_roster_push(a, "ordered A remove push", "r1",
                                   "bob@example.test", NULL, "remove", 0);
                expect_roster_push(b, "ordered B remove push", "r2",
                                   "bob@example.test", NULL, "remove", 0);
                check_db_roster("admin@example.test", "bob@example.test",
                                0, NULL, NULL, 0, 0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "roster remove ordered behind set");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void send_presence_msg(mdg_tc *tc, const char *id, const char *type,
                              const char *to, const char *status)
{
    sg_attr attrs[3];
    sg_node st;
    sg_node pres;
    size_t ac = 0;

    memset(attrs, 0, sizeof attrs);
    if (type) {
        attrs[ac].local = "type";
        attrs[ac].value = (char *)type;
        ac++;
    }
    if (id) {
        attrs[ac].local = "id";
        attrs[ac].value = (char *)id;
        ac++;
    }
    if (to) {
        attrs[ac].local = "to";
        attrs[ac].value = (char *)to;
        ac++;
    }
    memset(&st, 0, sizeof st);
    st.ns = "jabber:client";
    st.local = "status";
    st.text = status;
    memset(&pres, 0, sizeof pres);
    pres.ns = "jabber:client";
    pres.local = "presence";
    pres.attrs = attrs;
    pres.attr_count = ac;
    if (status) {
        pres.children = &st;
        pres.child_count = 1;
    }
    CHECK(mdg_tc_send_stanza(tc, &pres) == 0);
}

static void drain_stanzas(mdg_tc *tc)
{
    sp_node *s = NULL;

    if (!tc)
        return;
    while (mdg_tc_collect_stanza(tc, 50, &s) == 1) {
        mdg_tc_stanza_free(s);
        s = NULL;
    }
}

static int db_pending_exists(const char *owner, const char *contact)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int exists = -1;

    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(db,
                           "SELECT COUNT(*) FROM roster_pending_in "
                           "WHERE owner=?1 AND contact=?2",
                           -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, owner, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, contact, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW)
            exists = sqlite3_column_int(st, 0) > 0 ? 1 : 0;
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return exists;
}

static void db_exec_simple(const char *sql)
{
    sqlite3 *db = NULL;
    char *errmsg = NULL;
    int rc;

    rc = sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READWRITE, NULL);
    if (rc != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        CHECK(0);
        return;
    }
    sqlite3_busy_timeout(db, 3000);
    rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK)
        fprintf(stderr, "sqlite exec failed: %s\n",
                errmsg ? errmsg : "unknown");
    CHECK(rc == SQLITE_OK);
    sqlite3_free(errmsg);
    sqlite3_close(db);
}

static void db_seed_roster_both(const char *owner, const char *contact)
{
    char sql[1024];

    snprintf(sql, sizeof sql,
             "DELETE FROM roster_groups WHERE owner='%s' AND contact='%s';"
             "DELETE FROM roster_pending_in WHERE owner='%s' AND contact='%s';"
             "DELETE FROM roster_items WHERE owner='%s' AND contact='%s';"
             "INSERT INTO roster_items(owner,contact,name,subscription,"
             "ask_subscribe) VALUES('%s','%s',NULL,'both',0);",
             owner, contact, owner, contact, owner, contact, owner, contact);
    db_exec_simple(sql);
}

static sp_node *collect_stanza_node(mdg_tc *tc, const char *label,
                                    int timeout_ms)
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

static void expect_presence_simple(mdg_tc *tc, const char *label,
                                   const char *type, const char *from,
                                   const char *to, const char *id,
                                   const char *status)
{
    sp_node *s = collect_stanza_node(tc, label, 5000);

    if (!s)
        return;
    CHECK(s->ns && strcmp(s->ns, "jabber:client") == 0);
    CHECK(s->local && strcmp(s->local, "presence") == 0);
    if (type) {
        CHECK(mdg_sp_attr(s, "type") &&
              strcmp(mdg_sp_attr(s, "type"), type) == 0);
    } else {
        CHECK(mdg_sp_attr(s, "type") == NULL);
    }
    if (from) {
        CHECK(mdg_sp_attr(s, "from") &&
              strcmp(mdg_sp_attr(s, "from"), from) == 0);
    }
    if (to) {
        CHECK(mdg_sp_attr(s, "to") &&
              strcmp(mdg_sp_attr(s, "to"), to) == 0);
    }
    if (id) {
        CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    }
    if (status) {
        const sp_node *st = mdg_sp_child(s, "jabber:client", "status");

        CHECK(st && st->text && strcmp(st->text, status) == 0);
    }
    mdg_tc_stanza_free(s);
}

static void expect_presence_error_msg(mdg_tc *tc, const char *label,
                                      const char *id, const char *from,
                                      const char *to, const char *err_type,
                                      const char *condition)
{
    sp_node *s = collect_stanza_node(tc, label, 5000);
    const sp_node *e;
    const sp_node *c;

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "presence") == 0);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "error") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), from) == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), to) == 0);
    e = mdg_sp_child(s, "jabber:client", "error");
    CHECK(e != NULL);
    if (e) {
        CHECK(mdg_sp_attr(e, "type") &&
              strcmp(mdg_sp_attr(e, "type"), err_type) == 0);
        c = mdg_sp_child(e, "urn:ietf:params:xml:ns:xmpp-stanzas",
                         condition);
        CHECK(c != NULL);
    }
    mdg_tc_stanza_free(s);
}

static void expect_roster_push_generic(mdg_tc *tc, const char *label,
                                       const char *from, const char *to,
                                       const char *contact,
                                       const char *subscription, int ask)
{
    sp_node *s = collect_stanza_node(tc, label, 5000);
    const sp_node *q;
    const sp_node *item;
    const char *id;

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "iq") == 0);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "set") == 0);
    id = mdg_sp_attr(s, "id");
    CHECK(id && strncmp(id, "mdg-roster-push-", 16) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), from) == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), to) == 0);
    q = mdg_sp_child(s, "jabber:iq:roster", "query");
    CHECK(q != NULL);
    item = q ? mdg_sp_child(q, "jabber:iq:roster", "item") : NULL;
    CHECK(item != NULL);
    if (item) {
        CHECK(mdg_sp_attr(item, "jid") &&
              strcmp(mdg_sp_attr(item, "jid"), contact) == 0);
        CHECK(mdg_sp_attr(item, "subscription") &&
              strcmp(mdg_sp_attr(item, "subscription"), subscription) == 0);
        if (ask) {
            CHECK(mdg_sp_attr(item, "ask") &&
                  strcmp(mdg_sp_attr(item, "ask"), "subscribe") == 0);
        } else {
            CHECK(mdg_sp_attr(item, "ask") == NULL);
        }
    }
    mdg_tc_stanza_free(s);
}

static void expect_roster_get_item_generic(mdg_tc *tc, const char *label,
                                           const char *id, const char *from,
                                           const char *to, const char *contact,
                                           const char *subscription, int ask)
{
    sp_node *s = collect_stanza_node(tc, label, 5000);
    const sp_node *q;
    const sp_node *item;

    if (!s)
        return;
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "result") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), from) == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), to) == 0);
    q = mdg_sp_child(s, "jabber:iq:roster", "query");
    CHECK(q != NULL);
    item = q ? mdg_sp_child(q, "jabber:iq:roster", "item") : NULL;
    CHECK(item != NULL);
    if (item) {
        CHECK(mdg_sp_attr(item, "jid") &&
              strcmp(mdg_sp_attr(item, "jid"), contact) == 0);
        CHECK(mdg_sp_attr(item, "subscription") &&
              strcmp(mdg_sp_attr(item, "subscription"), subscription) == 0);
        if (ask)
            CHECK(mdg_sp_attr(item, "ask") &&
                  strcmp(mdg_sp_attr(item, "ask"), "subscribe") == 0);
        else
            CHECK(mdg_sp_attr(item, "ask") == NULL);
    }
    mdg_tc_stanza_free(s);
}

static void check_db_roster_sub(const char *owner, const char *contact,
                                int exists, const char *sub, int ask)
{
    int got_exists = -1;
    int got_ask = -2;
    int groups = -1;
    char name[64];
    char got_sub[32];

    CHECK(db_roster_snapshot(owner, contact, &got_exists, name, sizeof name,
                             got_sub, sizeof got_sub, &got_ask,
                             &groups) == 0);
    CHECK(got_exists == exists);
    if (exists) {
        CHECK_STR(got_sub, sub);
        CHECK(got_ask == ask);
    }
}

static void test_subscription_commit_before_emit(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "presence_sub", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                send_presence_msg(a, "sub1", "subscribe", "bob@example.test",
                                  NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_no_stanza(a, "subscribe held result/push", 150);
                expect_no_stanza(b, "subscribe held notification", 150);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    0, NULL, 0);
                CHECK(db_pending_exists("bob@example.test",
                                        "alice@example.test") == 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_presence_simple(b, "bob gets subscribe", "subscribe",
                                       "alice@example.test",
                                       "bob@example.test", "sub1", NULL);
                expect_roster_push_generic(a, "alice subscribe push",
                                           "alice@example.test",
                                           "alice@example.test/r1",
                                           "bob@example.test", "none", 1);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "none", 1);
                CHECK(db_pending_exists("bob@example.test",
                                        "alice@example.test") == 1);

                /* Retrying the identical subscribe is a no-op. */
                send_presence_msg(a, "sub2", "subscribe",
                                  "bob@example.test", NULL);
                expect_no_stanza(a, "retry subscribe no alice output", 150);
                expect_no_stanza(b, "retry subscribe no bob output", 150);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "none", 1);
                CHECK(db_pending_exists("bob@example.test",
                                        "alice@example.test") == 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "subscribe commit before emit");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static int roster_set_attempt(mdg_tc *tc, const char *id, const char *contact,
                              const char *name, const char *const *groups,
                              size_t group_count)
{
    sp_node *s;
    const char *type;
    int ok;

    send_roster_set(tc, id, contact, name, NULL, groups, group_count);
    s = collect_stanza(tc, "roster set attempt response", 5000);
    if (!s)
        return -1;
    type = mdg_sp_attr(s, "type");
    ok = type && strcmp(type, "result") == 0;
    mdg_tc_stanza_free(s);
    if (ok) {
        s = collect_stanza(tc, "roster set attempt push", 5000);
        if (!s)
            return -1;
        mdg_tc_stanza_free(s);
        return 1;
    }
    return 0;
}

static void test_subscription_rollback_and_budget(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char *p = NULL;
    static char longname[1025];
    static char groupbufs[7][1025];
    char *groups[7];
    int j;
    int low;
    int high;
    int best = 0;
    xmp_roster_item measure_item;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "presence_sub", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                p = gate_suffix(gate, "release");
                CHECK(p && mdg_test_write_file(p, "1") == 0);
                p = gate_suffix(gate, "fail");
                CHECK(p && mdg_test_write_file(p, "1") == 0);
                send_presence_msg(a, "srb1", "subscribe",
                                  "bob@example.test", NULL);
                expect_presence_error_msg(a, "subscribe rollback error",
                                          "srb1", "bob@example.test",
                                          "alice@example.test/r1", "wait",
                                          "internal-server-error");
                expect_no_stanza(b, "rollback no notification", 150);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    0, NULL, 0);
                CHECK(db_pending_exists("bob@example.test",
                                        "alice@example.test") == 0);

                p = gate_suffix(gate, "fail");
                CHECK(p && remove(p) == 0);
                memset(longname, 'n', 1024);
                longname[1024] = '\0';
                for (j = 0; j < 6; j++) {
                    memset(groupbufs[j], 'a' + j, 1024);
                    groupbufs[j][1024] = '\0';
                    groups[j] = groupbufs[j];
                }
                groups[6] = groupbufs[6];
                /* Find the largest stored item within the 8192-byte item cap,
                 * then verify adding ask='subscribe' overflows it. */
                low = 1;
                high = 1024;
                while (low <= high) {
                    int mid = (low + high) / 2;

                    memset(groupbufs[6], 'z', (size_t)mid);
                    groupbufs[6][mid] = '\0';
                    memset(&measure_item, 0, sizeof measure_item);
                    measure_item.jid = (char *)"bob@example.test";
                    measure_item.name = longname;
                    measure_item.groups = groups;
                    measure_item.group_count = 7;
                    measure_item.subscription = XMP_ROSTER_NONE;
                    measure_item.ask_subscribe = false;
                    if (mdg_roster_measure_item(&measure_item) == 1) {
                        best = mid;
                        low = mid + 1;
                    } else {
                        high = mid - 1;
                    }
                }
                CHECK(best >= 1 && best < 1024);
                memset(groupbufs[6], 'z', (size_t)best);
                groupbufs[6][best] = '\0';
                memset(&measure_item, 0, sizeof measure_item);
                measure_item.jid = (char *)"bob@example.test";
                measure_item.name = longname;
                measure_item.groups = groups;
                measure_item.group_count = 7;
                measure_item.subscription = XMP_ROSTER_NONE;
                measure_item.ask_subscribe = false;
                CHECK(mdg_roster_measure_item(&measure_item) == 1);
                measure_item.ask_subscribe = true;
                CHECK(mdg_roster_measure_item(&measure_item) != 1);
                CHECK(roster_set_attempt(a, "szseed", "bob@example.test",
                                         longname,
                                         (const char *const *)groups,
                                         7) == 1);
                send_presence_msg(a, "sbud", "subscribe",
                                  "bob@example.test", NULL);
                expect_presence_error_msg(a, "subscribe budget error", "sbud",
                                          "bob@example.test",
                                          "alice@example.test/r1", "cancel",
                                          "resource-constraint");
                expect_no_stanza(b, "budget no notification", 150);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "none", 0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "subscribe rollback budget");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_subscription_cross_connection_dependency(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "presence_sub", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(b);
                send_presence_msg(a, "dep1", "subscribe",
                                  "bob@example.test", NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                /* These events must queue behind the pending write. */
                send_roster_get(a, "dep_get");
                send_presence_msg(b, "bupd", NULL, NULL, "busy");
                expect_no_stanza(a, "roster get held by gate", 150);
                expect_no_stanza(b, "bob presence held by gate", 150);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_roster_push_generic(a, "dep subscribe push",
                                           "alice@example.test",
                                           "alice@example.test/r1",
                                           "bob@example.test", "none", 1);
                expect_roster_get_item_generic(
                    a, "queued get sees committed item", "dep_get",
                    "alice@example.test", "alice@example.test/r1",
                    "bob@example.test", "none", 1);
                expect_presence_simple(b, "dep bob notification", "subscribe",
                                       "alice@example.test",
                                       "bob@example.test", "dep1", NULL);
                expect_presence_simple(b, "dep bob presence echo", NULL,
                                       "bob@example.test/r1",
                                       "bob@example.test/r1", "bupd", "busy");
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "none", 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "subscribe cross connection dependency");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_subscription_timeout_late(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "presence_sub", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b && connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(b);
                send_presence_msg(a, "pt1", "subscribe",
                                  "bob@example.test", NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_no_stanza(b, "timeout no notification before release",
                                 150);
                expect_presence_error_msg(a, "subscribe timeout error", "pt1",
                                          "bob@example.test",
                                          "alice@example.test/r1", "wait",
                                          "internal-server-error");
                expect_no_stanza(a, "subscribe timeout single error", 150);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    0, NULL, 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_presence_simple(b, "late subscribe notification",
                                       "subscribe", "alice@example.test",
                                       "bob@example.test", "pt1", NULL);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "none", 1);
                CHECK(db_pending_exists("bob@example.test",
                                        "alice@example.test") == 1);
                expect_no_stanza(a, "timeout late no duplicate reply", 150);
                send_roster_get(a, "pt_get");
                expect_roster_get_item_generic(
                    a, "roster get after timeout commit", "pt_get",
                    "alice@example.test", "alice@example.test/r1",
                    "bob@example.test", "none", 1);
                CHECK(log_count("async presence write timed out") == 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "subscribe timeout late");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_subscription_closed_and_superseded(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char err[256];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "presence_sub", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(b);
                send_presence_msg(a, "cl1", "subscribe",
                                  "bob@example.test", NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                CHECK(mdg_tc_close(a) == 0);
                (void)mdg_tc_pump(a, 100);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate deferred event kind 3 conn 1",
                          3000) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_presence_simple(b, "closed subscribe notification",
                                       "subscribe", "alice@example.test",
                                       "bob@example.test", "cl1", NULL);
                CHECK(mdg_test_wait_log(
                          g_log, "presence write completion suppressed",
                          3000) == 1);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "none", 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "subscribe closed requester");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);

    /* Superseded requester: same account/resource rebind while held. */
    before = g_failures;
    memset(&child, 0, sizeof child);
    a = b = c = NULL;
    loop = NULL;
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "presence_sub", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                uint64_t deadline;
                int got_result = 0;
                sp_node *s = NULL;

                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(b);
                send_presence_msg(a, "sp1", "subscribe",
                                  "bob@example.test", NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                memset(err, 0, sizeof err);
                CHECK(mdg_tc_connect(c, "127.0.0.1", port, "example.test",
                                     "alice", "secret", "r1", err,
                                     sizeof err) == 0);
                deadline = xp_wall_ms() + 3000u;
                while (xp_wall_ms() < deadline &&
                       !(log_contains(
                             "write gate deferred event kind 4") &&
                         log_contains(
                             "write gate detaching superseded connection")))
                    (void)mdg_tc_pump(c, 2);
                CHECK(log_contains("write gate deferred event kind 4"));
                CHECK(log_contains(
                    "write gate detaching superseded connection"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(mdg_tc_wait_ready(c, 5000) == 1);
                CHECK(mdg_tc_wait_closed(a, 5000) == 1);
                expect_presence_simple(b, "superseded subscribe notification",
                                       "subscribe", "alice@example.test",
                                       "bob@example.test", "sp1", NULL);
                CHECK(mdg_test_wait_log(
                          g_log, "presence write completion suppressed",
                          3000) == 1);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "none", 1);
                while (mdg_tc_collect_stanza(a, 10, &s) == 1) {
                    mdg_tc_stanza_free(s);
                    s = NULL;
                }
                (void)got_result;
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "subscribe superseded requester");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void expect_roster_remove_error_msg(mdg_tc *tc, const char *label,
                                           const char *id, const char *owner,
                                           const char *resource,
                                           const char *contact)
{
    sp_node *s = collect_stanza_node(tc, label, 5000);
    const sp_node *e;
    const sp_node *c;
    const sp_node *q;
    const sp_node *item;
    char want_to[128];

    if (!s)
        return;
    snprintf(want_to, sizeof want_to, "%s/%s", owner, resource);
    CHECK(s->local && strcmp(s->local, "iq") == 0);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "error") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), owner) == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), want_to) == 0);
    q = mdg_sp_child(s, "jabber:iq:roster", "query");
    item = q ? mdg_sp_child(q, "jabber:iq:roster", "item") : NULL;
    CHECK(item != NULL);
    if (item) {
        CHECK(mdg_sp_attr(item, "jid") &&
              strcmp(mdg_sp_attr(item, "jid"), contact) == 0);
        CHECK(mdg_sp_attr(item, "subscription") &&
              strcmp(mdg_sp_attr(item, "subscription"), "remove") == 0);
    }
    e = mdg_sp_child(s, "jabber:client", "error");
    CHECK(e != NULL);
    if (e) {
        CHECK(mdg_sp_attr(e, "type") &&
              strcmp(mdg_sp_attr(e, "type"), "wait") == 0);
        c = mdg_sp_child(e, "urn:ietf:params:xml:ns:xmpp-stanzas",
                         "internal-server-error");
        CHECK(c != NULL);
    }
    mdg_tc_stanza_free(s);
}

static void test_remove_commit_before_emit_and_rollback(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char *p = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "roster_remove", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                db_seed_roster_both("alice@example.test",
                                    "bob@example.test");
                db_seed_roster_both("bob@example.test",
                                    "alice@example.test");
                send_roster_set(a, "rrm1", "bob@example.test", NULL, "remove",
                                NULL, 0);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_no_stanza(a, "remove held result/push", 150);
                expect_no_stanza(b, "remove held side effects", 150);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "both", 0);
                check_db_roster_sub("bob@example.test", "alice@example.test",
                                    1, "both", 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_roster_result_generic(
                    a, "remove result after release", "rrm1",
                    "alice@example.test", "r1");
                expect_roster_push_generic(
                    a, "remove push after release", "alice@example.test",
                    "alice@example.test/r1", "bob@example.test", "remove", 0);
                expect_presence_simple(b, "remove unsubscribe side effect",
                                       "unsubscribe", "alice@example.test",
                                       "bob@example.test", NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    0, NULL, 0);
                check_db_roster_sub("bob@example.test", "alice@example.test",
                                    1, "none", 0);

                /* Rollback path: re-seed items, gate failure leaves all. */
                db_seed_roster_both("alice@example.test",
                                    "bob@example.test");
                db_seed_roster_both("bob@example.test",
                                    "alice@example.test");
                p = gate_suffix(gate, "fail");
                CHECK(p && mdg_test_write_file(p, "1") == 0);
                send_roster_set(a, "rrm2", "bob@example.test", NULL, "remove",
                                NULL, 0);
                expect_roster_remove_error_msg(
                    a, "remove rollback error", "rrm2", "alice@example.test",
                    "r1", "bob@example.test");
                expect_no_stanza(b, "remove rollback no side effects", 150);
                check_db_roster_sub("alice@example.test", "bob@example.test",
                                    1, "both", 0);
                check_db_roster_sub("bob@example.test", "alice@example.test",
                                    1, "both", 0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "remove commit rollback");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

/* ---- Task 6 message archive / offline-take mailbox scenarios ----------- */

static void send_message_body(mdg_tc *tc, const char *id, const char *to,
                              const char *type, const char *body)
{
    sg_attr attrs[3];
    sg_node child;
    sg_node msg;
    size_t ac = 0;

    memset(attrs, 0, sizeof attrs);
    if (type) {
        attrs[ac].local = "type";
        attrs[ac].value = (char *)type;
        ac++;
    }
    if (id) {
        attrs[ac].local = "id";
        attrs[ac].value = (char *)id;
        ac++;
    }
    if (to) {
        attrs[ac].local = "to";
        attrs[ac].value = (char *)to;
        ac++;
    }
    memset(&child, 0, sizeof child);
    child.ns = "jabber:client";
    child.local = "body";
    child.text = (char *)body;
    memset(&msg, 0, sizeof msg);
    msg.ns = "jabber:client";
    msg.local = "message";
    msg.attrs = attrs;
    msg.attr_count = ac;
    msg.children = &child;
    msg.child_count = 1;
    CHECK(mdg_tc_send_stanza(tc, &msg) == 0);
}

static sp_node *collect_message_node(mdg_tc *tc, const char *label,
                                     int timeout_ms)
{
    uint64_t deadline;
    sp_node *s = NULL;
    int r;

    if (!tc) {
        fprintf(stderr, "FAIL [%s]: no client\n", label);
        g_failures++;
        return NULL;
    }
    deadline = xp_wall_ms() + (uint64_t)timeout_ms;
    while (xp_wall_ms() < deadline) {
        int rem = (int)(deadline - xp_wall_ms());

        if (rem <= 0)
            break;
        if (rem > 5000)
            rem = 5000;
        r = mdg_tc_collect_stanza(tc, rem, &s);
        if (r == 1 && s) {
            if (s->local && strcmp(s->local, "message") == 0) {
                return s;
            }
            mdg_tc_stanza_free(s);
            s = NULL;
            continue;
        }
        mdg_tc_stanza_free(s);
        s = NULL;
        if (r < 0)
            break;
    }
    fprintf(stderr, "FAIL [%s]: no message within %d ms\n", label, timeout_ms);
    g_failures++;
    return NULL;
}

static int msg_stanza_id_count(const sp_node *s)
{
    size_t i;
    int n = 0;

    for (i = 0; i < s->child_count; i++) {
        const sp_node *c = &s->children[i];

        if (c->local && strcmp(c->local, "stanza-id") == 0 && c->ns &&
            strcmp(c->ns, "urn:xmpp:sid:0") == 0) {
            n++;
        }
    }
    return n;
}

static void expect_message_common(mdg_tc *tc, const char *label,
                                  const char *id, const char *from,
                                  const char *to, const char *type,
                                  const char *body, int want_delay,
                                  int want_sid, const char *sid_by,
                                  char *sid_id_out, size_t sid_cap)
{
    sp_node *s = collect_message_node(tc, label, 5000);
    const sp_node *b;
    const sp_node *d;

    if (sid_id_out && sid_cap > 0)
        sid_id_out[0] = '\0';
    if (!s)
        return;
    CHECK(s->ns && strcmp(s->ns, "jabber:client") == 0);
    CHECK(s->local && strcmp(s->local, "message") == 0);
    if (type) {
        CHECK(mdg_sp_attr(s, "type") &&
              strcmp(mdg_sp_attr(s, "type"), type) == 0);
    }
    if (id) {
        CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    }
    if (from) {
        CHECK(mdg_sp_attr(s, "from") &&
              strcmp(mdg_sp_attr(s, "from"), from) == 0);
    }
    if (to) {
        CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), to) == 0);
    }
    b = mdg_sp_child(s, "jabber:client", "body");
    CHECK(b != NULL);
    if (b) {
        CHECK_STR(b->text, body);
    }
    d = mdg_sp_child(s, "urn:xmpp:delay", "delay");
    if (want_delay) {
        CHECK(d != NULL);
        if (d) {
            CHECK(mdg_sp_attr(d, "stamp") &&
                  mdg_sp_attr(d, "stamp")[0] != '\0');
            CHECK_STR(mdg_sp_attr(d, "from"), "example.test");
        }
    } else {
        CHECK(d == NULL);
    }
    CHECK(msg_stanza_id_count(s) == (want_sid ? 1 : 0));
    if (want_sid) {
        size_t i;
        const sp_node *sid = NULL;

        for (i = 0; i < s->child_count; i++) {
            if (s->children[i].local &&
                strcmp(s->children[i].local, "stanza-id") == 0) {
                sid = &s->children[i];
            }
        }
        CHECK(sid != NULL);
        if (sid) {
            CHECK(mdg_sp_attr(sid, "id") &&
                  mdg_sp_attr(sid, "id")[0] != '\0');
            if (sid_by) {
                CHECK(mdg_sp_attr(sid, "by") &&
                      strcmp(mdg_sp_attr(sid, "by"), sid_by) == 0);
            }
            if (sid_id_out && sid_cap > 0) {
                snprintf(sid_id_out, sid_cap, "%s",
                         mdg_sp_attr(sid, "id") ? mdg_sp_attr(sid, "id")
                                                : "");
            }
            if (!want_delay) {
                CHECK(s->child_count > 0 &&
                      s->children[s->child_count - 1].local &&
                      strcmp(s->children[s->child_count - 1].local,
                             "stanza-id") == 0);
            }
        }
    }
    mdg_tc_stanza_free(s);
}

static void expect_message_error_msg(mdg_tc *tc, const char *label,
                                     const char *id, const char *from,
                                     const char *to, const char *err_type,
                                     const char *condition)
{
    sp_node *s = collect_message_node(tc, label, 5000);
    const sp_node *e;
    const sp_node *c;

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "message") == 0);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "error") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    CHECK(mdg_sp_attr(s, "from") &&
          strcmp(mdg_sp_attr(s, "from"), from) == 0);
    CHECK(mdg_sp_attr(s, "to") && strcmp(mdg_sp_attr(s, "to"), to) == 0);
    e = mdg_sp_child(s, "jabber:client", "error");
    CHECK(e != NULL);
    if (e) {
        CHECK(mdg_sp_attr(e, "type") &&
              strcmp(mdg_sp_attr(e, "type"), err_type) == 0);
        c = mdg_sp_child(e, "urn:ietf:params:xml:ns:xmpp-stanzas",
                         condition);
        CHECK(c != NULL);
    }
    mdg_tc_stanza_free(s);
}

static int db_archive_count_body(const char *archive, const char *body)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int count = -1;

    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 3000);
    if (sqlite3_prepare_v2(db,
                           "SELECT COUNT(*) FROM messages "
                           "WHERE archive=?1 AND body=?2",
                           -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, archive, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, body, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            count = sqlite3_column_int(st, 0);
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return count;
}

static int db_archive_pending_count_owner(const char *archive)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int count = -1;

    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 3000);
    if (sqlite3_prepare_v2(db,
                           "SELECT COUNT(*) FROM messages "
                           "WHERE archive=?1 AND offline=1",
                           -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, archive, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            count = sqlite3_column_int(st, 0);
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return count;
}

static int db_archive_hidden_count_owner(const char *archive)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int count = -1;

    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 3000);
    if (sqlite3_prepare_v2(db,
                           "SELECT COUNT(*) FROM messages "
                           "WHERE archive=?1 AND hidden=1",
                           -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, archive, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            count = sqlite3_column_int(st, 0);
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return count;
}

static int db_archive_uid_for_body(const char *archive, const char *body,
                                   char *uid_out, size_t uid_cap,
                                   int *offline_out)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int found = -1;

    if (uid_out && uid_cap > 0)
        uid_out[0] = '\0';
    if (offline_out)
        *offline_out = 0;
    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 3000);
    if (sqlite3_prepare_v2(db,
                           "SELECT uid, offline FROM messages "
                           "WHERE archive=?1 AND body=?2 ORDER BY seq DESC "
                           "LIMIT 1",
                           -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, archive, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, body, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *uid = sqlite3_column_text(st, 0);

            found = 1;
            if (uid_out && uid_cap > 0) {
                snprintf(uid_out, uid_cap, "%s",
                         uid ? (const char *)uid : "");
            }
            if (offline_out) {
                *offline_out = sqlite3_column_int(st, 1);
            }
        } else {
            found = 0;
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return found;
}

static int wait_db_archive_pending_body(const char *archive, const char *body,
                                        int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        int off = 0;
        char uid[64];

        if (db_archive_uid_for_body(archive, body, uid, sizeof uid, &off) ==
                1 &&
            off == 1) {
            return 1;
        }
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(10);
    }
}

static int seed_offline_db_rows(unsigned visible_count, unsigned hidden_count)
{
    xmp_persistence *store = NULL;
    xmp_txn *tx = NULL;
    xmp_error err;
    unsigned i;
    int ok = 0;

    if (mdg_test_template_persistence_copy("madrigal", g_madrigal_db) != 0)
        return -1;
    xmp_error_clear(&err);
    if (xmp_sqlite_open(g_madrigal_db, &store, &err) != XMP_OK || !store)
        return -1;
    xmp_error_clear(&err);
    if (xmp_write_begin(store, &tx, &err) != XMP_OK || !tx) {
        if (tx)
            xmp_rollback(tx);
        xmp_close(store);
        return -1;
    }
    for (i = 0; i < visible_count + hidden_count && ok == 0; i++) {
        int hidden = i >= visible_count;
        char uid[XMP_UID_BUF];
        char blob[512];
        char id[32];
        char body[32];
        xmp_new_message msg;
        xmp_append_result res;
        int n;

        memset(&msg, 0, sizeof msg);
        memset(&res, 0, sizeof res);
        xmp_error_clear(&err);
        if (xmp_new_uid(store, uid, &err) != XMP_OK) {
            ok = -1;
            break;
        }
        snprintf(id, sizeof id, "%s%u", hidden ? "hid" : "vis",
                 hidden ? i - visible_count : i);
        snprintf(body, sizeof body, "%s%u", hidden ? "hbody" : "vbody",
                 hidden ? i - visible_count : i);
        if (hidden) {
            n = snprintf(blob, sizeof blob,
                         "<message xmlns='jabber:client' "
                         "from='alice@example.test/r1' "
                         "to='bob@example.test' type='chat' id='%s'>"
                         "<body>%s</body></message>",
                         id, body);
        } else {
            n = snprintf(blob, sizeof blob,
                         "<message xmlns='jabber:client' "
                         "from='alice@example.test/r1' "
                         "to='bob@example.test' type='chat' id='%s'>"
                         "<body>%s</body>"
                         "<stanza-id xmlns='urn:xmpp:sid:0' id='%s' "
                         "by='bob@example.test'/></message>",
                         id, body, uid);
        }
        if (n < 0 || (size_t)n >= sizeof blob) {
            ok = -1;
            break;
        }
        msg.kind = XMP_KIND_CHAT;
        msg.with_jid = "alice@example.test";
        msg.ts = 1767225600000LL + (int64_t)i * 1000LL;
        msg.stanza.data = (const uint8_t *)blob;
        msg.stanza.len = (size_t)n;
        msg.body = body;
        msg.mirror_of = NULL;
        msg.offline = true;
        msg.hidden = hidden ? true : false;
        xmp_error_clear(&err);
        if (xmp_append(tx, "bob@example.test", uid, &msg, &res, &err) !=
                XMP_OK ||
            !res.stored) {
            ok = -1;
            break;
        }
    }
    if (ok == 0) {
        xmp_error_clear(&err);
        if (xmp_commit(tx, &err) != XMP_OK)
            ok = -1;
        tx = NULL;
    } else if (tx) {
        xmp_rollback(tx);
        tx = NULL;
    }
    xmp_close(store);
    return ok;
}

static void test_archive_commit_before_emit_and_retry(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char uid1[64];
    char uid2[64];
    char db_uid[64];
    int off = -1;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "message_archive", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                send_message_body(a, "m1", "bob@example.test", "chat",
                                  "arch1");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_no_stanza(b, "archive held no delivery", 150);
                CHECK(db_archive_count_body("alice@example.test", "arch1") ==
                      0);
                CHECK(db_archive_count_body("bob@example.test", "arch1") ==
                      0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_message_common(b, "archived delivery", "m1",
                                      "alice@example.test/r1",
                                      "bob@example.test", "chat", "arch1", 0,
                                      1, "bob@example.test", uid1,
                                      sizeof uid1);
                CHECK(db_archive_uid_for_body("bob@example.test", "arch1",
                                              db_uid, sizeof db_uid,
                                              &off) == 1);
                CHECK_STR(uid1, db_uid);
                CHECK(off == 0);
                CHECK(db_archive_count_body("alice@example.test", "arch1") ==
                      1);
                CHECK(db_archive_count_body("bob@example.test", "arch1") ==
                      1);

                /* Retry/resend is not deduplicated: a new attempt creates a
                 * fresh uid/row and delivers again. */
                send_message_body(a, "m1", "bob@example.test", "chat",
                                  "arch1");
                expect_message_common(b, "resent archived delivery", "m1",
                                      "alice@example.test/r1",
                                      "bob@example.test", "chat", "arch1", 0,
                                      1, "bob@example.test", uid2,
                                      sizeof uid2);
                CHECK(strcmp(uid1, uid2) != 0);
                CHECK(db_archive_count_body("alice@example.test", "arch1") ==
                      2);
                CHECK(db_archive_count_body("bob@example.test", "arch1") ==
                      2);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "archive commit before emit");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_archive_target_dependency(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char uid1[64];
    char uid2[64];
    char db_uid[64];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "message_archive", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0 &&
                connect_login(c, port, "r3") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                drain_stanzas(c);
                send_message_body(a, "dep1", "bob@example.test", "chat",
                                  "dep1body");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                {
                    const char *pat =
                        "write gate deferred event kind 2 conn 2 worker 1";
                    int before_cnt = log_count(pat);
                    uint64_t deadline = xp_wall_ms() + 3000u;

                    send_presence_msg(b, "bunav", "unavailable", NULL, NULL);
                    while (xp_wall_ms() < deadline &&
                           log_count(pat) <= before_cnt) {
                        (void)mdg_tc_pump(b, 2);
                    }
                    CHECK(log_count(pat) > before_cnt);
                }
                send_message_body(c, "dep2", "bob@example.test", "chat",
                                  "dep2body");
                (void)mdg_tc_pump(c, 5);
                expect_no_stanza(b, "target dependency held", 150);
                CHECK(db_archive_count_body("bob@example.test",
                                            "dep1body") == 0);
                CHECK(db_archive_count_body("bob@example.test",
                                            "dep2body") == 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_message_common(b, "online dep1 before unavailable",
                                      "dep1", "alice@example.test/r1",
                                      "bob@example.test", "chat", "dep1body",
                                      0, 1, "bob@example.test", uid1,
                                      sizeof uid1);
                CHECK(wait_db_archive_pending_body("bob@example.test",
                                                   "dep2body", 4000) == 1);
                CHECK(db_archive_uid_for_body("bob@example.test",
                                              "dep2body", db_uid,
                                              sizeof db_uid, NULL) == 1);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                expect_message_common(b, "offline dep2 after reavailable",
                                      "dep2", "admin@example.test/r3",
                                      "bob@example.test", "chat", "dep2body",
                                      1, 1, "bob@example.test", uid2,
                                      sizeof uid2);
                CHECK_STR(uid2, db_uid);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "archive target dependency");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_archive_rollback_and_retry(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char *p = NULL;
    char uid[64];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    p = gate_suffix(gate, "release");
    CHECK(p && mdg_test_write_file(p, "1") == 0);
    p = gate_suffix(gate, "fail");
    CHECK(p && mdg_test_write_file(p, "1") == 0);
    if (start_server_ex(&child, &port, gate, "message_archive", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                send_message_body(a, "rb1", "bob@example.test", "chat",
                                  "rb1body");
                expect_message_error_msg(a, "archive rollback error", "rb1",
                                         "bob@example.test",
                                         "alice@example.test/r1", "wait",
                                         "internal-server-error");
                expect_no_stanza(b, "archive rollback no delivery", 150);
                CHECK(db_archive_count_body("alice@example.test",
                                            "rb1body") == 0);
                CHECK(db_archive_count_body("bob@example.test",
                                            "rb1body") == 0);
                p = gate_suffix(gate, "fail");
                CHECK(p && remove(p) == 0);
                send_message_body(a, "rb1", "bob@example.test", "chat",
                                  "rb1body");
                expect_message_common(b, "archive retry succeeds", "rb1",
                                      "alice@example.test/r1",
                                      "bob@example.test", "chat", "rb1body",
                                      0, 1, "bob@example.test", uid,
                                      sizeof uid);
                CHECK(db_archive_count_body("alice@example.test",
                                            "rb1body") == 1);
                CHECK(db_archive_count_body("bob@example.test",
                                            "rb1body") == 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "archive rollback retry");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_archive_timeout_late(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char uid[64];
    char db_uid[64];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "message_archive", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                send_message_body(a, "lt1", "bob@example.test", "chat",
                                  "ltbody");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_message_error_msg(a, "archive timeout error", "lt1",
                                         "bob@example.test",
                                         "alice@example.test/r1", "wait",
                                         "internal-server-error");
                expect_no_stanza(a, "archive timeout single error", 150);
                expect_no_stanza(b, "archive timeout no delivery yet", 150);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_message_common(b, "archive late delivery", "lt1",
                                      "alice@example.test/r1",
                                      "bob@example.test", "chat", "ltbody", 0,
                                      1, "bob@example.test", uid,
                                      sizeof uid);
                CHECK(db_archive_uid_for_body("bob@example.test", "ltbody",
                                              db_uid, sizeof db_uid,
                                              NULL) == 1);
                CHECK_STR(uid, db_uid);
                expect_no_stanza(a, "archive late no duplicate error", 150);
                CHECK(log_count("async message archive timed out") == 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "archive timeout late");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_archive_sender_closed_and_superseded(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char uid[64];
    char err[256];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "message_archive", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                send_message_body(a, "cl1", "bob@example.test", "chat",
                                  "clbody");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                CHECK(mdg_tc_close(a) == 0);
                (void)mdg_tc_pump(a, 100);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate deferred event kind 3 conn 1",
                          3000) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_message_common(b, "closed sender target delivery",
                                      "cl1", "alice@example.test/r1",
                                      "bob@example.test", "chat", "clbody", 0,
                                      1, "bob@example.test", uid,
                                      sizeof uid);
                CHECK(db_archive_count_body("alice@example.test", "clbody") ==
                      1);
                CHECK(db_archive_count_body("bob@example.test", "clbody") ==
                      1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "archive closed sender");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);

    /* Superseded requester. */
    before = g_failures;
    memset(&child, 0, sizeof child);
    a = b = c = NULL;
    loop = NULL;
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "message_archive", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(a, NULL, NULL, NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                send_message_body(a, "sp1", "bob@example.test", "chat",
                                  "spbody");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                memset(err, 0, sizeof err);
                CHECK(mdg_tc_connect(c, "127.0.0.1", port, "example.test",
                                     "alice", "secret", "r1", err,
                                     sizeof err) == 0);
                {
                    uint64_t deadline = xp_wall_ms() + 3000u;

                    while (xp_wall_ms() < deadline &&
                           !(log_contains(
                                 "write gate deferred event kind 4") &&
                             log_contains(
                                 "write gate detaching superseded "
                                 "connection"))) {
                        (void)mdg_tc_pump(c, 2);
                    }
                }
                CHECK(log_contains("write gate deferred event kind 4"));
                CHECK(log_contains(
                    "write gate detaching superseded connection"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(mdg_tc_wait_ready(c, 5000) == 1);
                CHECK(mdg_tc_wait_closed(a, 5000) == 1);
                expect_message_common(b, "superseded sender target delivery",
                                      "sp1", "alice@example.test/r1",
                                      "bob@example.test", "chat", "spbody", 0,
                                      1, "bob@example.test", uid,
                                      sizeof uid);
                CHECK(db_archive_count_body("alice@example.test",
                                            "spbody") == 1);
                CHECK(db_archive_count_body("bob@example.test",
                                            "spbody") == 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "archive superseded sender");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_offline_take_commit_before_emit(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char uid[64];
    char db_uid[64];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    CHECK(seed_offline_db_rows(2, 1) == 0);
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "message_offline_take", NULL,
                        NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            b = new_client(loop);
            if (b &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                CHECK(wait_file_pump(b, gate_suffix(gate, "reached"),
                                     3000) == 1);
                drain_stanzas(b);
                expect_no_stanza(b, "offline take held no delivery", 150);
                CHECK(db_archive_pending_count_owner("bob@example.test") ==
                      3);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_message_common(b, "offline visible 0", "vis0",
                                      "alice@example.test/r1",
                                      "bob@example.test", "chat", "vbody0", 1,
                                      1, "bob@example.test", uid,
                                      sizeof uid);
                CHECK(db_archive_uid_for_body("bob@example.test", "vbody0",
                                              db_uid, sizeof db_uid,
                                              NULL) == 1);
                CHECK_STR(uid, db_uid);
                expect_message_common(b, "offline visible 1", "vis1",
                                      "alice@example.test/r1",
                                      "bob@example.test", "chat", "vbody1", 1,
                                      1, "bob@example.test", uid,
                                      sizeof uid);
                expect_message_common(b, "offline hidden row", "hid0",
                                      "alice@example.test/r1",
                                      "bob@example.test", "chat", "hbody0", 1,
                                      0, NULL, NULL, 0);
                CHECK(db_archive_pending_count_owner("bob@example.test") ==
                      0);
                CHECK(db_archive_hidden_count_owner("bob@example.test") ==
                      0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "offline take commit before emit");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_offline_take_rollback_retry(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char *p = NULL;
    char uid[64];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    CHECK(seed_offline_db_rows(1, 0) == 0);
    gate = gate_path();
    p = gate_suffix(gate, "release");
    CHECK(p && mdg_test_write_file(p, "1") == 0);
    p = gate_suffix(gate, "fail");
    CHECK(p && mdg_test_write_file(p, "1") == 0);
    if (start_server_ex(&child, &port, gate, "message_offline_take", NULL,
                        NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            b = new_client(loop);
            if (b &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                CHECK(wait_file_pump(b, gate_suffix(gate, "reached"),
                                     3000) == 1);
                drain_stanzas(b);
                expect_no_stanza(b, "offline rollback no delivery", 150);
                CHECK(db_archive_pending_count_owner("bob@example.test") ==
                      1);
                p = gate_suffix(gate, "fail");
                CHECK(p && remove(p) == 0);
                send_presence_msg(b, "u1", "unavailable", NULL, NULL);
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                expect_message_common(b, "offline retry delivers", "vis0",
                                      "alice@example.test/r1",
                                      "bob@example.test", "chat", "vbody0", 1,
                                      1, "bob@example.test", uid,
                                      sizeof uid);
                CHECK(db_archive_pending_count_owner("bob@example.test") ==
                      0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "offline take rollback retry");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_offline_take_late_close(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    CHECK(seed_offline_db_rows(2, 0) == 0);
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "message_offline_take", NULL,
                        NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            b = new_client(loop);
            if (b &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                send_presence_msg(b, NULL, NULL, NULL, NULL);
                CHECK(wait_file_pump(b, gate_suffix(gate, "reached"),
                                     3000) == 1);
                CHECK(mdg_tc_close(b) == 0);
                (void)mdg_tc_pump(b, 100);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate deferred event kind 3 conn 1",
                          3000) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(mdg_test_wait_log(
                          g_log, "offline take completion suppressed", 3000) ==
                      1);
                CHECK(db_archive_pending_count_owner("bob@example.test") ==
                      0);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "offline take late close");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

#define MUC_ROOMCONF_FORM                                                      \
    "<field var='FORM_TYPE'><value>"                                          \
    "http://jabber.org/protocol/muc#roomconfig</value></field>"

static int db_muc_get_text(const char *sql_kind, const char *room,
                           const char *arg, char *out, size_t cap)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    const char *sql = NULL;
    int rc;
    int found = 0;

    if (out && cap > 0)
        out[0] = '\0';
    if (strcmp(sql_kind, "state") == 0) {
        sql = "SELECT state FROM rooms WHERE jid=?1";
    } else if (strcmp(sql_kind, "config") == 0) {
        sql = "SELECT value FROM room_config WHERE room=?1 AND var=?2";
    } else if (strcmp(sql_kind, "aff") == 0) {
        sql = "SELECT affiliation FROM room_affiliations "
              "WHERE room=?1 AND jid=?2";
    } else if (strcmp(sql_kind, "subject") == 0) {
        sql = "SELECT subject FROM rooms WHERE jid=?1";
    } else {
        return -1;
    }
    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(st, 1, room, -1, SQLITE_TRANSIENT);
    if (strcmp(sql_kind, "config") == 0 ||
        strcmp(sql_kind, "aff") == 0)
        sqlite3_bind_text(st, 2, arg, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *txt = sqlite3_column_text(st, 0);

        if (out && cap > 0)
            snprintf(out, cap, "%s", txt ? (const char *)txt : "");
        found = 1;
    } else if (rc != SQLITE_DONE) {
        found = -1;
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return found;
}

static int db_muc_room_exists(const char *room)
{
    char state[32];

    return db_muc_get_text("state", room, NULL, state, sizeof state);
}

static int wait_db_muc_text(const char *kind, const char *room,
                            const char *arg, const char *want,
                            int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        char got[512];

        if (db_muc_get_text(kind, room, arg, got, sizeof got) == 1 &&
            strcmp(got, want) == 0)
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(10);
    }
}

static void send_muc_xml(mdg_tc *tc, const char *xml)
{
    sp_node *sp = NULL;
    sg_node *sg = NULL;

    CHECK(mdg_sp_parse_stanza(xml, strlen(xml), &sp) == MDG_SG_OK && sp);
    if (sp) {
        CHECK(mdg_sg_from_sp(sp, NULL, &sg) == MDG_SG_OK && sg);
        if (sg)
            CHECK(mdg_tc_send_stanza(tc, sg) == 0);
    }
    mdg_sg_free(sg);
    mdg_sp_free(sp);
}

static void muc_join_send(mdg_tc *tc, const char *room, const char *nick)
{
    char xml[1024];

    snprintf(xml, sizeof xml,
             "<presence to='%s/%s'>"
             "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
             room, nick);
    send_muc_xml(tc, xml);
}

static void muc_join_creator(mdg_tc *tc, const char *room, const char *nick)
{
    sp_node *s;

    muc_join_send(tc, room, nick);
    s = collect_stanza(tc, "muc creator join", 4000);
    if (s) {
        CHECK(s->local && strcmp(s->local, "presence") == 0);
        mdg_tc_stanza_free(s);
    }
}

static void muc_join_active(mdg_tc *tc, const char *room, const char *nick)
{
    sp_node *s;

    muc_join_send(tc, room, nick);
    s = collect_stanza(tc, "muc active join", 4000);
    if (s)
        mdg_tc_stanza_free(s);
}

static void muc_owner_send(mdg_tc *tc, const char *id, const char *room,
                           const char *fields)
{
    char xml[4096];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<x xmlns='jabber:x:data' type='submit'>%s</x>"
             "</query></iq>",
             id, room, fields ? fields : "");
    send_muc_xml(tc, xml);
}

static void muc_admin_send(mdg_tc *tc, const char *id, const char *room,
                           const char *items)
{
    char xml[4096];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#admin'>"
             "%s</query></iq>",
             id, room, items);
    send_muc_xml(tc, xml);
}

static void muc_owner_destroy_send(mdg_tc *tc, const char *id,
                                   const char *room, const char *alt,
                                   const char *reason)
{
    char xml[2048];

    if (alt && reason) {
        snprintf(xml, sizeof xml,
                 "<iq type='set' id='%s' to='%s'>"
                 "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                 "<destroy jid='%s'><reason>%s</reason></destroy>"
                 "</query></iq>",
                 id, room, alt, reason);
    } else {
        snprintf(xml, sizeof xml,
                 "<iq type='set' id='%s' to='%s'>"
                 "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                 "<destroy/></query></iq>",
                 id, room);
    }
    send_muc_xml(tc, xml);
}

static void muc_cancel_send(mdg_tc *tc, const char *id, const char *room)
{
    char xml[1024];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<x xmlns='jabber:x:data' type='cancel'/></query></iq>",
             id, room);
    send_muc_xml(tc, xml);
}

static int sp_tree_has_text(const sp_node *n, const char *want)
{
    size_t i;

    if (!n)
        return 0;
    if (n->text && strcmp(n->text, want) == 0)
        return 1;
    for (i = 0; i < n->child_count; i++) {
        if (sp_tree_has_text(&n->children[i], want))
            return 1;
    }
    return 0;
}

static int sp_tree_has_local_name(const sp_node *n, const char *want)
{
    size_t i;

    if (!n)
        return 0;
    if (n->local && strcmp(n->local, want) == 0)
        return 1;
    for (i = 0; i < n->child_count; i++) {
        if (sp_tree_has_local_name(&n->children[i], want))
            return 1;
    }
    return 0;
}

static void expect_muc_error(mdg_tc *tc, const char *label, const char *id,
                             const char *err_type, const char *cond)
{
    sp_node *s = collect_stanza(tc, label, 4000);
    const sp_node *err = NULL;
    size_t i;

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "iq") == 0);
    CHECK_STR(mdg_sp_attr(s, "type"), "error");
    CHECK_STR(mdg_sp_attr(s, "id"), id);
    for (i = 0; i < s->child_count; i++) {
        if (s->children[i].local &&
            strcmp(s->children[i].local, "error") == 0) {
            err = &s->children[i];
            break;
        }
    }
    CHECK(err != NULL);
    if (err) {
        CHECK_STR(mdg_sp_attr(err, "type"), err_type);
        CHECK(sp_tree_has_local_name(err, cond));
    }
    mdg_tc_stanza_free(s);
}

static void expect_muc_notice(mdg_tc *tc, const char *label, const char *code)
{
    sp_node *s = collect_stanza(tc, label, 4000);

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "message") == 0);
    CHECK(sp_tree_has_text(s, "104"));
    CHECK(sp_tree_has_text(s, code));
    mdg_tc_stanza_free(s);
}

static void expect_muc_presence_unavail(mdg_tc *tc, const char *label,
                                        int want_322)
{
    sp_node *s = collect_stanza(tc, label, 4000);

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "presence") == 0);
    CHECK_STR(mdg_sp_attr(s, "type"), "unavailable");
    if (want_322) {
        CHECK(sp_tree_has_text(s, "110"));
        CHECK(sp_tree_has_text(s, "322"));
    }
    mdg_tc_stanza_free(s);
}

static void test_muc_activate_commit_before_emit_rollback(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_config", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && connect_account(a, port, "alice", "secret", "r1") == 0) {
                const char *room = "actw@conference.example.test";
                char got[64];

                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "a1", room,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>1</value></field>");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "activate held no IQ", 150);
                CHECK(db_muc_get_text("state", room, NULL, got,
                                      sizeof got) == 1);
                CHECK_STR(got, "locked");
                CHECK(db_muc_get_text(
                          "config", room, "muc#roomconfig_persistentroom",
                          got, sizeof got) != 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_result_id(a, "activate result", "a1", NULL);
                CHECK(wait_db_muc_text("state", room, NULL, "active",
                                       3000) == 1);
                CHECK(wait_db_muc_text(
                          "config", room, "muc#roomconfig_persistentroom",
                          "1", 3000) == 1);

                /* Rollback failure keeps locked room/config unchanged. */
                muc_join_creator(a, "actfail@conference.example.test", "n1");
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                muc_owner_send(
                    a, "a2", "actfail@conference.example.test",
                    MUC_ROOMCONF_FORM
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>");
                expect_muc_error(a, "activate rollback error", "a2", "wait",
                                 "internal-server-error");
                expect_no_stanza(a, "activate rollback single error", 150);
                CHECK(db_muc_get_text("state",
                                      "actfail@conference.example.test",
                                      NULL, got, sizeof got) == 1);
                CHECK_STR(got, "locked");
                CHECK(db_muc_get_text(
                          "config", "actfail@conference.example.test",
                          "muc#roomconfig_persistentroom", got,
                          sizeof got) != 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "muc activate commit before emit");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}


static void test_muc_reconfigure_single_tx_victim_and_destroy(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_config", NULL, NULL) ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                const char *room = "rcw@conference.example.test";
                const char *room2 = "rcfail@conference.example.test";
                char got[64];
                uint64_t deadline;

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "act0", room, NULL);
                expect_result_id(a, "setup activate", "act0", NULL);
                muc_join_active(b, room, "n2");
                send_presence_msg(a, NULL, "unavailable",
                                  "rcw@conference.example.test/n1", NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                muc_owner_send(a, "rc1", room,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>0</value></field>"
                               "<field var='muc#roomconfig_membersonly'>"
                               "<value>1</value></field>"
                               "<field var='muc#roomconfig_whois'>"
                               "<value>moderators</value></field>"
                               "<field var='muc#roomconfig_maxusers'>"
                               "<value>50</value></field>");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "reconfigure held no IQ", 150);
                expect_no_stanza(b, "reconfigure held no victim", 100);
                CHECK(db_muc_room_exists(room) == 1);
                CHECK(db_muc_get_text("config", room,
                                      "muc#roomconfig_membersonly", got,
                                      sizeof got) == 1);
                CHECK_STR(got, "0");
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_result_id(a, "reconfigure result", "rc1", NULL);
                expect_muc_presence_unavail(b, "reconfigure victim", 1);
                deadline = xp_wall_ms() + 3000u;
                while (db_muc_room_exists(room) == 1 &&
                       xp_wall_ms() < deadline)
                    mdg_thread_sleep_ms(10);
                CHECK(db_muc_room_exists(room) == 0);

                /* Setup second room while release exists, then fail. */
                muc_join_creator(a, room2, "n1");
                muc_owner_send(a, "act1", room2, NULL);
                expect_result_id(a, "setup activate 2", "act1", NULL);
                muc_join_active(b, room2, "n2");
                send_presence_msg(a, NULL, "unavailable",
                                  "rcfail@conference.example.test/n1", NULL);
                drain_stanzas(a);
                drain_stanzas(b);
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                muc_owner_send(a, "rc2", room2,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>0</value></field>"
                               "<field var='muc#roomconfig_membersonly'>"
                               "<value>1</value></field>"
                               "<field var='muc#roomconfig_whois'>"
                               "<value>moderators</value></field>"
                               "<field var='muc#roomconfig_maxusers'>"
                               "<value>50</value></field>");
                expect_muc_error(a, "reconfigure rollback error", "rc2",
                                 "wait", "internal-server-error");
                expect_no_stanza(a, "reconfigure rollback no extra", 150);
                expect_no_stanza(b, "reconfigure rollback no victim", 100);
                CHECK(db_muc_room_exists(room2) == 1);
                CHECK(db_muc_get_text("config", room2,
                                      "muc#roomconfig_membersonly", got,
                                      sizeof got) == 1);
                CHECK_STR(got, "0");
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "muc reconfigure single tx");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_muc_owner_destroy_and_cancel_commit_before_emit(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_owner_destroy", NULL,
                        NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                const char *room = "dsty@conference.example.test";
                sp_node *s;

                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "p1", room,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>1</value></field>");
                expect_result_id(a, "destroy setup activate", "p1", NULL);
                muc_join_active(b, room, "n2");
                drain_stanzas(a);
                drain_stanzas(b);
                muc_owner_destroy_send(a, "d1", room,
                                       "alt@example.test/room", "bye");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "destroy held no IQ", 150);
                expect_no_stanza(b, "destroy held no presence", 100);
                CHECK(db_muc_room_exists(room) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                s = collect_stanza(a, "destroy alice presence", 4000);
                if (s) {
                    CHECK_STR(s->local, "presence");
                    CHECK_STR(mdg_sp_attr(s, "type"), "unavailable");
                    mdg_tc_stanza_free(s);
                }
                expect_result_id(a, "owner destroy result", "d1", NULL);
                s = collect_stanza(b, "destroy bob presence", 4000);
                if (s) {
                    CHECK_STR(s->local, "presence");
                    CHECK_STR(mdg_sp_attr(s, "type"), "unavailable");
                    mdg_tc_stanza_free(s);
                }
                CHECK(wait_db_muc_text("state", room, NULL, "", 1) == 0);
                {
                    uint64_t deadline = xp_wall_ms() + 3000u;

                    while (db_muc_room_exists(room) == 1 &&
                           xp_wall_ms() < deadline)
                        mdg_thread_sleep_ms(10);
                    CHECK(db_muc_room_exists(room) == 0);
                }

                /* Rollback failure leaves locked room intact. */
                muc_join_creator(a, "dfail@conference.example.test", "n1");
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                muc_owner_destroy_send(a, "d2",
                                       "dfail@conference.example.test", NULL,
                                       NULL);
                expect_muc_error(a, "owner destroy rollback error", "d2",
                                 "wait", "internal-server-error");
                expect_no_stanza(a, "owner destroy rollback no extra", 150);
                CHECK(db_muc_room_exists("dfail@conference.example.test") ==
                      1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "muc owner destroy commit before emit");

    /* Cancel locked-room destroy with its own gate selector. */
    memset(&child, 0, sizeof child);
    loop = NULL;
    a = NULL;
    b = NULL;
    port = 0;
    if (setup_dirs(2) == 0) {
        gate = gate_path();
        if (start_server_ex(&child, &port, gate, "muc_cancel_destroy", NULL,
                            NULL) == 0) {
            loop = xp_io_create();
            CHECK(loop != NULL);
            if (loop) {
                a = new_client(loop);
                if (a &&
                    connect_account(a, port, "alice", "secret", "r1") == 0) {
                    const char *room = "cancw@conference.example.test";
                    const char *room2 = "canfail@conference.example.test";
                    sp_node *s;

                    muc_join_creator(a, room, "n1");
                    muc_cancel_send(a, "c1", room);
                    CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                         3000) == 1);
                    expect_no_stanza(a, "cancel held no IQ", 150);
                    CHECK(db_muc_room_exists(room) == 1);
                    CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                              "1") == 0);
                    expect_result_id(a, "cancel locked result", "c1", NULL);
                    s = collect_stanza(a, "cancel destroy presence", 4000);
                    if (s) {
                        CHECK_STR(s->local, "presence");
                        CHECK_STR(mdg_sp_attr(s, "type"), "unavailable");
                        mdg_tc_stanza_free(s);
                    }
                    {
                        uint64_t deadline = xp_wall_ms() + 3000u;

                        while (db_muc_room_exists(room) == 1 &&
                               xp_wall_ms() < deadline)
                            mdg_thread_sleep_ms(10);
                        CHECK(db_muc_room_exists(room) == 0);
                    }
                    muc_join_creator(a, room2, "n1");
                    CHECK(mdg_test_write_file(gate_suffix(gate, "fail"),
                                              "1") == 0);
                    muc_cancel_send(a, "c2", room2);
                    expect_muc_error(a, "cancel rollback error", "c2",
                                     "wait", "internal-server-error");
                    expect_no_stanza(a, "cancel rollback no extra", 150);
                    CHECK(db_muc_room_exists(room2) == 1);
                    CHECK(child.running != 0);
                }
            }
        }
        mdg_tc_destroy(a);
        mdg_tc_destroy(b);
        if (loop)
            xp_io_destroy(loop);
        stop_server(&child, "muc cancel destroy commit before emit");
        mdg_test_remove_dir(g_dir);
    }
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
}

static void test_muc_admin_commit_before_emit_rollback(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_admin", NULL, NULL) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0 &&
                connect_account(c, port, "carol", "secret", "r1") == 0) {
                const char *room = "admw@conference.example.test";
                char got[64];

                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "p1", room,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>1</value></field>");
                expect_result_id(a, "admin setup activate", "p1", NULL);
                muc_join_active(b, room, "n2");
                muc_join_active(c, room, "n3");
                drain_stanzas(a);
                drain_stanzas(b);
                drain_stanzas(c);

                /* Affiliation batch held, then commits with IQ-before-pushes. */
                muc_admin_send(a, "m1", room,
                               "<item affiliation='member' "
                               "jid='bob@example.test'/>");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "admin aff held no IQ", 150);
                expect_no_stanza(b, "admin aff held no presence", 100);
                expect_no_stanza(c, "admin aff held no presence c", 100);
                CHECK(db_muc_get_text("aff", room, "bob@example.test", got,
                                      sizeof got) != 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_result_id(a, "admin aff result", "m1", NULL);
                {
                    sp_node *ps = collect_stanza(
                        a, "admin aff presence order", 4000);

                    if (ps) {
                        CHECK_STR(ps->local, "presence");
                        mdg_tc_stanza_free(ps);
                    }
                }
                drain_stanzas(a);
                drain_stanzas(b);
                drain_stanzas(c);
                CHECK(wait_db_muc_text("aff", room, "bob@example.test",
                                       "member", 3000) == 1);

                /* Rollback leaves affiliation and room state unchanged. */
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                muc_admin_send(a, "m2", room,
                               "<item affiliation='member' "
                               "jid='carol@example.test'/>");
                expect_muc_error(a, "admin aff rollback error", "m2", "wait",
                                 "internal-server-error");
                expect_no_stanza(a, "admin aff rollback no extra", 150);
                expect_no_stanza(b, "admin aff rollback no presence b", 100);
                expect_no_stanza(c, "admin aff rollback no presence c", 100);
                CHECK(db_muc_get_text("aff", room, "carol@example.test", got,
                                      sizeof got) != 1);

                /* Role batch success: IQ result before role presences. */
                remove(gate_suffix(gate, "fail"));
                muc_admin_send(a, "r1", room,
                               "<item nick='n2' role='moderator'/>");
                expect_result_id(a, "admin role result", "r1", NULL);
                {
                    sp_node *ps = collect_stanza(
                        a, "admin role presence order", 4000);

                    if (ps) {
                        CHECK_STR(ps->local, "presence");
                        mdg_tc_stanza_free(ps);
                    }
                }
                drain_stanzas(a);
                drain_stanzas(b);
                drain_stanzas(c);
                CHECK(db_muc_room_exists(room) == 1);

                /* Role batch failure emits one error and no presences. */
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                muc_admin_send(a, "r2", room,
                               "<item nick='n3' role='visitor'/>");
                expect_muc_error(a, "admin role rollback error", "r2", "wait",
                                 "internal-server-error");
                expect_no_stanza(a, "admin role rollback no extra", 150);
                expect_no_stanza(b, "admin role rollback no presence b", 100);
                expect_no_stanza(c, "admin role rollback no presence c", 100);
                CHECK(db_muc_room_exists(room) == 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "muc admin commit before emit");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_muc_config_timeout_late_and_closed(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_config", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0 &&
                connect_account(c, port, "carol", "secret", "r1") == 0) {
                const char *room = "tow@conference.example.test";
                char got[64];

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "p0", room,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>1</value></field>");
                expect_result_id(a, "timeout setup activate", "p0", NULL);
                muc_join_active(b, room, "n2");
                muc_join_active(c, room, "n3");
                drain_stanzas(a);
                drain_stanzas(b);
                drain_stanzas(c);
                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                muc_owner_send(a, "to1", room,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>1</value></field>"
                               "<field var='muc#roomconfig_whois'>"
                               "<value>anyone</value></field>"
                               "<field var='muc#roomconfig_maxusers'>"
                               "<value>50</value></field>");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_error(a, "muc config timeout error", "to1",
                                 "wait", "internal-server-error");
                expect_no_stanza(a, "muc timeout single error", 150);
                expect_no_stanza(b, "muc timeout no early notice", 100);
                CHECK(db_muc_get_text("config", room,
                                      "muc#roomconfig_whois", got,
                                      sizeof got) == 1);
                CHECK_STR(got, "moderators");
                CHECK(log_count("async muc config timed out") == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_db_muc_text("config", room,
                                       "muc#roomconfig_whois", "anyone",
                                       3000) == 1);
                expect_muc_notice(b, "muc timeout late bob notice", "172");
                expect_muc_notice(c, "muc timeout late carol notice", "172");
                expect_no_stanza(a, "muc timeout late no duplicate IQ", 150);
                CHECK(log_count("async muc config timed out") == 1);
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "muc config timeout late");

    /* Closed initiator: commit and notify others, suppress stale output. */
    memset(&child, 0, sizeof child);
    loop = NULL;
    a = NULL;
    b = NULL;
    c = NULL;
    port = 0;
    if (setup_dirs(2) == 0) {
        gate = gate_path();
        if (start_server_ex(&child, &port, gate, "muc_config", NULL,
                            "20000") == 0) {
            loop = xp_io_create();
            CHECK(loop != NULL);
            if (loop) {
                a = new_client(loop);
                b = new_client(loop);
                if (a && b &&
                    connect_account(a, port, "alice", "secret", "r1") == 0 &&
                    connect_account(b, port, "bob", "secret", "r1") == 0) {
                    const char *room = "clw@conference.example.test";

                    CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                              "1") == 0);
                    muc_join_creator(a, room, "n1");
                    muc_owner_send(a, "p1", room,
                                   MUC_ROOMCONF_FORM
                                   "<field var='muc#roomconfig_persistentroom'>"
                                   "<value>1</value></field>");
                    expect_result_id(a, "closed setup activate", "p1", NULL);
                    muc_join_active(b, room, "n2");
                    drain_stanzas(a);
                    drain_stanzas(b);
                    remove(gate_suffix(gate, "release"));
                    remove(gate_suffix(gate, "reached"));
                    muc_owner_send(a, "cl1", room,
                                   MUC_ROOMCONF_FORM
                                   "<field var='muc#roomconfig_persistentroom'>"
                                   "<value>1</value></field>"
                                   "<field var='muc#roomconfig_whois'>"
                                   "<value>anyone</value></field>"
                                   "<field var='muc#roomconfig_maxusers'>"
                                   "<value>50</value></field>");
                    CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                         3000) == 1);
                    CHECK(mdg_tc_close(a) == 0);
                    (void)mdg_tc_pump(a, 100);
                    CHECK(mdg_test_wait_log(
                              g_log, "write gate deferred event kind 3", 3000) ==
                          1);
                    CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                              "1") == 0);
                    CHECK(wait_db_muc_text("config", room,
                                           "muc#roomconfig_whois", "anyone",
                                           3000) == 1);
                    expect_muc_notice(b, "closed late bob notice", "172");
                    CHECK(mdg_test_wait_log(
                              g_log, "write gate replay event kind 3", 3000) ==
                          1);
                    CHECK(child.running != 0);
                }
            }
        }
        mdg_tc_destroy(a);
        mdg_tc_destroy(b);
        if (loop)
            xp_io_destroy(loop);
        stop_server(&child, "muc config closed requester");
        mdg_test_remove_dir(g_dir);
    }
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
}

/* ---- M3 MUC join/leave/subject mailbox scenarios ---------------------- */

static int db_muc_message_count(const char *room)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int count = -1;

    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(
            db,
            "SELECT COUNT(*) FROM messages WHERE archive IN "
            "(SELECT jid || '#' || generation FROM rooms WHERE jid=?1)",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, room, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW)
            count = sqlite3_column_int(st, 0);
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return count;
}

static int wait_db_muc_gone(const char *room, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        int exists = db_muc_room_exists(room);

        if (exists == 0)
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(10);
    }
}

static void muc_subject_send(mdg_tc *tc, const char *id, const char *room,
                             const char *subject)
{
    char xml[2048];

    snprintf(xml, sizeof xml,
             "<message type='groupchat' id='%s' to='%s'>"
             "<subject>%s</subject></message>",
             id, room, subject);
    send_muc_xml(tc, xml);
}

static void expect_muc_join_presence(mdg_tc *tc, const char *label,
                                     const char *code1, const char *code2,
                                     const char *id)
{
    sp_node *s = collect_stanza(tc, label, 4000);
    const char *type;

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "presence") == 0);
    type = mdg_sp_attr(s, "type");
    CHECK(type == NULL || strcmp(type, "available") == 0);
    if (id)
        CHECK_STR(mdg_sp_attr(s, "id"), id);
    if (code1)
        CHECK(sp_tree_has_text(s, code1));
    if (code2)
        CHECK(sp_tree_has_text(s, code2));
    mdg_tc_stanza_free(s);
}

static void expect_muc_leave_presence(mdg_tc *tc, const char *label,
                                      int want_110, int want_destroy)
{
    sp_node *s = collect_stanza(tc, label, 4000);

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "presence") == 0);
    CHECK_STR(mdg_sp_attr(s, "type"), "unavailable");
    if (want_110)
        CHECK(sp_tree_has_text(s, "110"));
    if (want_destroy)
        CHECK(sp_tree_has_local_name(s, "destroy"));
    mdg_tc_stanza_free(s);
}

static int sp_attr_starts_with(const sp_node *n, const char *local,
                               const char *prefix)
{
    const char *v = mdg_sp_attr(n, local);

    return v && strncmp(v, prefix, strlen(prefix)) == 0;
}

static void expect_muc_stanza_error(mdg_tc *tc, const char *label,
                                    const char *local, const char *id,
                                    const char *err_type, const char *cond,
                                    const char *from_prefix)
{
    sp_node *s = collect_stanza(tc, label, 4000);
    const sp_node *err = NULL;
    size_t i;

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, local) == 0);
    CHECK_STR(mdg_sp_attr(s, "type"), "error");
    if (id)
        CHECK_STR(mdg_sp_attr(s, "id"), id);
    if (from_prefix)
        CHECK(sp_attr_starts_with(s, "from", from_prefix));
    for (i = 0; i < s->child_count; i++) {
        if (s->children[i].local &&
            strcmp(s->children[i].local, "error") == 0) {
            err = &s->children[i];
            break;
        }
    }
    CHECK(err != NULL);
    if (err) {
        CHECK_STR(mdg_sp_attr(err, "type"), err_type);
        CHECK(sp_tree_has_local_name(err, cond));
    }
    mdg_tc_stanza_free(s);
}

static void expect_muc_subject_broadcast(mdg_tc *tc, const char *label,
                                         const char *subject,
                                         const char *from_prefix)
{
    sp_node *s = collect_stanza(tc, label, 4000);

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "message") == 0);
    CHECK_STR(mdg_sp_attr(s, "type"), "groupchat");
    CHECK(sp_attr_starts_with(s, "from", from_prefix));
    CHECK(sp_tree_has_text(s, subject));
    CHECK(sp_tree_has_local_name(s, "stanza-id"));
    mdg_tc_stanza_free(s);
}

static void drain_fast(mdg_tc *tc)
{
    sp_node *s = NULL;

    if (!tc)
        return;
    while (mdg_tc_collect_stanza(tc, 15, &s) == 1) {
        mdg_tc_stanza_free(s);
        s = NULL;
    }
}

static void gate_remove_files(const char *gate)
{
    remove(gate_suffix(gate, "release"));
    remove(gate_suffix(gate, "fail"));
    remove(gate_suffix(gate, "reached"));
}

static void test_muc_join_leave_subject_mailbox(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, NULL, NULL, "200") == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                const char *jroom = "jcreatew@conference.example.test";
                const char *jbad = "jfailw@conference.example.test";
                const char *jtroom = "jtimeoutw@conference.example.test";
                const char *closed = "jclosedw@conference.example.test";
                const char *lroom = "lvlockw@conference.example.test";
                const char *lbad = "lvfailw@conference.example.test";
                const char *ltroom = "lvtimeoutw@conference.example.test";
                const char *eroom = "emptyw@conference.example.test";
                const char *ebad = "emptyfailw@conference.example.test";
                const char *rroom = "remw@conference.example.test";
                const char *sroom = "subjw@conference.example.test";
                char xml[2048];
                char got[64];

                /* Join create commit-before-emit, resync, rollback. */
                snprintf(xml, sizeof xml,
                         "<presence id='j1' to='%s/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>",
                         jroom);
                send_muc_xml(a, xml);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "muc join held no presence", 15);
                CHECK(db_muc_room_exists(jroom) == 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_join_presence(a, "muc join created", "110",
                                         "201", "j1");
                CHECK(wait_db_muc_text("state", jroom, NULL, "locked",
                                       3000) == 1);
                CHECK(db_muc_get_text("aff", jroom, "alice@example.test",
                                      got, sizeof got) == 1);
                CHECK_STR(got, "owner");
                snprintf(xml, sizeof xml,
                         "<presence id='j2' to='%s/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>",
                         jroom);
                send_muc_xml(a, xml);
                expect_muc_join_presence(a, "muc join resync", "110", NULL,
                                         "j2");
                expect_no_stanza(a, "muc join resync single", 15);
                remove(gate_suffix(gate, "reached"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                snprintf(xml, sizeof xml,
                         "<presence id='jf' to='%s/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>",
                         jbad);
                send_muc_xml(a, xml);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_stanza_error(a, "muc join rollback error",
                                        "presence", "jf", "wait",
                                        "internal-server-error", jbad);
                expect_no_stanza(a, "muc join rollback extra", 15);
                CHECK(db_muc_room_exists(jbad) == 0);

                /* Join timeout once; late commit applies without self. */
                gate_remove_files(gate);
                snprintf(xml, sizeof xml,
                         "<presence id='jt1' to='%s/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>",
                         jtroom);
                send_muc_xml(a, xml);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_stanza_error(a, "muc join timeout error",
                                        "presence", "jt1", "wait",
                                        "internal-server-error", jtroom);
                expect_no_stanza(a, "muc join timeout single", 15);
                CHECK(log_count("async muc config timed out") == 1);
                CHECK(db_muc_room_exists(jtroom) == 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_db_muc_text("state", jtroom, NULL, "locked",
                                       3000) == 1);
                expect_no_stanza(a, "muc join timeout late no self", 15);
                muc_owner_send(a, "act1", jtroom, NULL);
                expect_result_id(a, "muc join late activate", "act1", NULL);
                CHECK(wait_db_muc_text("state", jtroom, NULL, "active",
                                       3000) == 1);
                CHECK(log_count("async muc config timed out") == 1);

                /* Locked client leave: commit, rollback, timeout late. */
                gate_remove_files(gate);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                muc_join_creator(a, lroom, "n1");
                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                send_presence_msg(a, "lv1", "unavailable",
                                  "lvlockw@conference.example.test/n1",
                                  NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "locked leave held no presence", 15);
                CHECK(db_muc_room_exists(lroom) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_leave_presence(a, "locked leave destroy", 0, 1);
                CHECK(wait_db_muc_gone(lroom, 3000) == 1);
                muc_join_creator(a, lbad, "n1");
                remove(gate_suffix(gate, "reached"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                send_presence_msg(a, "lvf", "unavailable",
                                  "lvfailw@conference.example.test/n1",
                                  NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_stanza_error(a, "locked leave rollback error",
                                        "presence", "lvf", "wait",
                                        "internal-server-error",
                                        "alice@example.test/r1");
                expect_no_stanza(a, "locked leave rollback extra", 15);
                CHECK(db_muc_room_exists(lbad) == 1);
                gate_remove_files(gate);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                muc_join_creator(a, ltroom, "n1");
                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                send_presence_msg(a, "lvt", "unavailable",
                                  "lvtimeoutw@conference.example.test/n1",
                                  NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_stanza_error(a, "locked leave timeout error",
                                        "presence", "lvt", "wait",
                                        "internal-server-error",
                                        "alice@example.test/r1");
                expect_no_stanza(a, "locked leave timeout single", 15);
                CHECK(log_count("async muc config timed out") == 2);
                CHECK(db_muc_room_exists(ltroom) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_db_muc_gone(ltroom, 3000) == 1);
                expect_no_stanza(a, "locked leave timeout late no presence",
                                 60);

                /* Active-empty leave is timeout-disabled; failure drops RAM. */
                gate_remove_files(gate);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                muc_join_creator(a, eroom, "n1");
                muc_owner_send(a, "eact", eroom, NULL);
                expect_result_id(a, "empty leave setup activate", "eact",
                                 NULL);
                drain_fast(a);
                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                send_presence_msg(a, "el1", "unavailable",
                                  "emptyw@conference.example.test/n1",
                                  NULL);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "active empty held past timeout", 250);
                CHECK(log_count("async muc config timed out") == 2);
                CHECK(db_muc_room_exists(eroom) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_leave_presence(a, "active empty leave", 1, 0);
                CHECK(wait_db_muc_gone(eroom, 3000) == 1);
                muc_join_creator(a, ebad, "n1");
                muc_owner_send(a, "eact2", ebad, NULL);
                expect_result_id(a, "empty fail setup activate", "eact2",
                                 NULL);
                drain_fast(a);
                remove(gate_suffix(gate, "reached"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                send_presence_msg(a, "el2", "unavailable",
                                  "emptyfailw@conference.example.test/n1",
                                  NULL);
                expect_muc_leave_presence(a, "active empty failure leave", 1,
                                          0);
                expect_no_stanza(a, "active empty failure extra", 15);
                CHECK(db_muc_room_exists(ebad) == 1);
                CHECK(log_count("muc empty room destroy failed") == 1);

                /* Active room with remaining occupant stays RAM-only sync. */
                gate_remove_files(gate);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                muc_join_creator(a, rroom, "n1");
                muc_owner_send(a, "ract", rroom, NULL);
                expect_result_id(a, "remaining leave setup activate", "ract",
                                 NULL);
                muc_join_active(b, rroom, "n2");
                drain_fast(a);
                drain_fast(b);
                gate_remove_files(gate);
                send_presence_msg(b, "rel2", "unavailable",
                                  "remw@conference.example.test/n2", NULL);
                expect_muc_leave_presence(b, "remaining leave self", 1, 0);
                expect_muc_leave_presence(a, "remaining leave other", 0, 0);
                CHECK(!file_exists(gate_suffix(gate, "reached")));
                CHECK(db_muc_room_exists(rroom) == 1);

                /* Subject commit, two-connection order, rollback, timeout. */
                gate_remove_files(gate);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                muc_join_creator(a, sroom, "n1");
                muc_owner_send(a, "sact", sroom,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>1</value></field>"
                               "<field var='muc#roomconfig_changesubject'>"
                               "<value>1</value></field>");
                expect_result_id(a, "subject setup activate", "sact", NULL);
                muc_join_active(b, sroom, "n2");
                drain_fast(a);
                drain_fast(b);
                CHECK(db_muc_get_text("subject", sroom, NULL, got,
                                      sizeof got) == 1);
                CHECK_STR(got, "");
                CHECK(db_muc_message_count(sroom) == 0);
                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                muc_subject_send(a, "s1", sroom, "Hello");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "subject held alice", 15);
                expect_no_stanza(b, "subject held bob", 15);
                CHECK(db_muc_get_text("subject", sroom, NULL, got,
                                      sizeof got) == 1);
                CHECK_STR(got, "");
                CHECK(db_muc_message_count(sroom) == 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_subject_broadcast(
                    a, "subject alice broadcast", "Hello",
                    "subjw@conference.example.test");
                expect_muc_subject_broadcast(
                    b, "subject bob broadcast", "Hello",
                    "subjw@conference.example.test");
                CHECK(wait_db_muc_text("subject", sroom, NULL, "Hello",
                                       3000) == 1);
                CHECK(db_muc_message_count(sroom) == 1);

                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                muc_subject_send(a, "oa", sroom, "AliceTwo");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                muc_subject_send(b, "ob", sroom, "BobTwo");
                expect_no_stanza(a, "ordering held alice", 15);
                expect_no_stanza(b, "ordering held bob", 15);
                CHECK(db_muc_message_count(sroom) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_subject_broadcast(
                    a, "ordering alice first", "AliceTwo",
                    "subjw@conference.example.test/n1");
                expect_muc_subject_broadcast(
                    b, "ordering bob first", "AliceTwo",
                    "subjw@conference.example.test/n1");
                expect_muc_subject_broadcast(
                    a, "ordering alice second", "BobTwo",
                    "subjw@conference.example.test/n2");
                expect_muc_subject_broadcast(
                    b, "ordering bob second", "BobTwo",
                    "subjw@conference.example.test/n2");
                CHECK(wait_db_muc_text("subject", sroom, NULL, "BobTwo",
                                       3000) == 1);
                CHECK(db_muc_message_count(sroom) == 3);

                remove(gate_suffix(gate, "reached"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                muc_subject_send(a, "s2", sroom, "Rejected");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_stanza_error(a, "subject rollback error",
                                        "message", "s2", "wait",
                                        "internal-server-error",
                                        "subjw@conference.example.test");
                expect_no_stanza(a, "subject rollback extra", 15);
                expect_no_stanza(b, "subject rollback no broadcast", 15);
                CHECK(db_muc_get_text("subject", sroom, NULL, got,
                                      sizeof got) == 1);
                CHECK_STR(got, "BobTwo");
                CHECK(db_muc_message_count(sroom) == 3);

                remove(gate_suffix(gate, "fail"));
                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                muc_subject_send(a, "new1", sroom, "New");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_stanza_error(a, "subject timeout error",
                                        "message", "new1", "wait",
                                        "internal-server-error",
                                        "subjw@conference.example.test");
                expect_no_stanza(a, "subject timeout single", 15);
                expect_no_stanza(b, "subject timeout no early", 15);
                CHECK(db_muc_get_text("subject", sroom, NULL, got,
                                      sizeof got) == 1);
                CHECK_STR(got, "BobTwo");
                CHECK(db_muc_message_count(sroom) == 3);
                CHECK(log_count("async muc subject timed out") == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_db_muc_text("subject", sroom, NULL, "New",
                                       3000) == 1);
                expect_muc_subject_broadcast(
                    b, "subject timeout late bob", "New",
                    "subjw@conference.example.test");
                expect_no_stanza(
                    a, "subject timeout late no duplicate sender", 40);
                CHECK(db_muc_message_count(sroom) == 4);
                CHECK(log_count("async muc subject timed out") == 1);

                /* Closed join initiator last: deferred close cleans room. */
                gate_remove_files(gate);
                snprintf(xml, sizeof xml,
                         "<presence id='jc1' to='%s/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>",
                         closed);
                send_muc_xml(a, xml);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                CHECK(mdg_tc_close(a) == 0);
                (void)mdg_tc_pump(a, 100);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate deferred event kind 3",
                          3000) == 1);
                CHECK(db_muc_room_exists(closed) == 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_db_muc_gone(closed, 5000) == 1);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate replay event kind 3", 3000) == 1);

                /* M6: closed occupant's background leave chain defers
                 * session release until the locked room destroy commits. */
                {
                    const char *m6_lroom =
                        "m6lockw@conference.example.test";

                    CHECK(mdg_test_wait_log(
                              g_log,
                              "deferred session cleanup finished for "
                              "alice@example.test/r1",
                              3000) == 1);
                    gate_remove_files(gate);
                    CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                              "1") == 0);
                    drain_fast(b);
                    muc_join_creator(b, m6_lroom, "n1");
                    drain_fast(b);
                    remove(gate_suffix(gate, "release"));
                    remove(gate_suffix(gate, "reached"));
                    CHECK(mdg_tc_close(b) == 0);
                    CHECK(mdg_tc_wait_closed(b, 10000) == 1);
                    CHECK(mdg_test_wait_log(
                              g_log,
                              "session end deferred for "
                              "bob@example.test/r1",
                              5000) == 1);
                    CHECK(db_muc_room_exists(m6_lroom) == 1);
                    CHECK(!log_contains(
                        "deferred session cleanup finished for "
                        "bob@example.test/r1"));
                    /* Hold past the 200 ms async timeout: no error and no
                     * premature room/session cleanup. */
                    mdg_thread_sleep_ms(220);
                    CHECK(db_muc_room_exists(m6_lroom) == 1);
                    CHECK(!log_contains(
                        "deferred session cleanup finished for "
                        "bob@example.test/r1"));
                    CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                              "1") == 0);
                    CHECK(wait_db_muc_gone(m6_lroom, 3000) == 1);
                    CHECK(mdg_test_wait_log(
                              g_log,
                              "deferred session cleanup finished for "
                              "bob@example.test/r1",
                              3000) == 1);
                    CHECK(log_pos("destroyed locked room "
                                  "m6lockw@conference.example.test") >= 0);
                    CHECK(log_pos("destroyed locked room "
                                  "m6lockw@conference.example.test") <
                          log_pos("deferred session cleanup finished for "
                                  "bob@example.test/r1"));
                    gate_remove_files(gate);
                }
                CHECK(child.running != 0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "muc join leave subject mailbox");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

/* ---- M4 groupchat archive mailbox scenarios ----------------------------- */

static int db_muc_archive_count(const char *archive)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int count = -1;

    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(db,
                           "SELECT COUNT(*) FROM messages WHERE archive=?1",
                           -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, archive, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW)
            count = sqlite3_column_int(st, 0);
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return count;
}

static int db_room_archive_string(const char *room, char *out, size_t cap)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int found = 0;

    if (out && cap)
        out[0] = '\0';
    if (!out || cap == 0)
        return -1;
    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(
            db,
            "SELECT jid || '#' || generation FROM rooms WHERE jid=?1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, room, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *txt = sqlite3_column_text(st, 0);

            if (txt) {
                snprintf(out, cap, "%s", (const char *)txt);
                found = 1;
            }
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return found ? 0 : -1;
}

static int db_latest_uid(const char *archive, char *out, size_t cap)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int found = 0;

    if (out && cap)
        out[0] = '\0';
    if (!out || cap == 0)
        return -1;
    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(
            db,
            "SELECT uid FROM messages WHERE archive=?1 "
            "ORDER BY rowid DESC LIMIT 1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, archive, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *txt = sqlite3_column_text(st, 0);

            if (txt) {
                snprintf(out, cap, "%s", (const char *)txt);
                found = 1;
            }
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return found ? 0 : -1;
}

static int db_latest_origin(const char *archive, char *arch_out,
                            size_t arch_cap, char *uid_out, size_t uid_cap)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int found = 0;

    if (arch_out && arch_cap)
        arch_out[0] = '\0';
    if (uid_out && uid_cap)
        uid_out[0] = '\0';
    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(
            db,
            "SELECT origin_archive, origin_uid FROM messages "
            "WHERE archive=?1 ORDER BY rowid DESC LIMIT 1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, archive, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *a = sqlite3_column_text(st, 0);
            const unsigned char *u = sqlite3_column_text(st, 1);

            if (a && arch_out && arch_cap)
                snprintf(arch_out, arch_cap, "%s", (const char *)a);
            if (u && uid_out && uid_cap)
                snprintf(uid_out, uid_cap, "%s", (const char *)u);
            found = 1;
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return found ? 0 : -1;
}

static void expect_muc_groupchat_copy(mdg_tc *tc, const char *label,
                                      const char *room, const char *body,
                                      const char *to_full,
                                      const char *by_bare,
                                      char *room_uid_out,
                                      size_t room_uid_cap,
                                      char *leaf_uid_out,
                                      size_t leaf_uid_cap)
{
    sp_node *s = collect_stanza(tc, label, 4000);
    const sp_node *sid_room = NULL;
    const sp_node *sid_leaf = NULL;
    size_t i;
    char from_prefix[MDG_JID_MAX + 4];

    if (room_uid_out && room_uid_cap)
        room_uid_out[0] = '\0';
    if (leaf_uid_out && leaf_uid_cap)
        leaf_uid_out[0] = '\0';
    if (!s)
        return;
    snprintf(from_prefix, sizeof from_prefix, "%s/", room);
    CHECK(s->local && strcmp(s->local, "message") == 0);
    CHECK_STR(mdg_sp_attr(s, "type"), "groupchat");
    CHECK_STR(mdg_sp_attr(s, "to"), to_full);
    CHECK(sp_attr_starts_with(s, "from", from_prefix));
    CHECK(sp_tree_has_text(s, body));
    for (i = 0; i < s->child_count; i++) {
        const sp_node *c = &s->children[i];

        if (c->ns && strcmp(c->ns, "urn:xmpp:sid:0") == 0 &&
            c->local && strcmp(c->local, "stanza-id") == 0) {
            const char *by = mdg_sp_attr(c, "by");

            if (by && strcmp(by, room) == 0)
                sid_room = c;
            else if (by && strcmp(by, by_bare) == 0)
                sid_leaf = c;
        }
    }
    CHECK(sid_room != NULL);
    CHECK(sid_leaf != NULL);
    if (sid_room && room_uid_out && room_uid_cap) {
        const char *id = mdg_sp_attr(sid_room, "id");

        CHECK(id && id[0]);
        if (id)
            snprintf(room_uid_out, room_uid_cap, "%s", id);
    }
    if (sid_leaf && leaf_uid_out && leaf_uid_cap) {
        const char *id = mdg_sp_attr(sid_leaf, "id");

        CHECK(id && id[0]);
        if (id)
            snprintf(leaf_uid_out, leaf_uid_cap, "%s", id);
    }
    if (sid_room && sid_leaf) {
        const char *rid = mdg_sp_attr(sid_room, "id");
        const char *lid = mdg_sp_attr(sid_leaf, "id");

        CHECK(rid && lid && strcmp(rid, lid) != 0);
    }
    mdg_tc_stanza_free(s);
}

static void send_mam_groupchat_query(mdg_tc *tc, const char *id,
                                     const char *to_bare)
{
    char xml[2048];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='urn:xmpp:mam:2'>"
             "<x xmlns='jabber:x:data' type='submit'>"
             "<field var='FORM_TYPE' type='hidden'>"
             "<value>urn:xmpp:mam:2</value></field>"
             "<field var='include-groupchat'><value>true</value></field>"
             "</x></query></iq>",
             id, to_bare);
    send_muc_xml(tc, xml);
}

static void expect_mam_groupchat(mdg_tc *tc, const char *label,
                                 const char *iq_id, const char *body)
{
    uint64_t deadline = xp_wall_ms() + 4000u;
    int saw_result = 0;
    int saw_fin = 0;

    (void)label;
    while (xp_wall_ms() < deadline) {
        sp_node *s = NULL;
        int rem = (int)(deadline - xp_wall_ms());
        int r;

        if (rem <= 0)
            break;
        if (rem > 1000)
            rem = 1000;
        r = mdg_tc_collect_stanza(tc, rem, &s);
        if (r != 1 || !s) {
            mdg_tc_stanza_free(s);
            if (r <= 0)
                break;
            continue;
        }
        if (s->local && strcmp(s->local, "iq") == 0 &&
            mdg_sp_attr(s, "id") &&
            strcmp(mdg_sp_attr(s, "id"), iq_id) == 0) {
            CHECK_STR(mdg_sp_attr(s, "type"), "result");
            saw_fin = 1;
            mdg_tc_stanza_free(s);
            break;
        }
        if (s->local && strcmp(s->local, "message") == 0 &&
            sp_tree_has_local_name(s, "result") &&
            sp_tree_has_text(s, body) &&
            sp_tree_has_local_name(s, "stanza-id"))
            saw_result = 1;
        mdg_tc_stanza_free(s);
    }
    CHECK(saw_result);
    CHECK(saw_fin);
}

static void test_muc_archive_commit_before_emit_mirrors_and_mam(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_archive", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0 &&
                connect_account(c, port, "carol", "secret", "r1") == 0) {
                const char *room = "archw@conference.example.test";
                char room_archive[MDG_JID_MAX + 24];
                char alice_leaf[XMP_UID_BUF];
                char bob_leaf[XMP_UID_BUF];
                char carol_leaf[XMP_UID_BUF];
                char room_uid[XMP_UID_BUF];
                char got_uid[XMP_UID_BUF];
                char got_arch[MDG_JID_MAX + 24];
                char origin_uid[XMP_UID_BUF];

                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "aact", room,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>1</value></field>");
                expect_result_id(a, "archive setup activate", "aact", NULL);
                muc_join_active(b, room, "n2");
                muc_join_active(c, room, "n3");
                drain_fast(a);
                drain_fast(b);
                drain_fast(c);
                CHECK(db_room_archive_string(room, room_archive,
                                             sizeof room_archive) == 0);

                /* Hold groupchat archive: no rows or fanout; MAM queued. */
                gate_remove_files(gate);
                send_message_body(a, "ga1", room, "groupchat", "hello");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_no_stanza(a, "archive held alice", 30);
                expect_no_stanza(b, "archive held bob", 30);
                expect_no_stanza(c, "archive held carol", 30);
                CHECK(db_muc_message_count(room) == 0);
                CHECK(db_muc_archive_count("alice@example.test") == 0);
                CHECK(db_muc_archive_count("bob@example.test") == 0);
                CHECK(db_muc_archive_count("carol@example.test") == 0);
                send_mam_groupchat_query(b, "mam1", "bob@example.test");
                expect_no_stanza(b, "mam queued behind archive", 50);
                CHECK(db_muc_message_count(room) == 0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_groupchat_copy(a, "archive copy alice", room,
                                          "hello", "alice@example.test/r1",
                                          "alice@example.test", room_uid,
                                          sizeof room_uid, alice_leaf,
                                          sizeof alice_leaf);
                expect_muc_groupchat_copy(b, "archive copy bob", room,
                                          "hello", "bob@example.test/r1",
                                          "bob@example.test", NULL, 0,
                                          bob_leaf, sizeof bob_leaf);
                expect_muc_groupchat_copy(c, "archive copy carol", room,
                                          "hello", "carol@example.test/r1",
                                          "carol@example.test", NULL, 0,
                                          carol_leaf, sizeof carol_leaf);
                CHECK(strcmp(alice_leaf, bob_leaf) != 0);
                CHECK(strcmp(bob_leaf, carol_leaf) != 0);
                CHECK(db_muc_message_count(room) == 1);
                CHECK(db_muc_archive_count("alice@example.test") == 1);
                CHECK(db_muc_archive_count("bob@example.test") == 1);
                CHECK(db_muc_archive_count("carol@example.test") == 1);
                CHECK(db_latest_uid(room_archive, got_uid,
                                    sizeof got_uid) == 0);
                CHECK_STR(got_uid, room_uid);
                CHECK(db_latest_uid("alice@example.test", got_uid,
                                    sizeof got_uid) == 0);
                CHECK_STR(got_uid, alice_leaf);
                CHECK(db_latest_uid("bob@example.test", got_uid,
                                    sizeof got_uid) == 0);
                CHECK_STR(got_uid, bob_leaf);
                CHECK(db_latest_uid("carol@example.test", got_uid,
                                    sizeof got_uid) == 0);
                CHECK_STR(got_uid, carol_leaf);
                CHECK(db_latest_origin("bob@example.test", got_arch,
                                       sizeof got_arch, origin_uid,
                                       sizeof origin_uid) == 0);
                CHECK_STR(got_arch, room_archive);
                CHECK_STR(origin_uid, room_uid);
                expect_mam_groupchat(b, "bob mam result", "mam1", "hello");

                /* Rollback: exact error, no rows, no fanout, retry later. */
                remove(gate_suffix(gate, "reached"));
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                send_message_body(a, "ga2", room, "groupchat", "nope");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_stanza_error(a, "archive rollback error",
                                        "message", "ga2", "wait",
                                        "internal-server-error",
                                        "archw@conference.example.test");
                expect_no_stanza(a, "archive rollback extra", 30);
                expect_no_stanza(b, "archive rollback no bob", 30);
                expect_no_stanza(c, "archive rollback no carol", 30);
                CHECK(db_muc_message_count(room) == 1);
                CHECK(db_muc_archive_count("alice@example.test") == 1);
                remove(gate_suffix(gate, "fail"));

                /* Two-connection ordering in same room. */
                remove(gate_suffix(gate, "release"));
                remove(gate_suffix(gate, "reached"));
                send_message_body(a, "ord1", room, "groupchat", "first");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                send_message_body(b, "ord2", room, "groupchat", "second");
                expect_no_stanza(a, "order held alice", 30);
                expect_no_stanza(b, "order held bob", 30);
                expect_no_stanza(c, "order held carol", 30);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_groupchat_copy(a, "order alice first", room,
                                          "first", "alice@example.test/r1",
                                          "alice@example.test", NULL, 0,
                                          NULL, 0);
                expect_muc_groupchat_copy(a, "order alice second", room,
                                          "second", "alice@example.test/r1",
                                          "bob@example.test", NULL, 0, NULL,
                                          0);
                expect_muc_groupchat_copy(b, "order bob first", room,
                                          "first", "bob@example.test/r1",
                                          "alice@example.test", NULL, 0, NULL,
                                          0);
                expect_muc_groupchat_copy(b, "order bob second", room,
                                          "second", "bob@example.test/r1",
                                          "bob@example.test", NULL, 0, NULL,
                                          0);
                expect_muc_groupchat_copy(c, "order carol first", room,
                                          "first", "carol@example.test/r1",
                                          "alice@example.test", NULL, 0, NULL,
                                          0);
                expect_muc_groupchat_copy(c, "order carol second", room,
                                          "second", "carol@example.test/r1",
                                          "bob@example.test", NULL, 0, NULL,
                                          0);
                CHECK(db_muc_message_count(room) == 3);
                CHECK(db_muc_archive_count("bob@example.test") == 3);

                /* Timeout once; late commit fans out to other occupants. */
                gate_remove_files(gate);
                send_message_body(a, "gto", room, "groupchat", "timeout");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                expect_muc_stanza_error(a, "archive timeout error",
                                        "message", "gto", "wait",
                                        "internal-server-error",
                                        "archw@conference.example.test");
                expect_no_stanza(a, "archive timeout single", 30);
                expect_no_stanza(b, "archive timeout no early bob", 30);
                expect_no_stanza(c, "archive timeout no early carol", 30);
                CHECK(db_muc_message_count(room) == 3);
                CHECK(log_count("async muc archive timed out") == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_db_muc_text("subject", room, NULL, "", 1) == 0);
                expect_muc_groupchat_copy(b, "timeout late bob", room,
                                          "timeout", "bob@example.test/r1",
                                          "bob@example.test", NULL, 0, NULL,
                                          0);
                expect_muc_groupchat_copy(c, "timeout late carol", room,
                                          "timeout", "carol@example.test/r1",
                                          "carol@example.test", NULL, 0, NULL,
                                          0);
                expect_no_stanza(a, "timeout late no sender copy", 50);
                CHECK(db_muc_message_count(room) == 4);
                CHECK(log_count("async muc archive timed out") == 1);

                /* Closed sender: other occupants get copy, old conn none. */
                gate_remove_files(gate);
                send_message_body(a, "gcl", room, "groupchat", "closed");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                CHECK(mdg_tc_close(a) == 0);
                (void)mdg_tc_pump(a, 100);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate deferred event kind 3",
                          3000) == 1);
                CHECK(db_muc_message_count(room) == 4);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_groupchat_copy(b, "closed sender bob", room,
                                          "closed", "bob@example.test/r1",
                                          "bob@example.test", NULL, 0, NULL,
                                          0);
                expect_muc_groupchat_copy(c, "closed sender carol", room,
                                          "closed", "carol@example.test/r1",
                                          "carol@example.test", NULL, 0, NULL,
                                          0);
                CHECK(db_muc_message_count(room) == 5);
                CHECK(mdg_test_wait_log(
                          g_log, "write gate replay event kind 3", 3000) == 1);
                CHECK(child.running != 0);
                drain_fast(b);
                drain_fast(c);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "muc archive commit mirrors and mam");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}


/* ---- M5 async MUC sweep mailbox scenarios ----------------------------- */

static void test_muc_sweep_vs_pending_write(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned port = 0;
    char *gate = NULL;

    /* Phase 1: due sweep skipped while another MUC write is pending. */
    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    set_env("MDG_TEST_MUC_SWEEP_MS", "50");
    set_env("MDG_TEST_MUC_LOCK_MS", "100");
    if (start_server_ex(&child, &port, gate, "muc_config", NULL, "500") ==
        0) {
        set_env("MDG_TEST_MUC_SWEEP_MS", NULL);
        set_env("MDG_TEST_MUC_LOCK_MS", NULL);
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            const char *room = "swp@conference.example.test";
            const char *other = "swpother@conference.example.test";

            a = new_client(loop);
            if (a &&
                connect_account(a, port, "alice", "secret", "r1") == 0) {
                muc_join_creator(a, room, "n1");
                muc_join_creator(a, other, "n1");
                drain_fast(a);
                remove(gate_suffix(gate, "reached"));
                muc_owner_send(a, "hold1", other,
                               MUC_ROOMCONF_FORM
                               "<field var='muc#roomconfig_persistentroom'>"
                               "<value>1</value></field>");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                /* Lock expires and several sweep intervals pass while the
                 * config write is pending; no sweep may run. */
                expect_no_stanza(a, "sweep skipped while write pending", 220);
                CHECK(db_muc_room_exists(room) == 1);
                CHECK(db_muc_room_exists(other) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"), "1") ==
                      0);
                expect_result_id(a, "held config result", "hold1", NULL);
                expect_muc_leave_presence(a, "sweep after pending write", 0,
                                          1);
                CHECK(wait_db_muc_gone(room, 3000) == 1);
                CHECK(db_muc_room_exists(other) == 1);
                CHECK(mdg_test_wait_log(
                          g_log, "async muc sweep applied", 2000) == 1);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
            mdg_tc_destroy(a);
            a = NULL;
        }
        if (loop) {
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "muc sweep pending write");
    } else {
        set_env("MDG_TEST_MUC_SWEEP_MS", NULL);
        set_env("MDG_TEST_MUC_LOCK_MS", NULL);
        CHECK(0);
    }
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- phase1 server log ---\n%s\n--- end ---\n",
                    log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);

    /* Phase 2: sweep commit-only, timeout-disabled, rollback/retry. */
    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    CHECK(mdg_test_write_file(gate_suffix(gate, "release"), "1") == 0);
    set_env("MDG_TEST_MUC_SWEEP_MS", "100");
    set_env("MDG_TEST_MUC_LOCK_MS", "80");
    if (start_server_ex(&child, &port, gate, "muc_sweep", NULL, "50") == 0) {
        set_env("MDG_TEST_MUC_SWEEP_MS", NULL);
        set_env("MDG_TEST_MUC_LOCK_MS", NULL);
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            const char *room = "swh@conference.example.test";
            const char *failroom = "swf@conference.example.test";

            a = new_client(loop);
            if (a &&
                connect_account(a, port, "alice", "secret", "r1") == 0) {
                /* Release lets early sweeps pass while the client binds. */
                muc_join_creator(a, room, "n1");
                remove(gate_suffix(gate, "reached"));
                remove(gate_suffix(gate, "release"));
                drain_fast(a);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                /* Timeout-disabled: holding past the async timeout must not
                 * emit an error or drop the pending sweep. */
                expect_no_stanza(a, "sweep held past timeout", 200);
                CHECK(db_muc_room_exists(room) == 1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"), "1") ==
                      0);
                expect_muc_leave_presence(a, "sweep commit destroy", 0, 1);
                CHECK(wait_db_muc_gone(room, 3000) == 1);

                /* Rollback keeps RAM/DB and emits no presence; retry works. */
                muc_join_creator(a, failroom, "n1");
                remove(gate_suffix(gate, "reached"));
                remove(gate_suffix(gate, "release"));
                drain_fast(a);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"), 3000) ==
                      1);
                CHECK(mdg_test_write_file(gate_suffix(gate, "fail"), "1") ==
                      0);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"), "1") ==
                      0);
                CHECK(mdg_test_wait_log(
                          g_log, "async muc sweep failed", 2000) == 1);
                expect_no_stanza(a, "sweep rollback no presence", 40);
                CHECK(db_muc_room_exists(failroom) == 1);
                remove(gate_suffix(gate, "fail"));
                expect_muc_leave_presence(a, "sweep retry destroy", 0, 1);
                CHECK(wait_db_muc_gone(failroom, 3000) == 1);
                CHECK(log_count("async muc sweep timed out") == 0);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
            mdg_tc_destroy(a);
            a = NULL;
        }
        if (loop)
            xp_io_destroy(loop);
        stop_server(&child, "muc sweep commit rollback");
    } else {
        set_env("MDG_TEST_MUC_SWEEP_MS", NULL);
        set_env("MDG_TEST_MUC_LOCK_MS", NULL);
        CHECK(0);
    }
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}


/* ---- Task 8 keyed-gate regressions ------------------------------------- */

static int wait_log_at_least(mdg_tc *tc, const char *needle, int min_count,
                             int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        if (log_count(needle) >= min_count)
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        if (tc)
            (void)mdg_tc_pump(tc, 5);
        else
            mdg_thread_sleep_ms(5);
    }
}

static void settle_presence_deliveries(mdg_tc *a, mdg_tc *b)
{
    /* Let worker delivery-triggered DRAIN_START events reach the state owner
     * while no write is pending, so later keyed holds are deterministic. */
    mdg_thread_sleep_ms(150);
    drain_fast(a);
    drain_fast(b);
}

static void expect_groupchat_id(mdg_tc *tc, const char *label, const char *id,
                                int timeout_ms)
{
    sp_node *s = collect_stanza(tc, label, timeout_ms);

    if (!s)
        return;
    CHECK(s->local && strcmp(s->local, "message") == 0);
    CHECK(mdg_sp_attr(s, "type") &&
          strcmp(mdg_sp_attr(s, "type"), "groupchat") == 0);
    CHECK(mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0);
    mdg_tc_stanza_free(s);
}

static void expect_no_stanza_id(mdg_tc *tc, const char *label, const char *id,
                                int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    while (xp_wall_ms() < deadline) {
        sp_node *s = NULL;
        int rem = (int)(deadline - xp_wall_ms());
        int r;

        if (rem <= 0)
            break;
        if (rem > 50)
            rem = 50;
        r = mdg_tc_collect_stanza(tc, rem, &s);
        if (r == 1 && s) {
            if (mdg_sp_attr(s, "id") && strcmp(mdg_sp_attr(s, "id"), id) == 0) {
                fprintf(stderr, "FAIL [%s]: unexpected stanza id '%s'\n",
                        label, id);
                g_failures++;
            }
            mdg_tc_stanza_free(s);
        } else if (r == -1) {
            break;
        }
    }
}

static const char *const g_keyed_persist_fields =
    "<field var='FORM_TYPE'><value>"
    "http://jabber.org/protocol/muc#roomconfig"
    "</value></field>"
    "<field var='muc#roomconfig_persistentroom'><value>1</value></field>"
    "<field var='muc#roomconfig_changesubject'><value>1</value></field>"
    "<field var='muc#roomconfig_maxusers'><value>50</value></field>";

static void test_keyed_muc_concurrent_rooms_independent(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_config", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            const char *room_a = "kindepa@conference.example.test";
            const char *room_b = "kindepb@conference.example.test";
            char xml[512];

            a = new_client(loop);
            b = new_client(loop);
            CHECK(a != NULL && b != NULL);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"), "1") ==
                      0);
                muc_join_creator(a, room_a, "n1");
                muc_owner_send(a, "acta", room_a,
                               g_keyed_persist_fields);
                expect_result_id(a, "keyed concurrent activate A", "acta",
                                 NULL);
                muc_join_creator(b, room_b, "n1");
                muc_owner_send(b, "actb", room_b,
                               g_keyed_persist_fields);
                expect_result_id(b, "keyed concurrent activate B", "actb",
                                 NULL);
                drain_fast(a);
                drain_fast(b);
                settle_presence_deliveries(a, b);

                /* Hold a config write on room A. */
                gate_remove_files(gate);
                muc_owner_send(a, "holda", room_a,
                               g_keyed_persist_fields);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* A body-less groupchat message in room B is RAM-only and
                 * unrelated to room A's keys; it must dispatch immediately. */
                snprintf(xml, sizeof xml,
                         "<message id='plainb' type='groupchat' "
                         "to='%s'/>", room_b);
                send_muc_xml(b, xml);
                expect_groupchat_id(b, "room B independent dispatch",
                                    "plainb", 1500);
                CHECK(file_exists(gate_suffix(gate, "reached")) == 1);

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_result_id(a, "held room A config result", "holda",
                                 NULL);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed muc concurrent rooms");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_keyed_muc_two_connections_same_room_fifo(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_archive", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            const char *room = "kififo@conference.example.test";
            int def_before;

            a = new_client(loop);
            b = new_client(loop);
            CHECK(a != NULL && b != NULL);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "act", room, g_keyed_persist_fields);
                expect_result_id(a, "keyed fifo activate", "act", NULL);
                muc_join_active(b, room, "n2");
                drain_fast(a);
                drain_fast(b);
                settle_presence_deliveries(a, b);

                gate_remove_files(gate);
                send_message_body(a, "fifoa", room, "groupchat", "first");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                def_before = log_count("write gate deferred event kind 2");
                send_message_body(b, "fifob", room, "groupchat", "second");
                CHECK(wait_log_at_least(
                          b, "write gate deferred event kind 2",
                          def_before + 1, 3000) == 1);
                expect_no_stanza(a, "same-room fifo held alice", 60);
                expect_no_stanza(b, "same-room fifo held bob", 60);

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_groupchat_copy(a, "fifo alice first", room,
                                          "first", "alice@example.test/r1",
                                          "alice@example.test", NULL, 0,
                                          NULL, 0);
                expect_muc_groupchat_copy(b, "fifo bob first", room,
                                          "first", "bob@example.test/r1",
                                          "bob@example.test", NULL, 0,
                                          NULL, 0);
                expect_muc_groupchat_copy(a, "fifo alice second", room,
                                          "second", "alice@example.test/r1",
                                          "alice@example.test", NULL, 0,
                                          NULL, 0);
                expect_muc_groupchat_copy(b, "fifo bob second", room,
                                          "second", "bob@example.test/r1",
                                          "bob@example.test", NULL, 0, NULL,
                                          0);
                CHECK(db_muc_message_count(room) == 2);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed muc same room fifo");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_keyed_archive_key_blocks_mam_only(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server_ex(&child, &port, gate, "muc_archive", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            const char *room = "kiarch@conference.example.test";
            int def_before;

            a = new_client(loop);
            b = new_client(loop);
            CHECK(a != NULL && b != NULL);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "act", room, g_keyed_persist_fields);
                expect_result_id(a, "keyed archive activate", "act", NULL);
                muc_join_active(b, room, "n2");
                drain_fast(a);
                drain_fast(b);
                settle_presence_deliveries(a, b);

                gate_remove_files(gate);
                send_message_body(a, "archhold", room, "groupchat",
                                  "archheld");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* Non-MAM traffic from bob's account is not blocked by the
                 * pending archive key. */
                send_disco_get(b, "nondisc");
                expect_result_id(b, "non-MAM disco proceeds", "nondisc",
                                 DISCO_NS);

                /* A MAM read requests the archive key and must wait. */
                def_before = log_count("write gate deferred event kind 2");
                send_mam_groupchat_query(b, "mamwait", "bob@example.test");
                CHECK(wait_log_at_least(
                          b, "write gate deferred event kind 2",
                          def_before + 1, 3000) == 1);
                expect_no_stanza(b, "MAM held by archive key", 100);

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_muc_groupchat_copy(a, "archive late alice", room,
                                          "archheld",
                                          "alice@example.test/r1",
                                          "alice@example.test", NULL, 0,
                                          NULL, 0);
                expect_muc_groupchat_copy(b, "archive late bob", room,
                                          "archheld", "bob@example.test/r1",
                                          "bob@example.test", NULL, 0,
                                          NULL, 0);
                expect_mam_groupchat(b, "MAM proceeds after archive commit",
                                     "mamwait", "archheld");
                CHECK(db_muc_message_count(room) == 1);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed archive blocks MAM only");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_keyed_session_close_occupied_rooms(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (mdg_test_write_file(gate_suffix(gate, "release"), "1") != 0) {
        mdg_test_remove_dir(g_dir);
        CHECK(0);
        return;
    }
    if (start_server_ex(&child, &port, gate, "muc_config", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            const char *room = "kiclose@conference.example.test";
            int close_before;
            int def_before;

            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            CHECK(a != NULL && b != NULL && c != NULL);
            if (a && b && c &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0 &&
                connect_login(c, port, "r1") == 0) {
                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "act", room, g_keyed_persist_fields);
                expect_result_id(a, "keyed close activate", "act", NULL);
                muc_join_active(b, room, "n2");
                drain_fast(a);
                drain_fast(b);
                drain_fast(c);
                settle_presence_deliveries(a, b);

                gate_remove_files(gate);
                muc_owner_send(a, "holdc", room,
                               g_keyed_persist_fields);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* Non-occupant admin close is unrelated to room A's write. */
                close_before = log_count(
                    "state close event for connection");
                CHECK(mdg_tc_close(c) == 0);
                (void)mdg_tc_pump(c, 50);
                CHECK(wait_log_at_least(
                          a, "state close event for connection",
                          close_before + 1, 3000) == 1);

                /* Bob occupies room A, so his close requests room A's key. */
                def_before = log_count("write gate deferred event kind 3");
                CHECK(mdg_tc_close(b) == 0);
                (void)mdg_tc_pump(b, 50);
                CHECK(wait_log_at_least(
                          b, "write gate deferred event kind 3",
                          def_before + 1, 3000) == 1);
                CHECK(log_count("state close event for connection") ==
                      close_before + 1);

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_result_id(a, "held room config result", "holdc",
                                 NULL);
                CHECK(wait_log_at_least(
                          a, "state close event for connection",
                          close_before + 2, 3000) == 1);
                CHECK(db_muc_room_exists(room) == 1);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed session close occupied rooms");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_keyed_bind_supersede_account_key(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char err[256];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server(&child, &port, gate) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            int def4_before;
            int detach_before;
            int cont_before;
            int saw_hold1 = 0;
            sp_node *s = NULL;
            uint64_t deadline;

            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            CHECK(a != NULL && b != NULL && c != NULL);
            if (a && b && c && connect_login(a, port, "r1") == 0) {
                send_synthetic_write(a, "holdbind");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* Unrelated alice account bind proceeds while admin write
                 * is held; no global pause. */
                CHECK(connect_account(b, port, "alice", "secret", "r1") ==
                      0);
                CHECK(mdg_tc_is_ready(b) == 1);

                /* Rebind admin/r1 is keyed to admin's account and waits;
                 * early detach suppresses the old holder's late output. */
                def4_before = log_count("write gate deferred event kind 4");
                detach_before = log_count(
                    "write gate detaching superseded connection");
                cont_before = log_count("test write continuation delivered");
                memset(err, 0, sizeof err);
                CHECK(mdg_tc_connect(c, "127.0.0.1", port, "example.test",
                                     "admin", "adminpw", "r1", err,
                                     sizeof err) == 0);
                deadline = xp_wall_ms() + 3000u;
                while (xp_wall_ms() < deadline &&
                       !(log_count("write gate deferred event kind 4") >
                             def4_before &&
                         log_count("write gate detaching superseded "
                                   "connection") > detach_before))
                    (void)mdg_tc_pump(c, 2);
                CHECK(log_count("write gate deferred event kind 4") >
                      def4_before);
                CHECK(log_count("write gate detaching superseded "
                                "connection") > detach_before);
                CHECK(mdg_tc_is_ready(c) == 0);

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(mdg_tc_wait_ready(c, 5000) == 1);
                CHECK(mdg_tc_wait_closed(a, 5000) == 1);
                CHECK(log_count("test write continuation delivered") ==
                      cont_before);
                while (mdg_tc_collect_stanza(a, 10, &s) == 1) {
                    if (mdg_sp_attr(s, "id") &&
                        strcmp(mdg_sp_attr(s, "id"), "holdbind") == 0)
                        saw_hold1 = 1;
                    mdg_tc_stanza_free(s);
                    s = NULL;
                }
                CHECK(!saw_hold1);
                CHECK(mdg_tc_is_ready(b) == 1);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed bind supersede account key");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_keyed_multiple_rooms_leave_chain_global_fallback(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;
    static const char *const rooms[4] = {
        "kichain1@conference.example.test",
        "kichain2@conference.example.test",
        "kichain3@conference.example.test",
        "kichain4@conference.example.test"
    };
    size_t i;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (mdg_test_write_file(gate_suffix(gate, "release"), "1") != 0) {
        mdg_test_remove_dir(g_dir);
        CHECK(0);
        return;
    }
    if (start_server_ex(&child, &port, gate, "muc_leave_bg", NULL, "500") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            int def_before;

            a = new_client(loop);
            b = new_client(loop);
            CHECK(a != NULL && b != NULL);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                for (i = 0; i < 4; i++)
                    muc_join_creator(b, rooms[i], "n1");
                drain_fast(a);
                drain_fast(b);
                settle_presence_deliveries(a, b);

                gate_remove_files(gate);
                CHECK(mdg_tc_close(b) == 0);
                (void)mdg_tc_pump(b, 50);
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* The 4-room leave chain keys collapse to GLOBAL, so even an
                 * unrelated account's stanza waits behind it. */
                def_before = log_count("write gate deferred event kind 2");
                send_disco_get(a, "chainprobe");
                CHECK(wait_log_at_least(
                          a, "write gate deferred event kind 2",
                          def_before + 1, 3000) == 1);
                expect_no_stanza(a, "global leave chain defers probe", 100);

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_result_id(a, "probe after leave chain", "chainprobe",
                                 DISCO_NS);
                CHECK(mdg_test_wait_log(
                          g_log,
                          "deferred session cleanup finished for "
                          "bob@example.test/r1",
                          5000) == 1);
                for (i = 0; i < 4; i++)
                    CHECK(wait_db_muc_gone(rooms[i], 5000) == 1);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed leave chain global fallback");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_keyed_muc_timeout_late_keeps_keys(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (mdg_test_write_file(gate_suffix(gate, "release"), "1") != 0) {
        mdg_test_remove_dir(g_dir);
        CHECK(0);
        return;
    }
    if (start_server_ex(&child, &port, gate, "muc_archive", NULL, "200") ==
        0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            const char *room = "kitimeout@conference.example.test";
            int def_before;

            a = new_client(loop);
            b = new_client(loop);
            CHECK(a != NULL && b != NULL);
            if (a && b &&
                connect_account(a, port, "alice", "secret", "r1") == 0 &&
                connect_account(b, port, "bob", "secret", "r1") == 0) {
                muc_join_creator(a, room, "n1");
                muc_owner_send(a, "act", room, g_keyed_persist_fields);
                expect_result_id(a, "keyed timeout activate", "act", NULL);
                muc_join_active(b, room, "n2");
                drain_fast(a);
                drain_fast(b);
                settle_presence_deliveries(a, b);

                gate_remove_files(gate);
                send_message_body(a, "gto", room, "groupchat", "latebody");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                expect_muc_stanza_error(a, "keyed archive timeout error",
                                        "message", "gto", "wait",
                                        "internal-server-error", room);
                CHECK(wait_log_at_least(
                          a, "async muc archive timed out", 1, 3000) == 1);
                expect_no_stanza(a, "keyed timeout single error", 60);
                CHECK(db_muc_message_count(room) == 0);

                /* Expired entry still holds ROOM and ARCHIVE keys. */
                def_before = log_count("write gate deferred event kind 2");
                send_mam_groupchat_query(b, "mamlate", "bob@example.test");
                CHECK(wait_log_at_least(
                          b, "write gate deferred event kind 2",
                          def_before + 1, 3000) == 1);
                send_message_body(b, "gto2", room, "groupchat",
                                  "secondbody");
                CHECK(wait_log_at_least(
                          b, "write gate deferred event kind 2",
                          def_before + 2, 3000) == 1);
                CHECK(db_muc_message_count(room) == 0);

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                /* Late first commit fans out to bob only; queued MAM read
                 * runs next, then second body commits in FIFO order. */
                expect_muc_groupchat_copy(b, "late timeout bob", room,
                                          "latebody",
                                          "bob@example.test/r1",
                                          "bob@example.test", NULL, 0,
                                          NULL, 0);
                expect_mam_groupchat(b, "MAM after late timeout completion",
                                     "mamlate", "latebody");
                expect_muc_groupchat_copy(b, "second body bob after MAM",
                                          room, "secondbody",
                                          "bob@example.test/r1",
                                          "bob@example.test", NULL, 0, NULL,
                                          0);
                expect_muc_groupchat_copy(a, "second body alice after MAM",
                                          room, "secondbody",
                                          "alice@example.test/r1",
                                          "alice@example.test", NULL, 0,
                                          NULL, 0);
                expect_no_stanza_id(a, "no duplicate timeout reply", "gto",
                                    80);
                CHECK(log_count("async muc archive timed out") == 1);
                CHECK(db_muc_message_count(room) == 2);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed timeout late keeps keys");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_keyed_gate_early_detach_close_bind(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned port = 0;
    char *gate = NULL;
    char err[256];

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server(&child, &port, gate) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            int close_before;
            int def_before;
            int replay_before;
            int cont_before = log_count("test write continuation delivered");

            a = new_client(loop);
            CHECK(a != NULL);
            if (a && connect_login(a, port, "r1") == 0) {
                /* Close while its own write is pending: early async detach
                 * suppresses late output, replay closes the connection. */
                send_synthetic_write(a, "holdclose");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);
                close_before = log_count(
                    "state close event for connection");
                def_before = log_count("write gate deferred event kind 3");
                replay_before = log_count(
                    "write gate replay event kind 3");
                CHECK(mdg_tc_close(a) == 0);
                (void)mdg_tc_pump(a, 50);
                CHECK(wait_log_at_least(
                          NULL, "write gate deferred event kind 3",
                          def_before + 1, 3000) == 1);
                CHECK(log_count("state close event for connection") ==
                      close_before);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(wait_log_at_least(
                          NULL, "state close event for connection",
                          close_before + 1, 3000) == 1);
                CHECK(wait_log_at_least(
                          NULL, "write gate replay event kind 3",
                          replay_before + 1, 3000) == 1);
                CHECK(log_count("test write continuation delivered") ==
                      cont_before);
            } else {
                CHECK(0);
            }

            /* Superseding bind while the old conn's write is pending:
             * early detach old async conn, replay bind after release. */
            gate_remove_files(gate);
            if (!b)
                b = new_client(loop);
            if (!c)
                c = new_client(loop);
            CHECK(b != NULL && c != NULL);
            if (b && c && connect_login(b, port, "r1") == 0) {
                int def4_before;
                int detach_before;
                uint64_t deadline;

                send_synthetic_write(b, "holdbind2");
                CHECK(wait_file_pump(b, gate_suffix(gate, "reached"),
                                     3000) == 1);
                def4_before = log_count(
                    "write gate deferred event kind 4");
                detach_before = log_count(
                    "write gate detaching superseded connection");
                memset(err, 0, sizeof err);
                CHECK(mdg_tc_connect(c, "127.0.0.1", port, "example.test",
                                     "admin", "adminpw", "r1", err,
                                     sizeof err) == 0);
                deadline = xp_wall_ms() + 3000u;
                while (xp_wall_ms() < deadline &&
                       !(log_count("write gate deferred event kind 4") >
                             def4_before &&
                         log_count("write gate detaching superseded "
                                   "connection") > detach_before))
                    (void)mdg_tc_pump(c, 2);
                CHECK(log_count("write gate deferred event kind 4") >
                      def4_before);
                CHECK(log_count("write gate detaching superseded "
                                "connection") > detach_before);
                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                CHECK(mdg_tc_wait_ready(c, 5000) == 1);
                CHECK(mdg_tc_wait_closed(b, 5000) == 1);
                CHECK(log_count("test write continuation delivered") ==
                      cont_before);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(c);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed early detach close bind");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

static void test_keyed_fifo_prefix_no_overtake(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned port = 0;
    char *gate = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0)
        return;
    gate = gate_path();
    if (start_server(&child, &port, gate) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            int def_before;

            a = new_client(loop);
            b = new_client(loop);
            CHECK(a != NULL && b != NULL);
            if (a && b && connect_login(a, port, "r1") == 0 &&
                connect_account(b, port, "alice", "secret", "r1") == 0) {
                send_synthetic_write(a, "fifohold");
                CHECK(wait_file_pump(a, gate_suffix(gate, "reached"),
                                     3000) == 1);

                /* Same-key action queues first, then unrelated alice action
                 * must wait behind it (FIFO prefix, no overtaking). */
                def_before = log_count("write gate deferred event kind 2");
                send_disco_get(a, "conflict");
                CHECK(wait_log_at_least(
                          a, "write gate deferred event kind 2",
                          def_before + 1, 3000) == 1);
                send_disco_get(b, "unrelatedwait");
                CHECK(wait_log_at_least(
                          a, "write gate deferred event kind 2",
                          def_before + 2, 3000) == 1);
                expect_no_stanza(b, "unrelated waits behind FIFO queue",
                                 100);

                CHECK(mdg_test_write_file(gate_suffix(gate, "release"),
                                          "1") == 0);
                expect_result_id(a, "held synthetic result", "fifohold",
                                 TEST_WRITE_NS);
                expect_result_id(a, "conflict result after release",
                                 "conflict", DISCO_NS);
                expect_result_id(b, "unrelated FIFO replay result",
                                 "unrelatedwait", DISCO_NS);
                CHECK(child.running != 0);
            } else {
                CHECK(0);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop)
        xp_io_destroy(loop);
    stop_server(&child, "keyed FIFO prefix");
    if (g_failures != before) {
        char *log = NULL;

        if (mdg_test_read_log(g_log, &log) == 0 && log)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", log);
        free(log);
    }
    mdg_test_remove_dir(g_dir);
}

int main(int argc, char **argv)
{
    const char *group = argc > 1 ? argv[1] : "all";
    int all = strcmp(group, "all") == 0;
    int gate = all || strcmp(group, "gate") == 0;
    int roster = all || strcmp(group, "roster") == 0;
    int message = all || strcmp(group, "message") == 0;
    int muc = all || strcmp(group, "muc") == 0;
    int keyed = all || strcmp(group, "keyed") == 0;

    if (!all && !gate && !roster && !message && !muc && !keyed) {
        fprintf(stderr, "usage: %s [all|gate|roster|message|muc|keyed]\n",
                argv[0]);
        return 2;
    }
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "FAIL: socket init failed\n");
        return 1;
    }
    if (gate) {
        test_mailbox_gate_blocks_and_replays();
        test_prefs_set_commit_before_emit();
        test_prefs_set_rollback();
        test_prefs_set_timeout_late();
        test_prefs_set_closed_drops_output();
        test_prefs_set_superseded_drops_output();
        test_direct_mode_not_gated();
    }
    if (roster) {
        test_roster_set_commit_before_emit();
        test_roster_set_rollback_and_budget();
        test_roster_set_timeout_late();
        test_roster_set_closed_and_superseded();
        test_roster_set_superseded_drops_output();
        test_roster_remove_ordered_behind_set();
        test_subscription_commit_before_emit();
        test_subscription_rollback_and_budget();
        test_subscription_cross_connection_dependency();
        test_subscription_timeout_late();
        test_subscription_closed_and_superseded();
        test_remove_commit_before_emit_and_rollback();
    }
    if (message) {
        test_archive_commit_before_emit_and_retry();
        test_archive_target_dependency();
        test_archive_rollback_and_retry();
        test_archive_timeout_late();
        test_archive_sender_closed_and_superseded();
        test_offline_take_commit_before_emit();
        test_offline_take_rollback_retry();
        test_offline_take_late_close();
    }
    if (muc) {
        test_muc_activate_commit_before_emit_rollback();
        test_muc_reconfigure_single_tx_victim_and_destroy();
        test_muc_owner_destroy_and_cancel_commit_before_emit();
        test_muc_admin_commit_before_emit_rollback();
        test_muc_config_timeout_late_and_closed();
        test_muc_join_leave_subject_mailbox();
        test_muc_archive_commit_before_emit_mirrors_and_mam();
        test_muc_sweep_vs_pending_write();
    }
    if (keyed) {
        test_keyed_muc_concurrent_rooms_independent();
        test_keyed_muc_two_connections_same_room_fifo();
        test_keyed_archive_key_blocks_mam_only();
        test_keyed_session_close_occupied_rooms();
        test_keyed_bind_supersede_account_key();
        test_keyed_multiple_rooms_leave_chain_global_fallback();
        test_keyed_muc_timeout_late_keeps_keys();
        test_keyed_gate_early_detach_close_bind();
        test_keyed_fifo_prefix_no_overtake();
    }
    xp_io_global_cleanup();
    if (g_failures) {
        fprintf(stderr, "mdg_it_async_writes[%s]: %d failure(s)\n", group,
                g_failures);
        return 1;
    }
    printf("mdg_it_async_writes[%s]: all checks passed\n", group);
    return 0;
}
