#include "mdg_auth.h"
#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_auth_sqlite.h"
#include "xmpp_i18n.h"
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

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_db[MDG_TEST_PATH_MAX];
static char g_madrigal_db[MDG_TEST_PATH_MAX];
static char g_log[MDG_TEST_PATH_MAX];

/* ---- server harness (same pattern as mdg_it_presence.c) ----------------- */

static int setup_dir(const char *domain)
{
    char ca[MDG_TEST_PATH_MAX];
    char cert[MDG_TEST_PATH_MAX];
    char key[MDG_TEST_PATH_MAX];
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char cert_path[MDG_TEST_PATH_MAX + 16];
    char key_path[MDG_TEST_PATH_MAX + 16];
    char text[8192];
    int n;

    if (mdg_test_make_temp_dir(g_dir, sizeof g_dir) != 0) {
        fprintf(stderr, "FAIL: cannot create temporary directory\n");
        g_failures++;
        return -1;
    }
    if (mdg_test_path_join(g_cfg, sizeof g_cfg, g_dir, "madrigal.conf") != 0 ||
        mdg_test_path_join(g_db, sizeof g_db, g_dir, "auth.sqlite") != 0 ||
        mdg_test_path_join(g_madrigal_db, sizeof g_madrigal_db, g_dir,
                           "madrigal.sqlite") != 0 ||
        mdg_test_path_join(g_log, sizeof g_log, g_dir, "server.log") != 0) {
        fprintf(stderr, "FAIL: temporary path too long\n");
        g_failures++;
        return -1;
    }
    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    snprintf(cert_path, sizeof cert_path, "%s/server.pem", MDG_TEST_CERT_DIR);
    snprintf(key_path, sizeof key_path, "%s/server.key", MDG_TEST_CERT_DIR);
    snprintf(ca, sizeof ca, "%s", ca_path);
    snprintf(cert, sizeof cert, "%s", cert_path);
    snprintf(key, sizeof key, "%s", key_path);
    n = snprintf(text, sizeof text,
                 "domain = %s\n"
                 "listen = *:0\n"
                 "cert = %s\n"
                 "key = %s\n"
                 "ca = %s\n"
                 "auth_db = %s\n"
                 "madrigal_db = %s\n"
                 "log_level = debug\n",
                 domain, cert, key, ca, g_db, g_madrigal_db);
    if (n < 0 || (size_t)n >= sizeof text ||
        mdg_test_write_file(g_cfg, text) != 0) {
        fprintf(stderr, "FAIL: cannot write config file\n");
        g_failures++;
        return -1;
    }
    return 0;
}

static int seed_bootstrap(xa_db *db, const char *jid, const char *password)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;
    int rc = -1;

    if (xi_opaque_prepare(password, pw, sizeof pw) == XI_OK) {
        xa_error_clear(&err);
        if (xa_bootstrap(db, jid, pw, (int64_t)xp_wall_ms(), &err) == XA_OK) {
            rc = 0;
        }
    }
    memset(pw, 0, sizeof pw);
    return rc;
}

static int seed_account_create(xa_db *db, const char *actor, const char *jid,
                               const char *password)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;
    int rc = -1;

    if (xi_opaque_prepare(password, pw, sizeof pw) == XI_OK) {
        xa_error_clear(&err);
        if (xa_account_create(db, actor, jid, NULL, pw,
                              (int64_t)xp_wall_ms(), &err) == XA_OK) {
            rc = 0;
        }
    }
    memset(pw, 0, sizeof pw);
    return rc;
}

static int seed_message_it_accounts(xa_db *db, void *ctx)
{
    (void)ctx;
    if (seed_bootstrap(db, "admin@example.test", "adminpw") != 0 ||
        seed_account_create(db, "admin@example.test", "alice@example.test",
                            "alicepw") != 0 ||
        seed_account_create(db, "admin@example.test", "bob@example.test",
                            "bobpw") != 0 ||
        seed_account_create(db, "admin@example.test", "carol@example.test",
                            "carolpw") != 0) {
        return -1;
    }
    return 0;
}

static void setup_accounts(void)
{
    if (mdg_test_template_auth_copy("message-it", g_db,
                                    seed_message_it_accounts, NULL) != 0) {
        fprintf(stderr, "FAIL: cannot seed auth db\n");
        g_failures++;
    }
}

static void dump_log_if_failed(const char *label, int before)
{
    char *log = NULL;

    if (g_failures == before) {
        return;
    }
    fprintf(stderr, "--- %s: server log ---\n", label);
    if (mdg_test_read_log(g_log, &log) == 0 && log) {
        fprintf(stderr, "%s\n", log);
    }
    free(log);
    fprintf(stderr, "--- end server log ---\n");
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

static int start_server(mdg_test_child *child, unsigned *v4, unsigned *v6)
{
    const char *argv[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };
    char *log = NULL;
    int rc = -1;

    if (mdg_test_write_file(g_log, "") != 0) {
        fprintf(stderr, "FAIL: cannot clear server log\n");
        g_failures++;
        return -1;
    }
    if (mdg_test_spawn_bg(argv, g_log, child) != 0) {
        fprintf(stderr, "FAIL: cannot spawn server\n");
        g_failures++;
        return -1;
    }
    if (mdg_test_wait_log(g_log, "listening on 0.0.0.0:", 5000) != 1 ||
        mdg_test_wait_log(g_log, "listening on [::]:", 5000) != 1) {
        fprintf(stderr, "FAIL: server did not report both listeners\n");
        g_failures++;
        return -1;
    }
    if (mdg_test_read_log(g_log, &log) == 0 && log != NULL) {
        if (strstr(log, "madrigal db") == NULL) {
            fprintf(stderr, "FAIL: startup log does not mention madrigal db\n");
            g_failures++;
        } else if (parse_port_after(log, "listening on 0.0.0.0:", v4) == 0 &&
                   parse_port_after(log, "listening on [::]:", v6) == 0) {
            rc = 0;
        } else {
            fprintf(stderr, "FAIL: cannot parse listening ports\n");
            g_failures++;
        }
    } else {
        fprintf(stderr, "FAIL: cannot read server log\n");
        g_failures++;
    }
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
        } else {
            int r = mdg_test_wait_exit(child, 5000, &code);

            if (r != 1 || code != 0) {
                fprintf(stderr,
                        "FAIL %s: server stop wait=%d exit=%d\n", label, r,
                        code);
                g_failures++;
            }
        }
    }
    mdg_test_child_cleanup(child);
}

static mdg_tc *new_client(xp_io *loop)
{
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char err[256];
    mdg_tc *tc;

    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    tc = mdg_tc_create(loop, ca_path, err, sizeof err);
    if (!tc) {
        fprintf(stderr, "FAIL: cannot create client: %s\n", err);
        g_failures++;
    }
    return tc;
}

static int client_connect(mdg_tc *tc, const char *host, unsigned port,
                          const char *user, const char *password,
                          const char *resource, const char *label)
{
    char err[256];

    if (mdg_tc_connect(tc, host, port, "example.test", user, password,
                       resource, err, sizeof err) != 0) {
        fprintf(stderr, "FAIL %s: connect failed: %s\n", label, err);
        g_failures++;
        return -1;
    }
    return 0;
}

static int expect_ready(mdg_tc *tc, const char *label, int timeout_ms)
{
    int r = mdg_tc_wait_ready(tc, timeout_ms);

    if (r != 1) {
        fprintf(stderr,
                "FAIL %s: wait_ready=%d closed=%d error=%d text='%s'\n", label,
                r, mdg_tc_is_closed(tc), mdg_tc_had_error(tc),
                mdg_tc_error_text(tc));
        g_failures++;
        return -1;
    }
    return 0;
}

/* ---- stanza building --------------------------------------------------- */

static void send_presence(mdg_tc *tc, const char *label, const char *type,
                          const char *id, const char *from, const char *to,
                          const char *show, const char *status,
                          const char *priority)
{
    sg_attr attrs[5];
    sg_node kids[3];
    sg_node p;
    size_t na = 0;
    size_t nk = 0;

    memset(attrs, 0, sizeof attrs);
    memset(kids, 0, sizeof kids);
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
    if (from) {
        attrs[na].local = "from";
        attrs[na].value = from;
        na++;
    }
    if (to) {
        attrs[na].local = "to";
        attrs[na].value = to;
        na++;
    }
    if (show) {
        kids[nk].ns = "jabber:client";
        kids[nk].local = "show";
        kids[nk].text = show;
        nk++;
    }
    if (status) {
        kids[nk].ns = "jabber:client";
        kids[nk].local = "status";
        kids[nk].text = status;
        nk++;
    }
    if (priority) {
        kids[nk].ns = "jabber:client";
        kids[nk].local = "priority";
        kids[nk].text = priority;
        nk++;
    }
    memset(&p, 0, sizeof p);
    p.ns = "jabber:client";
    p.local = "presence";
    p.attrs = attrs;
    p.attr_count = na;
    if (nk > 0) {
        p.children = kids;
        p.child_count = nk;
    }
    if (mdg_tc_send_stanza(tc, &p) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

static void send_message(mdg_tc *tc, const char *label, const char *type,
                         const char *id, const char *to, const char *body)
{
    sg_attr attrs[3];
    sg_node body_node;
    sg_node msg;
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
    memset(&body_node, 0, sizeof body_node);
    body_node.ns = "jabber:client";
    body_node.local = "body";
    body_node.text = body;
    memset(&msg, 0, sizeof msg);
    msg.ns = "jabber:client";
    msg.local = "message";
    msg.attrs = attrs;
    msg.attr_count = na;
    msg.children = &body_node;
    msg.child_count = 1;
    if (mdg_tc_send_stanza(tc, &msg) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

/* ---- stanza assertions ------------------------------------------------- */

static void check_attr(const char *label, const sp_node *n, const char *attr,
                       const char *want)
{
    const char *got = n ? mdg_sp_attr(n, attr) : NULL;

    if (want) {
        if (!got || strcmp(got, want) != 0) {
            fprintf(stderr, "FAIL [%s]: %s='%s', want '%s'\n", label, attr,
                    got ? got : "(absent)", want);
            g_failures++;
        }
    } else if (got) {
        fprintf(stderr, "FAIL [%s]: %s='%s', want absent\n", label, attr, got);
        g_failures++;
    }
}

static void check_name(const char *label, const sp_node *n,
                       const char *want_ns, const char *want_local)
{
    const char *ns;

    if (!n) {
        fprintf(stderr, "FAIL [%s]: missing element {%s}%s\n", label,
                want_ns, want_local);
        g_failures++;
        return;
    }
    ns = n->ns ? n->ns : "";
    if (strcmp(ns, want_ns) != 0 || !n->local ||
        strcmp(n->local, want_local) != 0) {
        fprintf(stderr, "FAIL [%s]: element {%s}%s, want {%s}%s\n", label, ns,
                n->local ? n->local : "(null)", want_ns, want_local);
        g_failures++;
    }
}

static void check_no_children(const char *label, const sp_node *n)
{
    if (n && n->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: element has %lu children, want 0\n", label,
                (unsigned long)n->child_count);
        g_failures++;
    }
}

static const char *attr_or_absent(const sp_node *s, const char *attr)
{
    const char *v = s ? mdg_sp_attr(s, attr) : NULL;

    return v ? v : "(absent)";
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
    if (r == 1 && s) {
        return s;
    }
    fprintf(stderr, "FAIL [%s]: collect=%d (no stanza)\n", label, r);
    g_failures++;
    mdg_tc_stanza_free(s);
    return NULL;
}

static sp_node *expect_presence(mdg_tc *tc, const char *label, int timeout_ms,
                                const char *type, const char *from,
                                const char *to, const char *id)
{
    sp_node *s = collect_stanza(tc, label, timeout_ms);

    if (!s) {
        return NULL;
    }
    check_name(label, s, "jabber:client", "presence");
    check_attr(label, s, "type", type);
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    check_attr(label, s, "id", id);
    return s;
}

static void expect_simple_presence(mdg_tc *tc, const char *label,
                                   int timeout_ms, const char *type,
                                   const char *from, const char *to,
                                   const char *id)
{
    sp_node *s = expect_presence(tc, label, timeout_ms, type, from, to, id);

    check_no_children(label, s);
    mdg_tc_stanza_free(s);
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
    if (r == 0) {
        return;
    }
    if (r == 1) {
        fprintf(stderr,
                "FAIL [%s]: unexpected stanza {%s}%s type='%s' id='%s' "
                "from='%s'\n",
                label, s && s->ns ? s->ns : "", s && s->local ? s->local : "",
                attr_or_absent(s, "type"), attr_or_absent(s, "id"),
                attr_or_absent(s, "from"));
        g_failures++;
    } else {
        fprintf(stderr, "FAIL [%s]: connection ended while expecting "
                        "silence\n", label);
        g_failures++;
    }
    mdg_tc_stanza_free(s);
}

/* ---- Scenario 1: online chat delivery ---------------------------------- */

static void test_online_chat_delivery(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_accounts();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            if (a && b &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0 &&
                client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1") == 0 &&
                expect_ready(b, "bob r1", 5000) == 0) {
                sp_node *s;

                send_presence(a, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a, "alice own echo", 3000, NULL,
                                       "alice@example.test/r1",
                                       "alice@example.test/r1", NULL);
                send_presence(b, "bob initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(b, "bob own echo", 3000, NULL,
                                       "bob@example.test/r1",
                                       "bob@example.test/r1", NULL);

                send_message(a, "alice chat", "chat", "m1",
                             "bob@example.test", "hello bob");
                s = collect_stanza(b, "bob receives chat", 3000);
                if (s) {
                    const sp_node *id;

                    check_name("bob receives chat", s, "jabber:client",
                               "message");
                    check_attr("bob receives chat", s, "from",
                               "alice@example.test/r1");
                    check_attr("bob receives chat", s, "to",
                               "bob@example.test");
                    check_attr("bob receives chat", s, "type", "chat");
                    check_attr("bob receives chat", s, "id", "m1");
                    if (s->child_count != 2) {
                        fprintf(stderr,
                                "FAIL [bob receives chat]: %lu children, "
                                "want 2\n",
                                (unsigned long)s->child_count);
                        g_failures++;
                    }
                    if (mdg_sp_child(s, "jabber:client", "body")) {
                        const sp_node *body =
                            mdg_sp_child(s, "jabber:client", "body");

                        if (!body->text || strcmp(body->text, "hello bob") != 0) {
                            fprintf(stderr,
                                    "FAIL [bob receives chat]: body='%s'\n",
                                    body->text ? body->text : "(null)");
                            g_failures++;
                        }
                    } else {
                        fprintf(stderr,
                                "FAIL [bob receives chat]: missing body\n");
                        g_failures++;
                    }
                    id = mdg_sp_child(s, "urn:xmpp:sid:0", "stanza-id");
                    if (!id) {
                        fprintf(stderr,
                                "FAIL [bob receives chat]: missing stanza-id\n");
                        g_failures++;
                    } else {
                        const char *v = mdg_sp_attr(id, "id");

                        check_attr("bob receives chat stanza-id", id, "by",
                                   "bob@example.test");
                        if (!v || v[0] == '\0') {
                            fprintf(stderr,
                                    "FAIL [bob receives chat]: stanza-id id "
                                    "absent or empty\n");
                            g_failures++;
                        }
                        check_name("bob receives chat stanza-id", id,
                                   "urn:xmpp:sid:0", "stanza-id");
                    }
                    if (s->child_count >= 1) {
                        const sp_node *last = &s->children[s->child_count - 1];

                        if (!last->local ||
                            strcmp(last->local, "stanza-id") != 0 ||
                            !last->ns ||
                            strcmp(last->ns, "urn:xmpp:sid:0") != 0) {
                            fprintf(stderr,
                                    "FAIL [bob receives chat]: stanza-id is "
                                    "not the last child\n");
                            g_failures++;
                        }
                    }
                }
                mdg_tc_stanza_free(s);

                expect_no_stanza(a, "alice gets no message echo", 250);
                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b));
                CHECK(!mdg_tc_had_error(a));
                CHECK(!mdg_tc_had_error(b));
            }
        }
    }
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "online chat scenario");
    dump_log_if_failed("online chat", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_online_chat_delivery();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_message: all checks passed\n");
    return 0;
}
