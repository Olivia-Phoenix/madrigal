#include "mdg_auth.h"
#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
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

/* ---- server harness (same pattern as mdg_it_server.c) ------------------ */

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
    if (mdg_test_read_log(g_log, &log) == 0 && log != NULL &&
        parse_port_after(log, "listening on 0.0.0.0:", v4) == 0 &&
        parse_port_after(log, "listening on [::]:", v6) == 0) {
        rc = 0;
    } else {
        fprintf(stderr, "FAIL: cannot parse listening ports\n");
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

static int seed_routing_it_accounts(xa_db *db, void *ctx)
{
    (void)ctx;
    if (seed_bootstrap(db, "admin@example.test", "adminpw") != 0 ||
        seed_account_create(db, "admin@example.test", "alice@example.test",
                            "alicepw") != 0) {
        return -1;
    }
    return 0;
}

static void setup_accounts(void)
{
    if (mdg_test_template_auth_copy("routing-it", g_db,
                                    seed_routing_it_accounts, NULL) != 0) {
        fprintf(stderr, "FAIL: cannot seed auth db\n");
        g_failures++;
    }
}

/* ---- stanza building and assertions ------------------------------------ */

typedef struct {
    const char *type;
    const char *id;
    const char *from;
    const char *to;
    int has_child;
    const char *child_ns;
    const char *child_local;
    const char *child_attr_local;
    const char *child_attr_value;
    const char *child_text;
} iq_request;

static int send_iq_raw(mdg_tc *tc, const iq_request *req)
{
    sg_attr attrs[4];
    sg_attr child_attrs[1];
    sg_node child;
    sg_node iq;
    size_t na = 0;

    memset(attrs, 0, sizeof attrs);
    if (req->type) {
        attrs[na].local = "type";
        attrs[na].value = req->type;
        na++;
    }
    if (req->id) {
        attrs[na].local = "id";
        attrs[na].value = req->id;
        na++;
    }
    if (req->from) {
        attrs[na].local = "from";
        attrs[na].value = req->from;
        na++;
    }
    if (req->to) {
        attrs[na].local = "to";
        attrs[na].value = req->to;
        na++;
    }
    memset(&child, 0, sizeof child);
    memset(child_attrs, 0, sizeof child_attrs);
    if (req->has_child) {
        child.ns = req->child_ns ? req->child_ns : "urn:madrigal:test";
        child.local = req->child_local ? req->child_local : "q";
        child.text = req->child_text;
        if (req->child_attr_local) {
            child_attrs[0].local = req->child_attr_local;
            child_attrs[0].value = req->child_attr_value;
            child.attrs = child_attrs;
            child.attr_count = 1;
        }
    }
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = na;
    if (req->has_child) {
        iq.children = &child;
        iq.child_count = 1;
    }
    return mdg_tc_send_stanza(tc, &iq);
}

static void send_q(mdg_tc *tc, const char *label, const char *type,
                   const char *id, const char *from, const char *to,
                   const char *n)
{
    iq_request req;

    memset(&req, 0, sizeof req);
    req.type = type;
    req.id = id;
    req.from = from;
    req.to = to;
    req.has_child = 1;
    req.child_attr_local = "n";
    req.child_attr_value = n;
    if (send_iq_raw(tc, &req) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

static void send_ping(mdg_tc *tc, const char *label, const char *to,
                      const char *id)
{
    iq_request req;

    memset(&req, 0, sizeof req);
    req.type = "get";
    req.id = id;
    req.to = to;
    req.has_child = 1;
    req.child_ns = "urn:xmpp:ping";
    req.child_local = "ping";
    if (send_iq_raw(tc, &req) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

static void send_error_reply(mdg_tc *tc, const char *label, const char *id,
                             const char *to, const char *n)
{
    sg_attr attrs[3];
    sg_attr q_attrs[1];
    sg_attr err_attrs[1];
    sg_node q;
    sg_node err;
    sg_node cond;
    sg_node kids[2];
    sg_node iq;

    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "error";
    attrs[1].local = "id";
    attrs[1].value = id;
    attrs[2].local = "to";
    attrs[2].value = to;

    memset(q_attrs, 0, sizeof q_attrs);
    q_attrs[0].local = "n";
    q_attrs[0].value = n;
    memset(&q, 0, sizeof q);
    q.ns = "urn:madrigal:test";
    q.local = "q";
    q.attrs = q_attrs;
    q.attr_count = 1;

    memset(&cond, 0, sizeof cond);
    cond.ns = "urn:ietf:params:xml:ns:xmpp-stanzas";
    cond.local = "item-not-found";
    memset(err_attrs, 0, sizeof err_attrs);
    err_attrs[0].local = "type";
    err_attrs[0].value = "cancel";
    memset(&err, 0, sizeof err);
    err.ns = "jabber:client";
    err.local = "error";
    err.attrs = err_attrs;
    err.attr_count = 1;
    err.children = &cond;
    err.child_count = 1;

    kids[0] = q;
    kids[1] = err;
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = 3;
    iq.children = kids;
    iq.child_count = 2;
    if (mdg_tc_send_stanza(tc, &iq) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

static void send_message(mdg_tc *tc, const char *label, const char *to)
{
    sg_attr attrs[2];
    sg_node body;
    sg_node msg;

    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "chat";
    attrs[1].local = "to";
    attrs[1].value = to;
    memset(&body, 0, sizeof body);
    body.ns = "jabber:client";
    body.local = "body";
    body.text = "hi";
    memset(&msg, 0, sizeof msg);
    msg.ns = "jabber:client";
    msg.local = "message";
    msg.attrs = attrs;
    msg.attr_count = 2;
    msg.children = &body;
    msg.child_count = 1;
    if (mdg_tc_send_stanza(tc, &msg) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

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
        fprintf(stderr, "FAIL [%s]: %s='%s', want absent\n", label, attr,
                got);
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

static void check_q_child(const char *label, const sp_node *child,
                          const char *n_value)
{
    check_name(label, child, "urn:madrigal:test", "q");
    if (!child) {
        return;
    }
    check_attr(label, child, "n", n_value);
    if (child->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: q has %lu children, want 0\n", label,
                (unsigned long)child->child_count);
        g_failures++;
    }
    if (child->text && child->text[0] != '\0') {
        fprintf(stderr, "FAIL [%s]: q has unexpected text '%s'\n", label,
                child->text);
        g_failures++;
    }
}

static void check_error_stanza(const char *label, const sp_node *root,
                               const char *err_type, const char *from,
                               const char *to, const char *id,
                               const char *condition, const char *child_n)
{
    const sp_node *err;
    const sp_node *cond;

    if (!root) {
        return;
    }
    check_name(label, root, "jabber:client", "iq");
    check_attr(label, root, "type", "error");
    check_attr(label, root, "from", from);
    check_attr(label, root, "to", to);
    check_attr(label, root, "id", id);
    if (root->child_count != 2) {
        fprintf(stderr, "FAIL [%s]: error iq has %lu children, want 2\n",
                label, (unsigned long)root->child_count);
        g_failures++;
        return;
    }
    check_q_child(label, &root->children[0], child_n);
    err = &root->children[1];
    check_name(label, err, "jabber:client", "error");
    check_attr(label, err, "type", err_type);
    if (err->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: error has %lu conditions, want 1\n",
                label, (unsigned long)err->child_count);
        g_failures++;
        return;
    }
    cond = &err->children[0];
    check_name(label, cond, "urn:ietf:params:xml:ns:xmpp-stanzas",
               condition);
    if (cond->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: condition has children\n", label);
        g_failures++;
    }
    if (cond->text && cond->text[0] != '\0') {
        fprintf(stderr, "FAIL [%s]: condition has text '%s'\n", label,
                cond->text);
        g_failures++;
    }
}

static void check_minimal_error_stanza(const char *label, const sp_node *root,
                                       const char *err_type, const char *from,
                                       const char *to, const char *id,
                                       const char *condition)
{
    const sp_node *err;
    const sp_node *cond;

    if (!root) {
        return;
    }
    check_name(label, root, "jabber:client", "iq");
    check_attr(label, root, "type", "error");
    check_attr(label, root, "from", from);
    check_attr(label, root, "to", to);
    check_attr(label, root, "id", id);
    if (root->child_count != 1) {
        fprintf(stderr,
                "FAIL [%s]: minimal error iq has %lu children, want 1\n",
                label, (unsigned long)root->child_count);
        g_failures++;
        return;
    }
    err = &root->children[0];
    check_name(label, err, "jabber:client", "error");
    check_attr(label, err, "type", err_type);
    if (err->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: error has %lu conditions, want 1\n",
                label, (unsigned long)err->child_count);
        g_failures++;
        return;
    }
    cond = &err->children[0];
    check_name(label, cond, "urn:ietf:params:xml:ns:xmpp-stanzas", condition);
    if (cond->child_count != 0 || (cond->text && cond->text[0] != '\0')) {
        fprintf(stderr, "FAIL [%s]: condition has unexpected content\n",
                label);
        g_failures++;
    }
}

static sp_node *collect_iq(mdg_tc *tc, const char *label, int timeout_ms)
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

static void expect_forwarded(const char *label, mdg_tc *receiver,
                             const char *type, const char *from,
                             const char *to, const char *id,
                             const char *child_n)
{
    sp_node *s = collect_iq(receiver, label, 3000);

    if (!s) {
        return;
    }
    check_name(label, s, "jabber:client", "iq");
    check_attr(label, s, "type", type);
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    check_attr(label, s, "id", id);
    if (s->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: iq has %lu children, want 1\n", label,
                (unsigned long)s->child_count);
        g_failures++;
    } else {
        check_q_child(label, &s->children[0], child_n);
    }
    mdg_tc_stanza_free(s);
}

static void expect_error(mdg_tc *tc, const char *label, int timeout_ms,
                         const char *err_type, const char *from,
                         const char *to, const char *id,
                         const char *condition, const char *child_n)
{
    sp_node *s = collect_iq(tc, label, timeout_ms);

    if (!s) {
        return;
    }
    check_error_stanza(label, s, err_type, from, to, id, condition,
                       child_n);
    mdg_tc_stanza_free(s);
}

static void expect_minimal_error(mdg_tc *tc, const char *label,
                                 int timeout_ms, const char *err_type,
                                 const char *from, const char *to,
                                 const char *id, const char *condition)
{
    sp_node *s = collect_iq(tc, label, timeout_ms);

    if (!s) {
        return;
    }
    check_minimal_error_stanza(label, s, err_type, from, to, id, condition);
    mdg_tc_stanza_free(s);
}

static void send_oversize_iq(mdg_tc *tc, const char *label, const char *id,
                             const char *to)
{
    enum { PAD_LEN = 33000 };
    char *pad = malloc(PAD_LEN + 1);
    iq_request req;

    if (!pad) {
        fprintf(stderr, "FAIL [%s]: out of memory\n", label);
        g_failures++;
        return;
    }
    memset(pad, 'a', PAD_LEN);
    pad[PAD_LEN] = '\0';
    memset(&req, 0, sizeof req);
    req.type = "get";
    req.id = id;
    req.to = to;
    req.has_child = 1;
    req.child_ns = "urn:madrigal:test";
    req.child_local = "q";
    req.child_attr_local = "n";
    req.child_attr_value = "1";
    req.child_text = pad;
    if (send_iq_raw(tc, &req) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
    free(pad);
}

static const char *attr_or_absent(const sp_node *s, const char *attr)
{
    const char *v = s ? mdg_sp_attr(s, attr) : NULL;

    return v ? v : "(absent)";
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

static void expect_ping_result(mdg_tc *tc, const char *label,
                               const char *id)
{
    sp_node *s = collect_iq(tc, label, 3000);

    if (!s) {
        return;
    }
    check_name(label, s, "jabber:client", "iq");
    check_attr(label, s, "type", "result");
    check_attr(label, s, "id", id);
    check_attr(label, s, "from", "example.test");
    check_attr(label, s, "to", NULL);
    if (s->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: ping result has children\n", label);
        g_failures++;
    }
    mdg_tc_stanza_free(s);
}

static void healthy_exchange(mdg_tc *a, mdg_tc *b, const char *label,
                             const char *id, const char *n_req,
                             const char *n_rep)
{
    const char *afull = mdg_tc_jid(a);
    const char *bfull = mdg_tc_jid(b);

    send_q(a, label, "get", id, NULL, bfull, n_req);
    expect_forwarded(label, b, "get", afull, bfull, id, n_req);
    send_q(b, label, "result", id, NULL, afull, n_rep);
    expect_forwarded(label, a, "result", bfull, afull, id, n_rep);
}

/* ---- Scenario A: forwarding, from checks, canonical variants, loopback - */

static void test_forwarding(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *afull;
    const char *bfull;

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
            if (a && client_connect(a, "127.0.0.1", v4, "alice", "alicepw",
                                    "a", "alice") == 0 &&
                expect_ready(a, "alice", 5000) == 0) {
                CHECK(strcmp(mdg_tc_jid(a), "alice@example.test/a") == 0);
            }
            b = new_client(loop);
            if (b && client_connect(b, "127.0.0.1", v4, "admin", "adminpw",
                                    "r-b", "admin") == 0 &&
                expect_ready(b, "admin", 5000) == 0) {
                CHECK(strcmp(mdg_tc_jid(b), "admin@example.test/r-b") == 0);
            }
            if (a && b && mdg_tc_is_ready(a) && mdg_tc_is_ready(b)) {
                afull = mdg_tc_jid(a);
                bfull = mdg_tc_jid(b);

                /* 1. Forward get, result, set, and a forwarded error. */
                send_q(a, "fwd get", "get", "iq1", NULL, bfull, "1");
                expect_forwarded("fwd get", b, "get", afull, bfull, "iq1",
                                 "1");
                send_q(b, "fwd result", "result", "iq1", NULL, afull, "2");
                expect_forwarded("fwd result", a, "result", bfull, afull,
                                 "iq1", "2");
                send_q(a, "fwd set", "set", "iqset1", NULL, bfull, "3");
                expect_forwarded("fwd set", b, "set", afull, bfull, "iqset1",
                                 "3");
                send_q(b, "set result", "result", "iqset1", NULL, afull,
                       "4");
                expect_forwarded("set result", a, "result", bfull, afull,
                                 "iqset1", "4");
                send_error_reply(b, "fwd error", "iqerr1", afull, "5");
                expect_error(a, "fwd error", 3000, "cancel", bfull, afull,
                             "iqerr1", "item-not-found", "5");

                /* 2. Mismatched from on get: not-authorized to sender. */
                send_q(a, "bad from", "get", "iq2",
                       "mallory@example.test/evil", bfull, "1");
                expect_error(a, "bad from", 3000, "auth", "example.test",
                             afull, "iq2", "not-authorized", "1");
                expect_no_stanza(b, "bad from target", 200);

                /* 3. from equal to own full JID and absent from. */
                send_q(a, "own from", "get", "iq3", afull, bfull, "3");
                expect_forwarded("own from", b, "get", afull, bfull, "iq3",
                                 "3");
                send_q(b, "own from result", "result", "iq3", NULL, afull,
                       "3");
                expect_forwarded("own from result", a, "result", bfull,
                                 afull, "iq3", "3");
                send_q(a, "no from", "get", "iq4", NULL, bfull, "4");
                expect_forwarded("no from", b, "get", afull, bfull, "iq4",
                                 "4");
                send_q(b, "no from result", "result", "iq4", NULL, afull,
                       "4");
                expect_forwarded("no from result", a, "result", bfull, afull,
                                 "iq4", "4");

                /* 9. Case variants canonicalize to the same bound session.
                 * Reserved-but-not-active sessions are covered by the
                 * mdg_router unit test (timing that window in a real server
                 * is not practical). */
                send_q(a, "case variant", "get", "iq5", NULL,
                       "ADMIN@EXAMPLE.TEST/r-b", "5");
                expect_forwarded("case variant", b, "get", afull,
                                 "ADMIN@EXAMPLE.TEST/r-b", "iq5", "5");
                send_q(b, "case result", "result", "iq5", NULL, afull, "6");
                expect_forwarded("case result", a, "result", bfull, afull,
                                 "iq5", "6");

                /* 10. Self-loopback. */
                send_q(a, "loopback", "get", "iq6", NULL, afull, "6");
                expect_forwarded("loopback", a, "get", afull, afull, "iq6",
                                 "6");
                send_q(a, "loopback result", "result", "iq6", NULL, afull,
                       "7");
                expect_forwarded("loopback result", a, "result", afull, afull,
                                 "iq6", "7");
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "forwarding scenario");
    dump_log_if_failed("forwarding", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario B: error mapping and silent drops ------------------------ */

static void test_errors(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *afull;
    const char *bfull;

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
            if (a && client_connect(a, "127.0.0.1", v4, "alice", "alicepw",
                                    "a", "alice") == 0 &&
                expect_ready(a, "alice", 5000) == 0) {
                CHECK(strcmp(mdg_tc_jid(a), "alice@example.test/a") == 0);
            }
            b = new_client(loop);
            if (b && client_connect(b, "127.0.0.1", v4, "admin", "adminpw",
                                    "r-b", "admin") == 0 &&
                expect_ready(b, "admin", 5000) == 0) {
                CHECK(strcmp(mdg_tc_jid(b), "admin@example.test/r-b") == 0);
            }
            if (a && b && mdg_tc_is_ready(a) && mdg_tc_is_ready(b)) {
                afull = mdg_tc_jid(a);
                bfull = mdg_tc_jid(b);

                /* 4. Malformed/mismatched from: error on get, dropped on
                 * result/error. */
                send_q(a, "malformed from get", "get", "e1",
                       "bad@@example.test", bfull, "1");
                expect_error(a, "malformed from get", 3000, "modify",
                             "example.test", afull, "e1", "jid-malformed",
                             "1");
                expect_no_stanza(b, "malformed from get target", 150);
                send_q(a, "malformed from result", "result", "e2",
                       "bad@@example.test", bfull, "2");
                expect_no_stanza(a, "malformed from result sender", 150);
                expect_no_stanza(b, "malformed from result target", 150);
                send_q(a, "mismatched from error", "error", "e3",
                       "mallory@example.test/evil", bfull, "3");
                send_q(a, "mismatched from result", "result", "e4",
                       "mallory@example.test/evil", bfull, "4");
                send_q(a, "malformed from error", "error", "e5",
                       "bad@@example.test", bfull, "5");
                expect_no_stanza(a, "bad from replies sender", 150);
                expect_no_stanza(b, "bad from replies target", 150);
                healthy_exchange(a, b, "after from drops", "h4", "4", "5");

                /* 5. Absent, bare, and domain-only to: service-unavailable;
                 * Connection answers a local ping itself. */
                send_q(a, "absent to", "get", "s1", NULL, NULL, "1");
                expect_error(a, "absent to", 3000, "cancel",
                             "alice@example.test", afull, "s1",
                             "service-unavailable", "1");
                send_q(a, "bare to", "get", "s2", NULL,
                       "admin@example.test", "2");
                expect_error(a, "bare to", 3000, "cancel",
                             "admin@example.test", afull, "s2",
                             "service-unavailable", "2");
                expect_no_stanza(b, "bare to target", 150);
                send_q(a, "domain to", "set", "s3", NULL, "example.test",
                       "3");
                expect_error(a, "domain to", 3000, "cancel", "example.test",
                             afull, "s3", "service-unavailable", "3");
                send_q(a, "domain to get", "get", "s4", NULL, "Example.TEST",
                       "4");
                expect_error(a, "domain to get", 3000, "cancel",
                             "Example.TEST", afull, "s4",
                             "service-unavailable", "4");
                send_ping(a, "ping", "example.test", "ping1");
                expect_ping_result(a, "ping", "ping1");

                /* 6. Malformed to: error on get, dropped on result. */
                send_q(a, "bad to get", "get", "t1", NULL,
                       "x@@example.test", "1");
                expect_error(a, "bad to get", 3000, "modify", "example.test",
                             afull, "t1", "jid-malformed", "1");
                send_q(a, "bad to result", "result", "t2", NULL,
                       "x@@example.test", "2");
                expect_no_stanza(a, "bad to result", 150);

                /* 7. Non-local to: remote-server-not-found from raw to. */
                send_q(a, "remote to", "get", "r1", NULL,
                       "someone@remote.test", "1");
                expect_error(a, "remote to", 3000, "cancel",
                             "someone@remote.test", afull, "r1",
                             "remote-server-not-found", "1");

                /* 8. Unknown local full JID: error on get, dropped on
                 * result/error, connection stays healthy. */
                send_q(a, "unknown to", "get", "u1", NULL,
                       "ghost@example.test/x", "1");
                expect_error(a, "unknown to", 3000, "cancel",
                             "ghost@example.test/x", afull, "u1",
                             "service-unavailable", "1");
                send_q(a, "unknown to result", "result", "u2", NULL,
                       "ghost@example.test/x", "2");
                expect_no_stanza(a, "unknown to result", 150);
                send_q(a, "unknown to error", "error", "u3", NULL,
                       "ghost@example.test/x", "3");
                expect_no_stanza(a, "unknown to error", 150);
                healthy_exchange(a, b, "after address errors", "h8", "8",
                                 "9");

                /* 11. Body-bearing chat to admin has no available resource,
                 * so it is stored offline for admin and never reaches b;
                 * the sender receives no reply. */
                send_message(a, "drop message", "admin@example.test");
                expect_no_stanza(b, "drop target", 250);
                expect_no_stanza(a, "drop sender", 250);
                CHECK(mdg_tc_is_ready(a));
                CHECK(!mdg_tc_had_error(a));
                healthy_exchange(a, b, "after drop", "h11", "10", "11");
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "error rules scenario");
    dump_log_if_failed("error rules", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario C: disconnect cleanup and supersede + routing ------------ */

static void test_lifecycle(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *old_admin = NULL;
    mdg_tc *new_admin = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *afull;
    const char *bfull;
    char bfull_copy[512];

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
            if (a && client_connect(a, "127.0.0.1", v4, "alice", "alicepw",
                                    "a", "alice") == 0 &&
                expect_ready(a, "alice", 5000) == 0) {
                CHECK(strcmp(mdg_tc_jid(a), "alice@example.test/a") == 0);
            }
            b = new_client(loop);
            if (b && client_connect(b, "127.0.0.1", v4, "admin", "adminpw",
                                    "r-b", "admin") == 0 &&
                expect_ready(b, "admin", 5000) == 0) {
                CHECK(strcmp(mdg_tc_jid(b), "admin@example.test/r-b") == 0);
            }
            if (a && b && mdg_tc_is_ready(a) && mdg_tc_is_ready(b)) {
                afull = mdg_tc_jid(a);
                snprintf(bfull_copy, sizeof bfull_copy, "%s",
                         mdg_tc_jid(b));
                bfull = bfull_copy;

                /* 12. Disconnect removes the session from the registry. */
                CHECK(mdg_tc_close(b) == 0);
                CHECK(mdg_tc_wait_closed(b, 5000) == 1);
                CHECK(mdg_test_wait_log_count(g_log, "connection closed", 1,
                                              5000) == 1);
                send_q(a, "after disconnect", "get", "c1", NULL, bfull, "1");
                expect_error(a, "after disconnect", 3000, "cancel", bfull,
                             afull, "c1", "service-unavailable", "1");
                CHECK(mdg_tc_is_ready(a));
                CHECK(!mdg_tc_had_error(a));

                /* 13. Supersede closes the old session cleanly; queued
                 * output is forwarded and the full JID targets the new
                 * session. */
                old_admin = new_client(loop);
                if (old_admin &&
                    client_connect(old_admin, "127.0.0.1", v4, "admin",
                                   "adminpw", "r", "old admin") == 0 &&
                    expect_ready(old_admin, "old admin", 5000) == 0) {
                    CHECK(strcmp(mdg_tc_jid(old_admin),
                                 "admin@example.test/r") == 0);
                    send_q(old_admin, "supersede queued", "get", "ss1", NULL,
                           afull, "7");
                }
                new_admin = new_client(loop);
                if (new_admin &&
                    client_connect(new_admin, "127.0.0.1", v4, "admin",
                                   "adminpw", "r", "new admin") == 0 &&
                    expect_ready(new_admin, "new admin", 5000) == 0) {
                    CHECK(strcmp(mdg_tc_jid(new_admin),
                                 "admin@example.test/r") == 0);
                }
                if (old_admin && mdg_tc_is_ready(old_admin)) {
                    CHECK(mdg_tc_wait_closed(old_admin, 5000) == 1);
                    CHECK(!mdg_tc_had_error(old_admin));
                    CHECK(mdg_tc_auth_failed_count(old_admin) == 0);
                }
                expect_forwarded("supersede queued", a, "get",
                                 "admin@example.test/r", afull, "ss1", "7");
                send_q(a, "to new session", "get", "ss2", NULL,
                       "admin@example.test/r", "8");
                expect_forwarded("to new session", new_admin, "get", afull,
                                 "admin@example.test/r", "ss2", "8");
                send_q(new_admin, "new session result", "result", "ss2",
                       NULL, afull, "9");
                expect_forwarded("new session result", a, "result",
                                 "admin@example.test/r", afull, "ss2", "9");
            }
        }
    }
    mdg_tc_destroy(new_admin);
    mdg_tc_destroy(old_admin);
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "lifecycle scenario");
    dump_log_if_failed("lifecycle", before);
    mdg_test_remove_dir(g_dir);
}

static void test_oversize_iq_rejected(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *afull;
    const char *bfull;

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
            if (a) {
                mdg_tc_disable_stream_management(a);
            }
            if (a && client_connect(a, "127.0.0.1", v4, "alice", "alicepw",
                                    "a", "alice") == 0 &&
                expect_ready(a, "alice", 5000) == 0) {
                CHECK(strcmp(mdg_tc_jid(a), "alice@example.test/a") == 0);
            }
            b = new_client(loop);
            if (b) {
                mdg_tc_disable_stream_management(b);
            }
            if (b && client_connect(b, "127.0.0.1", v4, "admin", "adminpw",
                                    "r-b", "admin") == 0 &&
                expect_ready(b, "admin", 5000) == 0) {
                CHECK(strcmp(mdg_tc_jid(b), "admin@example.test/r-b") == 0);
            }
            if (a && b && mdg_tc_is_ready(a) && mdg_tc_is_ready(b)) {
                afull = mdg_tc_jid(a);
                bfull = mdg_tc_jid(b);

                send_oversize_iq(a, "oversize iq remote", "big1",
                                 "nobody@example.net");
                expect_minimal_error(a, "oversize iq remote", 3000, "cancel",
                                     "nobody@example.net", afull, "big1",
                                     "resource-constraint");

                send_oversize_iq(a, "oversize iq forward", "big2", bfull);
                expect_minimal_error(a, "oversize iq forward", 3000,
                                     "cancel", bfull, afull, "big2",
                                     "resource-constraint");
                expect_no_stanza(b, "oversize iq forward target", 200);

                healthy_exchange(a, b, "after oversize", "hbig", "1", "2");
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "oversize iq scenario");
    dump_log_if_failed("oversize iq", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_forwarding();
    test_errors();
    test_lifecycle();
    test_oversize_iq_rejected();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_routing: all checks passed\n");
    return 0;
}
