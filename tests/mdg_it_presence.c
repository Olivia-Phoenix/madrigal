#include "mdg_auth.h"
#include "mdg_roster.h"
#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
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

/* ---- server harness (same pattern as mdg_it_roster.c) ------------------- */

static void prepare_password(const char *in, char *out, size_t cap)
{
    if (xi_opaque_prepare(in, out, cap) != XI_OK) {
        fprintf(stderr, "cannot prepare password\n");
        exit(2);
    }
}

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

static xa_db *open_db(void)
{
    xa_db *db = NULL;
    char err[512];

    if (mdg_auth_open(g_db, &db, err, sizeof err) != 0) {
        fprintf(stderr, "FAIL: cannot open auth db: %s\n", err);
        g_failures++;
        return NULL;
    }
    return db;
}

static void db_bootstrap(xa_db *db, const char *jid, const char *password)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;

    prepare_password(password, pw, sizeof pw);
    xa_error_clear(&err);
    if (xa_bootstrap(db, jid, pw, (int64_t)xp_wall_ms(), &err) != XA_OK) {
        fprintf(stderr, "FAIL: bootstrap %s: %s\n", jid, err.detail);
        g_failures++;
    }
    memset(pw, 0, sizeof pw);
}

static void db_account_create(xa_db *db, const char *actor, const char *jid,
                              const char *password)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;

    prepare_password(password, pw, sizeof pw);
    xa_error_clear(&err);
    if (xa_account_create(db, actor, jid, NULL, pw, (int64_t)xp_wall_ms(),
                          &err) != XA_OK) {
        fprintf(stderr, "FAIL: account create %s: %s\n", jid, err.detail);
        g_failures++;
    }
    memset(pw, 0, sizeof pw);
}

static void setup_accounts(void)
{
    xa_db *db = open_db();

    if (!db) {
        return;
    }
    db_bootstrap(db, "admin@example.test", "adminpw");
    db_account_create(db, "admin@example.test", "alice@example.test",
                      "alicepw");
    db_account_create(db, "admin@example.test", "bob@example.test", "bobpw");
    db_account_create(db, "admin@example.test", "carol@example.test",
                      "carolpw");
    mdg_auth_close(db);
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

    /* Clear any previous run's log synchronously so wait_log cannot observe
     * stale "listening on" lines before the new child truncates the file
     * (the restart scenario starts the server twice with the same log). */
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

static void bare_jid(const char *full, char *out, size_t cap)
{
    const char *slash = strchr(full, '/');
    size_t n = slash ? (size_t)(slash - full) : strlen(full);

    if (n >= cap) {
        n = cap - 1;
    }
    memcpy(out, full, n);
    out[n] = '\0';
}

/* ---- stanza building --------------------------------------------------- */

static void send_roster_get(mdg_tc *tc, const char *label, const char *id)
{
    sg_attr attrs[2];
    sg_node query;
    sg_node iq;
    size_t na = 0;

    memset(attrs, 0, sizeof attrs);
    attrs[na].local = "type";
    attrs[na].value = "get";
    na++;
    attrs[na].local = "id";
    attrs[na].value = id;
    na++;
    memset(&query, 0, sizeof query);
    query.ns = MDG_ROSTER_NS;
    query.local = "query";
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = na;
    iq.children = &query;
    iq.child_count = 1;
    if (mdg_tc_send_stanza(tc, &iq) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

static void send_roster_remove(mdg_tc *tc, const char *label, const char *id,
                               const char *jid)
{
    sg_attr iq_attrs[2];
    sg_attr item_attrs[2];
    sg_node item;
    sg_node query;
    sg_node iq;
    size_t na = 0;
    size_t ni = 0;

    memset(iq_attrs, 0, sizeof iq_attrs);
    iq_attrs[na].local = "type";
    iq_attrs[na].value = "set";
    na++;
    iq_attrs[na].local = "id";
    iq_attrs[na].value = id;
    na++;
    memset(item_attrs, 0, sizeof item_attrs);
    item_attrs[ni].local = "jid";
    item_attrs[ni].value = jid;
    ni++;
    item_attrs[ni].local = "subscription";
    item_attrs[ni].value = "remove";
    ni++;
    memset(&item, 0, sizeof item);
    item.ns = MDG_ROSTER_NS;
    item.local = "item";
    item.attrs = item_attrs;
    item.attr_count = ni;
    memset(&query, 0, sizeof query);
    query.ns = MDG_ROSTER_NS;
    query.local = "query";
    query.children = &item;
    query.child_count = 1;
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = iq_attrs;
    iq.attr_count = na;
    iq.children = &query;
    iq.child_count = 1;
    if (mdg_tc_send_stanza(tc, &iq) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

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

static const sp_node *child_named(const sp_node *n, const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->child_count; i++) {
        if (n->children[i].local &&
            strcmp(n->children[i].local, local) == 0) {
            return &n->children[i];
        }
    }
    return NULL;
}

static void check_child_text(const char *label, const sp_node *n,
                             const char *local, const char *want)
{
    const sp_node *c = child_named(n, local);

    if (!c) {
        fprintf(stderr, "FAIL [%s]: missing <%s> child\n", label, local);
        g_failures++;
        return;
    }
    if (!c->text || strcmp(c->text, want) != 0) {
        fprintf(stderr, "FAIL [%s]: <%s>='%s', want '%s'\n", label, local,
                c->text ? c->text : "(null)", want);
        g_failures++;
    }
}

static void check_presence_root(const char *label, const sp_node *s,
                                const char *type, const char *from,
                                const char *to, const char *id)
{
    check_name(label, s, "jabber:client", "presence");
    if (!s) {
        return;
    }
    check_attr(label, s, "type", type);
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    check_attr(label, s, "id", id);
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
    check_presence_root(label, s, type, from, to, id);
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

static void expect_presence_error(mdg_tc *tc, const char *label,
                                  int timeout_ms, const char *err_type,
                                  const char *condition, const char *from,
                                  const char *to, const char *id)
{
    sp_node *s = expect_presence(tc, label, timeout_ms, "error", from, to, id);
    const sp_node *err;
    const sp_node *cond;

    if (!s) {
        return;
    }
    if (s->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: error presence has %lu children, want 1\n",
                label, (unsigned long)s->child_count);
        g_failures++;
        mdg_tc_stanza_free(s);
        return;
    }
    err = &s->children[0];
    check_name(label, err, "jabber:client", "error");
    check_attr(label, err, "type", err_type);
    if (err->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: error has %lu conditions, want 1\n", label,
                (unsigned long)err->child_count);
        g_failures++;
        mdg_tc_stanza_free(s);
        return;
    }
    cond = &err->children[0];
    check_name(label, cond, "urn:ietf:params:xml:ns:xmpp-stanzas", condition);
    if (cond->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: condition has children\n", label);
        g_failures++;
    }
    if (cond->text && cond->text[0] != '\0') {
        fprintf(stderr, "FAIL [%s]: condition has text '%s'\n", label,
                cond->text);
        g_failures++;
    }
    mdg_tc_stanza_free(s);
}

static int push_id_valid(const char *id)
{
    size_t i;

    if (!id || strncmp(id, "mdg-roster-push-", 16) != 0 || id[16] == '\0') {
        return 0;
    }
    for (i = 16; id[i] != '\0'; i++) {
        if (id[i] < '0' || id[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static sp_node *expect_push(mdg_tc *tc, const char *label, int timeout_ms,
                            const char *from, const char *to,
                            const sp_node **item_out)
{
    sp_node *s;
    const char *id;
    const sp_node *q;
    const sp_node *item;

    if (item_out) {
        *item_out = NULL;
    }
    s = collect_stanza(tc, label, timeout_ms);
    if (!s) {
        return NULL;
    }
    check_name(label, s, "jabber:client", "iq");
    check_attr(label, s, "type", "set");
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    id = mdg_sp_attr(s, "id");
    if (!push_id_valid(id)) {
        fprintf(stderr, "FAIL [%s]: push id '%s' not mdg-roster-push-<n>\n",
                label, id ? id : "(absent)");
        g_failures++;
    }
    if (s->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: push has %lu children, want 1\n", label,
                (unsigned long)s->child_count);
        g_failures++;
        mdg_tc_stanza_free(s);
        return NULL;
    }
    q = &s->children[0];
    check_name(label, q, MDG_ROSTER_NS, "query");
    if (q->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: push query has %lu children, want 1\n",
                label, (unsigned long)q->child_count);
        g_failures++;
        mdg_tc_stanza_free(s);
        return NULL;
    }
    item = &q->children[0];
    check_name(label, item, MDG_ROSTER_NS, "item");
    if (item_out) {
        *item_out = item;
    }
    return s;
}

static void check_item_attrs(const char *label, const sp_node *item,
                             const char *jid, const char *sub,
                             const char *ask)
{
    if (!item) {
        fprintf(stderr, "FAIL [%s]: missing roster item\n", label);
        g_failures++;
        return;
    }
    check_name(label, item, MDG_ROSTER_NS, "item");
    check_attr(label, item, "jid", jid);
    check_attr(label, item, "subscription", sub);
    check_attr(label, item, "ask", ask);
    check_attr(label, item, "name", NULL);
    if (item->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: item has %lu groups, want 0\n", label,
                (unsigned long)item->child_count);
        g_failures++;
    }
}

static void expect_push_item(mdg_tc *tc, const char *label, int timeout_ms,
                             const char *from, const char *to,
                             const char *jid, const char *sub,
                             const char *ask)
{
    const sp_node *item = NULL;
    sp_node *s = expect_push(tc, label, timeout_ms, from, to, &item);

    if (!s) {
        return;
    }
    check_item_attrs(label, item, jid, sub, ask);
    mdg_tc_stanza_free(s);
}

static sp_node *expect_roster_result(mdg_tc *tc, const char *label,
                                     int timeout_ms, const char *id,
                                     const char *from, const char *to,
                                     const sp_node **query_out)
{
    sp_node *s;
    const sp_node *q;

    if (query_out) {
        *query_out = NULL;
    }
    s = collect_stanza(tc, label, timeout_ms);
    if (!s) {
        return NULL;
    }
    check_name(label, s, "jabber:client", "iq");
    check_attr(label, s, "type", "result");
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    check_attr(label, s, "id", id);
    if (s->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: result has %lu children, want 1\n", label,
                (unsigned long)s->child_count);
        g_failures++;
        mdg_tc_stanza_free(s);
        return NULL;
    }
    q = &s->children[0];
    check_name(label, q, MDG_ROSTER_NS, "query");
    if (query_out && q->ns && strcmp(q->ns, MDG_ROSTER_NS) == 0 && q->local &&
        strcmp(q->local, "query") == 0) {
        *query_out = q;
    }
    return s;
}

static void roster_get_expect_empty(mdg_tc *tc, const char *label,
                                    int timeout_ms, const char *id)
{
    char full_cap[MDG_JID_MAX];
    char bare[MDG_JID_MAX];
    const sp_node *q = NULL;
    sp_node *s;

    snprintf(full_cap, sizeof full_cap, "%s", mdg_tc_jid(tc));
    bare_jid(full_cap, bare, sizeof bare);
    send_roster_get(tc, label, id);
    s = expect_roster_result(tc, label, timeout_ms, id, bare, full_cap, &q);
    if (q) {
        check_no_children(label, q);
    }
    mdg_tc_stanza_free(s);
}

static void roster_get_expect_item(mdg_tc *tc, const char *label,
                                   int timeout_ms, const char *id,
                                   const char *jid, const char *sub,
                                   const char *ask)
{
    char full_cap[MDG_JID_MAX];
    char bare[MDG_JID_MAX];
    const sp_node *q = NULL;
    sp_node *s;

    snprintf(full_cap, sizeof full_cap, "%s", mdg_tc_jid(tc));
    bare_jid(full_cap, bare, sizeof bare);
    send_roster_get(tc, label, id);
    s = expect_roster_result(tc, label, timeout_ms, id, bare, full_cap, &q);
    if (q) {
        if (q->child_count != 1) {
            fprintf(stderr, "FAIL [%s]: query has %lu items, want 1\n", label,
                    (unsigned long)q->child_count);
            g_failures++;
        } else {
            check_item_attrs(label, &q->children[0], jid, sub, ask);
        }
    }
    mdg_tc_stanza_free(s);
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

/* ---- reusable flows ---------------------------------------------------- */

/* Both clients are connected and available with plain <presence/> and empty
 * rosters. Completes a mutual subscribe/subscribed handshake over the wire in
 * both directions, asserting every notification and roster push in order. */
static void establish_mutual(const char *tag, mdg_tc *a, mdg_tc *b)
{
    char abare[256];
    char bbare[256];
    char id[160];
    char lbl[192];
    const char *afull = mdg_tc_jid(a);
    const char *bfull = mdg_tc_jid(b);

    bare_jid(afull, abare, sizeof abare);
    bare_jid(bfull, bbare, sizeof bbare);

    /* a -> b subscribe: b gets the copy, a gets ask='subscribe' push. */
    snprintf(id, sizeof id, "%s-a-sub", tag);
    snprintf(lbl, sizeof lbl, "%s a->b subscribe", tag);
    send_presence(a, lbl, "subscribe", id, NULL, bbare, NULL, NULL, NULL);
    expect_simple_presence(b, lbl, 3000, "subscribe", abare, bbare, id);
    expect_push_item(a, lbl, 3000, abare, afull, bbare, "none", "subscribe");

    /* b approves: subscribed copy to a, b push 'from', a push 'to', then b's
     * stored presence to a. */
    snprintf(id, sizeof id, "%s-b-app", tag);
    snprintf(lbl, sizeof lbl, "%s b approves a", tag);
    send_presence(b, lbl, "subscribed", id, NULL, abare, NULL, NULL, NULL);
    expect_simple_presence(a, lbl, 3000, "subscribed", bbare, abare, id);
    expect_push_item(a, lbl, 3000, abare, afull, bbare, "to", NULL);
    expect_simple_presence(a, lbl, 3000, NULL, bfull, abare, NULL);
    expect_push_item(b, lbl, 3000, bbare, bfull, abare, "from", NULL);

    /* b -> a subscribe. */
    snprintf(id, sizeof id, "%s-b-sub", tag);
    snprintf(lbl, sizeof lbl, "%s b->a subscribe", tag);
    send_presence(b, lbl, "subscribe", id, NULL, abare, NULL, NULL, NULL);
    expect_simple_presence(a, lbl, 3000, "subscribe", bbare, abare, id);
    expect_push_item(b, lbl, 3000, bbare, bfull, abare, "from", "subscribe");

    /* a approves: subscribed copy to b, b push 'both', a's stored presence to
     * b, a push 'both'. */
    snprintf(id, sizeof id, "%s-a-app", tag);
    snprintf(lbl, sizeof lbl, "%s a approves b", tag);
    send_presence(a, lbl, "subscribed", id, NULL, bbare, NULL, NULL, NULL);
    expect_simple_presence(b, lbl, 3000, "subscribed", abare, bbare, id);
    expect_push_item(b, lbl, 3000, bbare, bfull, abare, "both", NULL);
    expect_simple_presence(b, lbl, 3000, NULL, afull, bbare, NULL);
    expect_push_item(a, lbl, 3000, abare, afull, bbare, "both", NULL);
}

/* ---- Scenario 1: mutual subscribe handshake over the wire -------------- */

static void test_subscribe_handshake(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a1 = NULL;
    mdg_tc *b1 = NULL;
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
            a1 = new_client(loop);
            b1 = new_client(loop);
            if (a1 && b1 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1") == 0 &&
                expect_ready(a1, "alice a1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                               "bob b1") == 0 &&
                expect_ready(b1, "bob b1", 5000) == 0) {
                send_presence(a1, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a1, "alice own echo", 3000, NULL,
                                       "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);
                send_presence(b1, "bob initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(b1, "bob own echo", 3000, NULL,
                                       "bob@example.test/b1",
                                       "bob@example.test/b1", NULL);
                expect_no_stanza(a1, "alice no bob presence before subscribe",
                                 150);

                establish_mutual("hs", a1, b1);

                roster_get_expect_item(a1, "alice roster after handshake", 3000,
                                       "ga1", "bob@example.test", "both", NULL);
                roster_get_expect_item(b1, "bob roster after handshake", 3000,
                                       "gb1", "alice@example.test", "both",
                                       NULL);
                expect_no_stanza(a1, "alice no extra stanzas", 150);
                expect_no_stanza(b1, "bob no extra stanzas", 150);
                CHECK(mdg_tc_is_ready(a1));
                CHECK(mdg_tc_is_ready(b1));
                CHECK(!mdg_tc_had_error(a1));
                CHECK(!mdg_tc_had_error(b1));
            }
        }
    }
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "subscribe handshake scenario");
    dump_log_if_failed("subscribe handshake", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 2: initial presence, multi-resource, updates, offline ---- */

static void test_initial_presence_and_multi_resource(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a1 = NULL;
    mdg_tc *a2 = NULL;
    mdg_tc *b1 = NULL;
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
            a1 = new_client(loop);
            b1 = new_client(loop);
            if (a1 && b1 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1") == 0 &&
                expect_ready(a1, "alice a1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                               "bob b1") == 0 &&
                expect_ready(b1, "bob b1", 5000) == 0) {
                send_presence(a1, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a1, "alice own echo", 3000, NULL,
                                       "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);
                send_presence(b1, "bob initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(b1, "bob own echo", 3000, NULL,
                                       "bob@example.test/b1",
                                       "bob@example.test/b1", NULL);
                establish_mutual("im", a1, b1);

                /* bob goes offline; alice's roster has bob as 'both' (from). */
                CHECK(mdg_tc_close(b1) == 0);
                CHECK(mdg_tc_wait_closed(b1, 5000) == 1);
                expect_simple_presence(a1, "alice sees bob unavailable", 3000,
                                       "unavailable", "bob@example.test/b1",
                                       "alice@example.test", NULL);
                mdg_tc_destroy(b1);
                b1 = NULL;

                /* alice updates presence while bob is offline. */
                send_presence(a1, "alice away", NULL, NULL, NULL, NULL, "away",
                              "gone", NULL);
                {
                    sp_node *s = expect_presence(a1, "alice away echo", 3000,
                                                 NULL, "alice@example.test/a1",
                                                 "alice@example.test/a1", NULL);

                    check_child_text("alice away echo", s, "show", "away");
                    check_child_text("alice away echo", s, "status", "gone");
                    if (s && s->child_count != 2) {
                        fprintf(stderr,
                                "FAIL [alice away echo]: %lu children, want 2\n",
                                (unsigned long)s->child_count);
                        g_failures++;
                    }
                    mdg_tc_stanza_free(s);
                }

                /* bob reconnects: receives alice's stored presence, then own
                 * echo; alice receives bob's broadcast. */
                b1 = new_client(loop);
                if (b1 &&
                    client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                                   "bob b1 again") == 0 &&
                    expect_ready(b1, "bob b1 again", 5000) == 0) {
                    send_presence(b1, "bob initial 2", NULL, NULL, NULL, NULL,
                                  NULL, NULL, NULL);
                    {
                        sp_node *s = expect_presence(
                            b1, "bob sees alice stored", 3000, NULL,
                            "alice@example.test/a1", "bob@example.test/b1",
                            NULL);

                        check_child_text("bob sees alice stored", s, "show",
                                         "away");
                        check_child_text("bob sees alice stored", s, "status",
                                         "gone");
                        if (s && s->child_count != 2) {
                            fprintf(stderr,
                                    "FAIL [bob sees alice stored]: %lu "
                                    "children, want 2\n",
                                    (unsigned long)s->child_count);
                            g_failures++;
                        }
                        mdg_tc_stanza_free(s);
                    }
                    expect_simple_presence(b1, "bob own echo 2", 3000, NULL,
                                           "bob@example.test/b1",
                                           "bob@example.test/b1", NULL);
                    expect_simple_presence(a1, "alice sees bob online", 3000,
                                           NULL, "bob@example.test/b1",
                                           "alice@example.test", NULL);

                    /* alice's second resource receives peers and contact
                     * presence before its own echo. */
                    a2 = new_client(loop);
                    if (a2 &&
                        client_connect(a2, "127.0.0.1", v4, "alice", "alicepw",
                                       "a2", "alice a2") == 0 &&
                        expect_ready(a2, "alice a2", 5000) == 0) {
                        send_presence(a2, "alice a2 initial", NULL, NULL, NULL,
                                      NULL, NULL, NULL, NULL);
                        {
                            sp_node *s = expect_presence(
                                a2, "a2 sees a1 stored", 3000, NULL,
                                "alice@example.test/a1",
                                "alice@example.test/a2", NULL);

                            check_child_text("a2 sees a1 stored", s, "show",
                                             "away");
                            check_child_text("a2 sees a1 stored", s, "status",
                                             "gone");
                            if (s && s->child_count != 2) {
                                fprintf(stderr,
                                        "FAIL [a2 sees a1 stored]: %lu "
                                        "children, want 2\n",
                                        (unsigned long)s->child_count);
                                g_failures++;
                            }
                            mdg_tc_stanza_free(s);
                        }
                        expect_simple_presence(a2, "a2 sees bob stored", 3000,
                                               NULL, "bob@example.test/b1",
                                               "alice@example.test/a2", NULL);
                        expect_simple_presence(a2, "a2 own echo", 3000, NULL,
                                               "alice@example.test/a2",
                                               "alice@example.test/a2", NULL);
                        expect_simple_presence(a1, "a1 sees a2", 3000, NULL,
                                               "alice@example.test/a2",
                                               "alice@example.test/a1", NULL);
                        expect_simple_presence(b1, "bob sees a2", 3000, NULL,
                                               "alice@example.test/a2",
                                               "bob@example.test", NULL);

                        /* Subsequent update reaches a1, a2 and bob. */
                        send_presence(a1, "alice dnd", NULL, NULL, NULL, NULL,
                                      "dnd", NULL, NULL);
                        {
                            sp_node *s = expect_presence(
                                a1, "a1 dnd echo", 3000, NULL,
                                "alice@example.test/a1",
                                "alice@example.test/a1", NULL);

                            check_child_text("a1 dnd echo", s, "show", "dnd");
                            mdg_tc_stanza_free(s);
                        }
                        {
                            sp_node *s = expect_presence(
                                a2, "a2 sees dnd", 3000, NULL,
                                "alice@example.test/a1",
                                "alice@example.test/a2", NULL);

                            check_child_text("a2 sees dnd", s, "show", "dnd");
                            mdg_tc_stanza_free(s);
                        }
                        {
                            sp_node *s = expect_presence(
                                b1, "bob sees dnd", 3000, NULL,
                                "alice@example.test/a1",
                                "bob@example.test", NULL);

                            check_child_text("bob sees dnd", s, "show", "dnd");
                            mdg_tc_stanza_free(s);
                        }

                        /* Graceful close of a2: a1 and bob get unavailable. */
                        CHECK(mdg_tc_close(a2) == 0);
                        CHECK(mdg_tc_wait_closed(a2, 5000) == 1);
                        expect_simple_presence(
                            a1, "a1 sees a2 unavailable", 3000, "unavailable",
                            "alice@example.test/a2",
                            "alice@example.test/a1", NULL);
                        expect_simple_presence(
                            b1, "bob sees a2 unavailable", 3000,
                            "unavailable", "alice@example.test/a2",
                            "bob@example.test", NULL);
                    }

                    /* Abrupt disconnect of bob: a1 gets unavailable. */
                    CHECK(mdg_tc_close(b1) == 0);
                    CHECK(mdg_tc_wait_closed(b1, 5000) == 1);
                    expect_simple_presence(a1, "a1 sees bob unavailable", 3000,
                                           "unavailable",
                                           "bob@example.test/b1",
                                           "alice@example.test", NULL);
                    expect_no_stanza(a1, "a1 quiet after bob disconnect", 150);
                }
            }
        }
    }
    mdg_tc_destroy(a2);
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "initial presence scenario");
    dump_log_if_failed("initial presence", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 3: pending inbound offline delivery, deny and approve ---- */

static void test_pending_offline_delivery(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a1 = NULL;
    mdg_tc *b1 = NULL;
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
            a1 = new_client(loop);
            if (a1 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1") == 0 &&
                expect_ready(a1, "alice a1", 5000) == 0) {
                send_presence(a1, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a1, "alice own echo", 3000, NULL,
                                       "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);

                /* bob is offline: subscribe stores pending and pushes ask. */
                send_presence(a1, "alice subscribe bob", "subscribe", "p1",
                              NULL, "bob@example.test", NULL, NULL, NULL);
                expect_push_item(a1, "alice ask push", 3000,
                                 "alice@example.test",
                                 "alice@example.test/a1",
                                 "bob@example.test", "none", "subscribe");
                expect_no_stanza(a1, "alice no error for offline subscribe",
                                 150);

                /* bob connects and sends initial presence: pending request is
                 * re-delivered as a minimal generated subscribe. */
                b1 = new_client(loop);
                if (b1 &&
                    client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                                   "bob b1") == 0 &&
                    expect_ready(b1, "bob b1", 5000) == 0) {
                    send_presence(b1, "bob initial", NULL, NULL, NULL, NULL,
                                  NULL, NULL, NULL);
                    expect_simple_presence(b1, "bob pending subscribe", 3000,
                                           "subscribe", "alice@example.test",
                                           "bob@example.test/b1",
                                           "mdg-presence-1");
                    expect_simple_presence(b1, "bob own echo", 3000, NULL,
                                           "bob@example.test/b1",
                                           "bob@example.test/b1", NULL);

                    /* bob denies: alice gets unsubscribed and a push clearing
                     * ask; bob's roster gains no item. */
                    send_presence(b1, "bob unsubscribed", "unsubscribed", "d1",
                                  NULL, "alice@example.test", NULL, NULL, NULL);
                    expect_simple_presence(
                        a1, "alice gets unsubscribed", 3000, "unsubscribed",
                        "bob@example.test", "alice@example.test", "d1");
                    expect_push_item(a1, "alice ask cleared", 3000,
                                     "alice@example.test",
                                     "alice@example.test/a1",
                                     "bob@example.test", "none", NULL);
                    expect_no_stanza(b1, "bob no push after deny", 200);
                    roster_get_expect_empty(b1, "bob roster empty after deny",
                                            3000, "gbd");

                    /* bob goes offline and alice subscribes again; bob
                     * reconnects and approves. */
                    CHECK(mdg_tc_close(b1) == 0);
                    CHECK(mdg_tc_wait_closed(b1, 5000) == 1);
                    mdg_tc_destroy(b1);
                    b1 = NULL;
                    send_presence(a1, "alice subscribe bob 2", "subscribe",
                                  "p2", NULL, "bob@example.test", NULL, NULL,
                                  NULL);
                    expect_push_item(a1, "alice ask push 2", 3000,
                                     "alice@example.test",
                                     "alice@example.test/a1",
                                     "bob@example.test", "none", "subscribe");

                    b1 = new_client(loop);
                    if (b1 &&
                        client_connect(b1, "127.0.0.1", v4, "bob", "bobpw",
                                       "b1", "bob b1 again") == 0 &&
                        expect_ready(b1, "bob b1 again", 5000) == 0) {
                        send_presence(b1, "bob initial 2", NULL, NULL, NULL,
                                      NULL, NULL, NULL, NULL);
                        expect_simple_presence(
                            b1, "bob pending subscribe 2", 3000, "subscribe",
                            "alice@example.test", "bob@example.test/b1",
                            "mdg-presence-2");
                        expect_simple_presence(b1, "bob own echo 2", 3000, NULL,
                                               "bob@example.test/b1",
                                               "bob@example.test/b1", NULL);

                        send_presence(b1, "bob approves", "subscribed", "app1",
                                      NULL, "alice@example.test", NULL, NULL,
                                      NULL);
                        expect_simple_presence(
                            a1, "alice gets subscribed", 3000, "subscribed",
                            "bob@example.test", "alice@example.test", "app1");
                        expect_push_item(a1, "alice bob item to", 3000,
                                         "alice@example.test",
                                         "alice@example.test/a1",
                                         "bob@example.test", "to", NULL);
                        expect_simple_presence(
                            a1, "alice gets bob presence", 3000, NULL,
                            "bob@example.test/b1", "alice@example.test",
                            NULL);
                        expect_push_item(b1, "bob alice item from", 3000,
                                         "bob@example.test",
                                         "bob@example.test/b1",
                                         "alice@example.test", "from", NULL);

                        roster_get_expect_item(b1, "bob roster after approve",
                                               3000, "gba",
                                               "alice@example.test", "from",
                                               NULL);
                        roster_get_expect_item(a1, "alice roster after approve",
                                               3000, "gaa", "bob@example.test",
                                               "to", NULL);
                    }
                }
            }
        }
    }
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "pending offline delivery scenario");
    dump_log_if_failed("pending offline delivery", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 4: directed presence and probes -------------------------- */

static void test_directed_and_probe(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a1 = NULL;
    mdg_tc *b1 = NULL;
    mdg_tc *b2 = NULL;
    mdg_tc *c1 = NULL;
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
            a1 = new_client(loop);
            b1 = new_client(loop);
            b2 = new_client(loop);
            if (a1 && b1 && b2 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1") == 0 &&
                expect_ready(a1, "alice a1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                               "bob b1") == 0 &&
                expect_ready(b1, "bob b1", 5000) == 0 &&
                client_connect(b2, "127.0.0.1", v4, "bob", "bobpw", "b2",
                               "bob b2") == 0 &&
                expect_ready(b2, "bob b2", 5000) == 0) {
                send_presence(a1, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a1, "alice own echo", 3000, NULL,
                                       "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);
                send_presence(b1, "bob b1 initial", NULL, NULL, NULL, NULL,
                              NULL, NULL, NULL);
                expect_simple_presence(b1, "bob b1 own echo", 3000, NULL,
                                       "bob@example.test/b1",
                                       "bob@example.test/b1", NULL);
                send_presence(b2, "bob b2 initial", NULL, NULL, NULL, NULL,
                              NULL, NULL, NULL);
                expect_simple_presence(b2, "bob b2 sees b1", 3000, NULL,
                                       "bob@example.test/b1",
                                       "bob@example.test/b2", NULL);
                expect_simple_presence(b2, "bob b2 own echo", 3000, NULL,
                                       "bob@example.test/b2",
                                       "bob@example.test/b2", NULL);
                expect_simple_presence(b1, "bob b1 sees b2", 3000, NULL,
                                       "bob@example.test/b2",
                                       "bob@example.test/b1", NULL);

                /* Directed available to bare JID reaches both resources. */
                send_presence(a1, "directed bare", NULL, NULL, NULL,
                              "bob@example.test", "dnd", NULL, NULL);
                {
                    sp_node *s = expect_presence(b1, "b1 directed bare", 3000,
                                                 NULL,
                                                 "alice@example.test/a1",
                                                 "bob@example.test", NULL);

                    check_child_text("b1 directed bare", s, "show", "dnd");
                    mdg_tc_stanza_free(s);
                }
                {
                    sp_node *s = expect_presence(b2, "b2 directed bare", 3000,
                                                 NULL,
                                                 "alice@example.test/a1",
                                                 "bob@example.test", NULL);

                    check_child_text("b2 directed bare", s, "show", "dnd");
                    mdg_tc_stanza_free(s);
                }

                /* Directed available to a full JID reaches only that
                 * resource. */
                send_presence(a1, "directed full", NULL, NULL, NULL,
                              "bob@example.test/b2", NULL, "only-b2", NULL);
                {
                    sp_node *s = expect_presence(b2, "b2 directed full", 3000,
                                                 NULL,
                                                 "alice@example.test/a1",
                                                 "bob@example.test/b2", NULL);

                    check_child_text("b2 directed full", s, "status",
                                     "only-b2");
                    mdg_tc_stanza_free(s);
                }
                expect_no_stanza(b1, "b1 not reached by full directed", 150);

                /* Directed unavailable to a full JID is delivered with
                 * payload and removes that full target from the list. */
                send_presence(a1, "directed full unavail", "unavailable", NULL,
                              NULL, "bob@example.test/b2", NULL, "leave-b2",
                              NULL);
                {
                    sp_node *s = expect_presence(
                        b2, "b2 directed full unavailable", 3000,
                        "unavailable", "alice@example.test/a1",
                        "bob@example.test/b2", NULL);

                    check_child_text("b2 directed full unavailable", s,
                                     "status", "leave-b2");
                    mdg_tc_stanza_free(s);
                }
                expect_no_stanza(b1, "b1 not reached by full unavailable",
                                 150);

                /* Directed presence produces no own echo/own copy on the
                 * sender. */
                expect_no_stanza(a1, "alice no own copy after directed", 150);

                /* alice disconnects: remaining bare directed target gets an
                 * unavailable on both resources. */
                CHECK(mdg_tc_close(a1) == 0);
                CHECK(mdg_tc_wait_closed(a1, 5000) == 1);
                expect_simple_presence(b1,
                                       "b1 sees directed unavailable", 3000,
                                       "unavailable", "alice@example.test/a1",
                                       "bob@example.test", NULL);
                expect_simple_presence(b2, "b2 sees directed unavailable",
                                       3000, "unavailable",
                                       "alice@example.test/a1",
                                       "bob@example.test", NULL);
                mdg_tc_destroy(a1);
                a1 = NULL;

                /* Close b2 so bob has a single available resource. */
                CHECK(mdg_tc_close(b2) == 0);
                CHECK(mdg_tc_wait_closed(b2, 5000) == 1);
                expect_simple_presence(b1, "b1 sees b2 unavailable", 3000,
                                       "unavailable", "bob@example.test/b2",
                                       "bob@example.test/b1", NULL);
                mdg_tc_destroy(b2);
                b2 = NULL;

                /* Authorized probe setup: alice subscribes to bob and bob
                 * approves, leaving bob's roster item for alice as 'from'. */
                a1 = new_client(loop);
                if (a1 &&
                    client_connect(a1, "127.0.0.1", v4, "alice", "alicepw",
                                   "a1", "alice a1 again") == 0 &&
                    expect_ready(a1, "alice a1 again", 5000) == 0) {
                    send_presence(a1, "alice initial 2", NULL, NULL, NULL, NULL,
                                  NULL, "alice-here", NULL);
                    {
                        sp_node *s = expect_presence(
                            a1, "alice own echo 2", 3000, NULL,
                            "alice@example.test/a1", "alice@example.test/a1",
                            NULL);

                        check_child_text("alice own echo 2", s, "status",
                                         "alice-here");
                        mdg_tc_stanza_free(s);
                    }
                    send_presence(a1, "alice subscribe bob", "subscribe",
                                  "sub1", NULL, "bob@example.test", NULL, NULL,
                                  NULL);
                    expect_simple_presence(b1, "bob gets subscribe", 3000,
                                           "subscribe", "alice@example.test",
                                           "bob@example.test", "sub1");
                    expect_push_item(a1, "alice ask push", 3000,
                                     "alice@example.test",
                                     "alice@example.test/a1",
                                     "bob@example.test", "none", "subscribe");
                    send_presence(b1, "bob approves", "subscribed", "app1",
                                  NULL, "alice@example.test", NULL, NULL, NULL);
                    expect_simple_presence(a1, "alice gets subscribed", 3000,
                                           "subscribed", "bob@example.test",
                                           "alice@example.test", "app1");
                    expect_push_item(a1, "alice item to", 3000,
                                     "alice@example.test",
                                     "alice@example.test/a1",
                                     "bob@example.test", "to", NULL);
                    expect_simple_presence(a1, "alice gets bob presence", 3000,
                                           NULL, "bob@example.test/b1",
                                           "alice@example.test", NULL);
                    expect_push_item(b1, "bob item from", 3000,
                                     "bob@example.test", "bob@example.test/b1",
                                     "alice@example.test", "from", NULL);

                    /* bob goes offline: alice gets the unavailable broadcast,
                     * then probes bob's bare JID while offline. */
                    CHECK(mdg_tc_close(b1) == 0);
                    CHECK(mdg_tc_wait_closed(b1, 5000) == 1);
                    expect_simple_presence(a1, "alice sees bob unavailable",
                                           3000, "unavailable",
                                           "bob@example.test/b1",
                                           "alice@example.test", NULL);
                    mdg_tc_destroy(b1);
                    b1 = NULL;

                    send_presence(a1, "probe bob offline", "probe", "pr1",
                                  NULL, "bob@example.test", NULL, NULL, NULL);
                    expect_simple_presence(a1, "probe offline reply", 3000,
                                           "unavailable", "bob@example.test",
                                           "alice@example.test", "pr1");

                    /* bob reconnects with presence; probe returns stored
                     * presence; full-JID probe returns bare availability. */
                    b1 = new_client(loop);
                    if (b1 &&
                        client_connect(b1, "127.0.0.1", v4, "bob", "bobpw",
                                       "b1", "bob b1 again") == 0 &&
                        expect_ready(b1, "bob b1 again", 5000) == 0) {
                        send_presence(b1, "bob initial 2", NULL, "bp1", NULL,
                                      NULL, "away", "bobhere", NULL);
                        {
                            sp_node *s = expect_presence(
                                b1, "bob own echo 2", 3000, NULL,
                                "bob@example.test/b1", "bob@example.test/b1",
                                "bp1");

                            check_child_text("bob own echo 2", s, "show",
                                             "away");
                            check_child_text("bob own echo 2", s, "status",
                                             "bobhere");
                            mdg_tc_stanza_free(s);
                        }
                        {
                            sp_node *s = expect_presence(
                                a1, "alice sees bob online", 3000, NULL,
                                "bob@example.test/b1", "alice@example.test",
                                "bp1");

                            check_child_text("alice sees bob online", s, "show",
                                             "away");
                            check_child_text("alice sees bob online", s,
                                             "status", "bobhere");
                            mdg_tc_stanza_free(s);
                        }

                        send_presence(a1, "probe bob online", "probe", "pr2",
                                      NULL, "bob@example.test", NULL, NULL,
                                      NULL);
                        {
                            sp_node *s = expect_presence(
                                a1, "probe online stored", 3000, NULL,
                                "bob@example.test/b1", "alice@example.test",
                                "bp1");

                            check_child_text("probe online stored", s, "show",
                                             "away");
                            check_child_text("probe online stored", s, "status",
                                             "bobhere");
                            mdg_tc_stanza_free(s);
                        }
                        send_presence(a1, "probe full", "probe", "pr3", NULL,
                                      "bob@example.test/b1", NULL, NULL, NULL);
                        expect_simple_presence(a1, "probe full reply", 3000,
                                               NULL, "bob@example.test/b1",
                                               "alice@example.test", "pr3");

                        /* Fresh account probing without any subscription is
                         * silently ignored; probing nonexistent is dropped. */
                        c1 = new_client(loop);
                        if (c1 &&
                            client_connect(c1, "127.0.0.1", v4, "carol",
                                           "carolpw", "c1", "carol c1") == 0 &&
                            expect_ready(c1, "carol c1", 5000) == 0) {
                            send_presence(c1, "carol initial", NULL, NULL,
                                          NULL, NULL, NULL, NULL, NULL);
                            expect_simple_presence(c1, "carol own echo", 3000,
                                                   NULL,
                                                   "carol@example.test/c1",
                                                   "carol@example.test/c1",
                                                   NULL);
                            send_presence(c1, "carol denied probe", "probe",
                                          "pr4", NULL, "alice@example.test",
                                          NULL, NULL, NULL);
                            expect_no_stanza(c1, "carol denied probe silent",
                                             200);
                            send_presence(c1, "carol ghost probe", "probe",
                                          "pr5", NULL, "ghost@example.test",
                                          NULL, NULL, NULL);
                            expect_no_stanza(c1, "carol ghost probe silent",
                                             200);
                            expect_no_stanza(a1, "alice quiet after denied",
                                             100);
                        }
                    }
                }
            }
        }
    }
    mdg_tc_destroy(c1);
    mdg_tc_destroy(b2);
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "directed and probe scenario");
    dump_log_if_failed("directed and probe", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 5: unsubscribe and roster removal over the wire ---------- */

static void test_unsubscribe_remove_over_wire(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a1 = NULL;
    mdg_tc *b1 = NULL;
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
            a1 = new_client(loop);
            b1 = new_client(loop);
            if (a1 && b1 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1") == 0 &&
                expect_ready(a1, "alice a1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                               "bob b1") == 0 &&
                expect_ready(b1, "bob b1", 5000) == 0) {
                send_presence(a1, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a1, "alice own echo", 3000, NULL,
                                       "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);
                send_presence(b1, "bob initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(b1, "bob own echo", 3000, NULL,
                                       "bob@example.test/b1",
                                       "bob@example.test/b1", NULL);
                establish_mutual("ur", a1, b1);

                /* alice unsubscribes from bob. */
                send_presence(a1, "alice unsubscribe", "unsubscribe", "u1",
                              NULL, "bob@example.test", NULL, NULL, NULL);
                expect_simple_presence(b1, "bob gets unsubscribe", 3000,
                                       "unsubscribe", "alice@example.test",
                                       "bob@example.test", "u1");
                expect_push_item(b1, "bob item now to", 3000,
                                 "bob@example.test", "bob@example.test/b1",
                                 "alice@example.test", "to", NULL);
                expect_simple_presence(a1, "alice gets bob unavailable", 3000,
                                       "unavailable", "bob@example.test/b1",
                                       "alice@example.test", NULL);
                expect_push_item(a1, "alice item now from", 3000,
                                 "alice@example.test",
                                 "alice@example.test/a1",
                                 "bob@example.test", "from", NULL);

                roster_get_expect_item(a1, "alice roster after unsubscribe",
                                       3000, "gua", "bob@example.test", "from",
                                       NULL);
                roster_get_expect_item(b1, "bob roster after unsubscribe",
                                       3000, "gub", "alice@example.test", "to",
                                       NULL);

                /* alice removes bob via roster set remove: result, remove
                 * push, and bob is notified per the remaining 'from' bit. */
                send_roster_remove(a1, "alice removes bob", "rm1",
                                   "bob@example.test");
                {
                    const sp_node *q = NULL;
                    sp_node *s = expect_roster_result(
                        a1, "remove result", 3000, "rm1",
                        "alice@example.test", "alice@example.test/a1", &q);

                    if (q) {
                        check_no_children("remove result", q);
                    }
                    mdg_tc_stanza_free(s);
                }
                expect_push_item(a1, "remove push", 3000,
                                 "alice@example.test",
                                 "alice@example.test/a1",
                                 "bob@example.test", "remove", NULL);
                expect_simple_presence(
                    b1, "bob gets sender unavailable", 3000, "unavailable",
                    "alice@example.test/a1", "bob@example.test", NULL);
                expect_simple_presence(b1, "bob gets unsubscribed", 3000,
                                       "unsubscribed", "alice@example.test",
                                       "bob@example.test", NULL);
                expect_push_item(b1, "bob item now none", 3000,
                                 "bob@example.test", "bob@example.test/b1",
                                 "alice@example.test", "none", NULL);

                roster_get_expect_item(b1, "bob roster after remove", 3000,
                                       "gur", "alice@example.test", "none",
                                       NULL);
                roster_get_expect_empty(a1, "alice roster empty after remove",
                                        3000, "gua2");
                expect_no_stanza(a1, "alice quiet after remove", 150);
            }
        }
    }
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "unsubscribe and remove scenario");
    dump_log_if_failed("unsubscribe and remove", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 6: presence errors and connection health ----------------- */

static void test_errors_and_health(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a1 = NULL;
    mdg_tc *a2 = NULL;
    mdg_tc *admin1 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    char *big = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_accounts();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a1 = new_client(loop);
            admin1 = new_client(loop);
            if (a1 && admin1 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1") == 0 &&
                expect_ready(a1, "alice a1", 5000) == 0 &&
                client_connect(admin1, "127.0.0.1", v4, "admin", "adminpw",
                               "r1", "admin r1") == 0 &&
                expect_ready(admin1, "admin r1", 5000) == 0) {
                send_presence(a1, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a1, "alice own echo", 3000, NULL,
                                       "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);

                /* Remote-domain subscribe: cancel/remote-server-not-found,
                 * error from is the raw to. */
                send_presence(a1, "remote subscribe", "subscribe", "e1", NULL,
                              "bob@other.test", NULL, NULL, NULL);
                expect_presence_error(a1, "remote subscribe", 3000, "cancel",
                                      "remote-server-not-found",
                                      "bob@other.test",
                                      "alice@example.test/a1", "e1");
                roster_get_expect_empty(a1, "health after remote", 3000, "h1");
                CHECK(mdg_tc_is_ready(a1));
                CHECK(!mdg_tc_had_error(a1));

                /* Nonexistent local account: cancel/service-unavailable. */
                send_presence(a1, "ghost subscribe", "subscribe", "e2", NULL,
                              "ghost@example.test", NULL, NULL, NULL);
                expect_presence_error(a1, "ghost subscribe", 3000, "cancel",
                                      "service-unavailable",
                                      "ghost@example.test",
                                      "alice@example.test/a1", "e2");
                roster_get_expect_empty(a1, "health after ghost", 3000, "h2");

                /* Unknown type: modify/bad-request from sender bare. */
                send_presence(a1, "bogus type", "bogus", "e3", NULL, NULL,
                              NULL, NULL, NULL);
                expect_presence_error(a1, "bogus type", 3000, "modify",
                                      "bad-request", "alice@example.test",
                                      "alice@example.test/a1", "e3");
                roster_get_expect_empty(a1, "health after bogus", 3000, "h3");

                /* Bare own from: auth/not-authorized from sender bare. */
                send_presence(a1, "bare own from", NULL, "e4",
                              "alice@example.test", NULL, NULL, NULL, NULL);
                expect_presence_error(a1, "bare own from", 3000, "auth",
                                      "not-authorized", "alice@example.test",
                                      "alice@example.test/a1", "e4");
                roster_get_expect_empty(a1, "health after from", 3000, "h4");

                /* Oversized presence: cancel/resource-constraint, from sender
                 * bare since no raw to was given. */
                big = malloc(33001);
                CHECK(big != NULL);
                if (big) {
                    memset(big, 'x', 33000);
                    big[33000] = '\0';
                    send_presence(a1, "oversized presence", NULL, "e5", NULL,
                                  NULL, NULL, big, NULL);
                    free(big);
                    big = NULL;
                }
                expect_presence_error(a1, "oversized presence", 3000,
                                      "cancel", "resource-constraint",
                                      "alice@example.test",
                                      "alice@example.test/a1", "e5");
                roster_get_expect_empty(a1, "health after oversized", 3000,
                                        "h5");
                CHECK(mdg_tc_is_ready(a1));
                CHECK(!mdg_tc_had_error(a1));

                /* message is still dropped silently. */
                send_message(a1, "message to admin", "admin@example.test");
                expect_no_stanza(admin1, "message dropped at target", 250);
                expect_no_stanza(a1, "message dropped at sender", 100);
                roster_get_expect_empty(a1, "health after message", 3000, "h6");
                CHECK(mdg_tc_is_ready(a1));
                CHECK(!mdg_tc_had_error(a1));

                /* The oversized broadcast changed no live state: a second
                 * alice resource still sees a1's original plain presence. */
                a2 = new_client(loop);
                if (a2 &&
                    client_connect(a2, "127.0.0.1", v4, "alice", "alicepw",
                                   "a2", "alice a2") == 0 &&
                    expect_ready(a2, "alice a2", 5000) == 0) {
                    send_presence(a2, "alice a2 initial", NULL, NULL, NULL, NULL,
                                  NULL, NULL, NULL);
                    expect_simple_presence(a2, "a2 sees a1 plain", 3000, NULL,
                                           "alice@example.test/a1",
                                           "alice@example.test/a2", NULL);
                    expect_simple_presence(a2, "a2 own echo", 3000, NULL,
                                           "alice@example.test/a2",
                                           "alice@example.test/a2", NULL);
                    expect_simple_presence(a1, "a1 sees a2", 3000, NULL,
                                           "alice@example.test/a2",
                                           "alice@example.test/a1", NULL);
                }
            }
        }
    }
    free(big);
    mdg_tc_destroy(a2);
    mdg_tc_destroy(admin1);
    mdg_tc_destroy(a1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "errors and health scenario");
    dump_log_if_failed("errors and health", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 7: resource supersession over the wire ------------------- */

static void test_supersession(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *old_a = NULL;
    mdg_tc *new_a = NULL;
    mdg_tc *b1 = NULL;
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
            old_a = new_client(loop);
            b1 = new_client(loop);
            if (old_a && b1 &&
                client_connect(old_a, "127.0.0.1", v4, "alice", "alicepw",
                               "r1", "alice old r1") == 0 &&
                expect_ready(old_a, "alice old r1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                               "bob b1") == 0 &&
                expect_ready(b1, "bob b1", 5000) == 0) {
                send_presence(old_a, "old alice initial", NULL, NULL, NULL,
                              NULL, NULL, NULL, NULL);
                expect_simple_presence(old_a, "old alice own echo", 3000, NULL,
                                       "alice@example.test/r1",
                                       "alice@example.test/r1", NULL);
                send_presence(b1, "bob initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(b1, "bob own echo", 3000, NULL,
                                       "bob@example.test/b1",
                                       "bob@example.test/b1", NULL);
                establish_mutual("sup", old_a, b1);

                /* Second connection binds the same resource and supersedes
                 * the old one. */
                new_a = new_client(loop);
                if (new_a &&
                    client_connect(new_a, "127.0.0.1", v4, "alice", "alicepw",
                                   "r1", "alice new r1") == 0 &&
                    expect_ready(new_a, "alice new r1", 5000) == 0) {
                    CHECK(strcmp(mdg_tc_jid(new_a),
                                 "alice@example.test/r1") == 0);
                    CHECK(mdg_tc_wait_closed(old_a, 5000) == 1);
                    CHECK(!mdg_tc_had_error(old_a));
                    CHECK(mdg_tc_auth_failed_count(old_a) == 0);

                    send_presence(new_a, "new alice initial", NULL, NULL, NULL,
                                  NULL, "chat", "newhere", NULL);
                    expect_simple_presence(new_a, "new alice sees bob", 3000,
                                           NULL, "bob@example.test/b1",
                                           "alice@example.test/r1", NULL);
                    {
                        sp_node *s = expect_presence(
                            new_a, "new alice own echo", 3000, NULL,
                            "alice@example.test/r1", "alice@example.test/r1",
                            NULL);

                        check_child_text("new alice own echo", s, "show",
                                         "chat");
                        check_child_text("new alice own echo", s, "status",
                                         "newhere");
                        if (s && s->child_count != 2) {
                            fprintf(stderr,
                                    "FAIL [new alice own echo]: %lu children, "
                                    "want 2\n",
                                    (unsigned long)s->child_count);
                            g_failures++;
                        }
                        mdg_tc_stanza_free(s);
                    }

                    /* bob may have seen one unavailable from the old close
                     * before the replacement was available, but once the
                     * replacement's available arrives there must be no stale
                     * unavailable after it. */
                    {
                        int got_available = 0;
                        int unavail_count = 0;
                        int i;

                        for (i = 0; i < 4 && !got_available; i++) {
                            sp_node *s = collect_stanza(
                                b1, "bob sees replacement", 3000);

                            if (!s) {
                                break;
                            }
                            if (s->local &&
                                strcmp(s->local, "presence") == 0 &&
                                mdg_sp_attr(s, "type") &&
                                strcmp(mdg_sp_attr(s, "type"),
                                       "unavailable") == 0) {
                                check_presence_root(
                                    "bob pre-availability unavailable", s,
                                    "unavailable", "alice@example.test/r1",
                                    "bob@example.test", NULL);
                                unavail_count++;
                                mdg_tc_stanza_free(s);
                                continue;
                            }
                            check_presence_root("bob sees replacement", s,
                                                NULL, "alice@example.test/r1",
                                                "bob@example.test", NULL);
                            check_child_text("bob sees replacement", s, "show",
                                             "chat");
                            check_child_text("bob sees replacement", s,
                                             "status", "newhere");
                            if (s && s->child_count != 2) {
                                fprintf(stderr,
                                        "FAIL [bob sees replacement]: %lu "
                                        "children, want 2\n",
                                        (unsigned long)s->child_count);
                                g_failures++;
                            }
                            got_available = 1;
                            mdg_tc_stanza_free(s);
                        }
                        CHECK(got_available);
                        CHECK(unavail_count <= 1);
                    }
                    expect_no_stanza(
                        b1, "no stale unavailable after replacement available",
                        500);

                    /* Replacement's subsequent update reaches bob. */
                    send_presence(new_a, "new alice dnd", NULL, NULL, NULL,
                                  NULL, "dnd", NULL, NULL);
                    {
                        sp_node *s = expect_presence(
                            new_a, "new alice dnd echo", 3000, NULL,
                            "alice@example.test/r1", "alice@example.test/r1",
                            NULL);

                        check_child_text("new alice dnd echo", s, "show",
                                         "dnd");
                        mdg_tc_stanza_free(s);
                    }
                    {
                        sp_node *s = expect_presence(
                            b1, "bob sees replacement dnd", 3000, NULL,
                            "alice@example.test/r1", "bob@example.test",
                            NULL);

                        check_child_text("bob sees replacement dnd", s, "show",
                                         "dnd");
                        mdg_tc_stanza_free(s);
                    }

                    /* Closing the replacement emits its unavailable. */
                    CHECK(mdg_tc_close(new_a) == 0);
                    CHECK(mdg_tc_wait_closed(new_a, 5000) == 1);
                    expect_simple_presence(
                        b1, "bob sees replacement unavailable", 3000,
                        "unavailable", "alice@example.test/r1",
                        "bob@example.test", NULL);
                }
            }
        }
    }
    mdg_tc_destroy(new_a);
    mdg_tc_destroy(b1);
    mdg_tc_destroy(old_a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "supersession scenario");
    dump_log_if_failed("supersession", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 8: persistence across server restart --------------------- */

static void test_restart_persistence(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a1 = NULL;
    mdg_tc *b1 = NULL;
    mdg_tc *c1 = NULL;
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
            a1 = new_client(loop);
            b1 = new_client(loop);
            if (a1 && b1 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1") == 0 &&
                expect_ready(a1, "alice a1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                               "bob b1") == 0 &&
                expect_ready(b1, "bob b1", 5000) == 0) {
                send_presence(a1, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a1, "alice own echo", 3000, NULL,
                                       "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);
                send_presence(b1, "bob initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(b1, "bob own echo", 3000, NULL,
                                       "bob@example.test/b1",
                                       "bob@example.test/b1", NULL);
                establish_mutual("rp", a1, b1);

                /* carol sends a pending inbound request to alice. */
                c1 = new_client(loop);
                if (c1 &&
                    client_connect(c1, "127.0.0.1", v4, "carol", "carolpw",
                                   "c1", "carol c1") == 0 &&
                    expect_ready(c1, "carol c1", 5000) == 0) {
                    send_presence(c1, "carol initial", NULL, NULL, NULL, NULL,
                                  NULL, NULL, NULL);
                    expect_simple_presence(c1, "carol own echo", 3000, NULL,
                                           "carol@example.test/c1",
                                           "carol@example.test/c1", NULL);
                    send_presence(c1, "carol subscribe alice", "subscribe",
                                  "csub", NULL, "alice@example.test", NULL,
                                  NULL, NULL);
                    expect_simple_presence(a1, "alice gets carol subscribe",
                                           3000, "subscribe",
                                           "carol@example.test",
                                           "alice@example.test", "csub");
                    expect_push_item(c1, "carol ask push", 3000,
                                     "carol@example.test",
                                     "carol@example.test/c1",
                                     "alice@example.test", "none", "subscribe");
                }

                /* alice goes offline; bob sees her unavailable. */
                CHECK(mdg_tc_close(a1) == 0);
                CHECK(mdg_tc_wait_closed(a1, 5000) == 1);
                expect_simple_presence(b1, "bob sees alice unavailable", 3000,
                                       "unavailable", "alice@example.test/a1",
                                       "bob@example.test", NULL);
            }
        }
    }
    mdg_tc_destroy(c1);
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a1);
    c1 = NULL;
    b1 = NULL;
    a1 = NULL;
    if (loop) {
        xp_io_destroy(loop);
        loop = NULL;
    }
    stop_server(&child, "restart first stop");
    dump_log_if_failed("presence restart (first run)", before);

    /* Restart with the same config and databases. */
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a1 = new_client(loop);
            b1 = new_client(loop);
            if (a1 && b1 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1 restart") == 0 &&
                expect_ready(a1, "alice a1 restart", 5000) == 0) {
                send_presence(a1, "alice initial after restart", NULL, NULL,
                              NULL, NULL, NULL, NULL, NULL);
                expect_simple_presence(a1, "alice pending carol after restart",
                                       3000, "subscribe",
                                       "carol@example.test",
                                       "alice@example.test/a1",
                                       "mdg-presence-1");
                expect_simple_presence(a1, "alice own echo after restart",
                                       3000, NULL, "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);
                roster_get_expect_item(a1, "alice roster after restart", 3000,
                                       "gra1", "bob@example.test", "both",
                                       NULL);

                if (client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                                   "bob b1 restart") == 0 &&
                    expect_ready(b1, "bob b1 restart", 5000) == 0) {
                    send_presence(b1, "bob initial after restart", NULL, NULL,
                                  NULL, NULL, NULL, NULL, NULL);
                    expect_simple_presence(b1, "bob sees alice stored", 3000,
                                           NULL, "alice@example.test/a1",
                                           "bob@example.test/b1", NULL);
                    expect_simple_presence(b1, "bob own echo after restart",
                                           3000, NULL, "bob@example.test/b1",
                                           "bob@example.test/b1", NULL);
                    expect_simple_presence(a1, "alice sees bob after restart",
                                           3000, NULL, "bob@example.test/b1",
                                           "alice@example.test", NULL);
                    roster_get_expect_item(b1, "bob roster after restart",
                                           3000, "grb1", "alice@example.test",
                                           "both", NULL);

                    /* A presence update does not re-deliver the pending
                     * request a second time. */
                    send_presence(a1, "alice update after restart", NULL, NULL,
                                  NULL, NULL, "away", NULL, NULL);
                    {
                        sp_node *s = expect_presence(
                            a1, "alice update echo", 3000, NULL,
                            "alice@example.test/a1", "alice@example.test/a1",
                            NULL);

                        check_child_text("alice update echo", s, "show",
                                         "away");
                        mdg_tc_stanza_free(s);
                    }
                    {
                        sp_node *s = expect_presence(
                            b1, "bob sees alice update", 3000, NULL,
                            "alice@example.test/a1", "bob@example.test",
                            NULL);

                        check_child_text("bob sees alice update", s, "show",
                                         "away");
                        mdg_tc_stanza_free(s);
                    }
                    expect_no_stanza(a1, "no pending redelivery on update",
                                     150);
                }
            }
        }
    }
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "restart second stop");
    dump_log_if_failed("restart persistence", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 9: graceful shutdown with online presence ---------------- */

static void test_shutdown_with_online_presence(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a1 = NULL;
    mdg_tc *b1 = NULL;
    mdg_tc *probe = NULL;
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
            a1 = new_client(loop);
            b1 = new_client(loop);
            if (a1 && b1 &&
                client_connect(a1, "127.0.0.1", v4, "alice", "alicepw", "a1",
                               "alice a1") == 0 &&
                expect_ready(a1, "alice a1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "b1",
                               "bob b1") == 0 &&
                expect_ready(b1, "bob b1", 5000) == 0) {
                send_presence(a1, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a1, "alice own echo", 3000, NULL,
                                       "alice@example.test/a1",
                                       "alice@example.test/a1", NULL);
                send_presence(b1, "bob initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(b1, "bob own echo", 3000, NULL,
                                       "bob@example.test/b1",
                                       "bob@example.test/b1", NULL);
                establish_mutual("shut", a1, b1);

                /* Shutdown with both sessions online and subscribed must exit
                 * cleanly. */
                stop_server(&child, "shutdown with online presence");

                /* The listener is gone after shutdown. */
                probe = new_client(loop);
                if (probe) {
                    char err[256];
                    int cr = mdg_tc_connect(probe, "127.0.0.1", v4,
                                            "example.test", "alice", "alicepw",
                                            "x", err, sizeof err);

                    if (cr == 0) {
                        int dr = mdg_tc_wait_done(probe, 3000);

                        CHECK(dr == 1);
                        CHECK(!mdg_tc_is_ready(probe));
                        CHECK(mdg_tc_is_closed(probe));
                    }
                }
            }
        }
    }
    mdg_tc_destroy(probe);
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a1);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("shutdown with online presence", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_subscribe_handshake();
    test_initial_presence_and_multi_resource();
    test_pending_offline_delivery();
    test_directed_and_probe();
    test_unsubscribe_remove_over_wire();
    test_errors_and_health();
    test_supersession();
    test_restart_persistence();
    test_shutdown_with_online_presence();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_presence: all checks passed\n");
    return 0;
}
