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

#define MAX_GROUPS_SENT 16u
#define BIG_TEXT_LEN 700u

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_db[MDG_TEST_PATH_MAX];
static char g_madrigal_db[MDG_TEST_PATH_MAX];
static char g_log[MDG_TEST_PATH_MAX];

/* ---- server harness (same pattern as mdg_it_routing.c) ------------------ */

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

static void setup_admin(void)
{
    xa_db *db = open_db();

    if (!db) {
        return;
    }
    db_bootstrap(db, "admin@example.test", "adminpw");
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

/* ---- stanza building --------------------------------------------------- */

static void send_roster_get(mdg_tc *tc, const char *label, const char *id,
                            const char *to)
{
    sg_attr attrs[3];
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
    if (to) {
        attrs[na].local = "to";
        attrs[na].value = to;
        na++;
    }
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

static void send_roster_set_item(mdg_tc *tc, const char *label, const char *id,
                                 const char *to, const char *jid,
                                 const char *name, const char *subscription,
                                 const char *const *groups, size_t group_count)
{
    sg_attr iq_attrs[4];
    sg_attr item_attrs[3];
    sg_node group_nodes[MAX_GROUPS_SENT];
    sg_node item;
    sg_node query;
    sg_node iq;
    size_t na = 0;
    size_t ni = 0;
    size_t i;

    if (group_count > MAX_GROUPS_SENT) {
        fprintf(stderr, "FAIL [%s]: too many groups in test builder\n", label);
        g_failures++;
        return;
    }
    memset(iq_attrs, 0, sizeof iq_attrs);
    iq_attrs[na].local = "type";
    iq_attrs[na].value = "set";
    na++;
    iq_attrs[na].local = "id";
    iq_attrs[na].value = id;
    na++;
    if (to) {
        iq_attrs[na].local = "to";
        iq_attrs[na].value = to;
        na++;
    }
    memset(item_attrs, 0, sizeof item_attrs);
    item_attrs[ni].local = "jid";
    item_attrs[ni].value = jid;
    ni++;
    if (name) {
        item_attrs[ni].local = "name";
        item_attrs[ni].value = name;
        ni++;
    }
    if (subscription) {
        item_attrs[ni].local = "subscription";
        item_attrs[ni].value = subscription;
        ni++;
    }
    memset(group_nodes, 0, sizeof group_nodes);
    for (i = 0; i < group_count; i++) {
        group_nodes[i].ns = MDG_ROSTER_NS;
        group_nodes[i].local = "group";
        group_nodes[i].text = groups[i];
    }
    memset(&item, 0, sizeof item);
    item.ns = MDG_ROSTER_NS;
    item.local = "item";
    item.attrs = item_attrs;
    item.attr_count = ni;
    if (group_count > 0) {
        item.children = group_nodes;
        item.child_count = group_count;
    }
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

static void send_non_roster_iq(mdg_tc *tc, const char *label, const char *type,
                               const char *id, const char *to)
{
    sg_attr attrs[3];
    sg_node q;
    sg_node iq;
    size_t na = 0;

    memset(attrs, 0, sizeof attrs);
    attrs[na].local = "type";
    attrs[na].value = type;
    na++;
    attrs[na].local = "id";
    attrs[na].value = id;
    na++;
    if (to) {
        attrs[na].local = "to";
        attrs[na].value = to;
        na++;
    }
    memset(&q, 0, sizeof q);
    q.ns = "urn:x";
    q.local = "q";
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = na;
    iq.children = &q;
    iq.child_count = 1;
    if (mdg_tc_send_stanza(tc, &iq) != 0) {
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

static void check_iq_base(const char *label, const sp_node *s,
                          const char *type, const char *from, const char *to,
                          const char *id)
{
    check_name(label, s, "jabber:client", "iq");
    if (!s) {
        return;
    }
    check_attr(label, s, "type", type);
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    check_attr(label, s, "id", id);
}

static void check_query_empty(const char *label, const sp_node *q)
{
    if (!q) {
        fprintf(stderr, "FAIL [%s]: missing roster query\n", label);
        g_failures++;
        return;
    }
    check_name(label, q, MDG_ROSTER_NS, "query");
    if (q->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: query has %lu children, want 0\n", label,
                (unsigned long)q->child_count);
        g_failures++;
    }
}

static void check_item(const char *label, const sp_node *item, const char *jid,
                       const char *name, const char *subscription,
                       const char *const *groups, size_t group_count)
{
    size_t expected_attrs;
    size_t i;

    if (!item) {
        fprintf(stderr, "FAIL [%s]: missing roster item\n", label);
        g_failures++;
        return;
    }
    check_name(label, item, MDG_ROSTER_NS, "item");
    check_attr(label, item, "jid", jid);
    check_attr(label, item, "name", name);
    check_attr(label, item, "subscription", subscription);
    check_attr(label, item, "ask", NULL);
    expected_attrs = 2u + (name ? 1u : 0u);
    if (item->attr_count != expected_attrs) {
        fprintf(stderr, "FAIL [%s]: item has %lu attrs, want %lu\n", label,
                (unsigned long)item->attr_count,
                (unsigned long)expected_attrs);
        g_failures++;
    }
    if (item->child_count != group_count) {
        fprintf(stderr, "FAIL [%s]: item has %lu groups, want %lu\n", label,
                (unsigned long)item->child_count,
                (unsigned long)group_count);
        g_failures++;
    }
    for (i = 0; i < group_count && i < item->child_count; i++) {
        const sp_node *g = &item->children[i];

        check_name(label, g, MDG_ROSTER_NS, "group");
        if (!g->text || strcmp(g->text, groups[i]) != 0) {
            fprintf(stderr,
                    "FAIL [%s]: group %lu text mismatch (got %lu bytes, want "
                    "%lu bytes)\n",
                    label, (unsigned long)i,
                    (unsigned long)(g->text ? strlen(g->text) : 0),
                    (unsigned long)strlen(groups[i]));
            g_failures++;
        }
        if (g->attr_count != 0 || g->child_count != 0) {
            fprintf(stderr, "FAIL [%s]: group %lu has attrs/children\n", label,
                    (unsigned long)i);
            g_failures++;
        }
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
    if (r == 1 && s) {
        return s;
    }
    fprintf(stderr, "FAIL [%s]: collect=%d (no stanza)\n", label, r);
    g_failures++;
    mdg_tc_stanza_free(s);
    return NULL;
}

static sp_node *expect_roster_result(mdg_tc *tc, const char *label,
                                     const char *id, const char *from,
                                     const char *to, const sp_node **query_out)
{
    sp_node *s;
    const sp_node *q;

    if (query_out) {
        *query_out = NULL;
    }
    s = collect_stanza(tc, label, 3000);
    if (!s) {
        return NULL;
    }
    check_iq_base(label, s, "result", from, to, id);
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

static sp_node *expect_push(mdg_tc *tc, const char *label, const char *from,
                            const char *to, const sp_node **item_out)
{
    sp_node *s;
    const char *id;
    const sp_node *q;
    const sp_node *item;

    if (item_out) {
        *item_out = NULL;
    }
    s = collect_stanza(tc, label, 3000);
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

static sp_node *expect_error(mdg_tc *tc, const char *label, int timeout_ms,
                             const char *err_type, const char *from,
                             const char *to, const char *id,
                             const char *condition)
{
    sp_node *s;
    const sp_node *err;
    const sp_node *cond;

    s = collect_stanza(tc, label, timeout_ms);
    if (!s) {
        return NULL;
    }
    check_iq_base(label, s, "error", from, to, id);
    if (s->child_count != 2) {
        fprintf(stderr, "FAIL [%s]: error iq has %lu children, want 2\n",
                label, (unsigned long)s->child_count);
        g_failures++;
        return s;
    }
    err = &s->children[1];
    check_name(label, err, "jabber:client", "error");
    check_attr(label, err, "type", err_type);
    if (err->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: error has %lu conditions, want 1\n",
                label, (unsigned long)err->child_count);
        g_failures++;
        return s;
    }
    cond = &err->children[0];
    check_name(label, cond, "urn:ietf:params:xml:ns:xmpp-stanzas", condition);
    if (cond->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: condition has children\n", label);
        g_failures++;
    }
    return s;
}

static void check_query_payload_item(const char *label, const sp_node *s,
                                     const char *jid, const char *name,
                                     const char *subscription)
{
    const sp_node *q;
    const sp_node *item;

    if (!s) {
        return;
    }
    if (s->child_count != 2) {
        fprintf(stderr, "FAIL [%s]: echoed iq has %lu children, want 2\n",
                label, (unsigned long)s->child_count);
        g_failures++;
        return;
    }
    q = &s->children[0];
    check_name(label, q, MDG_ROSTER_NS, "query");
    if (q->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: echoed query has %lu children, want 1\n",
                label, (unsigned long)q->child_count);
        g_failures++;
        return;
    }
    item = &q->children[0];
    check_name(label, item, MDG_ROSTER_NS, "item");
    check_attr(label, item, "jid", jid);
    check_attr(label, item, "name", name);
    check_attr(label, item, "subscription", subscription);
}

static void check_q_payload(const char *label, const sp_node *s)
{
    if (!s) {
        return;
    }
    if (s->child_count != 2) {
        fprintf(stderr, "FAIL [%s]: echoed iq has %lu children, want 2\n",
                label, (unsigned long)s->child_count);
        g_failures++;
        return;
    }
    check_name(label, &s->children[0], "urn:x", "q");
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
        fprintf(stderr, "FAIL [%s]: connection ended while expecting silence\n",
                label);
        g_failures++;
    }
    mdg_tc_stanza_free(s);
}

/* ---- Scenario 1: empty roster get -------------------------------------- */

static void test_get_empty(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 &&
                client_connect(r1, "127.0.0.1", v4, "admin", "adminpw", "r1",
                               "admin r1") == 0 &&
                expect_ready(r1, "admin r1", 5000) == 0) {
                const sp_node *q = NULL;
                sp_node *s;

                CHECK(strcmp(mdg_tc_jid(r1), "admin@example.test/r1") == 0);
                send_roster_get(r1, "empty get", "g1", NULL);
                s = expect_roster_result(r1, "empty get", "g1",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("empty get", q);
                mdg_tc_stanza_free(s);
                expect_no_stanza(r1, "empty get no push", 150);
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "empty get scenario");
    dump_log_if_failed("empty get", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 2: set, pushes and get round-trip ------------------------ */

static void test_set_and_pushes(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *groups[2] = { "Friends", "Work" };

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 &&
                client_connect(r1, "127.0.0.1", v4, "admin", "adminpw", "r1",
                               "admin r1") == 0 &&
                expect_ready(r1, "admin r1", 5000) == 0) {
                const sp_node *q = NULL;
                const sp_node *item = NULL;
                sp_node *s;

                send_roster_set_item(r1, "add item", "s1", NULL,
                                     "Alice@Example.Test", "Alice", NULL,
                                     groups, 2);
                s = expect_roster_result(r1, "add result", "s1",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("add result", q);
                mdg_tc_stanza_free(s);

                s = expect_push(r1, "add push", "admin@example.test",
                                "admin@example.test/r1", &item);
                check_item("add push", item, "alice@example.test", "Alice",
                           "none", groups, 2);
                mdg_tc_stanza_free(s);

                send_roster_get(r1, "get after add", "g2", NULL);
                s = expect_roster_result(r1, "get after add", "g2",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                if (q) {
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item("get after add", &q->children[0],
                                   "alice@example.test", "Alice", "none",
                                   groups, 2);
                    }
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(r1, "get after add silent", 150);
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "set and pushes scenario");
    dump_log_if_failed("set and pushes", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 3: multi-resource pushes --------------------------------- */

static void test_multi_resource(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    mdg_tc *r2 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            r2 = new_client(loop);
            if (r1 && r2 &&
                client_connect(r1, "127.0.0.1", v4, "admin", "adminpw", "r1",
                               "admin r1") == 0 &&
                expect_ready(r1, "admin r1", 5000) == 0 &&
                client_connect(r2, "127.0.0.1", v4, "admin", "adminpw", "r2",
                               "admin r2") == 0 &&
                expect_ready(r2, "admin r2", 5000) == 0) {
                const sp_node *q = NULL;
                const sp_node *item = NULL;
                sp_node *s;

                CHECK(strcmp(mdg_tc_jid(r1), "admin@example.test/r1") == 0);
                CHECK(strcmp(mdg_tc_jid(r2), "admin@example.test/r2") == 0);

                send_roster_set_item(r1, "multi add", "m1", NULL,
                                     "carol@example.test", "Carol", NULL, NULL,
                                     0);
                s = expect_roster_result(r1, "multi result", "m1",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("multi result", q);
                mdg_tc_stanza_free(s);

                s = expect_push(r1, "multi push r1", "admin@example.test",
                                "admin@example.test/r1", &item);
                check_item("multi push r1", item, "carol@example.test",
                           "Carol", "none", NULL, 0);
                mdg_tc_stanza_free(s);

                s = expect_push(r2, "multi push r2", "admin@example.test",
                                "admin@example.test/r2", &item);
                check_item("multi push r2", item, "carol@example.test",
                           "Carol", "none", NULL, 0);
                mdg_tc_stanza_free(s);

                /* r2's get sees the item. */
                send_roster_get(r2, "r2 get", "g2", NULL);
                s = expect_roster_result(r2, "r2 get", "g2",
                                         "admin@example.test",
                                         "admin@example.test/r2", &q);
                if (q) {
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item("r2 get", &q->children[0],
                                   "carol@example.test", "Carol", "none", NULL,
                                   0);
                    }
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(r1, "r1 silent during r2 get", 150);

                /* Close r2; a later set from r1 produces only the r1 push. */
                CHECK(mdg_tc_close(r2) == 0);
                CHECK(mdg_tc_wait_closed(r2, 5000) == 1);
                if (mdg_test_wait_log_count(g_log, "connection closed", 1,
                                            5000) != 1) {
                    fprintf(stderr,
                            "FAIL [multi close]: server did not log close\n");
                    g_failures++;
                }

                send_roster_set_item(r1, "multi add 2", "m2", NULL,
                                     "dave@example.test", "Dave", NULL, NULL,
                                     0);
                s = expect_roster_result(r1, "multi result 2", "m2",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("multi result 2", q);
                mdg_tc_stanza_free(s);

                s = expect_push(r1, "multi push r1 only",
                                "admin@example.test",
                                "admin@example.test/r1", &item);
                check_item("multi push r1 only", item, "dave@example.test",
                           "Dave", "none", NULL, 0);
                mdg_tc_stanza_free(s);
                expect_no_stanza(r1, "no extra push after close", 200);
            }
        }
    }
    mdg_tc_destroy(r2);
    mdg_tc_destroy(r1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "multi resource scenario");
    dump_log_if_failed("multi resource", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 4: remove and unknown remove ----------------------------- */

static void test_remove_and_unknown(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *groups[1] = { "Friends" };

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 &&
                client_connect(r1, "127.0.0.1", v4, "admin", "adminpw", "r1",
                               "admin r1") == 0 &&
                expect_ready(r1, "admin r1", 5000) == 0) {
                const sp_node *q = NULL;
                const sp_node *item = NULL;
                sp_node *s;

                /* Seed an item first. */
                send_roster_set_item(r1, "seed item", "seed1", NULL,
                                     "alice@example.test", "Alice", NULL,
                                     groups, 1);
                s = expect_roster_result(r1, "seed result", "seed1",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("seed result", q);
                mdg_tc_stanza_free(s);
                s = expect_push(r1, "seed push", "admin@example.test",
                                "admin@example.test/r1", &item);
                check_item("seed push", item, "alice@example.test", "Alice",
                           "none", groups, 1);
                mdg_tc_stanza_free(s);

                /* Remove it: result then remove push. */
                send_roster_set_item(r1, "remove item", "rm1", NULL,
                                     "alice@example.test", NULL, "remove", NULL,
                                     0);
                s = expect_roster_result(r1, "remove result", "rm1",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("remove result", q);
                mdg_tc_stanza_free(s);

                s = expect_push(r1, "remove push", "admin@example.test",
                                "admin@example.test/r1", &item);
                check_item("remove push", item, "alice@example.test", NULL,
                           "remove", NULL, 0);
                mdg_tc_stanza_free(s);

                send_roster_get(r1, "get after remove", "g3", NULL);
                s = expect_roster_result(r1, "get after remove", "g3",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("get after remove", q);
                mdg_tc_stanza_free(s);

                /* Removing again: item-not-found, payload and id echoed. */
                send_roster_set_item(r1, "remove unknown", "rm2", NULL,
                                     "alice@example.test", NULL, "remove", NULL,
                                     0);
                s = expect_error(r1, "remove unknown", 3000, "cancel",
                                 "admin@example.test",
                                 "admin@example.test/r1", "rm2",
                                 "item-not-found");
                check_query_payload_item("remove unknown", s,
                                         "alice@example.test", NULL, "remove");
                mdg_tc_stanza_free(s);
                expect_no_stanza(r1, "remove unknown no push", 200);
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "remove scenario");
    dump_log_if_failed("remove", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 5: errors and connection health -------------------------- */

static void test_errors_and_health(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 &&
                client_connect(r1, "127.0.0.1", v4, "admin", "adminpw", "r1",
                               "admin r1") == 0 &&
                expect_ready(r1, "admin r1", 5000) == 0) {
                const sp_node *q = NULL;
                sp_node *s;

                /* Client may not write server subscription state. */
                send_roster_set_item(r1, "bad subscription", "b1", NULL,
                                     "alice@example.test", "Eve", "to", NULL,
                                     0);
                s = expect_error(r1, "bad subscription", 3000, "modify",
                                 "admin@example.test",
                                 "admin@example.test/r1", "b1", "bad-request");
                check_query_payload_item("bad subscription", s,
                                         "alice@example.test", "Eve", "to");
                mdg_tc_stanza_free(s);
                expect_no_stanza(r1, "bad subscription no push", 150);

                /* Non-roster IQ without to: legacy service-unavailable from
                 * the sender bare JID. */
                send_non_roster_iq(r1, "non-roster no to", "get", "nr1", NULL);
                s = expect_error(r1, "non-roster no to", 3000, "cancel",
                                 "admin@example.test",
                                 "admin@example.test/r1", "nr1",
                                 "service-unavailable");
                check_q_payload("non-roster no to", s);
                mdg_tc_stanza_free(s);

                /* Non-roster IQ to another account's bare JID stays on the
                 * router path: service-unavailable from raw to. */
                send_non_roster_iq(r1, "non-roster other bare", "get", "nr2",
                                   "bob@example.test");
                s = expect_error(r1, "non-roster other bare", 3000, "cancel",
                                 "bob@example.test",
                                 "admin@example.test/r1", "nr2",
                                 "service-unavailable");
                check_q_payload("non-roster other bare", s);
                mdg_tc_stanza_free(s);

                /* Non-roster IQ to own bare (non-canonical): server path,
                 * legacy error from raw to. */
                send_non_roster_iq(r1, "non-roster own bare", "get", "nr3",
                                   "ADMIN@Example.Test");
                s = expect_error(r1, "non-roster own bare", 3000, "cancel",
                                 "ADMIN@Example.Test",
                                 "admin@example.test/r1", "nr3",
                                 "service-unavailable");
                check_q_payload("non-roster own bare", s);
                mdg_tc_stanza_free(s);

                /* Roster get to own bare (non-canonical) is server-handled
                 * and works; connection stayed healthy throughout. */
                send_roster_get(r1, "own bare roster get", "g2",
                                "ADMIN@Example.Test");
                s = expect_roster_result(r1, "own bare roster get", "g2",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("own bare roster get", q);
                mdg_tc_stanza_free(s);
                CHECK(mdg_tc_is_ready(r1));
                CHECK(!mdg_tc_had_error(r1));
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "errors scenario");
    dump_log_if_failed("errors and health", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 6: large roster delivery and item budget ---------------- */

static void test_large_roster(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    char big_name[BIG_TEXT_LEN + 1];
    char big_group[BIG_TEXT_LEN + 1];
    char group_over[12][1025];
    const char *over_groups[12];
    const char *big_groups[1];
    size_t i;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    /* 700-byte name/group with some ampersands so XML escaping grows the
     * serialized item to ~3 KiB and six items to ~18 KiB (> 16 KiB staging
     * proof, < 32 KiB query budget, < 8 KiB item budget, and within the
     * 64 KiB stream-management unacknowledged-byte window between acks). */
    for (i = 0; i < BIG_TEXT_LEN; i++) {
        big_name[i] = i < 180u ? '&' : 'a';
        big_group[i] = i < 180u ? '&' : 'b';
    }
    big_name[BIG_TEXT_LEN] = '\0';
    big_group[BIG_TEXT_LEN] = '\0';
    big_groups[0] = big_group;
    for (i = 0; i < 12; i++) {
        memset(group_over[i], 'x', 1024);
        group_over[i][0] = (char)('a' + i);
        group_over[i][1024] = '\0';
        over_groups[i] = group_over[i];
    }

    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 &&
                client_connect(r1, "127.0.0.1", v4, "admin", "adminpw", "r1",
                               "admin r1") == 0 &&
                expect_ready(r1, "admin r1", 5000) == 0) {
                const sp_node *q = NULL;
                const sp_node *item = NULL;
                sp_node *s;
                char id[32];
                char jid[64];

                for (i = 0; i < 6; i++) {
                    snprintf(id, sizeof id, "bigs%lu", (unsigned long)i);
                    snprintf(jid, sizeof jid, "big%lu@example.test",
                             (unsigned long)i);
                    send_roster_set_item(r1, "large set", id, NULL, jid,
                                         big_name, NULL, big_groups, 1);
                    s = expect_roster_result(r1, "large set result", id,
                                             "admin@example.test",
                                             "admin@example.test/r1", &q);
                    check_query_empty("large set result", q);
                    mdg_tc_stanza_free(s);

                    s = expect_push(r1, "large set push",
                                    "admin@example.test",
                                    "admin@example.test/r1", &item);
                    check_item("large set push", item, jid, big_name, "none",
                               big_groups, 1);
                    mdg_tc_stanza_free(s);
                }

                /* Get returns all six items intact; re-serialized stanza is
                 * larger than the old 16 KiB staging cap. */
                send_roster_get(r1, "large get", "lg1", NULL);
                s = expect_roster_result(r1, "large get", "lg1",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                if (q) {
                    CHECK(q->child_count == 6);
                    for (i = 0; i < 6 && i < q->child_count; i++) {
                        snprintf(jid, sizeof jid, "big%lu@example.test",
                                 (unsigned long)i);
                        check_item("large get", &q->children[i], jid,
                                   big_name, "none", big_groups, 1);
                    }
                }
                if (s) {
                    sg_node *sg = NULL;
                    if (mdg_sg_from_sp(s, NULL, &sg) == MDG_SG_OK && sg) {
                        char *buf = malloc(64u * 1024u);
                        sg_buffer b;

                        CHECK(buf != NULL);
                        if (buf) {
                            b.data = buf;
                            b.len = 0;
                            b.cap = 64u * 1024u;
                            if (sg_other_top(&b, sg) != SG_OK) {
                                fprintf(stderr,
                                        "FAIL [large get]: reserialize failed\n");
                                g_failures++;
                            } else {
                                if (!(b.len > 16384u)) {
                                    fprintf(stderr,
                                            "FAIL [large get]: serialized len "
                                            "%lu not > 16384\n",
                                            (unsigned long)b.len);
                                    g_failures++;
                                }
                                if (b.len >= 64u * 1024u) {
                                    fprintf(stderr,
                                            "FAIL [large get]: serialized len "
                                            "%lu does not fit 64 KiB\n",
                                            (unsigned long)b.len);
                                    g_failures++;
                                }
                            }
                            free(buf);
                        }
                    } else {
                        fprintf(stderr,
                                "FAIL [large get]: cannot convert stanza\n");
                        g_failures++;
                    }
                    mdg_sg_free(sg);
                }
                mdg_tc_stanza_free(s);

                /* 12 distinct 1024-byte groups exceed the item budget. */
                send_roster_set_item(r1, "over budget", "ob1", NULL,
                                     "over@example.test", "BigName", NULL,
                                     over_groups, 12);
                s = expect_error(r1, "over budget", 3000, "wait",
                                 "admin@example.test",
                                 "admin@example.test/r1", "ob1",
                                 "resource-constraint");
                check_query_payload_item("over budget", s, "over@example.test",
                                         "BigName", NULL);
                mdg_tc_stanza_free(s);
                expect_no_stanza(r1, "over budget no push", 200);

                /* Roster is unchanged: still the previous six items. */
                send_roster_get(r1, "get after over budget", "lg2", NULL);
                s = expect_roster_result(r1, "get after over budget", "lg2",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                if (q) {
                    CHECK(q->child_count == 6);
                    for (i = 0; i < 6 && i < q->child_count; i++) {
                        snprintf(jid, sizeof jid, "big%lu@example.test",
                                 (unsigned long)i);
                        check_item("get after over budget", &q->children[i],
                                   jid, big_name, "none", big_groups, 1);
                    }
                }
                mdg_tc_stanza_free(s);
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "large roster scenario");
    dump_log_if_failed("large roster", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 7: persistence across server restart --------------------- */

static void test_restart_persistence(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *r1 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *groups[1] = { "Persist" };

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 &&
                client_connect(r1, "127.0.0.1", v4, "admin", "adminpw", "r1",
                               "admin r1") == 0 &&
                expect_ready(r1, "admin r1", 5000) == 0) {
                const sp_node *q = NULL;
                const sp_node *item = NULL;
                sp_node *s;

                send_roster_set_item(r1, "persist set", "ps1", NULL,
                                     "keep@example.test", "Keep", NULL, groups,
                                     1);
                s = expect_roster_result(r1, "persist set result", "ps1",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                check_query_empty("persist set result", q);
                mdg_tc_stanza_free(s);
                s = expect_push(r1, "persist set push", "admin@example.test",
                                "admin@example.test/r1", &item);
                check_item("persist set push", item, "keep@example.test",
                           "Keep", "none", groups, 1);
                mdg_tc_stanza_free(s);
            }
        }
    }
    mdg_tc_destroy(r1);
    r1 = NULL;
    if (loop) {
        xp_io_destroy(loop);
        loop = NULL;
    }
    stop_server(&child, "restart first stop");

    /* Restart with the same config and databases. */
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            r1 = new_client(loop);
            if (r1 &&
                client_connect(r1, "127.0.0.1", v4, "admin", "adminpw", "r1",
                               "admin r1") == 0 &&
                expect_ready(r1, "admin r1 restart", 5000) == 0) {
                const sp_node *q = NULL;
                sp_node *s;

                send_roster_get(r1, "get after restart", "g9", NULL);
                s = expect_roster_result(r1, "get after restart", "g9",
                                         "admin@example.test",
                                         "admin@example.test/r1", &q);
                if (q) {
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item("get after restart", &q->children[0],
                                   "keep@example.test", "Keep", "none",
                                   groups, 1);
                    }
                }
                mdg_tc_stanza_free(s);
            }
        }
    }
    mdg_tc_destroy(r1);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "restart second stop");
    dump_log_if_failed("restart persistence", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_get_empty();
    test_set_and_pushes();
    test_multi_resource();
    test_remove_and_unknown();
    test_errors_and_health();
    test_large_roster();
    test_restart_persistence();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_roster: all checks passed\n");
    return 0;
}
