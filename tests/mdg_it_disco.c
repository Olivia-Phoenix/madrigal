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
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
#include "xmpp_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"
#define DISCO_INFO_NS "http://jabber.org/protocol/disco#info"
#define DISCO_ITEMS_NS "http://jabber.org/protocol/disco#items"
#define MAM_NS "urn:xmpp:mam:2"
#define SID_NS "urn:xmpp:sid:0"
#define MUC_NS "http://jabber.org/protocol/muc"
#define MUC_OWNER_NS "http://jabber.org/protocol/muc#owner"
#define MUC_ROOMINFO_NS "http://jabber.org/protocol/muc#roominfo"
#define XDATA_NS "jabber:x:data"
#define MUC_SERVICE "conference.example.test"
#define MUC_ROOM1 "room1@conference.example.test"
#define MUC_ROOM2 "room2@conference.example.test"
#define MUC_LOCKED "locked@conference.example.test"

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

/* ---- server harness ----------------------------------------------------- */

static int setup_dir(const char *domain)
{
    char ca[MDG_TEST_PATH_MAX];
    char cert[MDG_TEST_PATH_MAX];
    char key[MDG_TEST_PATH_MAX];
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
    snprintf(ca, sizeof ca, "%s/ca.pem", MDG_TEST_CERT_DIR);
    snprintf(cert, sizeof cert, "%s/server.pem", MDG_TEST_CERT_DIR);
    snprintf(key, sizeof key, "%s/server.key", MDG_TEST_CERT_DIR);
    n = snprintf(text, sizeof text,
                 "domain = %s\n"
                 "muc_domain = conference.%s\n"
                 "listen = *:0\n"
                 "cert = %s\n"
                 "key = %s\n"
                 "ca = %s\n"
                 "auth_db = %s\n"
                 "madrigal_db = %s\n"
                 "log_level = debug\n",
                 domain, domain, cert, key, ca, g_db, g_madrigal_db);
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

static int seed_disco_accounts(xa_db *db, void *ctx)
{
    (void)ctx;
    if (seed_bootstrap(db, "admin@example.test", "adminpw") != 0 ||
        seed_account_create(db, "admin@example.test", "alice@example.test",
                            "alicepw") != 0 ||
        seed_account_create(db, "admin@example.test", "bob@example.test",
                            "bobpw") != 0) {
        return -1;
    }
    return 0;
}

static void setup_accounts(void)
{
    if (mdg_test_template_auth_copy("disco-it", g_db, seed_disco_accounts,
                                    NULL) != 0) {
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
        if (parse_port_after(log, "listening on 0.0.0.0:", v4) == 0 &&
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

/* ---- outbound / inbound helpers ----------------------------------------- */

static void send_xml(mdg_tc *tc, const char *label, const char *xml)
{
    sp_node *sp = NULL;
    sg_node *sg = NULL;

    if (mdg_sp_parse_stanza(xml, strlen(xml), &sp) != MDG_SG_OK || !sp ||
        mdg_sg_from_sp(sp, NULL, &sg) != MDG_SG_OK || !sg) {
        fprintf(stderr, "FAIL [%s]: cannot parse outbound xml\n", label);
        g_failures++;
        mdg_sp_free(sp);
        mdg_sg_free(sg);
        return;
    }
    mdg_sp_free(sp);
    if (mdg_tc_send_stanza(tc, sg) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
    mdg_sg_free(sg);
}

static const sp_node *sp_find_child(const sp_node *n, const char *ns,
                                    const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->child_count; i++) {
        const sp_node *c = &n->children[i];
        const char *cns = c->ns ? c->ns : "";

        if (strcmp(cns, ns) == 0 && c->local &&
            strcmp(c->local, local) == 0) {
            return c;
        }
    }
    return NULL;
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

/* ---- disco assertions ---------------------------------------------------- */

static void check_info_query(const char *label, const sp_node *query,
                             const char *category, const char *type,
                             const char *name,
                             const char *const *features, size_t n)
{
    const sp_node *id;
    size_t i;

    check_name(label, query, DISCO_INFO_NS, "query");
    if (!query) {
        return;
    }
    if (query->attr_count != 0) {
        fprintf(stderr, "FAIL [%s]: info query has attributes\n", label);
        g_failures++;
    }
    if (query->child_count != n + 1) {
        fprintf(stderr,
                "FAIL [%s]: info query has %lu children, want %lu\n", label,
                (unsigned long)query->child_count, (unsigned long)(n + 1));
        g_failures++;
        return;
    }
    id = &query->children[0];
    check_name(label, id, DISCO_INFO_NS, "identity");
    check_attr(label, id, "category", category);
    check_attr(label, id, "type", type);
    if (name) {
        check_attr(label, id, "name", name);
    } else {
        check_attr(label, id, "name", NULL);
    }
    if (id->attr_count != (name ? 3u : 2u)) {
        fprintf(stderr, "FAIL [%s]: identity attr count %lu\n", label,
                (unsigned long)id->attr_count);
        g_failures++;
    }
    for (i = 0; i < n; i++) {
        const sp_node *f = &query->children[1 + i];

        check_name(label, f, DISCO_INFO_NS, "feature");
        check_attr(label, f, "var", features[i]);
        if (f->attr_count != 1) {
            fprintf(stderr, "FAIL [%s]: feature attr count %lu\n", label,
                    (unsigned long)f->attr_count);
            g_failures++;
        }
    }
}

static void check_empty_items_query(const char *label, const sp_node *query)
{
    check_name(label, query, DISCO_ITEMS_NS, "query");
    if (!query) {
        return;
    }
    if (query->attr_count != 0) {
        fprintf(stderr, "FAIL [%s]: items query has attributes\n", label);
        g_failures++;
    }
    if (query->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: items query has %lu children\n", label,
                (unsigned long)query->child_count);
        g_failures++;
    }
}

static void check_one_item_query(const char *label, const sp_node *query,
                                 const char *jid)
{
    const sp_node *item;

    check_name(label, query, DISCO_ITEMS_NS, "query");
    if (!query) {
        return;
    }
    if (query->attr_count != 0) {
        fprintf(stderr, "FAIL [%s]: items query has attributes\n", label);
        g_failures++;
    }
    if (query->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: items query has %lu children\n", label,
                (unsigned long)query->child_count);
        g_failures++;
        return;
    }
    item = &query->children[0];
    check_name(label, item, DISCO_ITEMS_NS, "item");
    check_attr(label, item, "jid", jid);
    if (item->attr_count != 1 || item->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: item shape invalid\n", label);
        g_failures++;
    }
}

static void check_item_jids(const char *label, const sp_node *query,
                            const char *const *jids, size_t n)
{
    size_t i;

    check_name(label, query, DISCO_ITEMS_NS, "query");
    if (!query) {
        return;
    }
    if (query->attr_count != 0) {
        fprintf(stderr, "FAIL [%s]: items query has attributes\n", label);
        g_failures++;
    }
    if (query->child_count != n) {
        fprintf(stderr,
                "FAIL [%s]: items query has %lu children, want %lu\n", label,
                (unsigned long)query->child_count, (unsigned long)n);
        g_failures++;
        return;
    }
    for (i = 0; i < n; i++) {
        const sp_node *item = &query->children[i];

        check_name(label, item, DISCO_ITEMS_NS, "item");
        check_attr(label, item, "jid", jids[i]);
        if (item->attr_count != 1 || item->child_count != 0) {
            fprintf(stderr, "FAIL [%s]: item shape invalid\n", label);
            g_failures++;
        }
    }
}

typedef struct {
    const char *jid;
    const char *name;
} room_item;

static void check_room_items(const char *label, const sp_node *query,
                             const room_item *items, size_t n)
{
    size_t i;

    check_name(label, query, DISCO_ITEMS_NS, "query");
    if (!query) {
        return;
    }
    if (query->attr_count != 0) {
        fprintf(stderr, "FAIL [%s]: items query has attributes\n", label);
        g_failures++;
    }
    if (query->child_count != n) {
        fprintf(stderr,
                "FAIL [%s]: items query has %lu children, want %lu\n", label,
                (unsigned long)query->child_count, (unsigned long)n);
        g_failures++;
        return;
    }
    for (i = 0; i < n; i++) {
        const sp_node *item = &query->children[i];

        check_name(label, item, DISCO_ITEMS_NS, "item");
        check_attr(label, item, "jid", items[i].jid);
        check_attr(label, item, "name", items[i].name);
        if (item->attr_count != (items[i].name ? 2u : 1u) ||
            item->child_count != 0) {
            fprintf(stderr, "FAIL [%s]: item shape invalid\n", label);
            g_failures++;
        }
    }
}

static const sp_node *sp_form_field(const sp_node *x, const char *var)
{
    size_t i;

    if (!x) {
        return NULL;
    }
    for (i = 0; i < x->child_count; i++) {
        const sp_node *f = &x->children[i];
        const char *v;

        if (strcmp(f->ns ? f->ns : "", XDATA_NS) != 0 || !f->local ||
            strcmp(f->local, "field") != 0) {
            continue;
        }
        v = mdg_sp_attr(f, "var");
        if (v && strcmp(v, var) == 0) {
            return f;
        }
    }
    return NULL;
}

static void check_form_field(const char *label, const sp_node *x,
                             const char *var, const char *type,
                             const char *value)
{
    const sp_node *f = sp_form_field(x, var);

    if (!f) {
        fprintf(stderr, "FAIL [%s]: missing form field %s\n", label, var);
        g_failures++;
        return;
    }
    check_attr(label, f, "var", var);
    check_attr(label, f, "type", type);
    if (value) {
        const sp_node *v = sp_find_child(f, XDATA_NS, "value");

        if (f->child_count != 1 || !v || !v->text ||
            strcmp(v->text, value) != 0) {
            fprintf(stderr,
                    "FAIL [%s]: field %s value '%s', want '%s'\n", label,
                    var, (v && v->text) ? v->text : "(null)", value);
            g_failures++;
        }
    } else if (f->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: field %s has children\n", label, var);
        g_failures++;
    }
    if (f->attr_count != 2) {
        fprintf(stderr, "FAIL [%s]: field %s attr count %lu\n", label, var,
                (unsigned long)f->attr_count);
        g_failures++;
    }
}

static const char *const k_muc_service_features[] = {
    DISCO_INFO_NS, DISCO_ITEMS_NS, MUC_NS, MAM_NS,
    "urn:xmpp:mam:2#extended",
};

static const char *const k_room_full_features[] = {
    DISCO_INFO_NS, MUC_NS, MAM_NS, "urn:xmpp:mam:2#extended", SID_NS,
    "muc_public", "muc_membersonly", "muc_persistent", "muc_moderated",
    "muc_nonanonymous", "muc_unsecured",
};

static const char *const k_room_default_features[] = {
    DISCO_INFO_NS, MUC_NS, MAM_NS, "urn:xmpp:mam:2#extended", SID_NS,
    "muc_public", "muc_open", "muc_temporary", "muc_unmoderated",
    "muc_semianonymous", "muc_unsecured",
};

static void check_room_info_query(const char *label, const sp_node *query,
                                  const char *name,
                                  const char *const *features, size_t n,
                                  const char *desc, const char *subject,
                                  const char *occupants)
{
    const sp_node *id;
    const sp_node *x;
    size_t i;
    size_t want_fields = 2 + (desc ? 1 : 0) + (subject ? 1 : 0);

    check_name(label, query, DISCO_INFO_NS, "query");
    if (!query) {
        return;
    }
    if (query->attr_count != 0) {
        fprintf(stderr, "FAIL [%s]: info query has attributes\n", label);
        g_failures++;
    }
    if (query->child_count != n + 2) {
        fprintf(stderr,
                "FAIL [%s]: info query has %lu children, want %lu\n", label,
                (unsigned long)query->child_count, (unsigned long)(n + 2));
        g_failures++;
        return;
    }
    id = &query->children[0];
    check_name(label, id, DISCO_INFO_NS, "identity");
    check_attr(label, id, "category", "conference");
    check_attr(label, id, "type", "text");
    check_attr(label, id, "name", name);
    if (id->attr_count != (name ? 3u : 2u)) {
        fprintf(stderr, "FAIL [%s]: identity attr count %lu\n", label,
                (unsigned long)id->attr_count);
        g_failures++;
    }
    for (i = 0; i < n; i++) {
        const sp_node *f = &query->children[1 + i];

        check_name(label, f, DISCO_INFO_NS, "feature");
        check_attr(label, f, "var", features[i]);
        if (f->attr_count != 1) {
            fprintf(stderr, "FAIL [%s]: feature attr count %lu\n", label,
                    (unsigned long)f->attr_count);
            g_failures++;
        }
    }
    x = &query->children[1 + n];
    check_name(label, x, XDATA_NS, "x");
    check_attr(label, x, "type", "result");
    if (x->attr_count != 1 || x->child_count != want_fields) {
        fprintf(stderr,
                "FAIL [%s]: roominfo form attrs=%lu children=%lu want %lu\n",
                label, (unsigned long)x->attr_count,
                (unsigned long)x->child_count, (unsigned long)want_fields);
        g_failures++;
        return;
    }
    check_form_field(label, x, "FORM_TYPE", "hidden", MUC_ROOMINFO_NS);
    if (desc) {
        check_form_field(label, x, "muc#roominfo_description", "text-single",
                         desc);
    } else if (sp_form_field(x, "muc#roominfo_description")) {
        fprintf(stderr, "FAIL [%s]: unexpected description field\n", label);
        g_failures++;
    }
    if (subject) {
        check_form_field(label, x, "muc#roominfo_subject", "text-single",
                         subject);
    } else if (sp_form_field(x, "muc#roominfo_subject")) {
        fprintf(stderr, "FAIL [%s]: unexpected subject field\n", label);
        g_failures++;
    }
    check_form_field(label, x, "muc#roominfo_occupants", "text-single",
                     occupants);
}

static void check_disco_error(const char *label, const sp_node *root,
                              const char *from, const char *to,
                              const char *id, const char *err_type,
                              const char *condition, size_t payload_children)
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
    if (root->child_count != payload_children + 1) {
        fprintf(stderr, "FAIL [%s]: error iq has %lu children, want %lu\n",
                label, (unsigned long)root->child_count,
                (unsigned long)(payload_children + 1));
        g_failures++;
        return;
    }
    err = &root->children[root->child_count - 1];
    check_name(label, err, "jabber:client", "error");
    check_attr(label, err, "type", err_type);
    if (err->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: error has %lu conditions\n", label,
                (unsigned long)err->child_count);
        g_failures++;
        return;
    }
    cond = &err->children[0];
    check_name(label, cond, STANZAS_NS, condition);
    if (cond->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: condition has children\n", label);
        g_failures++;
    }
}

static sp_node *collect_empty_result(const char *label, mdg_tc *tc,
                                     const char *id, const char *from,
                                     const char *to)
{
    sp_node *s = collect_stanza(tc, label, 3000);

    if (!s) {
        return NULL;
    }
    check_name(label, s, "jabber:client", "iq");
    check_attr(label, s, "type", "result");
    check_attr(label, s, "id", id);
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    return s;
}

static sp_node *collect_result(const char *label, mdg_tc *tc, const char *id,
                               const char *from, const char *to)
{
    sp_node *s = collect_stanza(tc, label, 3000);

    if (!s) {
        return NULL;
    }
    check_name(label, s, "jabber:client", "iq");
    check_attr(label, s, "type", "result");
    check_attr(label, s, "id", id);
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    if (s->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: result iq has %lu children\n", label,
                (unsigned long)s->child_count);
        g_failures++;
        mdg_tc_stanza_free(s);
        return NULL;
    }
    return s;
}

/* ---- Scenario: server/account disco and legacy domain-only error -------- */

static void test_server_disco(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    static const char *const base_features[] = {
        DISCO_INFO_NS, DISCO_ITEMS_NS, MAM_NS,
        "urn:xmpp:mam:2#extended", SID_NS,
        "urn:xmpp:mam:2#groupchat-available",
    };
    const char *afull;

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
            if (a &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "a",
                               "alice a") == 0 &&
                expect_ready(a, "alice a", 5000) == 0) {
                afull = mdg_tc_jid(a);
                CHECK(strcmp(afull, "alice@example.test/a") == 0);

                /* Server domain info. */
                send_xml(a, "server info",
                         "<iq type='get' id='d1' to='example.test'>"
                         "<query xmlns='" DISCO_INFO_NS "'/></iq>");
                {
                    sp_node *s = collect_result("server info", a, "d1",
                                                "example.test", afull);

                    if (s) {
                        check_info_query("server info", &s->children[0],
                                         "server", "im", "example.test",
                                         base_features,
                                         sizeof base_features /
                                             sizeof base_features[0]);
                        mdg_tc_stanza_free(s);
                    }
                }

                /* Server domain items: the configured MUC service. */
                send_xml(a, "server items",
                         "<iq type='get' id='d2' to='example.test'>"
                         "<query xmlns='" DISCO_ITEMS_NS "'/></iq>");
                {
                    sp_node *s = collect_result("server items", a, "d2",
                                                "example.test", afull);

                    if (s) {
                        check_one_item_query("server items",
                                             &s->children[0], MUC_SERVICE);
                        mdg_tc_stanza_free(s);
                    }
                }

                /* Own account info with absent to. */
                send_xml(a, "account info",
                         "<iq type='get' id='d3'>"
                         "<query xmlns='" DISCO_INFO_NS "'/></iq>");
                {
                    sp_node *s = collect_result("account info", a, "d3",
                                                "alice@example.test", afull);

                    if (s) {
                        check_info_query("account info", &s->children[0],
                                         "account", "registered", NULL,
                                         base_features,
                                         sizeof base_features /
                                             sizeof base_features[0]);
                        mdg_tc_stanza_free(s);
                    }
                }

                /* Own account info addressed to the own bare JID. */
                send_xml(a, "account info bare",
                         "<iq type='get' id='d4' to='alice@example.test'>"
                         "<query xmlns='" DISCO_INFO_NS "'/></iq>");
                {
                    sp_node *s = collect_result("account info bare", a, "d4",
                                                "alice@example.test", afull);

                    if (s) {
                        check_info_query("account info bare",
                                         &s->children[0], "account",
                                         "registered", NULL, base_features,
                                         sizeof base_features /
                                             sizeof base_features[0]);
                        mdg_tc_stanza_free(s);
                    }
                }

                /* Own account items: the active resource. */
                send_xml(a, "account items",
                         "<iq type='get' id='d5'>"
                         "<query xmlns='" DISCO_ITEMS_NS "'/></iq>");
                {
                    sp_node *s = collect_result("account items", a, "d5",
                                                "alice@example.test", afull);

                    if (s) {
                        check_one_item_query("account items",
                                             &s->children[0], afull);
                        mdg_tc_stanza_free(s);
                    }
                }

                /* node attribute unsupported -> item-not-found. */
                send_xml(a, "node unsupported",
                         "<iq type='get' id='d6' to='example.test'>"
                         "<query xmlns='" DISCO_INFO_NS "' node='x'/></iq>");
                {
                    sp_node *s = collect_stanza(a, "node unsupported", 3000);

                    if (s) {
                        const sp_node *q;
                        const sp_node *f;

                        check_disco_error("node unsupported", s,
                                          "example.test", afull, "d6",
                                          "cancel", "item-not-found", 1);
                        q = sp_find_child(s, DISCO_INFO_NS, "query");
                        f = sp_find_child(q, DISCO_INFO_NS, "feature");
                        CHECK(q != NULL && f == NULL);
                        mdg_tc_stanza_free(s);
                    }
                }

                /* Mixed disco + other IQ child -> bad-request. */
                send_xml(a, "mixed disco child",
                         "<iq type='get' id='d7' to='example.test'>"
                         "<query xmlns='" DISCO_INFO_NS "'/>"
                         "<q xmlns='urn:madrigal:test' n='7'/></iq>");
                {
                    sp_node *s = collect_stanza(a, "mixed disco child", 3000);

                    if (s) {
                        check_disco_error("mixed disco child", s,
                                          "example.test", afull, "d7",
                                          "modify", "bad-request", 2);
                        if (s->child_count == 3) {
                            CHECK(sp_find_child(s, DISCO_INFO_NS, "query") !=
                                  NULL);
                            CHECK(sp_find_child(s, "urn:madrigal:test", "q") !=
                                  NULL);
                        }
                        mdg_tc_stanza_free(s);
                    }
                }

                /* Domain-only non-disco IQ keeps the legacy error shape. */
                send_xml(a, "domain legacy error",
                         "<iq type='set' id='d8' to='Example.TEST'>"
                         "<q xmlns='urn:madrigal:test' n='8'/></iq>");
                {
                    sp_node *s = collect_stanza(a, "domain legacy error", 3000);

                    if (s) {
                        const sp_node *q =
                            sp_find_child(s, "urn:madrigal:test", "q");

                        check_disco_error("domain legacy error", s,
                                          "Example.TEST", afull, "d8",
                                          "cancel", "service-unavailable", 1);
                        check_attr("domain legacy error child", q, "n", "8");
                        mdg_tc_stanza_free(s);
                    }
                }

                CHECK(mdg_tc_is_ready(a));
                CHECK(!mdg_tc_had_error(a));
            }
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "disco server scenario");
    }
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("disco server", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario: MUC service/room disco, restart persistence ------------- */

static void test_muc_disco(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *a2 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *afull = NULL;
    const char *bfull = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_accounts();
    if (start_server(&child, &v4, &v6) != 0) {
        return;
    }
    loop = xp_io_create();
    CHECK(loop != NULL);
    if (loop) {
        a = new_client(loop);
        b = new_client(loop);
    }
    if (loop && a && b &&
        client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "a",
                       "alice a") == 0 &&
        expect_ready(a, "alice a", 5000) == 0 &&
        client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "b", "bob b") ==
            0 &&
        expect_ready(b, "bob b", 5000) == 0) {
        sp_node *s;
        afull = mdg_tc_jid(a);
        bfull = mdg_tc_jid(b);
        CHECK(strcmp(afull, "alice@example.test/a") == 0);
        CHECK(strcmp(bfull, "bob@example.test/b") == 0);

        /* MUC service info and empty room list. */
        send_xml(a, "muc service info",
                 "<iq type='get' id='m1' to='" MUC_SERVICE "'>"
                 "<query xmlns='" DISCO_INFO_NS "'/></iq>");
        s = collect_result("muc service info", a, "m1", MUC_SERVICE, afull);
        if (s) {
            check_info_query("muc service info", &s->children[0],
                             "conference", "text", NULL,
                             k_muc_service_features,
                             sizeof k_muc_service_features /
                                 sizeof k_muc_service_features[0]);
            mdg_tc_stanza_free(s);
        }
        send_xml(a, "muc service items empty",
                 "<iq type='get' id='m2' to='" MUC_SERVICE "'>"
                 "<query xmlns='" DISCO_ITEMS_NS "'/></iq>");
        s = collect_result("muc service items empty", a, "m2", MUC_SERVICE,
                           afull);
        if (s) {
            check_empty_items_query("muc service items empty",
                                    &s->children[0]);
            mdg_tc_stanza_free(s);
        }

        /* Alice creates and configures room1 (persistent, named, full). */
        send_xml(a, "alice join room1",
                 "<presence id='j1' to='" MUC_ROOM1 "/n1'>"
                 "<x xmlns='" MUC_NS "'/></presence>");
        s = collect_stanza(a, "alice join room1", 4000);
        if (s) {
            check_name("alice join room1", s, "jabber:client", "presence");
            check_attr("alice join room1", s, "from", MUC_ROOM1 "/n1");
            check_attr("alice join room1", s, "to", afull);
            mdg_tc_stanza_free(s);
        }
        send_xml(a, "room1 config",
                 "<iq type='set' id='c1' to='" MUC_ROOM1 "'>"
                 "<query xmlns='" MUC_OWNER_NS "'>"
                 "<x xmlns='" XDATA_NS "' type='submit'>"
                 "<field var='FORM_TYPE'><value>"
                 "http://jabber.org/protocol/muc#roomconfig</value></field>"
                 "<field var='muc#roomconfig_persistentroom'>"
                 "<value>1</value></field>"
                 "<field var='muc#roomconfig_membersonly'>"
                 "<value>1</value></field>"
                 "<field var='muc#roomconfig_moderatedroom'>"
                 "<value>1</value></field>"
                 "<field var='muc#roomconfig_whois'>"
                 "<value>anyone</value></field>"
                 "<field var='muc#roomconfig_roomname'>"
                 "<value>Alpha Room</value></field>"
                 "<field var='muc#roomconfig_roomdesc'>"
                 "<value>Alpha desc</value></field>"
                 "</x></query></iq>");
        s = collect_empty_result("room1 config", a, "c1", MUC_ROOM1, afull);
        mdg_tc_stanza_free(s);
        send_xml(a, "room1 subject",
                 "<message to='" MUC_ROOM1 "' type='groupchat' id='sub1'>"
                 "<subject>Alpha topic</subject></message>");
        s = collect_stanza(a, "room1 subject", 4000);
        if (s) {
            check_name("room1 subject", s, "jabber:client", "message");
            mdg_tc_stanza_free(s);
        }

        /* Bob creates room2 (active, unnamed) and a locked room. */
        send_xml(b, "bob join room2",
                 "<presence id='j2' to='" MUC_ROOM2 "/n2'>"
                 "<x xmlns='" MUC_NS "'/></presence>");
        s = collect_stanza(b, "bob join room2", 4000);
        if (s) {
            check_name("bob join room2", s, "jabber:client", "presence");
            mdg_tc_stanza_free(s);
        }
        send_xml(b, "room2 instant",
                 "<iq type='set' id='c2' to='" MUC_ROOM2 "'>"
                 "<query xmlns='" MUC_OWNER_NS "'>"
                 "<x xmlns='" XDATA_NS "' type='submit'/>"
                 "</query></iq>");
        s = collect_empty_result("room2 instant", b, "c2", MUC_ROOM2, bfull);
        mdg_tc_stanza_free(s);
        send_xml(b, "bob join locked",
                 "<presence id='j3' to='" MUC_LOCKED "/n2'>"
                 "<x xmlns='" MUC_NS "'/></presence>");
        s = collect_stanza(b, "bob join locked", 4000);
        if (s) {
            check_name("bob join locked", s, "jabber:client", "presence");
            mdg_tc_stanza_free(s);
        }

        /* Room list: active sorted rooms only, roomname as item name. */
        {
            static const room_item items[] = {
                { MUC_ROOM1, "Alpha Room" },
                { MUC_ROOM2, NULL },
            };

            send_xml(a, "muc service items",
                     "<iq type='get' id='m3' to='" MUC_SERVICE "'>"
                     "<query xmlns='" DISCO_ITEMS_NS "'/></iq>");
            s = collect_result("muc service items", a, "m3", MUC_SERVICE,
                               afull);
            if (s) {
                check_room_items("muc service items", &s->children[0], items,
                                 sizeof items / sizeof items[0]);
                mdg_tc_stanza_free(s);
            }
        }

        /* Room1 info: all feature pairs, roominfo form with desc/subject. */
        send_xml(a, "room1 info",
                 "<iq type='get' id='m4' to='" MUC_ROOM1 "'>"
                 "<query xmlns='" DISCO_INFO_NS "'/></iq>");
        s = collect_result("room1 info", a, "m4", MUC_ROOM1, afull);
        if (s) {
            check_room_info_query("room1 info", &s->children[0],
                                  "Alpha Room", k_room_full_features,
                                  sizeof k_room_full_features /
                                      sizeof k_room_full_features[0],
                                  "Alpha desc", "Alpha topic", "1");
            mdg_tc_stanza_free(s);
        }
        send_xml(a, "room2 info",
                 "<iq type='get' id='m5' to='" MUC_ROOM2 "'>"
                 "<query xmlns='" DISCO_INFO_NS "'/></iq>");
        s = collect_result("room2 info", a, "m5", MUC_ROOM2, afull);
        if (s) {
            check_room_info_query("room2 info", &s->children[0], NULL,
                                  k_room_default_features,
                                  sizeof k_room_default_features /
                                      sizeof k_room_default_features[0],
                                  NULL, NULL, "1");
            mdg_tc_stanza_free(s);
        }

        /* Unknown and locked rooms -> item-not-found from the room. */
        send_xml(a, "unknown room",
                 "<iq type='get' id='m6' "
                 "to='nope@conference.example.test'>"
                 "<query xmlns='" DISCO_INFO_NS "'/></iq>");
        s = collect_stanza(a, "unknown room", 3000);
        if (s) {
            check_disco_error("unknown room", s,
                              "nope@conference.example.test", afull, "m6",
                              "cancel", "item-not-found", 1);
            mdg_tc_stanza_free(s);
        }
        send_xml(a, "locked room",
                 "<iq type='get' id='m7' to='" MUC_LOCKED "'>"
                 "<query xmlns='" DISCO_INFO_NS "'/></iq>");
        s = collect_stanza(a, "locked room", 3000);
        if (s) {
            check_disco_error("locked room", s, MUC_LOCKED, afull, "m7",
                              "cancel", "item-not-found", 1);
            mdg_tc_stanza_free(s);
        }

        /* Mixed disco + other child at room and MUC service -> bad-request. */
        send_xml(a, "mixed room child",
                 "<iq type='get' id='m8' to='" MUC_ROOM1 "'>"
                 "<query xmlns='" DISCO_INFO_NS "'/>"
                 "<query xmlns='" MUC_OWNER_NS "'/></iq>");
        s = collect_stanza(a, "mixed room child", 3000);
        if (s) {
            check_disco_error("mixed room child", s, MUC_ROOM1, afull, "m8",
                              "modify", "bad-request", 2);
            mdg_tc_stanza_free(s);
        }
        send_xml(a, "mixed service child",
                 "<iq type='get' id='m9' to='" MUC_SERVICE "'>"
                 "<query xmlns='" MAM_NS "'/>"
                 "<query xmlns='" DISCO_ITEMS_NS "'/></iq>");
        s = collect_stanza(a, "mixed service child", 3000);
        if (s) {
            check_disco_error("mixed service child", s, MUC_SERVICE, afull,
                              "m9", "modify", "bad-request", 2);
            mdg_tc_stanza_free(s);
        }

        /* Non-disco service IQ keeps legacy service-unavailable. */
        send_xml(a, "service legacy error",
                 "<iq type='get' id='m10' to='" MUC_SERVICE "'>"
                 "<q xmlns='urn:madrigal:test'/></iq>");
        s = collect_stanza(a, "service legacy error", 3000);
        if (s) {
            check_disco_error("service legacy error", s, MUC_SERVICE,
                              afull, "m10", "cancel", "service-unavailable",
                              1);
            mdg_tc_stanza_free(s);
        }

        /* Account disco lists all active resources sorted. */
        a2 = new_client(loop);
        if (a2 &&
            client_connect(a2, "127.0.0.1", v4, "alice", "alicepw", "z",
                           "alice z") == 0 &&
            expect_ready(a2, "alice z", 5000) == 0) {
            static const char *const res_items[] = {
                "alice@example.test/a",
                "alice@example.test/z",
            };

            send_xml(a, "account resources",
                     "<iq type='get' id='m11'>"
                     "<query xmlns='" DISCO_ITEMS_NS "'/></iq>");
            s = collect_result("account resources", a, "m11",
                               "alice@example.test", afull);
            if (s) {
                check_item_jids("account resources", &s->children[0],
                                res_items,
                                sizeof res_items / sizeof res_items[0]);
                mdg_tc_stanza_free(s);
            }
        }
        mdg_tc_destroy(a2);
        a2 = NULL;

        CHECK(mdg_tc_is_ready(a));
        CHECK(!mdg_tc_had_error(a));
        CHECK(mdg_tc_is_ready(b));
        CHECK(!mdg_tc_had_error(b));
    }
    mdg_tc_destroy(a);
    a = NULL;
    mdg_tc_destroy(b);
    b = NULL;
    stop_server(&child, "muc disco scenario");

    /* Restart on the same database: persistent room1 remains, room2 and the
     * locked room are gone. */
    if (start_server(&child, &v4, &v6) == 0) {
        a = new_client(loop);
        if (a &&
            client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "a",
                           "alice a restart") == 0 &&
            expect_ready(a, "alice a restart", 5000) == 0) {
            static const room_item items[] = {
                { MUC_ROOM1, "Alpha Room" },
            };

            afull = mdg_tc_jid(a);
            send_xml(a, "restart service items",
                     "<iq type='get' id='r1' to='" MUC_SERVICE "'>"
                     "<query xmlns='" DISCO_ITEMS_NS "'/></iq>");
            {
                sp_node *s =
                    collect_result("restart service items", a, "r1",
                                   MUC_SERVICE, afull);

                if (s) {
                    check_room_items("restart service items",
                                     &s->children[0], items,
                                     sizeof items / sizeof items[0]);
                    mdg_tc_stanza_free(s);
                }
            }
            send_xml(a, "restart room1 info",
                     "<iq type='get' id='r2' to='" MUC_ROOM1 "'>"
                     "<query xmlns='" DISCO_INFO_NS "'/></iq>");
            {
                sp_node *s = collect_result("restart room1 info", a, "r2",
                                            MUC_ROOM1, afull);

                if (s) {
                    check_room_info_query("restart room1 info",
                                          &s->children[0], "Alpha Room",
                                          k_room_full_features,
                                          sizeof k_room_full_features /
                                              sizeof k_room_full_features[0],
                                          "Alpha desc", "Alpha topic", "0");
                    mdg_tc_stanza_free(s);
                }
            }
            send_xml(a, "restart locked room",
                     "<iq type='get' id='r3' to='" MUC_LOCKED "'>"
                     "<query xmlns='" DISCO_INFO_NS "'/></iq>");
            {
                sp_node *s =
                    collect_stanza(a, "restart locked room", 3000);

                if (s) {
                    check_disco_error("restart locked room", s, MUC_LOCKED,
                                      afull, "r3", "cancel",
                                      "item-not-found", 1);
                    mdg_tc_stanza_free(s);
                }
            }
            CHECK(mdg_tc_is_ready(a));
            CHECK(!mdg_tc_had_error(a));
        }
        mdg_tc_destroy(a);
        a = NULL;
        stop_server(&child, "muc disco restart");
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    mdg_tc_destroy(a2);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("muc disco", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_server_disco();
    test_muc_disco();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_disco: all checks passed\n");
    return 0;
}
