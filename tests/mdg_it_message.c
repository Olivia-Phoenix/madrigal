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

#define XML_NS "http://www.w3.org/XML/1998/namespace"
#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"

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

static void send_message_no_body(mdg_tc *tc, const char *label,
                                 const char *type, const char *id,
                                 const char *to)
{
    sg_attr attrs[3];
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
    memset(&msg, 0, sizeof msg);
    msg.ns = "jabber:client";
    msg.local = "message";
    msg.attrs = attrs;
    msg.attr_count = na;
    if (mdg_tc_send_stanza(tc, &msg) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

/* Two body children with xml:lang (en before an extension child, fr after it)
 * plus an extension child, addressed to bob@example.test as chat id 'm1'. */
static void send_rich_chat(mdg_tc *tc, const char *label)
{
    sg_attr attrs[3];
    sg_attr en_attr[1];
    sg_attr fr_attr[1];
    sg_node kids[3];
    sg_node msg;

    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "chat";
    attrs[1].local = "id";
    attrs[1].value = "m1";
    attrs[2].local = "to";
    attrs[2].value = "bob@example.test";

    memset(en_attr, 0, sizeof en_attr);
    en_attr[0].ns = XML_NS;
    en_attr[0].local = "lang";
    en_attr[0].value = "en";
    memset(fr_attr, 0, sizeof fr_attr);
    fr_attr[0].ns = XML_NS;
    fr_attr[0].local = "lang";
    fr_attr[0].value = "fr";

    memset(kids, 0, sizeof kids);
    kids[0].ns = "jabber:client";
    kids[0].local = "body";
    kids[0].text = "hello";
    kids[0].attrs = en_attr;
    kids[0].attr_count = 1;
    kids[1].ns = "urn:test:ext";
    kids[1].local = "x";
    kids[1].text = "keep";
    kids[2].ns = "jabber:client";
    kids[2].local = "body";
    kids[2].text = "bonjour";
    kids[2].attrs = fr_attr;
    kids[2].attr_count = 1;

    memset(&msg, 0, sizeof msg);
    msg.ns = "jabber:client";
    msg.local = "message";
    msg.attrs = attrs;
    msg.attr_count = 3;
    msg.children = kids;
    msg.child_count = 3;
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

static const char *attr_in_ns(const sp_node *n, const char *ns,
                              const char *local)
{
    size_t i;

    if (!n || (n->attr_count > 0 && !n->attrs)) {
        return NULL;
    }
    for (i = 0; i < n->attr_count; i++) {
        const sp_attr *a = &n->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (strcmp(ans, ns) == 0 && a->local && strcmp(a->local, local) == 0) {
            return a->value;
        }
    }
    return NULL;
}

static int count_children(const sp_node *n, const char *ns, const char *local)
{
    size_t i;
    int count = 0;

    if (!n || !n->children) {
        return 0;
    }
    for (i = 0; i < n->child_count; i++) {
        const sp_node *c = &n->children[i];
        const char *cns = c->ns ? c->ns : "";

        if (strcmp(cns, ns) == 0 && c->local &&
            strcmp(c->local, local) == 0) {
            count++;
        }
    }
    return count;
}

static void check_child_text(const char *label, const sp_node *n,
                             const char *ns, const char *local,
                             const char *want)
{
    const sp_node *c = mdg_sp_child(n, ns, local);

    if (!c) {
        fprintf(stderr, "FAIL [%s]: missing child {%s}%s\n", label, ns, local);
        g_failures++;
        return;
    }
    if (!c->text || strcmp(c->text, want) != 0) {
        fprintf(stderr, "FAIL [%s]: child {%s}%s='%s', want '%s'\n", label, ns,
                local, c->text ? c->text : "(null)", want);
        g_failures++;
    }
}

static void check_body(const char *label, const sp_node *s, const char *want)
{
    const sp_node *b = s ? mdg_sp_child(s, "jabber:client", "body") : NULL;

    if (!b) {
        fprintf(stderr, "FAIL [%s]: missing body\n", label);
        g_failures++;
        return;
    }
    if (!b->text || strcmp(b->text, want) != 0) {
        fprintf(stderr, "FAIL [%s]: body='%s', want '%s'\n", label,
                b->text ? b->text : "(null)", want);
        g_failures++;
    }
}

static void check_str_field(const char *label, const char *field,
                            const char *got, const char *want)
{
    if (!got || strcmp(got, want) != 0) {
        fprintf(stderr, "FAIL [%s]: %s='%s', want '%s'\n", label, field,
                got ? got : "(null)", want);
        g_failures++;
    }
}

static void check_stanza_id(const char *label, const sp_node *s,
                            const char *want_by, int require_last,
                            char *id_out, size_t id_cap)
{
    const sp_node *id;
    const char *v;
    int count;

    if (id_out && id_cap > 0) {
        id_out[0] = '\0';
    }
    if (!s) {
        return;
    }
    count = count_children(s, "urn:xmpp:sid:0", "stanza-id");
    if (count != 1) {
        fprintf(stderr, "FAIL [%s]: %d stanza-id children, want 1\n", label,
                count);
        g_failures++;
        return;
    }
    id = mdg_sp_child(s, "urn:xmpp:sid:0", "stanza-id");
    check_name(label, id, "urn:xmpp:sid:0", "stanza-id");
    check_attr(label, id, "by", want_by);
    v = mdg_sp_attr(id, "id");
    if (!v || v[0] == '\0') {
        fprintf(stderr, "FAIL [%s]: stanza-id id absent or empty\n", label);
        g_failures++;
    } else if (id_out && id_cap > 0) {
        snprintf(id_out, id_cap, "%s", v);
    }
    if (require_last && s->child_count > 0) {
        const sp_node *last = &s->children[s->child_count - 1];

        if (!last->local || strcmp(last->local, "stanza-id") != 0 ||
            !last->ns || strcmp(last->ns, "urn:xmpp:sid:0") != 0) {
            fprintf(stderr, "FAIL [%s]: stanza-id is not the last child\n",
                    label);
            g_failures++;
        }
    }
}

static int delay_stamp_valid(const char *stamp)
{
    int y;
    int mo;
    int d;
    int h;
    int mi;
    int se;
    char z = '\0';

    if (!stamp || strlen(stamp) != 20) {
        return 0;
    }
    if (sscanf(stamp, "%4d-%2d-%2dT%2d:%2d:%2d%c", &y, &mo, &d, &h, &mi,
               &se, &z) != 7) {
        return 0;
    }
    if (z != 'Z' || y < 2020 || y > 2100 || mo < 1 || mo > 12 || d < 1 ||
        d > 31 || h < 0 || h > 23 || mi < 0 || mi > 59 || se < 0 || se > 60) {
        return 0;
    }
    return 1;
}

static void check_delay(const char *label, const sp_node *s,
                        const char *want_from, int require_last,
                        char *stamp_out, size_t stamp_cap)
{
    const sp_node *d;
    const char *stamp;
    int count;

    if (stamp_out && stamp_cap > 0) {
        stamp_out[0] = '\0';
    }
    if (!s) {
        return;
    }
    count = count_children(s, "urn:xmpp:delay", "delay");
    if (count != 1) {
        fprintf(stderr, "FAIL [%s]: %d delay children, want 1\n", label,
                count);
        g_failures++;
        return;
    }
    d = mdg_sp_child(s, "urn:xmpp:delay", "delay");
    check_name(label, d, "urn:xmpp:delay", "delay");
    check_attr(label, d, "from", want_from);
    stamp = d ? mdg_sp_attr(d, "stamp") : NULL;
    if (!delay_stamp_valid(stamp)) {
        fprintf(stderr, "FAIL [%s]: bad delay stamp '%s'\n", label,
                stamp ? stamp : "(absent)");
        g_failures++;
    } else if (stamp_out && stamp_cap > 0) {
        snprintf(stamp_out, stamp_cap, "%s", stamp);
    }
    if (d && d->child_count != 0) {
        fprintf(stderr, "FAIL [%s]: delay has %lu children, want 0\n", label,
                (unsigned long)d->child_count);
        g_failures++;
    }
    if (require_last && s->child_count > 0) {
        const sp_node *last = &s->children[s->child_count - 1];

        if (!last->local || strcmp(last->local, "delay") != 0 || !last->ns ||
            strcmp(last->ns, "urn:xmpp:delay") != 0) {
            fprintf(stderr, "FAIL [%s]: delay is not the last child\n", label);
            g_failures++;
        }
    }
}

static sp_node *expect_message(mdg_tc *tc, const char *label, int timeout_ms,
                               const char *from, const char *to,
                               const char *type, const char *id)
{
    sp_node *s = collect_stanza(tc, label, timeout_ms);

    if (!s) {
        return NULL;
    }
    check_name(label, s, "jabber:client", "message");
    check_attr(label, s, "from", from);
    check_attr(label, s, "to", to);
    check_attr(label, s, "type", type);
    check_attr(label, s, "id", id);
    return s;
}

static void expect_message_error(mdg_tc *tc, const char *label,
                                 int timeout_ms, const char *err_type,
                                 const char *condition, const char *from,
                                 const char *to, const char *id)
{
    sp_node *s = expect_message(tc, label, timeout_ms, from, to, "error", id);
    const sp_node *err;
    const sp_node *cond;

    if (!s) {
        return;
    }
    if (s->child_count != 1) {
        fprintf(stderr, "FAIL [%s]: error message has %lu children, want 1\n",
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
    check_name(label, cond, STANZAS_NS, condition);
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

static void expect_presence_priority(mdg_tc *tc, const char *label,
                                     int timeout_ms, const char *from,
                                     const char *to, const char *priority)
{
    sp_node *s = expect_presence(tc, label, timeout_ms, NULL, from, to, NULL);

    if (s) {
        check_child_text(label, s, "jabber:client", "priority", priority);
    }
    mdg_tc_stanza_free(s);
}

/* Collects stanzas until a message arrives, ignoring presence/iq stanzas.
 * Fails after timeout_ms or when the connection ends. */
static sp_node *wait_for_message(mdg_tc *tc, const char *label, int timeout_ms)
{
    uint64_t deadline;
    sp_node *s = NULL;

    if (!tc) {
        fprintf(stderr, "FAIL [%s]: no client\n", label);
        g_failures++;
        return NULL;
    }
    deadline = xp_wall_ms() + (uint64_t)timeout_ms;
    for (;;) {
        uint64_t now = xp_wall_ms();
        int r;

        if (now >= deadline) {
            fprintf(stderr, "FAIL [%s]: timed out waiting for message\n",
                    label);
            g_failures++;
            return NULL;
        }
        r = mdg_tc_collect_stanza(tc, (int)(deadline - now), &s);
        if (r == 0) {
            fprintf(stderr, "FAIL [%s]: timed out waiting for message\n",
                    label);
            g_failures++;
            return NULL;
        }
        if (r < 0) {
            fprintf(stderr, "FAIL [%s]: connection ended waiting for message\n",
                    label);
            g_failures++;
            return NULL;
        }
        if (s && s->local && strcmp(s->local, "message") == 0) {
            return s;
        }
        mdg_tc_stanza_free(s);
        s = NULL;
    }
}

/* Consumes stanzas for timeout_ms (draining presence/iq) and fails if any
 * message stanza arrives. */
static void expect_no_message(mdg_tc *tc, const char *label, int timeout_ms)
{
    uint64_t deadline;

    if (!tc) {
        fprintf(stderr, "FAIL [%s]: no client\n", label);
        g_failures++;
        return;
    }
    deadline = xp_wall_ms() + (uint64_t)timeout_ms;
    for (;;) {
        uint64_t now = xp_wall_ms();
        sp_node *s = NULL;
        int r;

        if (now >= deadline) {
            return;
        }
        r = mdg_tc_collect_stanza(tc, (int)(deadline - now), &s);
        if (r == 0) {
            return;
        }
        if (r < 0) {
            fprintf(stderr,
                    "FAIL [%s]: connection ended while expecting no message\n",
                    label);
            g_failures++;
            return;
        }
        if (s && s->local && strcmp(s->local, "message") == 0) {
            fprintf(stderr,
                    "FAIL [%s]: unexpected message id='%s' from='%s' to='%s'\n",
                    label, attr_or_absent(s, "id"), attr_or_absent(s, "from"),
                    attr_or_absent(s, "to"));
            g_failures++;
        }
        mdg_tc_stanza_free(s);
    }
}

/* Reads up to 50 archive rows for one or two archives from the server's DB on
 * disk. The server must be stopped so the persistence lock is free. */
static int disk_read_archives(const char *archive1, xmp_archive_page *page1,
                              const char *archive2, xmp_archive_page *page2)
{
    xmp_persistence *store = NULL;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_archive_query q;
    xmp_status st;

    memset(page1, 0, sizeof *page1);
    if (page2) {
        memset(page2, 0, sizeof *page2);
    }
    memset(&q, 0, sizeof q);
    q.limit = 50;

    xmp_error_clear(&err);
    st = xmp_sqlite_open(g_madrigal_db, &store, &err);
    if (st != XMP_OK || !store) {
        fprintf(stderr, "FAIL: xmp_sqlite_open(%s) status %d\n", g_madrigal_db,
                (int)st);
        g_failures++;
        if (store) {
            xmp_close(store);
        }
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_read_begin(store, &tx, &err);
    if (st != XMP_OK || !tx) {
        fprintf(stderr, "FAIL: xmp_read_begin status %d\n", (int)st);
        g_failures++;
        if (tx) {
            xmp_rollback(tx);
        }
        xmp_close(store);
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_page(tx, archive1, &q, page1, &err);
    if (st == XMP_OK && archive2 && page2) {
        xmp_error_clear(&err);
        st = xmp_page(tx, archive2, &q, page2, &err);
    }
    xmp_rollback(tx);
    xmp_close(store);
    if (st != XMP_OK) {
        fprintf(stderr, "FAIL: xmp_page status %d\n", (int)st);
        g_failures++;
        xmp_archive_page_free(page1);
        memset(page1, 0, sizeof *page1);
        if (page2) {
            xmp_archive_page_free(page2);
            memset(page2, 0, sizeof *page2);
        }
        return -1;
    }
    return 0;
}

static sp_node *parse_blob(const char *label, const xmp_archived_message *row)
{
    sp_node *t = NULL;

    if (!row->stanza.data || row->stanza.len == 0) {
        fprintf(stderr, "FAIL [%s]: empty stanza blob\n", label);
        g_failures++;
        return NULL;
    }
    if (mdg_sp_parse_stanza(row->stanza.data, row->stanza.len, &t) !=
            MDG_SG_OK ||
        !t) {
        fprintf(stderr, "FAIL [%s]: stanza blob did not parse\n", label);
        g_failures++;
        mdg_sp_free(t);
        return NULL;
    }
    return t;
}

/* ---- Seeded offline queue helpers -------------------------------------- */

#define SEEDED_ROW_MAX 128

typedef struct {
    char uid[XMP_UID_BUF];
    char id[16];
    char body[32];
    int64_t ts;
} seeded_row;

/* Seeds count pending offline rows directly into bob's archive before the
 * server starts. Each stanza is a chat message from alice carrying a small
 * body plus a large padding extension so the stored blob size controls the
 * drain batch size. */
static int seed_offline_queue(unsigned count, size_t pad_len,
                              seeded_row *rows)
{
    xmp_persistence *store = NULL;
    xmp_txn *tx = NULL;
    xmp_error err;
    unsigned i;
    int ok = 0;

    if (count == 0 || count > SEEDED_ROW_MAX || !rows) {
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_sqlite_open(g_madrigal_db, &store, &err) != XMP_OK || !store) {
        fprintf(stderr, "FAIL: cannot seed %s (status %d)\n", g_madrigal_db,
                (int)err.code);
        g_failures++;
        if (store) {
            xmp_close(store);
        }
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_write_begin(store, &tx, &err) != XMP_OK || !tx) {
        fprintf(stderr, "FAIL: cannot begin seed transaction\n");
        g_failures++;
        xmp_close(store);
        return -1;
    }
    for (i = 0; i < count && ok == 0; i++) {
        xmp_new_message msg;
        xmp_append_result res;
        char *blob;
        size_t cap = 512u + pad_len + XMP_UID_BUF;
        int n;
        int tail;

        memset(&rows[i], 0, sizeof rows[i]);
        memset(&msg, 0, sizeof msg);
        memset(&res, 0, sizeof res);
        xmp_error_clear(&err);
        if (xmp_new_uid(store, rows[i].uid, &err) != XMP_OK) {
            ok = -1;
            break;
        }
        snprintf(rows[i].id, sizeof rows[i].id, "q%03u", i);
        snprintf(rows[i].body, sizeof rows[i].body, "queued%03u", i);
        rows[i].ts = 1767225600000LL + (int64_t)i * 1000;
        blob = (char *)malloc(cap + 1);
        if (!blob) {
            ok = -1;
            break;
        }
        n = snprintf(blob, cap + 1,
                     "<message xmlns='jabber:client'"
                     " from='alice@example.test/r1' to='bob@example.test'"
                     " type='chat' id='%s'><body>%s</body>"
                     "<x xmlns='urn:test:pad'>",
                     rows[i].id, rows[i].body);
        if (n < 0 || (size_t)n + pad_len + XMP_UID_BUF + 128 > cap) {
            free(blob);
            ok = -1;
            break;
        }
        memset(blob + n, 'p', pad_len);
        n += (int)pad_len;
        tail = snprintf(blob + n, cap + 1 - (size_t)n,
                        "</x><stanza-id xmlns='urn:xmpp:sid:0' id='%s'"
                        " by='bob@example.test'/></message>",
                        rows[i].uid);
        if (tail < 0 || (size_t)tail >= cap + 1 - (size_t)n) {
            free(blob);
            ok = -1;
            break;
        }
        msg.kind = XMP_KIND_CHAT;
        msg.with_jid = "alice@example.test";
        msg.ts = rows[i].ts;
        msg.stanza.data = (const uint8_t *)blob;
        msg.stanza.len = (size_t)n + (size_t)tail;
        msg.body = rows[i].body;
        msg.mirror_of = NULL;
        msg.offline = true;
        xmp_error_clear(&err);
        if (xmp_append(tx, "bob@example.test", rows[i].uid, &msg, &res,
                       &err) != XMP_OK ||
            !res.stored) {
            free(blob);
            ok = -1;
            break;
        }
        free(blob);
    }
    if (ok == 0) {
        xmp_error_clear(&err);
        if (xmp_commit(tx, &err) != XMP_OK) {
            ok = -1;
        }
        tx = NULL;
    } else if (tx) {
        xmp_rollback(tx);
    }
    xmp_close(store);
    if (ok != 0) {
        fprintf(stderr, "FAIL: cannot seed offline queue rows\n");
        g_failures++;
    }
    return ok;
}

static void expected_delay_stamp(unsigned index, char *out, size_t cap)
{
    snprintf(out, cap, "2026-01-01T00:%02u:%02uZ", index / 60u,
             index % 60u);
}

static void check_seeded_message(const char *label, sp_node *s,
                                 const seeded_row *row, unsigned index)
{
    char sid[128];
    char stamp[32];
    char want_stamp[32];

    check_name(label, s, "jabber:client", "message");
    check_attr(label, s, "from", "alice@example.test/r1");
    check_attr(label, s, "to", "bob@example.test");
    check_attr(label, s, "type", "chat");
    check_attr(label, s, "id", row->id);
    check_body(label, s, row->body);
    check_stanza_id(label, s, "bob@example.test", 0, sid, sizeof sid);
    check_str_field(label, "stanza-id id", sid, row->uid);
    check_delay(label, s, "example.test", 1, stamp, sizeof stamp);
    expected_delay_stamp(index, want_stamp, sizeof want_stamp);
    check_str_field(label, "delay stamp", stamp, want_stamp);
}

/* Drains stanzas from tc until quiet_ms passes without a new stanza. Each
 * message must be the next queued row in order; non-message stanzas are
 * ignored. */
static void collect_prefix_until_quiet(mdg_tc *tc, const char *label,
                                       const seeded_row *rows, size_t total,
                                       int quiet_ms, size_t *count_out)
{
    size_t got = 0;

    for (;;) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, quiet_ms, &s);

        if (r == 0) {
            break;
        }
        if (r < 0) {
            fprintf(stderr, "FAIL [%s]: connection ended while draining\n",
                    label);
            g_failures++;
            break;
        }
        if (s && s->local && strcmp(s->local, "message") == 0) {
            if (got >= total) {
                fprintf(stderr, "FAIL [%s]: unexpected extra message\n",
                        label);
                g_failures++;
            } else {
                check_seeded_message(label, s, &rows[got], (unsigned)got);
            }
            got++;
        }
        mdg_tc_stanza_free(s);
    }
    *count_out = got;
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

                send_rich_chat(a, "alice rich chat");
                s = expect_message(b, "bob receives rich chat", 3000,
                                   "alice@example.test/r1",
                                   "bob@example.test", "chat", "m1");
                if (s) {
                    size_t i;
                    int bodies = 0;
                    int saw_en = 0;
                    int saw_fr = 0;
                    int saw_x = 0;

                    if (s->child_count != 4) {
                        fprintf(stderr,
                                "FAIL [bob receives rich chat]: %lu children, "
                                "want 4\n",
                                (unsigned long)s->child_count);
                        g_failures++;
                    }
                    for (i = 0; i < s->child_count; i++) {
                        const sp_node *c = &s->children[i];
                        const char *cns = c->ns ? c->ns : "";

                        if (strcmp(cns, "jabber:client") == 0 && c->local &&
                            strcmp(c->local, "body") == 0) {
                            const char *lang = attr_in_ns(c, XML_NS, "lang");

                            bodies++;
                            if (c->text && strcmp(c->text, "hello") == 0 &&
                                lang && strcmp(lang, "en") == 0) {
                                saw_en = 1;
                            }
                            if (c->text && strcmp(c->text, "bonjour") == 0 &&
                                lang && strcmp(lang, "fr") == 0) {
                                saw_fr = 1;
                            }
                        } else if (strcmp(cns, "urn:test:ext") == 0 &&
                                   c->local && strcmp(c->local, "x") == 0) {
                            if (c->text && strcmp(c->text, "keep") == 0) {
                                saw_x = 1;
                            }
                        }
                    }
                    if (bodies != 2 || !saw_en || !saw_fr || !saw_x) {
                        fprintf(stderr,
                                "FAIL [bob receives rich chat]: bodies=%d "
                                "en=%d fr=%d x=%d\n",
                                bodies, saw_en, saw_fr, saw_x);
                        g_failures++;
                    }
                    check_stanza_id("bob receives rich chat", s,
                                    "bob@example.test", 1, NULL, 0);
                }
                mdg_tc_stanza_free(s);

                expect_no_stanza(b, "bob gets no duplicate rich chat", 200);
                expect_no_stanza(a, "alice gets no message echo", 200);

                send_message(b, "bob reply", "chat", "m2",
                             "alice@example.test", "hi alice");
                s = expect_message(a, "alice receives reply", 3000,
                                   "bob@example.test/r1", "alice@example.test",
                                   "chat", "m2");
                if (s) {
                    check_body("alice receives reply", s, "hi alice");
                    check_stanza_id("alice receives reply", s,
                                    "alice@example.test", 1, NULL, 0);
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(b, "bob gets no reply echo", 200);

                /* Body-bearing normal to a bare available target is
                 * delivered with the recipient stanza-id. */
                send_message(a, "alice normal", "normal", "n1",
                             "bob@example.test", "normal body");
                s = expect_message(b, "bob receives normal", 3000,
                                   "alice@example.test/r1",
                                   "bob@example.test", "normal", "n1");
                if (s) {
                    check_body("bob receives normal", s, "normal body");
                    check_stanza_id("bob receives normal", s,
                                    "bob@example.test", 1, NULL, 0);
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(a, "alice gets no normal echo", 200);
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

/* ---- Scenario 2: priority ties and full-JID targets -------------------- */

static void test_priority_ties_and_full_targets(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b1 = NULL;
    mdg_tc *b2 = NULL;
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
            b1 = new_client(loop);
            b2 = new_client(loop);
            if (a && b1 && b2 &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1") == 0 &&
                expect_ready(b1, "bob r1", 5000) == 0 &&
                client_connect(b2, "127.0.0.1", v4, "bob", "bobpw", "r2",
                               "bob r2") == 0 &&
                expect_ready(b2, "bob r2", 5000) == 0) {
                sp_node *s;

                send_presence(a, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a, "alice own echo", 3000, NULL,
                                       "alice@example.test/r1",
                                       "alice@example.test/r1", NULL);

                send_presence(b1, "bob r1 initial", NULL, NULL, NULL, NULL,
                              NULL, NULL, "10");
                expect_presence_priority(b1, "bob r1 own echo", 3000,
                                         "bob@example.test/r1",
                                         "bob@example.test/r1", "10");

                send_presence(b2, "bob r2 initial", NULL, NULL, NULL, NULL,
                              NULL, NULL, "10");
                expect_presence_priority(b2, "bob r2 sees r1", 3000,
                                         "bob@example.test/r1",
                                         "bob@example.test/r2", "10");
                expect_presence_priority(b2, "bob r2 own echo", 3000,
                                         "bob@example.test/r2",
                                         "bob@example.test/r2", "10");
                expect_presence_priority(b1, "bob r1 sees r2", 3000,
                                         "bob@example.test/r2",
                                         "bob@example.test/r1", "10");

                /* Tie at maximum priority: both resources receive a copy and
                 * the body-less message is not archived. */
                send_message_no_body(a, "tie chat", "chat", "nb1",
                                     "bob@example.test");
                s = expect_message(b1, "bob r1 tie copy", 3000,
                                   "alice@example.test/r1",
                                   "bob@example.test", "chat", "nb1");
                if (s) {
                    check_no_children("bob r1 tie copy", s);
                }
                mdg_tc_stanza_free(s);
                s = expect_message(b2, "bob r2 tie copy", 3000,
                                   "alice@example.test/r1",
                                   "bob@example.test", "chat", "nb1");
                if (s) {
                    check_no_children("bob r2 tie copy", s);
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(a, "alice no echo for tie chat", 200);

                /* r1 drops to priority 5: both resources see the update. */
                send_presence(b1, "bob r1 lower priority", NULL, NULL, NULL,
                              NULL, NULL, NULL, "5");
                expect_presence_priority(b1, "bob r1 update echo", 3000,
                                         "bob@example.test/r1",
                                         "bob@example.test/r1", "5");
                expect_presence_priority(b2, "bob r2 sees update", 3000,
                                         "bob@example.test/r1",
                                         "bob@example.test/r2", "5");

                send_message_no_body(a, "most chat", "chat", "nb2",
                                     "bob@example.test");
                s = expect_message(b2, "bob r2 gets most chat", 3000,
                                   "alice@example.test/r1",
                                   "bob@example.test", "chat", "nb2");
                if (s) {
                    check_no_children("bob r2 gets most chat", s);
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(b1, "bob r1 lower priority skipped", 250);

                /* Full JID to r1 delivers even though r1 is lower priority. */
                send_message_no_body(a, "full r1 chat", "chat", "f1",
                                     "bob@example.test/r1");
                s = expect_message(b1, "bob r1 full target", 3000,
                                   "alice@example.test/r1",
                                   "bob@example.test/r1", "chat", "f1");
                if (s) {
                    check_no_children("bob r1 full target", s);
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(b2, "bob r2 no copy for full r1", 250);

                /* Full-JID ghost normal (and body-less) is dropped silently. */
                send_message_no_body(a, "ghost normal", "normal", "f2",
                                     "bob@example.test/ghost");
                expect_no_stanza(b1, "bob r1 ghost normal silent", 250);
                expect_no_stanza(b2, "bob r2 ghost normal silent", 250);

                /* Full-JID ghost body-bearing chat falls back to most (r2). */
                send_message(a, "ghost body chat", "chat", "f3",
                             "bob@example.test/ghost", "fallback");
                s = expect_message(b2, "bob r2 gets full chat fallback", 3000,
                                   "alice@example.test/r1",
                                   "bob@example.test/ghost", "chat", "f3");
                if (s) {
                    check_body("bob r2 gets full chat fallback", s,
                               "fallback");
                    check_stanza_id("bob r2 gets full chat fallback", s,
                                    "bob@example.test", 1, NULL, 0);
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(b1, "bob r1 no fallback copy", 250);
                expect_no_stanza(a, "alice no echo for fallback", 150);

                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b1));
                CHECK(mdg_tc_is_ready(b2));
                CHECK(!mdg_tc_had_error(a));
                CHECK(!mdg_tc_had_error(b1));
                CHECK(!mdg_tc_had_error(b2));
            }
        }
    }
    mdg_tc_destroy(b2);
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "priority ties scenario");
    dump_log_if_failed("priority ties", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 3: full-JID delivery before initial presence ------------- */

static void test_full_jid_before_initial_presence(void)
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

                /* Bob is active but never sent presence: full JID still
                 * delivers. */
                send_message(a, "alice pre-presence chat", "chat", "pre1",
                             "bob@example.test/r1", "early");
                s = expect_message(b, "bob gets full jid before presence",
                                   3000, "alice@example.test/r1",
                                   "bob@example.test/r1", "chat", "pre1");
                if (s) {
                    check_body("bob gets full jid before presence", s,
                               "early");
                    check_stanza_id("bob gets full jid before presence", s,
                                    "bob@example.test", 1, NULL, 0);
                }
                mdg_tc_stanza_free(s);

                send_presence(b, "bob initial presence", NULL, NULL, NULL,
                              NULL, NULL, NULL, NULL);
                expect_simple_presence(b, "bob own echo", 3000, NULL,
                                       "bob@example.test/r1",
                                       "bob@example.test/r1", NULL);

                send_message(a, "alice post-presence chat", "chat", "post1",
                             "bob@example.test", "later");
                s = expect_message(b, "bob gets bare chat after presence",
                                   3000, "alice@example.test/r1",
                                   "bob@example.test", "chat", "post1");
                if (s) {
                    check_body("bob gets bare chat after presence", s,
                               "later");
                    check_stanza_id("bob gets bare chat after presence", s,
                                    "bob@example.test", 1, NULL, 0);
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(b, "bob no extra stanzas", 200);
                expect_no_stanza(a, "alice no echo", 150);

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
    stop_server(&child, "full jid before presence scenario");
    dump_log_if_failed("full jid before presence", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 4: offline delivery on initial presence ------------------ */

static void test_offline_delivery_on_initial_presence(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b1 = NULL;
    mdg_tc *b2 = NULL;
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
            b1 = new_client(loop);
            b2 = new_client(loop);
            if (a && b1 && b2 &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1") == 0 &&
                expect_ready(b1, "bob r1", 5000) == 0 &&
                client_connect(b2, "127.0.0.1", v4, "bob", "bobpw", "r2",
                               "bob r2") == 0 &&
                expect_ready(b2, "bob r2", 5000) == 0) {
                sp_node *s;
                char uid[128];

                send_presence(a, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a, "alice own echo", 3000, NULL,
                                       "alice@example.test/r1",
                                       "alice@example.test/r1", NULL);

                send_message(a, "alice offline chat", "chat", "off1",
                             "bob@example.test", "stored");
                expect_no_stanza(a, "alice no error or echo for offline",
                                 250);

                /* Bob is connected but has not sent initial presence. */
                expect_no_stanza(b1, "bob no message before presence", 250);

                send_presence(b1, "bob initial presence", NULL, NULL, NULL,
                              NULL, NULL, NULL, NULL);
                s = wait_for_message(b1,
                                     "bob receives offline at initial presence",
                                     3000);
                if (s) {
                    check_name("bob receives offline", s, "jabber:client",
                               "message");
                    check_attr("bob receives offline", s, "from",
                               "alice@example.test/r1");
                    check_attr("bob receives offline", s, "to",
                               "bob@example.test");
                    check_attr("bob receives offline", s, "type", "chat");
                    check_attr("bob receives offline", s, "id", "off1");
                    check_body("bob receives offline", s, "stored");
                    check_stanza_id("bob receives offline", s,
                                    "bob@example.test", 0, uid,
                                    sizeof uid);
                    CHECK(uid[0] != '\0');
                    check_delay("bob receives offline", s, "example.test", 1,
                                NULL, 0);
                }
                mdg_tc_stanza_free(s);

                /* A second resource becoming available gets no replay. */
                send_presence(b2, "bob r2 initial presence", NULL, NULL, NULL,
                              NULL, NULL, NULL, NULL);
                expect_no_message(b2, "bob r2 no replay of off1", 400);
                expect_no_message(b1, "bob r1 no duplicate of off1", 300);

                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b1));
                CHECK(mdg_tc_is_ready(b2));
                CHECK(!mdg_tc_had_error(a));
                CHECK(!mdg_tc_had_error(b1));
                CHECK(!mdg_tc_had_error(b2));
            }
        }
    }
    mdg_tc_destroy(b2);
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "offline delivery scenario");
    dump_log_if_failed("offline delivery", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 5: negative-priority initial presence does not drain ----- */

static void test_negative_initial_presence_no_drain(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b1 = NULL;
    mdg_tc *b2 = NULL;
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
            b1 = new_client(loop);
            b2 = new_client(loop);
            if (a && b1 && b2 &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0 &&
                client_connect(b1, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1") == 0 &&
                expect_ready(b1, "bob r1", 5000) == 0 &&
                client_connect(b2, "127.0.0.1", v4, "bob", "bobpw", "r2",
                               "bob r2") == 0 &&
                expect_ready(b2, "bob r2", 5000) == 0) {
                sp_node *s;

                send_presence(a, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a, "alice own echo", 3000, NULL,
                                       "alice@example.test/r1",
                                       "alice@example.test/r1", NULL);

                send_message(a, "alice offline chat", "chat", "off2",
                             "bob@example.test", "queued");
                expect_no_stanza(a, "alice no error or echo for offline",
                                 250);

                send_presence(b1, "bob r1 negative presence", NULL, NULL,
                              NULL, NULL, NULL, NULL, "-1");
                expect_presence_priority(b1, "bob r1 negative echo", 3000,
                                         "bob@example.test/r1",
                                         "bob@example.test/r1", "-1");
                expect_no_message(b1, "bob r1 negative priority no drain",
                                  350);

                send_presence(b2, "bob r2 normal presence", NULL, NULL, NULL,
                              NULL, NULL, NULL, NULL);
                s = wait_for_message(b2, "bob r2 receives off2", 3000);
                if (s) {
                    check_name("bob r2 receives off2", s, "jabber:client",
                               "message");
                    check_attr("bob r2 receives off2", s, "from",
                               "alice@example.test/r1");
                    check_attr("bob r2 receives off2", s, "to",
                               "bob@example.test");
                    check_attr("bob r2 receives off2", s, "type", "chat");
                    check_attr("bob r2 receives off2", s, "id", "off2");
                    check_body("bob r2 receives off2", s, "queued");
                    check_stanza_id("bob r2 receives off2", s,
                                    "bob@example.test", 0, NULL, 0);
                    check_delay("bob r2 receives off2", s, "example.test", 1,
                                NULL, 0);
                }
                mdg_tc_stanza_free(s);
                expect_no_message(b1, "bob r1 gets no copy of off2", 250);

                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b1));
                CHECK(mdg_tc_is_ready(b2));
                CHECK(!mdg_tc_had_error(a));
                CHECK(!mdg_tc_had_error(b1));
                CHECK(!mdg_tc_had_error(b2));
            }
        }
    }
    mdg_tc_destroy(b2);
    mdg_tc_destroy(b1);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "negative priority scenario");
    dump_log_if_failed("negative priority", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 6: offline message survives server restart --------------- */

static void test_offline_survives_restart(void)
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
            if (a &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0) {
                send_presence(a, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a, "alice own echo", 3000, NULL,
                                       "alice@example.test/r1",
                                       "alice@example.test/r1", NULL);
                send_message(a, "alice offline chat", "chat", "off3",
                             "bob@example.test", "durable");
                expect_no_stanza(a, "alice no error for offline", 250);
            }
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "restart first server");
        memset(&child, 0, sizeof child);

        if (start_server(&child, &v4, &v6) == 0) {
            loop = xp_io_create();
            CHECK(loop != NULL);
            if (loop) {
                b = new_client(loop);
                if (b &&
                    client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "r1",
                                   "bob r1") == 0 &&
                    expect_ready(b, "bob r1", 5000) == 0) {
                    sp_node *s;

                    expect_no_stanza(b, "bob no message before presence",
                                     250);
                    send_presence(b, "bob initial presence after restart",
                                  NULL, NULL, NULL, NULL, NULL, NULL, NULL);
                    s = wait_for_message(b,
                                         "bob receives off3 after restart",
                                         3000);
                    if (s) {
                        check_name("bob receives off3", s, "jabber:client",
                                   "message");
                        check_attr("bob receives off3", s, "from",
                                   "alice@example.test/r1");
                        check_attr("bob receives off3", s, "to",
                                   "bob@example.test");
                        check_attr("bob receives off3", s, "type", "chat");
                        check_attr("bob receives off3", s, "id", "off3");
                        check_body("bob receives off3", s, "durable");
                        check_stanza_id("bob receives off3", s,
                                        "bob@example.test", 0, NULL, 0);
                        check_delay("bob receives off3", s, "example.test", 1,
                                    NULL, 0);
                    }
                    mdg_tc_stanza_free(s);
                    CHECK(mdg_tc_is_ready(b));
                    CHECK(!mdg_tc_had_error(b));
                }
                mdg_tc_destroy(b);
                b = NULL;
                xp_io_destroy(loop);
                loop = NULL;
            }
            stop_server(&child, "restart second server");
            memset(&child, 0, sizeof child);

            {
                xmp_archive_page alice_pg;
                xmp_archive_page bob_pg;

                if (disk_read_archives("alice@example.test", &alice_pg,
                                       "bob@example.test", &bob_pg) == 0) {
                    CHECK(alice_pg.count == 1);
                    if (alice_pg.count == 1) {
                        sp_node *t;

                        check_str_field("alice archive after restart",
                                        "with_jid",
                                        alice_pg.items[0].with_jid,
                                        "bob@example.test");
                        check_str_field("alice archive after restart", "body",
                                        alice_pg.items[0].body, "durable");
                        t = parse_blob("alice archive after restart",
                                       &alice_pg.items[0]);
                        if (t) {
                            check_stanza_id("alice archive after restart",
                                            t, "alice@example.test", 1,
                                            NULL, 0);
                        }
                        mdg_sp_free(t);
                    }
                    CHECK(bob_pg.count == 1);
                    if (bob_pg.count == 1) {
                        sp_node *t;

                        check_str_field("bob archive after restart",
                                        "with_jid",
                                        bob_pg.items[0].with_jid,
                                        "alice@example.test");
                        check_str_field("bob archive after restart", "body",
                                        bob_pg.items[0].body, "durable");
                        t = parse_blob("bob archive after restart",
                                       &bob_pg.items[0]);
                        if (t) {
                            check_stanza_id("bob archive after restart", t,
                                            "bob@example.test", 1, NULL, 0);
                        }
                        mdg_sp_free(t);
                    }
                    xmp_archive_page_free(&alice_pg);
                    xmp_archive_page_free(&bob_pg);
                }
            }
        }
    }
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "offline restart cleanup");
    dump_log_if_failed("offline restart", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 7: message error responses ------------------------------- */

static void test_message_error_responses(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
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
            if (a &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0) {
                send_presence(a, "alice initial", NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL);
                expect_simple_presence(a, "alice own echo", 3000, NULL,
                                       "alice@example.test/r1",
                                       "alice@example.test/r1", NULL);

                send_message(a, "groupchat to bob", "groupchat", "g1",
                             "bob@example.test", "hi");
                expect_message_error(a, "groupchat error", 3000, "cancel",
                                     "service-unavailable",
                                     "bob@example.test",
                                     "alice@example.test/r1", "g1");

                send_message(a, "unknown account chat", "chat", "u1",
                             "ghost@example.test", "hi");
                expect_message_error(a, "unknown account error", 3000,
                                     "cancel", "service-unavailable",
                                     "ghost@example.test",
                                     "alice@example.test/r1", "u1");

                send_message(a, "remote chat", "chat", "r1", "x@example.net",
                             "hi");
                expect_message_error(a, "remote error", 3000, "cancel",
                                     "remote-server-not-found",
                                     "x@example.net",
                                     "alice@example.test/r1", "r1");

                send_message(a, "domain only chat", "chat", "d1",
                             "example.test", "hi");
                expect_message_error(a, "domain only error", 3000, "cancel",
                                     "service-unavailable", "example.test",
                                     "alice@example.test/r1", "d1");

                send_message_no_body(a, "headline to ghost", "headline", "h1",
                                     "ghost@example.test");
                expect_no_stanza(a, "headline to unknown silent", 300);

                CHECK(mdg_tc_is_ready(a));
                CHECK(!mdg_tc_had_error(a));
            }
        }
    }
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "message errors scenario");
    dump_log_if_failed("message errors", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 8: archive rows on disk ---------------------------------- */

static void test_archive_rows_on_disk(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    char wire_uid[128];

    memset(wire_uid, 0, sizeof wire_uid);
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

                send_message(a, "alice persisted chat", "chat", "p1",
                             "bob@example.test", "persisted");
                s = expect_message(b, "bob receives persisted", 3000,
                                   "alice@example.test/r1",
                                   "bob@example.test", "chat", "p1");
                if (s) {
                    check_body("bob receives persisted", s, "persisted");
                    check_stanza_id("bob receives persisted", s,
                                    "bob@example.test", 1, wire_uid,
                                    sizeof wire_uid);
                }
                mdg_tc_stanza_free(s);
                expect_no_stanza(a, "alice no echo for persisted", 200);
            }
            mdg_tc_destroy(b);
            b = NULL;
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "archive rows scenario");
        memset(&child, 0, sizeof child);

        {
            xmp_archive_page alice_pg;
            xmp_archive_page bob_pg;
            char alice_uid[128] = "";
            char bob_uid[128] = "";

            if (disk_read_archives("alice@example.test", &alice_pg,
                                   "bob@example.test", &bob_pg) == 0) {
                CHECK(alice_pg.count == 1);
                CHECK(bob_pg.count == 1);
                if (alice_pg.count == 1) {
                    sp_node *t;

                    check_str_field("alice archive row", "with_jid",
                                    alice_pg.items[0].with_jid,
                                    "bob@example.test");
                    check_str_field("alice archive row", "body",
                                    alice_pg.items[0].body, "persisted");
                    t = parse_blob("alice archive row", &alice_pg.items[0]);
                    if (t) {
                        check_name("alice archive row", t, "jabber:client",
                                   "message");
                        check_attr("alice archive row", t, "from",
                                   "alice@example.test/r1");
                        check_attr("alice archive row", t, "to",
                                   "bob@example.test");
                        check_attr("alice archive row", t, "id", "p1");
                        check_body("alice archive row", t, "persisted");
                        check_stanza_id("alice archive row", t,
                                        "alice@example.test", 1, alice_uid,
                                        sizeof alice_uid);
                    }
                    mdg_sp_free(t);
                }
                if (bob_pg.count == 1) {
                    sp_node *t;

                    check_str_field("bob archive row", "with_jid",
                                    bob_pg.items[0].with_jid,
                                    "alice@example.test");
                    check_str_field("bob archive row", "body",
                                    bob_pg.items[0].body, "persisted");
                    t = parse_blob("bob archive row", &bob_pg.items[0]);
                    if (t) {
                        check_name("bob archive row", t, "jabber:client",
                                   "message");
                        check_attr("bob archive row", t, "from",
                                   "alice@example.test/r1");
                        check_attr("bob archive row", t, "to",
                                   "bob@example.test");
                        check_attr("bob archive row", t, "id", "p1");
                        check_body("bob archive row", t, "persisted");
                        check_stanza_id("bob archive row", t,
                                        "bob@example.test", 1, bob_uid,
                                        sizeof bob_uid);
                    }
                    mdg_sp_free(t);
                    check_str_field("bob archive row", "stanza-id id", bob_uid,
                                    wire_uid);
                }
                CHECK(alice_uid[0] != '\0');
                CHECK(bob_uid[0] != '\0');
                CHECK(strcmp(alice_uid, bob_uid) != 0);
                xmp_archive_page_free(&alice_pg);
                xmp_archive_page_free(&bob_pg);
            }
        }
    }
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "archive rows cleanup");
    dump_log_if_failed("archive rows", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 9: unavailable mid-drain leaves pending rows for next ------ */

static void test_drain_stops_on_unavailable_with_pending_rows(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop1 = NULL;
    xp_io *loop2 = NULL;
    mdg_tc *r1 = NULL;
    mdg_tc *r2 = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    seeded_row rows[SEEDED_ROW_MAX];
    const unsigned total = 100;
    size_t r1_count = 0;
    size_t i;
    int logged = 0;
    int tries;

    memset(rows, 0, sizeof rows);
    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_accounts();
    /* ~2.4 MB of pending stanzas far exceeds the server's staging buffers
     * plus loopback socket buffering, so the paused resource cannot have
     * claimed the whole queue before it goes unavailable. */
    if (seed_offline_queue(total, 24000, rows) != 0) {
        mdg_test_remove_dir(g_dir);
        return;
    }
    if (start_server(&child, &v4, &v6) == 0) {
        loop1 = xp_io_create();
        loop2 = xp_io_create();
        CHECK(loop1 != NULL);
        CHECK(loop2 != NULL);
        if (loop1 && loop2) {
            r1 = new_client(loop1);
            r2 = new_client(loop2);
            if (r1 && r2) {
                mdg_tc_disable_stream_management(r1);
                mdg_tc_disable_stream_management(r2);
                if (client_connect(r1, "127.0.0.1", v4, "bob", "bobpw", "r1",
                                   "bob r1") == 0 &&
                    expect_ready(r1, "bob r1", 5000) == 0) {
                    /* Stop reading so the server drains only until its
                     * buffers reach the low-water mark. */
                    mdg_tc_set_read_paused(r1, 1);
                    send_presence(r1, "bob r1 initial", NULL, NULL, NULL,
                                  NULL, NULL, NULL, NULL);
                    expect_simple_presence(r1, "bob r1 own echo", 5000,
                                           NULL, "bob@example.test/r1",
                                           "bob@example.test/r1", NULL);

                    /* Turn unavailable while there are still pending rows,
                     * then pump only the client send path. */
                    send_presence(r1, "bob r1 unavailable", "unavailable",
                                  NULL, NULL, NULL, NULL, NULL, NULL);
                    for (tries = 0; tries < 1000 && !logged; tries++) {
                        if (mdg_tc_pump(r1, 5) != 0) {
                            break;
                        }
                        if (mdg_test_wait_log(
                                g_log,
                                "unavailable from bob@example.test/r1", 0) ==
                            1) {
                            logged = 1;
                        }
                    }
                    CHECK(logged != 0);

                    /* Resume reading: only batches already claimed before the
                     * unavailable must arrive; the server re-checks live
                     * presence before claiming another batch. */
                    mdg_tc_set_read_paused(r1, 0);
                    collect_prefix_until_quiet(r1, "bob r1 prefix", rows,
                                               total, 600, &r1_count);
                    CHECK(r1_count > 0);
                    CHECK(r1_count < total);
                    if (r1_count < total) {
                        if (client_connect(r2, "127.0.0.1", v4, "bob",
                                           "bobpw", "r2", "bob r2") == 0 &&
                            expect_ready(r2, "bob r2", 5000) == 0) {
                            send_presence(r2, "bob r2 initial", NULL, NULL,
                                          NULL, NULL, NULL, NULL, NULL);
                            for (i = r1_count; i < total; i++) {
                                char label[64];
                                sp_node *s;

                                snprintf(label, sizeof label,
                                         "bob r2 receives row %u",
                                         (unsigned)i);
                                s = wait_for_message(r2, label, 5000);
                                if (!s) {
                                    break;
                                }
                                check_seeded_message(label, s, &rows[i],
                                                     (unsigned)i);
                                mdg_tc_stanza_free(s);
                            }
                            expect_no_message(r2,
                                              "bob r2 no extra offline", 400);
                            expect_no_message(
                                r1, "bob r1 no further offline batches",
                                400);
                            CHECK(mdg_tc_is_ready(r1));
                            CHECK(mdg_tc_is_ready(r2));
                            CHECK(!mdg_tc_had_error(r1));
                            CHECK(!mdg_tc_had_error(r2));
                        }
                    }
                }
            }
        }
    }
    mdg_tc_destroy(r2);
    mdg_tc_destroy(r1);
    if (loop2) {
        xp_io_destroy(loop2);
    }
    if (loop1) {
        xp_io_destroy(loop1);
    }
    stop_server(&child, "drain stop scenario");
    dump_log_if_failed("drain stop", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 10: multi-batch drain pauses and resumes in order --------- */

static void test_offline_drain_pauses_and_resumes_across_batches(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *b = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    seeded_row rows[SEEDED_ROW_MAX];
    const unsigned total = 24;
    unsigned i;

    memset(rows, 0, sizeof rows);
    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_accounts();
    /* 16 items per batch and >16 KiB emitted per batch, so the 24-row queue
     * spans two batches and forces the low-water pause/resume path. */
    if (seed_offline_queue(total, 900, rows) != 0) {
        mdg_test_remove_dir(g_dir);
        return;
    }
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            b = new_client(loop);
            if (b &&
                client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1") == 0 &&
                expect_ready(b, "bob r1", 5000) == 0) {
                send_presence(b, "bob r1 initial", NULL, NULL, NULL, NULL,
                              NULL, NULL, NULL);
                for (i = 0; i < total; i++) {
                    char label[64];
                    sp_node *s;

                    snprintf(label, sizeof label,
                             "bob receives drained row %u", i);
                    s = wait_for_message(b, label, 5000);
                    if (!s) {
                        break;
                    }
                    check_seeded_message(label, s, &rows[i], i);
                    mdg_tc_stanza_free(s);
                }
                expect_no_message(b, "bob no extra drained rows", 400);
                CHECK(mdg_tc_is_ready(b));
                CHECK(!mdg_tc_had_error(b));
            }
        }
    }
    mdg_tc_destroy(b);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "drain batches scenario");
    dump_log_if_failed("drain batches", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_online_chat_delivery();
    test_priority_ties_and_full_targets();
    test_full_jid_before_initial_presence();
    test_offline_delivery_on_initial_presence();
    test_negative_initial_presence_no_drain();
    test_offline_survives_restart();
    test_message_error_responses();
    test_archive_rows_on_disk();
    test_drain_stops_on_unavailable_with_pending_rows();
    test_offline_drain_pauses_and_resumes_across_batches();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_message: all checks passed\n");
    return 0;
}
