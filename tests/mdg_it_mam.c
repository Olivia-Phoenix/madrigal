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
#define MAM_NS "urn:xmpp:mam:2"
#define RSM_NS "http://jabber.org/protocol/rsm"
#define FWD_NS "urn:xmpp:forward:0"
#define DELAY_NS "urn:xmpp:delay"
#define SID_NS "urn:xmpp:sid:0"
#define FORM_TYPE_FIELD                                                       \
    "<field var='FORM_TYPE' type='hidden'><value>urn:xmpp:mam:2</value>"      \
    "</field>"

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

static int seed_mam_accounts(xa_db *db, void *ctx)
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
    if (mdg_test_template_auth_copy("mam-it", g_db, seed_mam_accounts,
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

/* ---- outbound stanza builders ------------------------------------------- */

static void send_presence(mdg_tc *tc, const char *label, const char *priority)
{
    sg_attr attrs[2];
    sg_node kids[1];
    sg_node p;
    size_t na = 0;
    size_t nk = 0;

    memset(attrs, 0, sizeof attrs);
    memset(kids, 0, sizeof kids);
    (void)attrs;
    if (priority) {
        kids[nk].ns = "jabber:client";
        kids[nk].local = "priority";
        kids[nk].text = priority;
        nk++;
    }
    memset(&p, 0, sizeof p);
    p.ns = "jabber:client";
    p.local = "presence";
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

static void send_message(mdg_tc *tc, const char *label, const char *id,
                         const char *to, const char *body)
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
    if (mdg_tc_send_stanza(tc, &msg) != 0) {
        fprintf(stderr, "FAIL [%s]: send failed\n", label);
        g_failures++;
    }
}

/* Parse one raw stanza (no xmlns attribute needed) and send it. */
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

/* ---- inbound stanza inspection ------------------------------------------ */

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

static void expect_own_presence_echo(mdg_tc *tc, const char *label,
                                     const char *full_jid)
{
    sp_node *s = collect_stanza(tc, label, 3000);

    if (!s) {
        return;
    }
    check_name(label, s, "jabber:client", "presence");
    check_attr(label, s, "type", NULL);
    check_attr(label, s, "from", full_jid);
    check_attr(label, s, "to", full_jid);
    mdg_tc_stanza_free(s);
}

static void check_delivered_message(const char *label, const sp_node *s,
                                    const char *id, const char *body)
{
    const sp_node *b;

    check_name(label, s, "jabber:client", "message");
    check_attr(label, s, "type", "chat");
    check_attr(label, s, "id", id);
    b = sp_find_child(s, "jabber:client", "body");
    if (!b || !b->text || strcmp(b->text, body) != 0) {
        fprintf(stderr, "FAIL [%s]: body mismatch\n", label);
        g_failures++;
    }
}

/* ---- MAM response collection -------------------------------------------- */

typedef struct {
    sp_node *results[32];
    size_t count;
    sp_node *fin_iq;
} mam_response;

static void mam_response_free(mam_response *r)
{
    size_t i;

    for (i = 0; i < r->count; i++) {
        mdg_tc_stanza_free(r->results[i]);
    }
    mdg_tc_stanza_free(r->fin_iq);
    memset(r, 0, sizeof *r);
}

/* Collect top-level <message> results until the IQ with iq_id arrives. */
static void mam_collect(mdg_tc *tc, const char *label, const char *iq_id,
                        mam_response *r)
{
    memset(r, 0, sizeof *r);
    for (;;) {
        sp_node *s = collect_stanza(tc, label, 4000);

        if (!s) {
            return;
        }
        if (s->local && strcmp(s->local, "message") == 0) {
            if (r->count < 32) {
                r->results[r->count++] = s;
            } else {
                mdg_tc_stanza_free(s);
            }
            continue;
        }
        if (s->local && strcmp(s->local, "iq") == 0 && mdg_sp_attr(s, "id") &&
            strcmp(mdg_sp_attr(s, "id"), iq_id) == 0) {
            r->fin_iq = s;
            return;
        }
        fprintf(stderr, "FAIL [%s]: unexpected stanza {%s}%s\n", label,
                s->ns ? s->ns : "", s->local ? s->local : "");
        g_failures++;
        mdg_tc_stanza_free(s);
    }
}

static const char *mam_result_id(const sp_node *msg)
{
    const sp_node *res = sp_find_child(msg, MAM_NS, "result");

    return res ? mdg_sp_attr(res, "id") : NULL;
}

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, cap, "%s", src);
}

static void check_mam_result(const char *label, const sp_node *msg,
                             const char *archive_bare,
                             const char *requester_full,
                             const char *queryid, const char *body)
{
    const sp_node *res;
    const sp_node *fwd;
    const sp_node *delay;
    const sp_node *inner;
    const sp_node *sid;
    const sp_node *b;
    const char *rid;

    check_name(label, msg, "jabber:client", "message");
    check_attr(label, msg, "from", archive_bare);
    check_attr(label, msg, "to", requester_full);
    check_attr(label, msg, "type", NULL);
    res = sp_find_child(msg, MAM_NS, "result");
    check_name(label, res, MAM_NS, "result");
    if (!res) {
        return;
    }
    rid = mdg_sp_attr(res, "id");
    if (!rid || rid[0] == '\0') {
        fprintf(stderr, "FAIL [%s]: result id missing\n", label);
        g_failures++;
    }
    check_attr(label, res, "queryid", queryid);
    fwd = sp_find_child(res, FWD_NS, "forwarded");
    check_name(label, fwd, FWD_NS, "forwarded");
    if (!fwd) {
        return;
    }
    delay = sp_find_child(fwd, DELAY_NS, "delay");
    check_name(label, delay, DELAY_NS, "delay");
    if (delay) {
        const char *stamp = mdg_sp_attr(delay, "stamp");

        if (!stamp || strlen(stamp) != 20 || stamp[19] != 'Z') {
            fprintf(stderr, "FAIL [%s]: bad delay stamp '%s'\n", label,
                    stamp ? stamp : "(absent)");
            g_failures++;
        }
    }
    inner = sp_find_child(fwd, "jabber:client", "message");
    check_name(label, inner, "jabber:client", "message");
    if (inner) {
        if (body) {
            b = sp_find_child(inner, "jabber:client", "body");

            if (!b || !b->text || strcmp(b->text, body) != 0) {
                fprintf(stderr, "FAIL [%s]: forwarded body mismatch\n", label);
                g_failures++;
            }
        }
        sid = sp_find_child(inner, SID_NS, "stanza-id");
        check_name(label, sid, SID_NS, "stanza-id");
        if (sid && rid) {
            check_attr(label, sid, "id", rid);
            check_attr(label, sid, "by", archive_bare);
        }
    }
}

static const sp_node *get_fin(const sp_node *iq)
{
    return sp_find_child(iq, MAM_NS, "fin");
}

static const sp_node *get_fin_set(const sp_node *iq)
{
    const sp_node *fin = get_fin(iq);

    return fin ? sp_find_child(fin, RSM_NS, "set") : NULL;
}

static const char *fin_text(const sp_node *iq, const char *local)
{
    const sp_node *set = get_fin_set(iq);
    const sp_node *e = set ? sp_find_child(set, RSM_NS, local) : NULL;

    return e ? e->text : NULL;
}

static void check_fin_iq(const char *label, const sp_node *iq,
                         const char *iq_id, const char *archive_bare,
                         const char *requester_full, const char *queryid,
                         int complete)
{
    const sp_node *fin;
    const sp_node *set;

    check_name(label, iq, "jabber:client", "iq");
    check_attr(label, iq, "type", "result");
    check_attr(label, iq, "id", iq_id);
    check_attr(label, iq, "from", archive_bare);
    check_attr(label, iq, "to", requester_full);
    fin = get_fin(iq);
    check_name(label, fin, MAM_NS, "fin");
    if (!fin) {
        return;
    }
    if (complete == 1) {
        check_attr(label, fin, "complete", "true");
    } else {
        check_attr(label, fin, "complete", NULL);
    }
    check_attr(label, fin, "queryid", queryid);
    set = get_fin_set(iq);
    check_name(label, set, RSM_NS, "set");
    if (set) {
        const sp_node *cnt = sp_find_child(set, RSM_NS, "count");

        if (cnt) {
            fprintf(stderr, "FAIL [%s]: RSM count present\n", label);
            g_failures++;
        }
    }
}

static void check_iq_error(const char *label, const sp_node *iq,
                           const char *iq_id, const char *err_type,
                           const char *condition, const char *from,
                           const char *to)
{
    const sp_node *err;
    const sp_node *cond;

    check_name(label, iq, "jabber:client", "iq");
    check_attr(label, iq, "type", "error");
    check_attr(label, iq, "id", iq_id);
    check_attr(label, iq, "from", from);
    check_attr(label, iq, "to", to);
    err = sp_find_child(iq, "jabber:client", "error");
    check_name(label, err, "jabber:client", "error");
    if (!err) {
        return;
    }
    check_attr(label, err, "type", err_type);
    cond = sp_find_child(err, STANZAS_NS, condition);
    check_name(label, cond, STANZAS_NS, condition);
}

/* Query XML helper: one raw payload inside <iq>. */
static void send_iq(mdg_tc *tc, const char *label, const char *id,
                    const char *to, const char *inner)
{
    char xml[4096];

    if (to) {
        snprintf(xml, sizeof xml,
                 "<iq type='set' id='%s' to='%s'>%s</iq>", id, to, inner);
    } else {
        snprintf(xml, sizeof xml, "<iq type='set' id='%s'>%s</iq>", id,
                 inner);
    }
    send_xml(tc, label, xml);
}

/* Collect an IQ result/error and a preceding number of message stanzas. */
static sp_node *collect_iq(mdg_tc *tc, const char *label, const char *id,
                           sp_node **msgs, size_t *msg_count, size_t max_msgs)
{
    *msg_count = 0;
    for (;;) {
        sp_node *s = collect_stanza(tc, label, 4000);

        if (!s) {
            return NULL;
        }
        if (s->local && strcmp(s->local, "message") == 0) {
            if (*msg_count < max_msgs) {
                msgs[(*msg_count)++] = s;
            } else {
                mdg_tc_stanza_free(s);
            }
            continue;
        }
        if (s->local && strcmp(s->local, "iq") == 0 && mdg_sp_attr(s, "id") &&
            strcmp(mdg_sp_attr(s, "id"), id) == 0) {
            return s;
        }
        fprintf(stderr, "FAIL [%s]: unexpected stanza {%s}%s\n", label,
                s->ns ? s->ns : "", s->local ? s->local : "");
        g_failures++;
        mdg_tc_stanza_free(s);
    }
}

static void free_msgs(sp_node **msgs, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++) {
        mdg_tc_stanza_free(msgs[i]);
    }
}

/* ---- test 1: query, queryid echo, and RSM paging ------------------------ */

static void test_mam_query_and_paging(void)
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
                mam_response r;
                sp_node *s;
                char ids[5][64];
                char first[64];
                char last[64];
                size_t i;

                send_presence(a, "alice initial", NULL);
                expect_own_presence_echo(a, "alice own echo",
                                         "alice@example.test/r1");
                send_presence(b, "bob initial", NULL);
                expect_own_presence_echo(b, "bob own echo",
                                         "bob@example.test/r1");

                /* alice -> bob x3, bob -> alice x2 */
                for (i = 0; i < 3; i++) {
                    char mid[8];
                    char body[8];

                    snprintf(mid, sizeof mid, "a%zu", i + 1);
                    snprintf(body, sizeof body, "ma%zu", i + 1);
                    send_message(a, "alice sends", mid, "bob@example.test",
                                 body);
                    s = collect_stanza(b, "bob receives", 3000);
                    if (s) {
                        check_delivered_message("bob receives", s, mid, body);
                        mdg_tc_stanza_free(s);
                    }
                }
                for (i = 0; i < 2; i++) {
                    char mid[8];
                    char body[8];

                    snprintf(mid, sizeof mid, "b%zu", i + 1);
                    snprintf(body, sizeof body, "mb%zu", i + 1);
                    send_message(b, "bob sends", mid, "alice@example.test",
                                 body);
                    s = collect_stanza(a, "alice receives", 3000);
                    if (s) {
                        check_delivered_message("alice receives", s, mid,
                                                body);
                        mdg_tc_stanza_free(s);
                    }
                }

                /* q1: own archive, queryid echoed on results and fin */
                send_iq(a, "alice q1", "q1", NULL,
                        "<query xmlns='urn:xmpp:mam:2' queryid='mam-1'/>");
                mam_collect(a, "alice q1", "q1", &r);
                check_fin_iq("alice q1 fin", r.fin_iq, "q1",
                             "alice@example.test", "alice@example.test/r1",
                             "mam-1", 1);
                if (r.count != 5) {
                    fprintf(stderr, "FAIL [alice q1]: %zu results, want 5\n",
                            r.count);
                    g_failures++;
                }
                for (i = 0; i < r.count; i++) {
                    check_mam_result("alice q1 result", r.results[i],
                                     "alice@example.test",
                                     "alice@example.test/r1", "mam-1", NULL);
                    copy_str(ids[i], sizeof ids[i],
                             mam_result_id(r.results[i]));
                }
                if (r.count > 0) {
                    const char *f = fin_text(r.fin_iq, "first");
                    const char *l = fin_text(r.fin_iq, "last");

                    if (!f || strcmp(f, ids[0]) != 0) {
                        fprintf(stderr, "FAIL [alice q1]: fin first mismatch\n");
                        g_failures++;
                    }
                    if (!l || strcmp(l, ids[r.count - 1]) != 0) {
                        fprintf(stderr, "FAIL [alice q1]: fin last mismatch\n");
                        g_failures++;
                    }
                }
                mam_response_free(&r);

                /* q2: addressed to own bare JID, no queryid */
                send_iq(a, "alice q2", "q2", "alice@example.test",
                        "<query xmlns='urn:xmpp:mam:2'/>");
                mam_collect(a, "alice q2", "q2", &r);
                check_fin_iq("alice q2 fin", r.fin_iq, "q2",
                             "alice@example.test", "alice@example.test/r1",
                             NULL, 1);
                if (r.count != 5) {
                    fprintf(stderr, "FAIL [alice q2]: %zu results, want 5\n",
                            r.count);
                    g_failures++;
                }
                for (i = 0; i < r.count; i++) {
                    check_mam_result("alice q2 result", r.results[i],
                                     "alice@example.test",
                                     "alice@example.test/r1", NULL, NULL);
                }
                mam_response_free(&r);

                /* q3: first page max=2 */
                send_iq(a, "alice q3", "q3", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<set xmlns='http://jabber.org/protocol/rsm'>"
                        "<max>2</max></set></query>");
                mam_collect(a, "alice q3", "q3", &r);
                check_fin_iq("alice q3 fin", r.fin_iq, "q3",
                             "alice@example.test", "alice@example.test/r1",
                             NULL, 0);
                CHECK(r.count == 2);
                if (r.count == 2) {
                    copy_str(first, sizeof first, fin_text(r.fin_iq, "first"));
                    copy_str(last, sizeof last, fin_text(r.fin_iq, "last"));
                    if (strcmp(first, ids[0]) != 0 ||
                        strcmp(last, ids[1]) != 0) {
                        fprintf(stderr, "FAIL [alice q3]: page ids mismatch\n");
                        g_failures++;
                    }
                }
                mam_response_free(&r);

                /* q4: second page after q3 last */
                if (last[0] != '\0') {
                    char inner[512];

                    snprintf(inner, sizeof inner,
                             "<query xmlns='urn:xmpp:mam:2'>"
                             "<set xmlns='http://jabber.org/protocol/rsm'>"
                             "<max>2</max><after>%s</after></set></query>",
                             last);
                    send_iq(a, "alice q4", "q4", NULL, inner);
                    mam_collect(a, "alice q4", "q4", &r);
                    check_fin_iq("alice q4 fin", r.fin_iq, "q4",
                                 "alice@example.test",
                                 "alice@example.test/r1", NULL, 0);
                    CHECK(r.count == 2);
                    if (r.count == 2) {
                        const char *f = fin_text(r.fin_iq, "first");
                        const char *l = fin_text(r.fin_iq, "last");

                        if (!f || strcmp(f, ids[2]) != 0 || !l ||
                            strcmp(l, ids[3]) != 0) {
                            fprintf(stderr,
                                    "FAIL [alice q4]: page ids mismatch\n");
                            g_failures++;
                        }
                        copy_str(last, sizeof last, l);
                    }
                    mam_response_free(&r);

                    /* q5: final page completes */
                    if (last[0] != '\0') {
                        snprintf(inner, sizeof inner,
                                 "<query xmlns='urn:xmpp:mam:2'>"
                                 "<set xmlns='http://jabber.org/protocol/rsm'>"
                                 "<max>2</max><after>%s</after></set>"
                                 "</query>",
                                 last);
                        send_iq(a, "alice q5", "q5", NULL, inner);
                        mam_collect(a, "alice q5", "q5", &r);
                        check_fin_iq("alice q5 fin", r.fin_iq, "q5",
                                     "alice@example.test",
                                     "alice@example.test/r1", NULL, 1);
                        CHECK(r.count == 1);
                        if (r.count == 1) {
                            if (strcmp(mam_result_id(r.results[0]),
                                       ids[4]) != 0) {
                                fprintf(stderr,
                                        "FAIL [alice q5]: id mismatch\n");
                                g_failures++;
                            }
                        }
                        mam_response_free(&r);
                    }
                }

                /* q6: last page via empty <before/> */
                send_iq(a, "alice q6", "q6", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<set xmlns='http://jabber.org/protocol/rsm'>"
                        "<max>2</max><before/></set></query>");
                mam_collect(a, "alice q6", "q6", &r);
                check_fin_iq("alice q6 fin", r.fin_iq, "q6",
                             "alice@example.test", "alice@example.test/r1",
                             NULL, 0);
                CHECK(r.count == 2);
                if (r.count == 2) {
                    const char *f = fin_text(r.fin_iq, "first");
                    const char *l = fin_text(r.fin_iq, "last");

                    if (!f || strcmp(f, ids[3]) != 0 || !l ||
                        strcmp(l, ids[4]) != 0) {
                        fprintf(stderr,
                                "FAIL [alice q6]: last-page ids mismatch\n");
                        g_failures++;
                    }
                }
                mam_response_free(&r);

                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b));
            }
        }
    }
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "mam query scenario");
    dump_log_if_failed("mam query", before);
    mdg_test_remove_dir(g_dir);
}

static void expect_silence(mdg_tc *tc, const char *label, int timeout_ms)
{
    sp_node *s = NULL;
    int r = mdg_tc_collect_stanza(tc, timeout_ms, &s);

    if (r == 1) {
        fprintf(stderr, "FAIL [%s]: unexpected {%s}%s\n", label,
                s && s->ns ? s->ns : "", s && s->local ? s->local : "");
        g_failures++;
    } else if (r != 0) {
        fprintf(stderr, "FAIL [%s]: connection ended while expecting "
                        "silence\n", label);
        g_failures++;
    }
    mdg_tc_stanza_free(s);
}

/* ---- test 2: filters, form discovery, metadata, errors ------------------ */

static void test_mam_filters_and_errors(void)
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
                mam_response r;
                sp_node *msgs[32];
                size_t nmsg = 0;
                sp_node *iq;
                sp_node *s;
                size_t i;

                send_presence(a, "alice initial", NULL);
                expect_own_presence_echo(a, "alice own echo",
                                         "alice@example.test/r1");
                send_presence(b, "bob initial", NULL);
                expect_own_presence_echo(b, "bob own echo",
                                         "bob@example.test/r1");

                send_message(a, "alice sends 1", "f1", "bob@example.test",
                             "one");
                s = collect_stanza(b, "bob receives 1", 3000);
                mdg_tc_stanza_free(s);
                send_message(a, "alice sends 2", "f2", "bob@example.test",
                             "two");
                s = collect_stanza(b, "bob receives 2", 3000);
                mdg_tc_stanza_free(s);
                send_message(b, "bob sends 3", "f3", "alice@example.test",
                             "three");
                s = collect_stanza(a, "alice receives 3", 3000);
                mdg_tc_stanza_free(s);

                /* with=bob returns all three; with=carol returns none */
                send_iq(a, "alice with bob", "qw", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<x xmlns='jabber:x:data' type='submit'>"
                        FORM_TYPE_FIELD
                        "<field var='with' type='jid-single'>"
                        "<value>bob@example.test</value></field>"
                        "</x></query>");
                mam_collect(a, "alice with bob", "qw", &r);
                check_fin_iq("with bob fin", r.fin_iq, "qw",
                             "alice@example.test", "alice@example.test/r1",
                             NULL, 1);
                CHECK(r.count == 3);
                for (i = 0; i < r.count; i++) {
                    check_mam_result("with bob result", r.results[i],
                                     "alice@example.test",
                                     "alice@example.test/r1", NULL, NULL);
                }
                mam_response_free(&r);

                send_iq(a, "alice with carol", "qc", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<x xmlns='jabber:x:data' type='submit'>"
                        FORM_TYPE_FIELD
                        "<field var='with' type='jid-single'>"
                        "<value>carol@example.test</value></field>"
                        "</x></query>");
                mam_collect(a, "alice with carol", "qc", &r);
                check_fin_iq("with carol fin", r.fin_iq, "qc",
                             "alice@example.test", "alice@example.test/r1",
                             NULL, 1);
                CHECK(r.count == 0);
                CHECK(fin_text(r.fin_iq, "first") == NULL);
                CHECK(fin_text(r.fin_iq, "last") == NULL);
                mam_response_free(&r);

                /* start filters: far past includes all, future excludes all */
                send_iq(a, "alice start past", "qp", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<x xmlns='jabber:x:data' type='submit'>"
                        FORM_TYPE_FIELD
                        "<field var='start'>"
                        "<value>2000-01-01T00:00:00Z</value></field>"
                        "</x></query>");
                mam_collect(a, "alice start past", "qp", &r);
                check_fin_iq("start past fin", r.fin_iq, "qp",
                             "alice@example.test", "alice@example.test/r1",
                             NULL, 1);
                CHECK(r.count == 3);
                mam_response_free(&r);

                send_iq(a, "alice start future", "qf", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<x xmlns='jabber:x:data' type='submit'>"
                        FORM_TYPE_FIELD
                        "<field var='start'>"
                        "<value>2999-01-01T00:00:00Z</value></field>"
                        "</x></query>");
                mam_collect(a, "alice start future", "qf", &r);
                check_fin_iq("start future fin", r.fin_iq, "qf",
                             "alice@example.test", "alice@example.test/r1",
                             NULL, 1);
                CHECK(r.count == 0);
                mam_response_free(&r);

                /* unknown after cursor -> item-not-found */
                send_iq(a, "alice unknown cursor", "e1", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<set xmlns='http://jabber.org/protocol/rsm'>"
                        "<after>00000000-0000-4000-8000-00000000dead</after>"
                        "</set></query>");
                iq = collect_iq(a, "alice unknown cursor", "e1", msgs, &nmsg,
                                32);
                if (iq) {
                    check_iq_error("alice unknown cursor", iq, "e1", "cancel",
                                   "item-not-found", "alice@example.test",
                                   "alice@example.test/r1");
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* malformed max=0 -> bad-request */
                send_iq(a, "alice bad max", "e2", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<set xmlns='http://jabber.org/protocol/rsm'>"
                        "<max>0</max></set></query>");
                iq = collect_iq(a, "alice bad max", "e2", msgs, &nmsg, 32);
                if (iq) {
                    check_iq_error("alice bad max", iq, "e2", "modify",
                                   "bad-request", "alice@example.test",
                                   "alice@example.test/r1");
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* malformed form type -> bad-request */
                send_iq(a, "alice bad form", "e3", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<x xmlns='jabber:x:data' type='form'>"
                        FORM_TYPE_FIELD
                        "</x></query>");
                iq = collect_iq(a, "alice bad form", "e3", msgs, &nmsg, 32);
                if (iq) {
                    check_iq_error("alice bad form", iq, "e3", "modify",
                                   "bad-request", "alice@example.test",
                                   "alice@example.test/r1");
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* invalid include-groupchat value -> bad-request */
                send_iq(a, "alice groupchat field", "e4", NULL,
                        "<query xmlns='urn:xmpp:mam:2'>"
                        "<x xmlns='jabber:x:data' type='submit'>"
                        FORM_TYPE_FIELD
                        "<field var='include-groupchat'>"
                        "<value>maybe</value></field>"
                        "</x></query>");
                iq = collect_iq(a, "alice groupchat field", "e4", msgs, &nmsg,
                                32);
                if (iq) {
                    check_iq_error("alice groupchat field", iq, "e4",
                                   "modify", "bad-request",
                                   "alice@example.test",
                                   "alice@example.test/r1");
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* archive metadata */
                send_xml(a, "alice metadata",
                         "<iq type='get' id='md'>"
                         "<metadata xmlns='urn:xmpp:mam:2'/></iq>");
                iq = collect_iq(a, "alice metadata", "md", msgs, &nmsg, 32);
                if (iq) {
                    const sp_node *mdc = sp_find_child(iq, MAM_NS, "metadata");
                    const sp_node *st;
                    const sp_node *en;

                    check_attr("alice metadata", iq, "type", "result");
                    check_name("alice metadata", mdc, MAM_NS, "metadata");
                    st = mdc ? sp_find_child(mdc, MAM_NS, "start") : NULL;
                    en = mdc ? sp_find_child(mdc, MAM_NS, "end") : NULL;
                    check_name("alice metadata start", st, MAM_NS, "start");
                    check_name("alice metadata end", en, MAM_NS, "end");
                    if (st) {
                        const char *sid = mdg_sp_attr(st, "id");
                        const char *ts = mdg_sp_attr(st, "timestamp");

                        CHECK(sid && sid[0] != '\0');
                        CHECK(ts && strlen(ts) == 20 && ts[19] == 'Z');
                    }
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* form discovery */
                send_xml(a, "alice form discovery",
                         "<iq type='get' id='fd'>"
                         "<query xmlns='urn:xmpp:mam:2'/></iq>");
                iq = collect_iq(a, "alice form discovery", "fd", msgs, &nmsg,
                                32);
                if (iq) {
                    const sp_node *q = sp_find_child(iq, MAM_NS, "query");
                    const sp_node *x =
                        q ? sp_find_child(q, "jabber:x:data", "x") : NULL;
                    int saw_form_type = 0;
                    int saw_with = 0;
                    int saw_start = 0;
                    int saw_end = 0;
                    int saw_before = 0;
                    int saw_after = 0;
                    int saw_ids = 0;
                    int saw_groupchat = 0;

                    check_attr("form discovery", iq, "type", "result");
                    check_name("form discovery", x, "jabber:x:data", "x");
                    check_attr("form discovery", x, "type", "form");
                    if (x) {
                        size_t fi;

                        for (fi = 0; fi < x->child_count; fi++) {
                            const sp_node *f = &x->children[fi];
                            const char *var = mdg_sp_attr(f, "var");

                            if (!var) {
                                continue;
                            }
                            if (strcmp(var, "FORM_TYPE") == 0) {
                                const sp_node *v =
                                    sp_find_child(f, "jabber:x:data",
                                                  "value");

                                saw_form_type = v && v->text &&
                                                strcmp(v->text, MAM_NS) ==
                                                    0;
                            } else if (strcmp(var, "with") == 0) {
                                saw_with = 1;
                            } else if (strcmp(var, "start") == 0) {
                                saw_start = 1;
                            } else if (strcmp(var, "end") == 0) {
                                saw_end = 1;
                            } else if (strcmp(var, "before-id") == 0) {
                                saw_before = 1;
                            } else if (strcmp(var, "after-id") == 0) {
                                saw_after = 1;
                            } else if (strcmp(var, "ids") == 0) {
                                saw_ids = 1;
                            } else if (strcmp(var, "include-groupchat") ==
                                       0) {
                                saw_groupchat = 1;
                            }
                        }
                    }
                    CHECK(saw_form_type && saw_with && saw_start && saw_end &&
                          saw_before && saw_after && saw_ids &&
                          saw_groupchat);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* another account's bare JID -> service-unavailable */
                send_iq(a, "alice to bob bare", "other", "bob@example.test",
                        "<query xmlns='urn:xmpp:mam:2'/>");
                iq = collect_iq(a, "alice to bob bare", "other", msgs, &nmsg,
                                32);
                if (iq) {
                    const sp_node *err =
                        sp_find_child(iq, "jabber:client", "error");

                    check_attr("alice to bob bare", iq, "type", "error");
                    check_attr("alice to bob bare", iq, "id", "other");
                    CHECK(err != NULL);
                    if (err) {
                        const sp_node *cond =
                            sp_find_child(err, STANZAS_NS,
                                          "service-unavailable");

                        check_attr("alice to bob bare err", err, "type",
                                   "cancel");
                        CHECK(cond != NULL);
                    }
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* roster get still works */
                send_xml(a, "alice roster get",
                         "<iq type='get' id='rst'>"
                         "<query xmlns='jabber:iq:roster'/></iq>");
                iq = collect_iq(a, "alice roster get", "rst", msgs, &nmsg, 32);
                if (iq) {
                    check_attr("alice roster get", iq, "type", "result");
                    check_attr("alice roster get", iq, "id", "rst");
                    CHECK(sp_find_child(iq, "jabber:iq:roster", "query") !=
                          NULL);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* legacy server-addressed unknown IQ stays service-unavailable
                 * (an XEP-0199 ping is answered inside XmppConnection, so use
                 * an otherwise unrecognized query child) */
                send_xml(a, "alice legacy iq",
                         "<iq type='get' id='ping'>"
                         "<query xmlns='urn:example:none'/></iq>");
                iq = collect_iq(a, "alice legacy iq", "ping", msgs, &nmsg, 32);
                if (iq) {
                    check_iq_error("alice legacy iq", iq, "ping", "cancel",
                                   "service-unavailable",
                                   "alice@example.test",
                                   "alice@example.test/r1");
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b));
            }
        }
    }
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "mam filters scenario");
    dump_log_if_failed("mam filters", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- test 3: pending offline rows visible, delivery, restart ------------ */

static void test_mam_offline_rows_and_restart(void)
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
                mam_response r;
                sp_node *s;
                int tried;
                int saw_presence = 0;
                int saw_message = 0;

                /* alice available; bob bound but has not sent presence yet */
                send_presence(a, "alice initial", NULL);
                expect_own_presence_echo(a, "alice own echo",
                                         "alice@example.test/r1");
                send_message(a, "alice sends offline", "off1",
                             "bob@example.test", "pending hello");
                expect_silence(a, "alice no error", 250);

                /* pending offline row is visible in bob's MAM archive */
                send_iq(b, "bob pending query", "bq1", NULL,
                        "<query xmlns='urn:xmpp:mam:2'/>");
                mam_collect(b, "bob pending query", "bq1", &r);
                check_fin_iq("bob pending fin", r.fin_iq, "bq1",
                             "bob@example.test", "bob@example.test/r1", NULL,
                             1);
                CHECK(r.count == 1);
                if (r.count == 1) {
                    check_mam_result("bob pending result", r.results[0],
                                     "bob@example.test",
                                     "bob@example.test/r1", NULL,
                                     "pending hello");
                }
                mam_response_free(&r);

                /* initial available presence delivers the offline message */
                send_presence(b, "bob available", NULL);
                for (tried = 0;
                     tried < 4 && !(saw_presence && saw_message); tried++) {
                    s = collect_stanza(b, "bob after available", 3000);
                    if (!s) {
                        break;
                    }
                    if (s->local && strcmp(s->local, "presence") == 0) {
                        check_attr("bob after available presence", s, "type",
                                   NULL);
                        saw_presence = 1;
                    } else if (s->local &&
                               strcmp(s->local, "message") == 0) {
                        const sp_node *sid =
                            sp_find_child(s, SID_NS, "stanza-id");
                        const sp_node *delay =
                            sp_find_child(s, DELAY_NS, "delay");

                        check_delivered_message("bob receives offline", s,
                                                "off1", "pending hello");
                        check_name("offline stanza-id", sid, SID_NS,
                                   "stanza-id");
                        check_name("offline delay", delay, DELAY_NS, "delay");
                        saw_message = 1;
                    } else {
                        fprintf(stderr,
                                "FAIL [bob after available]: unexpected "
                                "stanza\n");
                        g_failures++;
                    }
                    mdg_tc_stanza_free(s);
                }
                CHECK(saw_presence);
                CHECK(saw_message);

                /* the row stays in the archive once delivered */
                send_iq(b, "bob after delivery", "bq2", NULL,
                        "<query xmlns='urn:xmpp:mam:2'/>");
                mam_collect(b, "bob after delivery", "bq2", &r);
                check_fin_iq("bob after delivery fin", r.fin_iq, "bq2",
                             "bob@example.test", "bob@example.test/r1", NULL,
                             1);
                CHECK(r.count == 1);
                mam_response_free(&r);

                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b));
            }
            mdg_tc_destroy(b);
            b = NULL;
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "mam offline first server");
        memset(&child, 0, sizeof child);

        /* restart with the same databases; alice's archive survives */
        if (start_server(&child, &v4, &v6) == 0) {
            loop = xp_io_create();
            CHECK(loop != NULL);
            if (loop) {
                a = new_client(loop);
                if (a &&
                    client_connect(a, "127.0.0.1", v4, "alice", "alicepw",
                                   "r1", "alice r1 restart") == 0 &&
                    expect_ready(a, "alice r1 restart", 5000) == 0) {
                    mam_response r;

                    send_iq(a, "alice after restart", "aq2", NULL,
                            "<query xmlns='urn:xmpp:mam:2'/>");
                    mam_collect(a, "alice after restart", "aq2", &r);
                    check_fin_iq("alice after restart fin", r.fin_iq, "aq2",
                                 "alice@example.test",
                                 "alice@example.test/r1", NULL, 1);
                    CHECK(r.count == 1);
                    if (r.count == 1) {
                        check_mam_result("alice after restart result",
                                         r.results[0], "alice@example.test",
                                         "alice@example.test/r1", NULL,
                                         "pending hello");
                    }
                    mam_response_free(&r);
                    CHECK(mdg_tc_is_ready(a));
                }
                mdg_tc_destroy(a);
                a = NULL;
                xp_io_destroy(loop);
                loop = NULL;
            }
            stop_server(&child, "mam offline second server");
        }
    }
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("mam offline", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- MAM preferences integration helpers -------------------------------- */

static void check_prefs_list(const char *label, const sp_node *prefs,
                             const char *name, const char *const *want,
                             size_t want_count)
{
    const sp_node *list = sp_find_child(prefs, MAM_NS, name);
    size_t i;
    size_t count = 0;

    check_name(label, list, MAM_NS, name);
    if (!list) {
        return;
    }
    for (i = 0; i < list->child_count; i++) {
        const sp_node *j = &list->children[i];

        check_name(label, j, MAM_NS, "jid");
        if (count >= want_count) {
            fprintf(stderr, "FAIL [%s]: extra jid '%s' in %s\n", label,
                    j->text ? j->text : "", name);
            g_failures++;
        } else if (!j->text || strcmp(j->text, want[count]) != 0) {
            fprintf(stderr, "FAIL [%s]: %s jid '%s', want '%s'\n", label,
                    name, j->text ? j->text : "(null)", want[count]);
            g_failures++;
        }
        count++;
    }
    if (count != want_count) {
        fprintf(stderr, "FAIL [%s]: %s has %zu jids, want %zu\n", label,
                name, count, want_count);
        g_failures++;
    }
}

static void check_prefs_result(const char *label, const sp_node *iq,
                               const char *id, const char *from,
                               const char *to, const char *default_pref,
                               const char *const *always, size_t n_always,
                               const char *const *never, size_t n_never)
{
    const sp_node *prefs;

    check_name(label, iq, "jabber:client", "iq");
    check_attr(label, iq, "type", "result");
    check_attr(label, iq, "id", id);
    check_attr(label, iq, "from", from);
    check_attr(label, iq, "to", to);
    prefs = sp_find_child(iq, MAM_NS, "prefs");
    check_name(label, prefs, MAM_NS, "prefs");
    if (!prefs) {
        return;
    }
    check_attr(label, prefs, "default", default_pref);
    check_prefs_list(label, prefs, "always", always, n_always);
    check_prefs_list(label, prefs, "never", never, n_never);
}

static void check_offline_hidden_message(const char *label, const sp_node *s,
                                         const char *id, const char *body)
{
    const sp_node *delay;
    const sp_node *sid;

    check_delivered_message(label, s, id, body);
    check_attr(label, s, "from", "alice@example.test/r1");
    check_attr(label, s, "to", "bob@example.test");
    sid = sp_find_child(s, SID_NS, "stanza-id");
    if (sid) {
        fprintf(stderr,
                "FAIL [%s]: hidden offline message has a stanza-id\n", label);
        g_failures++;
    }
    delay = sp_find_child(s, DELAY_NS, "delay");
    check_name(label, delay, DELAY_NS, "delay");
}

static void test_mam_prefs_iq_and_persistence(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    static const char *const always_sorted[] = {
        "bob@example.test",
        "carol@example.test/r2",
    };
    static const char *const never_one[] = { "dave@example.test" };

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_accounts();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            sp_node *msgs[32];
            size_t nmsg = 0;
            sp_node *iq;

            a = new_client(loop);
            if (a &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0) {
                /* Absent prefs: default always with empty lists. */
                send_xml(a, "alice prefs get default",
                         "<iq type='get' id='pg1'>"
                         "<prefs xmlns='urn:xmpp:mam:2'/></iq>");
                iq = collect_iq(a, "alice prefs get default", "pg1", msgs,
                                &nmsg, 32);
                if (iq) {
                    check_prefs_result("alice prefs get default", iq, "pg1",
                                       "alice@example.test",
                                       "alice@example.test/r1", "always", NULL,
                                       0, NULL, 0);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* Set stores canonical sorted lists and echoes stored form. */
                send_xml(a, "alice prefs set",
                         "<iq type='set' id='ps1'>"
                         "<prefs xmlns='urn:xmpp:mam:2' default='roster'>"
                         "<always><jid>carol@example.test/r2</jid>"
                         "<jid>bob@example.test</jid></always>"
                         "<never><jid>dave@example.test</jid></never>"
                         "</prefs></iq>");
                iq = collect_iq(a, "alice prefs set", "ps1", msgs, &nmsg,
                                32);
                if (iq) {
                    check_prefs_result("alice prefs set", iq, "ps1",
                                       "alice@example.test",
                                       "alice@example.test/r1", "roster",
                                       always_sorted, 2, never_one, 1);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);
                CHECK(mdg_tc_is_ready(a));
            }
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "mam prefs iq first server");
        memset(&child, 0, sizeof child);

        /* Restart with the same databases: stored prefs survive. */
        if (start_server(&child, &v4, &v6) == 0) {
            loop = xp_io_create();
            CHECK(loop != NULL);
            if (loop) {
                sp_node *msgs[32];
                size_t nmsg = 0;
                sp_node *iq;

                a = new_client(loop);
                if (a &&
                    client_connect(a, "127.0.0.1", v4, "alice", "alicepw",
                                   "r1", "alice r1 restart") == 0 &&
                    expect_ready(a, "alice r1 restart", 5000) == 0) {
                    send_xml(a, "alice prefs get restart",
                             "<iq type='get' id='pg2'>"
                             "<prefs xmlns='urn:xmpp:mam:2'/></iq>");
                    iq = collect_iq(a, "alice prefs get restart", "pg2", msgs,
                                    &nmsg, 32);
                    if (iq) {
                        check_prefs_result("alice prefs get restart", iq,
                                           "pg2", "alice@example.test",
                                           "alice@example.test/r1", "roster",
                                           always_sorted, 2, never_one, 1);
                        mdg_tc_stanza_free(iq);
                    }
                    free_msgs(msgs, nmsg);
                    CHECK(mdg_tc_is_ready(a));
                }
                mdg_tc_destroy(a);
                a = NULL;
                xp_io_destroy(loop);
                loop = NULL;
            }
            stop_server(&child, "mam prefs iq second server");
        }
    }
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("mam prefs iq", before);
    mdg_test_remove_dir(g_dir);
}

static void test_mam_prefs_validation_error(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    static const char *const never_bob[] = { "bob@example.test" };

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_accounts();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            sp_node *msgs[32];
            size_t nmsg = 0;
            sp_node *iq;

            a = new_client(loop);
            if (a &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0) {
                /* Baseline valid prefs. */
                send_xml(a, "alice prefs baseline",
                         "<iq type='set' id='v1'>"
                         "<prefs xmlns='urn:xmpp:mam:2' default='never'>"
                         "<never><jid>bob@example.test</jid></never>"
                         "</prefs></iq>");
                iq = collect_iq(a, "alice prefs baseline", "v1", msgs, &nmsg,
                                32);
                if (iq) {
                    check_prefs_result("alice prefs baseline", iq, "v1",
                                       "alice@example.test",
                                       "alice@example.test/r1", "never", NULL,
                                       0, never_bob, 1);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* Missing default attribute -> bad-request, payload echoed. */
                send_xml(a, "alice prefs malformed missing default",
                         "<iq type='set' id='bad1'>"
                         "<prefs xmlns='urn:xmpp:mam:2'>"
                         "<always><jid>bob@example.test</jid></always>"
                         "</prefs></iq>");
                iq = collect_iq(a, "alice prefs malformed missing default",
                                "bad1", msgs, &nmsg, 32);
                if (iq) {
                    check_iq_error("alice prefs malformed missing default",
                                   iq, "bad1", "modify", "bad-request",
                                   "alice@example.test",
                                   "alice@example.test/r1");
                    CHECK(sp_find_child(iq, MAM_NS, "prefs") != NULL);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* Same JID in both lists -> bad-request, old prefs intact. */
                send_xml(a, "alice prefs malformed overlap",
                         "<iq type='set' id='bad2'>"
                         "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
                         "<always><jid>bob@example.test</jid></always>"
                         "<never><jid>bob@example.test</jid></never>"
                         "</prefs></iq>");
                iq = collect_iq(a, "alice prefs malformed overlap", "bad2",
                                msgs, &nmsg, 32);
                if (iq) {
                    check_iq_error("alice prefs malformed overlap", iq,
                                   "bad2", "modify", "bad-request",
                                   "alice@example.test",
                                   "alice@example.test/r1");
                    CHECK(sp_find_child(iq, MAM_NS, "prefs") != NULL);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* Stored preferences are unchanged by the rejected sets. */
                send_xml(a, "alice prefs get after bad",
                         "<iq type='get' id='pg3'>"
                         "<prefs xmlns='urn:xmpp:mam:2'/></iq>");
                iq = collect_iq(a, "alice prefs get after bad", "pg3", msgs,
                                &nmsg, 32);
                if (iq) {
                    check_prefs_result("alice prefs get after bad", iq, "pg3",
                                       "alice@example.test",
                                       "alice@example.test/r1", "never", NULL,
                                       0, never_bob, 1);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);
                CHECK(mdg_tc_is_ready(a));
            }
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "mam prefs validation server");
    }
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("mam prefs validation", before);
    mdg_test_remove_dir(g_dir);
}

static void test_mam_prefs_archive_decision_and_offline(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    static const char *const always_alice[] = { "alice@example.test" };

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_accounts();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            sp_node *msgs[32];
            size_t nmsg = 0;
            sp_node *iq;
            mam_response r;
            sp_node *s;

            a = new_client(loop);
            b = new_client(loop);
            if (a &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0) {
                send_presence(a, "alice initial", NULL);
                expect_own_presence_echo(a, "alice own echo",
                                         "alice@example.test/r1");
            }
            if (b &&
                client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1") == 0 &&
                expect_ready(b, "bob r1", 5000) == 0) {
                /* Bob opts out of archiving, then disconnects. */
                send_xml(b, "bob prefs never",
                         "<iq type='set' id='bp0'>"
                         "<prefs xmlns='urn:xmpp:mam:2' default='never'/>"
                         "</iq>");
                iq = collect_iq(b, "bob prefs never", "bp0", msgs, &nmsg, 32);
                if (iq) {
                    check_prefs_result("bob prefs never", iq, "bp0",
                                       "bob@example.test",
                                       "bob@example.test/r1", "never", NULL, 0,
                                       NULL, 0);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);
            }
            mdg_tc_destroy(b);
            b = NULL;

            /* Offline message to a denied recipient: hidden row queued. */
            if (a && mdg_tc_is_ready(a)) {
                send_message(a, "alice sends offline hidden", "off1",
                             "bob@example.test", "offline hidden");
                expect_silence(a, "alice no error offline", 200);
            }

            /* Bob logs back in; hidden row is queued but invisible to MAM. */
            b = new_client(loop);
            if (a && mdg_tc_is_ready(a) && b &&
                client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1 back") == 0 &&
                expect_ready(b, "bob r1 back", 5000) == 0) {
                send_iq(b, "bob query before delivery", "bq0", NULL,
                        "<query xmlns='urn:xmpp:mam:2'/>");
                mam_collect(b, "bob query before delivery", "bq0", &r);
                check_fin_iq("bob query before delivery fin", r.fin_iq, "bq0",
                             "bob@example.test", "bob@example.test/r1", NULL,
                             1);
                CHECK(r.count == 0);
                mam_response_free(&r);

                send_xml(b, "bob metadata before delivery",
                         "<iq type='get' id='md0'>"
                         "<metadata xmlns='urn:xmpp:mam:2'/></iq>");
                iq = collect_iq(b, "bob metadata before delivery", "md0",
                                msgs, &nmsg, 32);
                if (iq) {
                    const sp_node *mdc =
                        sp_find_child(iq, MAM_NS, "metadata");

                    check_attr("bob metadata before delivery", iq, "type",
                               "result");
                    check_name("bob metadata before delivery", mdc, MAM_NS,
                               "metadata");
                    CHECK(mdc &&
                          sp_find_child(mdc, MAM_NS, "start") == NULL &&
                          sp_find_child(mdc, MAM_NS, "end") == NULL);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                /* Available presence delivers it once with delay, no sid. */
                send_presence(b, "bob available", NULL);
                {
                    int tried;
                    int saw_presence = 0;
                    int saw_message = 0;

                    for (tried = 0; tried < 4 &&
                                    !(saw_presence && saw_message);
                         tried++) {
                        s = collect_stanza(b, "bob after available", 3000);
                        if (!s) {
                            break;
                        }
                        if (s->local && strcmp(s->local, "presence") == 0) {
                            check_attr("bob after available presence", s,
                                       "type", NULL);
                            saw_presence = 1;
                        } else if (s->local &&
                                   strcmp(s->local, "message") == 0) {
                            check_offline_hidden_message(
                                "bob receives hidden offline", s, "off1",
                                "offline hidden");
                            saw_message = 1;
                        } else {
                            fprintf(stderr,
                                    "FAIL [bob after available]: unexpected "
                                    "stanza\n");
                            g_failures++;
                        }
                        mdg_tc_stanza_free(s);
                    }
                    CHECK(saw_presence);
                    CHECK(saw_message);
                }

                /* The hidden row never appears in MAM or bounds. */
                send_iq(b, "bob query after delivery", "bq1", NULL,
                        "<query xmlns='urn:xmpp:mam:2'/>");
                mam_collect(b, "bob query after delivery", "bq1", &r);
                check_fin_iq("bob query after delivery fin", r.fin_iq, "bq1",
                             "bob@example.test", "bob@example.test/r1", NULL,
                             1);
                CHECK(r.count == 0);
                mam_response_free(&r);

                send_xml(b, "bob metadata after delivery",
                         "<iq type='get' id='md1'>"
                         "<metadata xmlns='urn:xmpp:mam:2'/></iq>");
                iq = collect_iq(b, "bob metadata after delivery", "md1", msgs,
                                &nmsg, 32);
                if (iq) {
                    const sp_node *mdc =
                        sp_find_child(iq, MAM_NS, "metadata");

                    check_attr("bob metadata after delivery", iq, "type",
                               "result");
                    check_name("bob metadata after delivery", mdc, MAM_NS,
                               "metadata");
                    CHECK(mdc &&
                          sp_find_child(mdc, MAM_NS, "start") == NULL &&
                          sp_find_child(mdc, MAM_NS, "end") == NULL);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);
            }

            /* Reconnect again: the hidden row was deleted, no redelivery. */
            mdg_tc_destroy(b);
            b = new_client(loop);
            if (a && mdg_tc_is_ready(a) && b &&
                client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1 again") == 0 &&
                expect_ready(b, "bob r1 again", 5000) == 0) {
                send_presence(b, "bob available again", NULL);
                expect_own_presence_echo(b, "bob own echo again",
                                         "bob@example.test/r1");
                expect_silence(b, "bob no redelivery", 400);

                /* Online, recipient denied: plain wire message, no row. */
                send_message(a, "alice sends online hidden", "on1",
                             "bob@example.test", "online hidden");
                s = collect_stanza(b, "bob receives online hidden", 3000);
                if (s) {
                    check_delivered_message("bob receives online hidden", s,
                                            "on1", "online hidden");
                    check_attr("bob receives online hidden", s, "from",
                               "alice@example.test/r1");
                    check_attr("bob receives online hidden", s, "to",
                               "bob@example.test");
                    if (sp_find_child(s, SID_NS, "stanza-id") != NULL) {
                        fprintf(stderr,
                                "FAIL [bob receives online hidden]: "
                                "unexpected stanza-id\n");
                        g_failures++;
                    }
                    if (sp_find_child(s, DELAY_NS, "delay") != NULL) {
                        fprintf(stderr,
                                "FAIL [bob receives online hidden]: "
                                "unexpected delay\n");
                        g_failures++;
                    }
                    mdg_tc_stanza_free(s);
                }

                send_iq(b, "bob query online hidden", "bq2", NULL,
                        "<query xmlns='urn:xmpp:mam:2'/>");
                mam_collect(b, "bob query online hidden", "bq2", &r);
                check_fin_iq("bob query online hidden fin", r.fin_iq, "bq2",
                             "bob@example.test", "bob@example.test/r1", NULL,
                             1);
                CHECK(r.count == 0);
                mam_response_free(&r);

                /* Bob allows alice: message archived with stanza-id. */
                send_xml(b, "bob prefs allow alice",
                         "<iq type='set' id='bp1'>"
                         "<prefs xmlns='urn:xmpp:mam:2' default='never'>"
                         "<always><jid>alice@example.test</jid></always>"
                         "</prefs></iq>");
                iq = collect_iq(b, "bob prefs allow alice", "bp1", msgs,
                                &nmsg, 32);
                if (iq) {
                    check_prefs_result("bob prefs allow alice", iq, "bp1",
                                       "bob@example.test",
                                       "bob@example.test/r1", "never",
                                       always_alice, 1, NULL, 0);
                    mdg_tc_stanza_free(iq);
                }
                free_msgs(msgs, nmsg);

                send_message(a, "alice sends online archived", "on2",
                             "bob@example.test", "online archived");
                s = collect_stanza(b, "bob receives online archived", 3000);
                if (s) {
                    const sp_node *sid;

                    check_delivered_message("bob receives online archived", s,
                                            "on2", "online archived");
                    sid = sp_find_child(s, SID_NS, "stanza-id");
                    check_name("bob online archived sid", sid, SID_NS,
                               "stanza-id");
                    check_attr("bob online archived sid", sid, "by",
                               "bob@example.test");
                    mdg_tc_stanza_free(s);
                }

                send_iq(b, "bob query online archived", "bq3", NULL,
                        "<query xmlns='urn:xmpp:mam:2'/>");
                mam_collect(b, "bob query online archived", "bq3", &r);
                check_fin_iq("bob query online archived fin", r.fin_iq, "bq3",
                             "bob@example.test", "bob@example.test/r1", NULL,
                             1);
                CHECK(r.count == 1);
                if (r.count == 1) {
                    check_mam_result("bob query online archived result",
                                     r.results[0], "bob@example.test",
                                     "bob@example.test/r1", NULL,
                                     "online archived");
                }
                mam_response_free(&r);
                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b));
            }
        }
    }
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "mam prefs archive scenario");
    dump_log_if_failed("mam prefs archive", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_mam_query_and_paging();
    test_mam_filters_and_errors();
    test_mam_offline_rows_and_restart();
    test_mam_prefs_iq_and_persistence();
    test_mam_prefs_validation_error();
    test_mam_prefs_archive_decision_and_offline();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_mam: all checks passed\n");
    return 0;
}
