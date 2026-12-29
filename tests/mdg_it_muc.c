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
#define MUC_NS "http://jabber.org/protocol/muc"
#define MUC_USER_NS "http://jabber.org/protocol/muc#user"
#define MUC_OWNER_NS "http://jabber.org/protocol/muc#owner"
#define MUC_ADMIN_NS "http://jabber.org/protocol/muc#admin"
#define MAM_NS "urn:xmpp:mam:2"
#define RSM_NS "http://jabber.org/protocol/rsm"
#define FWD_NS "urn:xmpp:forward:0"
#define DELAY_NS "urn:xmpp:delay"
#define SID_NS "urn:xmpp:sid:0"
#define XDATA_NS "jabber:x:data"
#define ROOMCONFIG_FORM_TYPE "http://jabber.org/protocol/muc#roomconfig"
#define MAM_FORM_TYPE_FIELD                                                   \
    "<field var='FORM_TYPE' type='hidden'><value>urn:xmpp:mam:2</value>"      \
    "</field>"
#define ROOMCONFIG_FORM_TYPE_FIELD                                            \
    "<field var='FORM_TYPE' type='hidden'>"                                   \
    "<value>" ROOMCONFIG_FORM_TYPE "</value></field>"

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

static int setup_dir(const char *domain, const char *muc_domain)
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
                 "%s%s%s"
                 "cert = %s\n"
                 "key = %s\n"
                 "ca = %s\n"
                 "auth_db = %s\n"
                 "madrigal_db = %s\n"
                 "log_level = debug\n",
                 domain, muc_domain ? "muc_domain = " : "",
                 muc_domain ? muc_domain : "", muc_domain ? "\n" : "", cert,
                 key, ca, g_db, g_madrigal_db);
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

static int seed_muc_accounts(xa_db *db, void *ctx)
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
    if (mdg_test_template_auth_copy("muc-it", g_db, seed_muc_accounts,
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
                fprintf(stderr, "FAIL %s: server stop wait=%d exit=%d\n",
                        label, r, code);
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

/* ---- outbound XML helper ------------------------------------------------ */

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

static void send_iq(mdg_tc *tc, const char *label, const char *type,
                    const char *id, const char *to, const char *inner)
{
    char xml[8192];

    if (to) {
        snprintf(xml, sizeof xml,
                 "<iq type='%s' id='%s' to='%s'>%s</iq>", type, id, to,
                 inner);
    } else {
        snprintf(xml, sizeof xml, "<iq type='%s' id='%s'>%s</iq>", type, id,
                 inner);
    }
    send_xml(tc, label, xml);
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

static int presence_status_has(const sp_node *pres, int code)
{
    const sp_node *x = sp_find_child(pres, MUC_USER_NS, "x");
    char want[16];
    size_t i;

    if (!x) {
        return 0;
    }
    snprintf(want, sizeof want, "%d", code);
    for (i = 0; i < x->child_count; i++) {
        const sp_node *c = &x->children[i];
        const char *cns = c->ns ? c->ns : "";

        if (strcmp(cns, MUC_USER_NS) == 0 && c->local &&
            strcmp(c->local, "status") == 0 && c->text &&
            strcmp(c->text, want) == 0) {
            return 1;
        }
    }
    return 0;
}

static const sp_node *presence_item(const sp_node *pres)
{
    const sp_node *x = sp_find_child(pres, MUC_USER_NS, "x");

    return x ? sp_find_child(x, MUC_USER_NS, "item") : NULL;
}

static void check_presence_head(const char *label, const sp_node *pres,
                                const char *type, const char *from,
                                const char *to)
{
    check_name(label, pres, "jabber:client", "presence");
    check_attr(label, pres, "type", type);
    check_attr(label, pres, "from", from);
    check_attr(label, pres, "to", to);
}

static void check_presence_error(const char *label, const sp_node *pres,
                                 const char *id, const char *from,
                                 const char *to, const char *err_type,
                                 const char *condition)
{
    const sp_node *err;
    const sp_node *cond;

    check_presence_head(label, pres, "error", from, to);
    check_attr(label, pres, "id", id);
    err = sp_find_child(pres, "jabber:client", "error");
    check_name(label, err, "jabber:client", "error");
    if (!err) {
        return;
    }
    check_attr(label, err, "type", err_type);
    cond = sp_find_child(err, STANZAS_NS, condition);
    check_name(label, cond, STANZAS_NS, condition);
}

static void check_message_error(const char *label, const sp_node *msg,
                                const char *id, const char *from,
                                const char *to, const char *err_type,
                                const char *condition)
{
    const sp_node *err;
    const sp_node *cond;

    check_name(label, msg, "jabber:client", "message");
    check_attr(label, msg, "type", "error");
    check_attr(label, msg, "id", id);
    check_attr(label, msg, "from", from);
    check_attr(label, msg, "to", to);
    err = sp_find_child(msg, "jabber:client", "error");
    check_name(label, err, "jabber:client", "error");
    if (!err) {
        return;
    }
    check_attr(label, err, "type", err_type);
    cond = sp_find_child(err, STANZAS_NS, condition);
    check_name(label, cond, STANZAS_NS, condition);
}

static sp_node *collect_iq_result(mdg_tc *tc, const char *label,
                                  const char *id, const char *from,
                                  const char *to)
{
    sp_node *s = collect_stanza(tc, label, 4000);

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

static const sp_node *sid_by(const sp_node *msg, const char *by)
{
    size_t i;

    if (!msg) {
        return NULL;
    }
    for (i = 0; i < msg->child_count; i++) {
        const sp_node *c = &msg->children[i];
        const char *cns = c->ns ? c->ns : "";
        const char *b = mdg_sp_attr(c, "by");

        if (strcmp(cns, SID_NS) == 0 && c->local &&
            strcmp(c->local, "stanza-id") == 0 && b &&
            strcmp(b, by) == 0) {
            return c;
        }
    }
    return NULL;
}

static const sp_node *form_field(const sp_node *x, const char *var)
{
    size_t i;

    if (!x) {
        return NULL;
    }
    for (i = 0; i < x->child_count; i++) {
        const sp_node *f = &x->children[i];

        if ((!f->ns || strcmp(f->ns, XDATA_NS) == 0) && f->local &&
            strcmp(f->local, "field") == 0) {
            const char *v = mdg_sp_attr(f, "var");

            if (v && strcmp(v, var) == 0) {
                return f;
            }
        }
    }
    return NULL;
}

static const char *form_value(const sp_node *x, const char *var)
{
    const sp_node *f = form_field(x, var);
    const sp_node *v = f ? sp_find_child(f, XDATA_NS, "value") : NULL;

    return v ? v->text : NULL;
}

/* ---- groupchat / presence checks ---------------------------------------- */

static void check_self_presence(const char *label, const sp_node *pres,
                                const char *room, const char *nick,
                                const char *full, const char *aff,
                                const char *role, int want_201)
{
    char from[256];
    const sp_node *item;

    snprintf(from, sizeof from, "%s/%s", room, nick);
    check_presence_head(label, pres, NULL, from, full);
    item = presence_item(pres);
    check_name(label, item, MUC_USER_NS, "item");
    if (item) {
        check_attr(label, item, "affiliation", aff);
        check_attr(label, item, "role", role);
    }
    CHECK(presence_status_has(pres, 110));
    if (want_201) {
        CHECK(presence_status_has(pres, 201));
    } else {
        CHECK(!presence_status_has(pres, 201));
    }
}

static void check_groupchat_body(const char *label, const sp_node *msg,
                                 const char *room, const char *nick,
                                 const char *to_full, const char *id,
                                 const char *body, const char *own_bare,
                                 char *room_uid_out, size_t room_uid_cap)
{
    char from[256];
    const sp_node *b;
    const sp_node *sid_room;
    const sp_node *sid_own;
    const char *rid;
    const char *oid;

    snprintf(from, sizeof from, "%s/%s", room, nick);
    check_name(label, msg, "jabber:client", "message");
    check_attr(label, msg, "from", from);
    check_attr(label, msg, "to", to_full);
    check_attr(label, msg, "type", "groupchat");
    check_attr(label, msg, "id", id);
    b = sp_find_child(msg, "jabber:client", "body");
    if (!b || !b->text || strcmp(b->text, body) != 0) {
        fprintf(stderr, "FAIL [%s]: body mismatch\n", label);
        g_failures++;
    }
    sid_room = sid_by(msg, room);
    sid_own = sid_by(msg, own_bare);
    CHECK(sid_room != NULL);
    CHECK(sid_own != NULL);
    rid = sid_room ? mdg_sp_attr(sid_room, "id") : NULL;
    oid = sid_own ? mdg_sp_attr(sid_own, "id") : NULL;
    CHECK(rid && rid[0] != '\0');
    CHECK(oid && oid[0] != '\0');
    if (rid && oid) {
        CHECK(strcmp(rid, oid) != 0);
    }
    if (room_uid_out && room_uid_cap > 0) {
        snprintf(room_uid_out, room_uid_cap, "%s", rid ? rid : "");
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

static void check_fin_iq(const char *label, const sp_node *iq,
                         const char *iq_id, const char *archive_bare,
                         const char *requester_full, int complete)
{
    const sp_node *fin;

    check_name(label, iq, "jabber:client", "iq");
    check_attr(label, iq, "type", "result");
    check_attr(label, iq, "id", iq_id);
    check_attr(label, iq, "from", archive_bare);
    check_attr(label, iq, "to", requester_full);
    fin = sp_find_child(iq, MAM_NS, "fin");
    check_name(label, fin, MAM_NS, "fin");
    if (!fin) {
        return;
    }
    if (complete == 1) {
        check_attr(label, fin, "complete", "true");
    } else {
        check_attr(label, fin, "complete", NULL);
    }
}

static void check_room_mam_result(const char *label, const sp_node *msg,
                                  const char *room, const char *requester_full,
                                  const char *want_body,
                                  const char *want_subject)
{
    const sp_node *res;
    const sp_node *fwd;
    const sp_node *delay;
    const sp_node *inner;
    const sp_node *sid;
    const char *rid;

    check_name(label, msg, "jabber:client", "message");
    check_attr(label, msg, "from", room);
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
            fprintf(stderr, "FAIL [%s]: bad delay stamp\n", label);
            g_failures++;
        }
    }
    inner = sp_find_child(fwd, "jabber:client", "message");
    check_name(label, inner, "jabber:client", "message");
    if (inner) {
        const sp_node *b = sp_find_child(inner, "jabber:client", "body");
        const sp_node *subj =
            sp_find_child(inner, "jabber:client", "subject");

        check_attr(label, inner, "type", "groupchat");
        if (want_body) {
            if (!b || !b->text || strcmp(b->text, want_body) != 0) {
                fprintf(stderr, "FAIL [%s]: forwarded body mismatch\n",
                        label);
                g_failures++;
            }
        }
        if (want_subject) {
            if (!subj || !subj->text ||
                strcmp(subj->text, want_subject) != 0) {
                fprintf(stderr, "FAIL [%s]: forwarded subject mismatch\n",
                        label);
                g_failures++;
            }
        }
        sid = sp_find_child(inner, SID_NS, "stanza-id");
        check_name(label, sid, SID_NS, "stanza-id");
        if (sid && rid) {
            check_attr(label, sid, "id", rid);
            check_attr(label, sid, "by", room);
        }
    }
}

static void check_user_mam_result(const char *label, const sp_node *msg,
                                  const char *user_bare,
                                  const char *requester_full,
                                  const char *room, const char *from_occ,
                                  const char *want_body)
{
    const sp_node *res;
    const sp_node *fwd;
    const sp_node *inner;
    const sp_node *b;
    const sp_node *sid_room;
    const sp_node *sid_user;
    const char *rid;

    check_name(label, msg, "jabber:client", "message");
    check_attr(label, msg, "from", user_bare);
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
    fwd = sp_find_child(res, FWD_NS, "forwarded");
    check_name(label, fwd, FWD_NS, "forwarded");
    if (!fwd) {
        return;
    }
    inner = sp_find_child(fwd, "jabber:client", "message");
    check_name(label, inner, "jabber:client", "message");
    if (!inner) {
        return;
    }
    check_attr(label, inner, "from", from_occ);
    check_attr(label, inner, "type", "groupchat");
    b = sp_find_child(inner, "jabber:client", "body");
    if (!b || !b->text || strcmp(b->text, want_body) != 0) {
        fprintf(stderr, "FAIL [%s]: forwarded body mismatch\n", label);
        g_failures++;
    }
    sid_room = sid_by(inner, room);
    sid_user = sid_by(inner, user_bare);
    CHECK(sid_room != NULL);
    CHECK(sid_user != NULL);
    if (sid_user && rid) {
        check_attr(label, sid_user, "id", rid);
    }
    if (sid_room && sid_user) {
        const char *a = mdg_sp_attr(sid_room, "id");
        const char *c = mdg_sp_attr(sid_user, "id");

        if (a && c) {
            CHECK(strcmp(a, c) != 0);
        }
    }
}

/* ---- test 1: room chat, subject, room MAM and user mirrors --------------- */

static void test_room_chat_and_mam(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *room = "room@conference.example.test";

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test", "conference.example.test") != 0) {
        return;
    }
    setup_accounts();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0 &&
                client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1") == 0 &&
                expect_ready(b, "bob r1", 5000) == 0 &&
                client_connect(c, "127.0.0.1", v4, "carol", "carolpw", "r1",
                               "carol r1") == 0 &&
                expect_ready(c, "carol r1", 5000) == 0) {
                sp_node *s;
                const sp_node *item;
                char r1_uid[64] = "";
                char r2_uid[64] = "";
                char subj_uid[64] = "";

                /* alice creates the room (locked), gets self presence 110+201 */
                send_xml(a, "alice join",
                         "<presence id='j1' "
                         "to='room@conference.example.test/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(a, "alice join self", 4000);
                if (s) {
                    check_self_presence("alice join self", s, room, "n1",
                                        "alice@example.test/r1", "owner",
                                        "moderator", 1);
                    check_attr("alice join self", s, "id", "j1");
                    item = presence_item(s);
                    check_attr("alice join self", item, "jid",
                               "alice@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                /* instant room: empty submit on locked room */
                send_iq(a, "alice instant", "set", "i1", room,
                        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                        "<x xmlns='jabber:x:data' type='submit'/>"
                        "</query>");
                s = collect_iq_result(a, "alice instant", "i1", room,
                                      "alice@example.test/r1");
                mdg_tc_stanza_free(s);

                /* bob joins: alice presence, self presence (110), subject */
                send_xml(b, "bob join",
                         "<presence "
                         "to='room@conference.example.test/n2'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(b, "bob join alice", 4000);
                if (s) {
                    check_presence_head("bob join alice", s, NULL,
                                        "room@conference.example.test/n1",
                                        "bob@example.test/r1");
                    item = presence_item(s);
                    check_attr("bob join alice", item, "affiliation",
                               "owner");
                    check_attr("bob join alice", item, "role", "moderator");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob join self", 4000);
                if (s) {
                    check_self_presence("bob join self", s, room, "n2",
                                        "bob@example.test/r1", "none",
                                        "participant", 0);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob join subject", 4000);
                if (s) {
                    const sp_node *subj;

                    check_name("bob join subject", s, "jabber:client",
                               "message");
                    check_attr("bob join subject", s, "from", room);
                    check_attr("bob join subject", s, "to",
                               "bob@example.test/r1");
                    check_attr("bob join subject", s, "type", "groupchat");
                    subj = sp_find_child(s, "jabber:client", "subject");
                    check_name("bob join subject", subj, "jabber:client",
                               "subject");
                    CHECK(subj && (subj->text == NULL || subj->text[0] == '\0'));
                    CHECK(sp_find_child(s, DELAY_NS, "delay") == NULL);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(a, "alice sees bob", 4000);
                if (s) {
                    check_presence_head("alice sees bob", s, NULL,
                                        "room@conference.example.test/n2",
                                        "alice@example.test/r1");
                    item = presence_item(s);
                    check_attr("alice sees bob", item, "affiliation",
                               "none");
                    check_attr("alice sees bob", item, "role",
                               "participant");
                    check_attr("alice sees bob", item, "jid",
                               "bob@example.test/r1");
                    mdg_tc_stanza_free(s);
                }

                /* alice groupchat m1 -> both get reflected copies */
                send_xml(a, "alice m1",
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='m1'><body>hello</body>"
                         "</message>");
                s = collect_stanza(a, "alice m1 copy", 4000);
                if (s) {
                    check_groupchat_body("alice m1 copy", s, room, "n1",
                                         "alice@example.test/r1", "m1",
                                         "hello", "alice@example.test",
                                         r1_uid, sizeof r1_uid);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob m1 copy", 4000);
                if (s) {
                    char bob_room_uid[64];

                    check_groupchat_body("bob m1 copy", s, room, "n1",
                                         "bob@example.test/r1", "m1",
                                         "hello", "bob@example.test",
                                         bob_room_uid, sizeof bob_room_uid);
                    CHECK(strcmp(bob_room_uid, r1_uid) == 0);
                    mdg_tc_stanza_free(s);
                }
                CHECK(r1_uid[0] != '\0');

                /* bob replies m2 */
                send_xml(b, "bob m2",
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='m2'><body>reply</body>"
                         "</message>");
                s = collect_stanza(a, "alice m2 copy", 4000);
                if (s) {
                    check_groupchat_body("alice m2 copy", s, room, "n2",
                                         "alice@example.test/r1", "m2",
                                         "reply", "alice@example.test",
                                         r2_uid, sizeof r2_uid);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob m2 copy", 4000);
                if (s) {
                    char bob_room_uid[64];

                    check_groupchat_body("bob m2 copy", s, room, "n2",
                                         "bob@example.test/r1", "m2",
                                         "reply", "bob@example.test",
                                         bob_room_uid, sizeof bob_room_uid);
                    CHECK(strcmp(bob_room_uid, r2_uid) == 0);
                    mdg_tc_stanza_free(s);
                }
                CHECK(r2_uid[0] != '\0');

                /* alice sets the subject -> both get the broadcast */
                send_xml(a, "alice subject",
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='s1'>"
                         "<subject>Topic</subject></message>");
                s = collect_stanza(a, "alice subject copy", 4000);
                if (s) {
                    const sp_node *subj =
                        sp_find_child(s, "jabber:client", "subject");
                    const sp_node *sid_room;

                    check_name("alice subject copy", s, "jabber:client",
                               "message");
                    check_attr("alice subject copy", s, "from",
                               "room@conference.example.test/n1");
                    check_attr("alice subject copy", s, "to",
                               "alice@example.test/r1");
                    check_attr("alice subject copy", s, "type", "groupchat");
                    check_name("alice subject copy", subj, "jabber:client",
                               "subject");
                    CHECK(subj && subj->text &&
                          strcmp(subj->text, "Topic") == 0);
                    sid_room = sid_by(s, room);
                    CHECK(sid_room != NULL);
                    snprintf(subj_uid, sizeof subj_uid, "%s",
                             sid_room ? mdg_sp_attr(sid_room, "id") : "");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob subject copy", 4000);
                if (s) {
                    const sp_node *subj =
                        sp_find_child(s, "jabber:client", "subject");
                    const sp_node *sid_room;

                    check_name("bob subject copy", s, "jabber:client",
                               "message");
                    check_attr("bob subject copy", s, "from",
                               "room@conference.example.test/n1");
                    check_attr("bob subject copy", s, "to",
                               "bob@example.test/r1");
                    check_attr("bob subject copy", s, "type", "groupchat");
                    check_name("bob subject copy", subj, "jabber:client",
                               "subject");
                    CHECK(subj && subj->text &&
                          strcmp(subj->text, "Topic") == 0);
                    sid_room = sid_by(s, room);
                    CHECK(sid_room != NULL);
                    mdg_tc_stanza_free(s);
                }
                CHECK(subj_uid[0] != '\0');

                /* carol joins later: existing presences, self 110, subject +
                 * delay; alice and bob see carol's presence. */
                send_xml(c, "carol join",
                         "<presence "
                         "to='room@conference.example.test/n3'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(c, "carol sees alice", 4000);
                if (s) {
                    check_presence_head("carol sees alice", s, NULL,
                                        "room@conference.example.test/n1",
                                        "carol@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(c, "carol sees bob", 4000);
                if (s) {
                    check_presence_head("carol sees bob", s, NULL,
                                        "room@conference.example.test/n2",
                                        "carol@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(c, "carol self", 4000);
                if (s) {
                    check_self_presence("carol self", s, room, "n3",
                                        "carol@example.test/r1", "none",
                                        "participant", 0);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(c, "carol subject", 4000);
                if (s) {
                    const sp_node *subj =
                        sp_find_child(s, "jabber:client", "subject");
                    const sp_node *delay = sp_find_child(s, DELAY_NS, "delay");

                    check_name("carol subject", s, "jabber:client",
                               "message");
                    check_attr("carol subject", s, "from", room);
                    check_attr("carol subject", s, "to",
                               "carol@example.test/r1");
                    check_attr("carol subject", s, "type", "groupchat");
                    check_name("carol subject", subj, "jabber:client",
                               "subject");
                    CHECK(subj && subj->text &&
                          strcmp(subj->text, "Topic") == 0);
                    check_name("carol subject", delay, DELAY_NS, "delay");
                    if (delay) {
                        const char *stamp = mdg_sp_attr(delay, "stamp");

                        check_attr("carol subject", delay, "from", room);
                        if (!stamp || strlen(stamp) != 20 ||
                            stamp[19] != 'Z') {
                            fprintf(stderr,
                                    "FAIL [carol subject]: bad delay stamp\n");
                            g_failures++;
                        }
                    }
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(a, "alice sees carol", 4000);
                if (s) {
                    check_presence_head("alice sees carol", s, NULL,
                                        "room@conference.example.test/n3",
                                        "alice@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob sees carol", 4000);
                if (s) {
                    check_presence_head("bob sees carol", s, NULL,
                                        "room@conference.example.test/n3",
                                        "bob@example.test/r1");
                    mdg_tc_stanza_free(s);
                }

                /* bob queries the room archive: 3 rows (m1, m2, subject) */
                {
                    mam_response r;

                    send_iq(b, "bob room mam", "set", "rq1", room,
                            "<query xmlns='urn:xmpp:mam:2'/>");
                    mam_collect(b, "bob room mam", "rq1", &r);
                    check_fin_iq("bob room mam fin", r.fin_iq, "rq1", room,
                                 "bob@example.test/r1", 1);
                    CHECK(r.count == 3);
                    if (r.count == 3) {
                        check_room_mam_result("bob room mam r0",
                                              r.results[0], room,
                                              "bob@example.test/r1",
                                              "hello", NULL);
                        check_room_mam_result("bob room mam r1",
                                              r.results[1], room,
                                              "bob@example.test/r1",
                                              "reply", NULL);
                        check_room_mam_result("bob room mam r2",
                                              r.results[2], room,
                                              "bob@example.test/r1", NULL,
                                              "Topic");
                    }
                    mam_response_free(&r);
                }

                /* bob's own archive: default excludes groupchat mirrors */
                {
                    mam_response r;

                    send_iq(b, "bob own default", "set", "bq1", NULL,
                            "<query xmlns='urn:xmpp:mam:2'/>");
                    mam_collect(b, "bob own default", "bq1", &r);
                    check_fin_iq("bob own default fin", r.fin_iq, "bq1",
                                 "bob@example.test",
                                 "bob@example.test/r1", 1);
                    CHECK(r.count == 0);
                    mam_response_free(&r);
                }
                /* include-groupchat=true: two mirror rows (m1, reply) */
                {
                    mam_response r;

                    send_iq(b, "bob own groupchat", "set", "bq2", NULL,
                            "<query xmlns='urn:xmpp:mam:2'>"
                            "<x xmlns='jabber:x:data' type='submit'>"
                            MAM_FORM_TYPE_FIELD
                            "<field var='include-groupchat'>"
                            "<value>true</value></field></x></query>");
                    mam_collect(b, "bob own groupchat", "bq2", &r);
                    check_fin_iq("bob own groupchat fin", r.fin_iq, "bq2",
                                 "bob@example.test",
                                 "bob@example.test/r1", 1);
                    CHECK(r.count == 2);
                    if (r.count == 2) {
                        check_user_mam_result(
                            "bob own groupchat r0", r.results[0],
                            "bob@example.test", "bob@example.test/r1", room,
                            "room@conference.example.test/n1", "hello");
                        check_user_mam_result(
                            "bob own groupchat r1", r.results[1],
                            "bob@example.test", "bob@example.test/r1", room,
                            "room@conference.example.test/n2", "reply");
                    }
                    mam_response_free(&r);
                }

                /* room metadata: start/end ids of the room archive */
                send_iq(b, "bob room metadata", "get", "rmd", room,
                        "<metadata xmlns='urn:xmpp:mam:2'/>");
                s = collect_iq_result(b, "bob room metadata", "rmd", room,
                                      "bob@example.test/r1");
                if (s) {
                    const sp_node *md =
                        sp_find_child(s, MAM_NS, "metadata");
                    const sp_node *start =
                        sp_find_child(md, MAM_NS, "start");
                    const sp_node *end = sp_find_child(md, MAM_NS, "end");

                    check_name("bob room metadata", md, MAM_NS, "metadata");
                    check_name("bob room metadata", start, MAM_NS, "start");
                    check_name("bob room metadata", end, MAM_NS, "end");
                    if (start && end) {
                        check_attr("bob room metadata", start, "id", r1_uid);
                        check_attr("bob room metadata", end, "id", subj_uid);
                    }
                    mdg_tc_stanza_free(s);
                }

                /* room form discovery: 7 fields, no include-groupchat */
                send_iq(b, "bob room form", "get", "rfd", room,
                        "<query xmlns='urn:xmpp:mam:2'/>");
                s = collect_iq_result(b, "bob room form", "rfd", room,
                                      "bob@example.test/r1");
                if (s) {
                    const sp_node *q = sp_find_child(s, MAM_NS, "query");
                    const sp_node *x = sp_find_child(q, XDATA_NS, "x");

                    check_name("bob room form", q, MAM_NS, "query");
                    check_name("bob room form", x, XDATA_NS, "x");
                    check_attr("bob room form", x, "type", "form");
                    if (x) {
                        const char *ft = form_value(x, "FORM_TYPE");

                        CHECK(ft && strcmp(ft, MAM_NS) == 0);
                        CHECK(form_field(x, "with") != NULL);
                        CHECK(form_field(x, "ids") != NULL);
                        CHECK(form_field(x, "include-groupchat") == NULL);
                        CHECK(x->child_count == 7);
                    }
                    mdg_tc_stanza_free(s);
                }

                /* bob leaves, then alice leaves: clean unavailables */
                send_xml(b, "bob leave",
                         "<presence type='unavailable' "
                         "to='room@conference.example.test/n2'/>");
                s = collect_stanza(b, "bob leave self", 4000);
                if (s) {
                    check_presence_head("bob leave self", s, "unavailable",
                                        "room@conference.example.test/n2",
                                        "bob@example.test/r1");
                    item = presence_item(s);
                    check_attr("bob leave self", item, "role", "none");
                    CHECK(presence_status_has(s, 110));
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(a, "alice sees bob leave", 4000);
                if (s) {
                    check_presence_head("alice sees bob leave", s,
                                        "unavailable",
                                        "room@conference.example.test/n2",
                                        "alice@example.test/r1");
                    CHECK(!presence_status_has(s, 110));
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(c, "carol sees bob leave", 4000);
                if (s) {
                    check_presence_head("carol sees bob leave", s,
                                        "unavailable",
                                        "room@conference.example.test/n2",
                                        "carol@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                send_xml(a, "alice leave",
                         "<presence type='unavailable' "
                         "to='room@conference.example.test/n1'/>");
                s = collect_stanza(a, "alice leave self", 4000);
                if (s) {
                    check_presence_head("alice leave self", s, "unavailable",
                                        "room@conference.example.test/n1",
                                        "alice@example.test/r1");
                    CHECK(presence_status_has(s, 110));
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(c, "carol sees alice leave", 4000);
                if (s) {
                    check_presence_head("carol sees alice leave", s,
                                        "unavailable",
                                        "room@conference.example.test/n1",
                                        "carol@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                /* Server-level global-unavailable hook: alice rejoins,
                 * both become globally available, then alice sends a
                 * global unavailable; leave-all emits her room unavailable
                 * to carol. */
                send_xml(a, "alice rejoin",
                         "<presence "
                         "to='room@conference.example.test/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(a, "alice rejoin sees carol", 4000);
                if (s) {
                    check_presence_head("alice rejoin sees carol", s, NULL,
                                        "room@conference.example.test/n3",
                                        "alice@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(a, "alice rejoin self", 4000);
                if (s) {
                    check_self_presence("alice rejoin self", s, room, "n1",
                                        "alice@example.test/r1", "owner",
                                        "moderator", 0);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(a, "alice rejoin subject", 4000);
                if (s) {
                    check_name("alice rejoin subject", s, "jabber:client",
                               "message");
                    check_attr("alice rejoin subject", s, "from", room);
                    check_attr("alice rejoin subject", s, "type",
                               "groupchat");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(c, "carol sees alice rejoin", 4000);
                if (s) {
                    check_presence_head("carol sees alice rejoin", s, NULL,
                                        "room@conference.example.test/n1",
                                        "carol@example.test/r1");
                    mdg_tc_stanza_free(s);
                }

                send_xml(a, "alice global avail", "<presence/>");
                s = collect_stanza(a, "alice global avail echo", 4000);
                if (s) {
                    check_presence_head("alice global avail echo", s, NULL,
                                        "alice@example.test/r1",
                                        "alice@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                send_xml(c, "carol global avail", "<presence/>");
                s = collect_stanza(c, "carol global avail echo", 4000);
                if (s) {
                    check_presence_head("carol global avail echo", s, NULL,
                                        "carol@example.test/r1",
                                        "carol@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                send_xml(a, "alice global unavailable",
                         "<presence type='unavailable'/>");
                s = collect_stanza(a, "alice global unavail echo", 4000);
                if (s) {
                    check_presence_head("alice global unavail echo", s,
                                        "unavailable",
                                        "alice@example.test/r1",
                                        "alice@example.test/r1");
                    CHECK(sp_find_child(s, MUC_USER_NS, "x") == NULL);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(c, "carol sees alice global unavail", 4000);
                if (s) {
                    check_presence_head("carol sees alice global unavail", s,
                                        "unavailable",
                                        "room@conference.example.test/n1",
                                        "carol@example.test/r1");
                    item = presence_item(s);
                    check_attr("carol sees alice global unavail", item,
                               "affiliation", "owner");
                    check_attr("carol sees alice global unavail", item,
                               "role", "none");
                    CHECK(!presence_status_has(s, 110));
                    mdg_tc_stanza_free(s);
                }

                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b));
                CHECK(mdg_tc_is_ready(c));

                /* Server-level shutdown 332: carol (still in the room) gets
                 * the 332 self-unavailable before the stream closes. */
                CHECK(mdg_test_child_stop(&child) == 0);
                s = collect_stanza(c, "carol shutdown 332", 4000);
                if (s) {
                    check_presence_head("carol shutdown 332", s,
                                        "unavailable",
                                        "room@conference.example.test/n3",
                                        "carol@example.test/r1");
                    CHECK(presence_status_has(s, 110));
                    CHECK(presence_status_has(s, 332));
                    mdg_tc_stanza_free(s);
                }
                {
                    int code = -1;

                    CHECK(mdg_test_wait_exit(&child, 5000, &code) == 1);
                    CHECK(code == 0);
                    mdg_test_child_cleanup(&child);
                }
            }
            mdg_tc_destroy(c);
            c = NULL;
            mdg_tc_destroy(b);
            b = NULL;
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "muc chat server");
    }
    mdg_tc_destroy(c);
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("muc chat", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- test 2: moderation, config, restart and locked-room destroy --------- */

static void test_muc_moderation_config_and_restart(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    mdg_tc *c = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    const char *room = "room@conference.example.test";

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test", "conference.example.test") != 0) {
        return;
    }
    setup_accounts();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            b = new_client(loop);
            c = new_client(loop);
            if (a && b && c &&
                client_connect(a, "127.0.0.1", v4, "alice", "alicepw", "r1",
                               "alice r1") == 0 &&
                expect_ready(a, "alice r1", 5000) == 0 &&
                client_connect(b, "127.0.0.1", v4, "bob", "bobpw", "r1",
                               "bob r1") == 0 &&
                expect_ready(b, "bob r1", 5000) == 0 &&
                client_connect(c, "127.0.0.1", v4, "carol", "carolpw", "r1",
                               "carol r1") == 0 &&
                expect_ready(c, "carol r1", 5000) == 0) {
                sp_node *s;
                const sp_node *item;

                /* alice creates the locked room */
                send_xml(a, "alice create",
                         "<presence "
                         "to='room@conference.example.test/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(a, "alice create self", 4000);
                if (s) {
                    check_self_presence("alice create self", s, room, "n1",
                                        "alice@example.test/r1", "owner",
                                        "moderator", 1);
                    mdg_tc_stanza_free(s);
                }

                /* owner config form request */
                send_iq(a, "alice config get", "get", "cf1", room,
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#owner'/>");
                s = collect_iq_result(a, "alice config get", "cf1", room,
                                      "alice@example.test/r1");
                if (s) {
                    const sp_node *q =
                        sp_find_child(s, MUC_OWNER_NS, "query");
                    const sp_node *x = sp_find_child(q, XDATA_NS, "x");

                    check_name("alice config get", q, MUC_OWNER_NS, "query");
                    check_name("alice config get", x, XDATA_NS, "x");
                    check_attr("alice config get", x, "type", "form");
                    if (x) {
                        const char *ft = form_value(x, "FORM_TYPE");

                        CHECK(ft && strcmp(ft, ROOMCONFIG_FORM_TYPE) == 0);
                        CHECK(x->child_count == 9);
                        CHECK(form_field(x,
                                         "muc#roomconfig_membersonly") !=
                              NULL);
                        CHECK(form_value(x, "muc#roomconfig_persistentroom") &&
                              strcmp(form_value(x,
                                                "muc#roomconfig_persistentroom"),
                                     "0") == 0);
                        CHECK(form_value(x, "muc#roomconfig_maxusers") &&
                              strcmp(form_value(x,
                                                "muc#roomconfig_maxusers"),
                                     "100") == 0);
                    }
                    mdg_tc_stanza_free(s);
                }

                /* submit persistent, members-only, moderated, whois, maxusers,
                 * roomname */
                send_iq(a, "alice config set", "set", "cf2", room,
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#owner'>"
                        "<x xmlns='jabber:x:data' type='submit'>"
                        ROOMCONFIG_FORM_TYPE_FIELD
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_membersonly'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_moderatedroom'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>moderators</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>5</value></field>"
                        "<field var='muc#roomconfig_roomname'>"
                        "<value>Test</value></field>"
                        "</x></query>");
                s = collect_iq_result(a, "alice config set", "cf2", room,
                                      "alice@example.test/r1");
                mdg_tc_stanza_free(s);

                /* bob (not a member) cannot join */
                send_xml(b, "bob join refused",
                         "<presence "
                         "to='room@conference.example.test/n2'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(b, "bob join refused", 4000);
                if (s) {
                    check_presence_error("bob join refused", s, NULL,
                                         "room@conference.example.test/n2",
                                         "bob@example.test/r1", "auth",
                                         "registration-required");
                    mdg_tc_stanza_free(s);
                }

                /* non-member room MAM query forbidden in members-only room */
                send_iq(b, "bob room mam forbidden", "set", "bf1", room,
                        "<query xmlns='urn:xmpp:mam:2'/>");
                s = collect_stanza(b, "bob room mam forbidden", 4000);
                if (s) {
                    check_iq_error("bob room mam forbidden", s, "bf1", "auth",
                                   "forbidden", room,
                                   "bob@example.test/r1");
                    mdg_tc_stanza_free(s);
                }

                /* alice grants membership to bob */
                send_iq(a, "alice grant member", "set", "a1", room,
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#admin'>"
                        "<item affiliation='member' "
                        "jid='bob@example.test'/></query>");
                s = collect_iq_result(a, "alice grant member", "a1", room,
                                      "alice@example.test/r1");
                mdg_tc_stanza_free(s);

                /* bob joins as visitor (moderated, member) */
                send_xml(b, "bob join member",
                         "<presence "
                         "to='room@conference.example.test/n2'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(b, "bob join member alice", 4000);
                if (s) {
                    check_presence_head("bob join member alice", s, NULL,
                                        "room@conference.example.test/n1",
                                        "bob@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob join member self", 4000);
                if (s) {
                    check_self_presence("bob join member self", s, room,
                                        "n2", "bob@example.test/r1",
                                        "member", "visitor", 0);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob join member subject", 4000);
                if (s) {
                    check_name("bob join member subject", s, "jabber:client",
                               "message");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(a, "alice sees bob member", 4000);
                if (s) {
                    check_presence_head("alice sees bob member", s, NULL,
                                        "room@conference.example.test/n2",
                                        "alice@example.test/r1");
                    item = presence_item(s);
                    check_attr("alice sees bob member", item, "affiliation",
                               "member");
                    check_attr("alice sees bob member", item, "role",
                               "visitor");
                    check_attr("alice sees bob member", item, "jid",
                               "bob@example.test/r1");
                    mdg_tc_stanza_free(s);
                }

                /* visitor cannot send groupchat */
                send_xml(b, "bob no voice",
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='v1'><body>cant</body>"
                         "</message>");
                s = collect_stanza(b, "bob no voice", 4000);
                if (s) {
                    check_message_error("bob no voice", s, "v1", room,
                                        "bob@example.test/r1", "auth",
                                        "forbidden");
                    mdg_tc_stanza_free(s);
                }

                /* alice grants voice: result IQ to alice then presence
                 * broadcasts (alice, then bob with 110) */
                send_iq(a, "alice grant voice", "set", "a2", room,
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#admin'>"
                        "<item nick='n2' role='participant'/></query>");
                s = collect_iq_result(a, "alice grant voice", "a2", room,
                                      "alice@example.test/r1");
                mdg_tc_stanza_free(s);
                s = collect_stanza(a, "alice sees bob voice", 4000);
                if (s) {
                    check_presence_head("alice sees bob voice", s, NULL,
                                        "room@conference.example.test/n2",
                                        "alice@example.test/r1");
                    item = presence_item(s);
                    check_attr("alice sees bob voice", item, "affiliation",
                               "member");
                    check_attr("alice sees bob voice", item, "role",
                               "participant");
                    check_attr("alice sees bob voice", item, "jid",
                               "bob@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(b, "bob voice self", 4000);
                if (s) {
                    check_presence_head("bob voice self", s, NULL,
                                        "room@conference.example.test/n2",
                                        "bob@example.test/r1");
                    item = presence_item(s);
                    check_attr("bob voice self", item, "affiliation",
                               "member");
                    check_attr("bob voice self", item, "role",
                               "participant");
                    CHECK(presence_status_has(s, 110));
                    mdg_tc_stanza_free(s);
                }

                /* bob can now send groupchat */
                send_xml(b, "bob voiced",
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='bm1'><body>hi</body>"
                         "</message>");
                s = collect_stanza(b, "bob voiced copy", 4000);
                if (s) {
                    char ruid[64];

                    check_groupchat_body("bob voiced copy", s, room, "n2",
                                         "bob@example.test/r1", "bm1", "hi",
                                         "bob@example.test", ruid,
                                         sizeof ruid);
                    mdg_tc_stanza_free(s);
                }
                s = collect_stanza(a, "alice sees bob voiced", 4000);
                if (s) {
                    char auid[64];

                    check_groupchat_body("alice sees bob voiced", s, room,
                                         "n2", "alice@example.test/r1",
                                         "bm1", "hi", "alice@example.test",
                                         auid, sizeof auid);
                    mdg_tc_stanza_free(s);
                }

                /* alice kicks bob (reason): bob self unavailable 110+307,
                 * then result IQ to alice, then alice gets unavailable 307 */
                send_iq(a, "alice kick bob", "set", "k1", room,
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#admin'>"
                        "<item nick='n2' role='none'>"
                        "<reason>bye</reason></item></query>");
                s = collect_stanza(b, "bob kicked self", 4000);
                if (s) {
                    check_presence_head("bob kicked self", s, "unavailable",
                                        "room@conference.example.test/n2",
                                        "bob@example.test/r1");
                    item = presence_item(s);
                    check_attr("bob kicked self", item, "affiliation",
                               "member");
                    check_attr("bob kicked self", item, "role", "none");
                    CHECK(presence_status_has(s, 110));
                    CHECK(presence_status_has(s, 307));
                    CHECK(sp_find_child(item, MUC_USER_NS, "reason") != NULL);
                    CHECK(sp_find_child(item, MUC_USER_NS, "actor") != NULL);
                    mdg_tc_stanza_free(s);
                }
                s = collect_iq_result(a, "alice kick bob", "k1", room,
                                      "alice@example.test/r1");
                mdg_tc_stanza_free(s);
                s = collect_stanza(a, "alice sees bob kicked", 4000);
                if (s) {
                    check_presence_head("alice sees bob kicked", s,
                                        "unavailable",
                                        "room@conference.example.test/n2",
                                        "alice@example.test/r1");
                    CHECK(presence_status_has(s, 307));
                    CHECK(!presence_status_has(s, 110));
                    mdg_tc_stanza_free(s);
                }

                /* alice bans bob: result IQ only (bob no longer occupant) */
                send_iq(a, "alice ban bob", "set", "bn1", room,
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#admin'>"
                        "<item affiliation='outcast' "
                        "jid='bob@example.test'/></query>");
                s = collect_iq_result(a, "alice ban bob", "bn1", room,
                                      "alice@example.test/r1");
                mdg_tc_stanza_free(s);

                /* banned bob cannot join */
                send_xml(b, "bob banned join",
                         "<presence "
                         "to='room@conference.example.test/n2'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(b, "bob banned join", 4000);
                if (s) {
                    check_presence_error("bob banned join", s, NULL,
                                         "room@conference.example.test/n2",
                                         "bob@example.test/r1", "auth",
                                         "forbidden");
                    mdg_tc_stanza_free(s);
                }

                /* alice leaves; persistent room stays */
                send_xml(a, "alice leave",
                         "<presence type='unavailable' "
                         "to='room@conference.example.test/n1'/>");
                s = collect_stanza(a, "alice leave self", 4000);
                if (s) {
                    check_presence_head("alice leave self", s, "unavailable",
                                        "room@conference.example.test/n1",
                                        "alice@example.test/r1");
                    CHECK(presence_status_has(s, 110));
                    mdg_tc_stanza_free(s);
                }
                CHECK(mdg_tc_is_ready(a));
                CHECK(mdg_tc_is_ready(b));
            }
            mdg_tc_destroy(c);
            c = NULL;
            mdg_tc_destroy(b);
            b = NULL;
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "muc moderation first server");
        memset(&child, 0, sizeof child);

        /* restart with the same databases */
        if (start_server(&child, &v4, &v6) == 0) {
            loop = xp_io_create();
            CHECK(loop != NULL);
            if (loop) {
                a = new_client(loop);
                c = new_client(loop);
                if (a && c &&
                    client_connect(a, "127.0.0.1", v4, "alice", "alicepw",
                                   "r1", "alice r1 restart") == 0 &&
                    expect_ready(a, "alice r1 restart", 5000) == 0 &&
                    client_connect(c, "127.0.0.1", v4, "carol", "carolpw",
                                   "r1", "carol r1 restart") == 0 &&
                    expect_ready(c, "carol r1 restart", 5000) == 0) {
                    sp_node *s;
                    const sp_node *item;

                    /* alice rejoins the persistent room */
                    send_xml(a, "alice rejoin",
                             "<presence "
                             "to='room@conference.example.test/owner'>"
                             "<x xmlns='http://jabber.org/protocol/muc'/>"
                             "</presence>");
                    s = collect_stanza(a, "alice rejoin self", 4000);
                    if (s) {
                        check_self_presence("alice rejoin self", s, room,
                                            "owner", "alice@example.test/r1",
                                            "owner", "moderator", 0);
                        mdg_tc_stanza_free(s);
                    }
                    s = collect_stanza(a, "alice rejoin subject", 4000);
                    if (s) {
                        check_name("alice rejoin subject", s, "jabber:client",
                                   "message");
                        check_attr("alice rejoin subject", s, "from", room);
                        check_attr("alice rejoin subject", s, "type",
                                   "groupchat");
                        mdg_tc_stanza_free(s);
                    }

                    /* persisted config */
                    send_iq(a, "alice config again", "get", "cf3", room,
                            "<query "
                            "xmlns='http://jabber.org/protocol/muc#owner'/>");
                    s = collect_iq_result(a, "alice config again", "cf3",
                                          room, "alice@example.test/r1");
                    if (s) {
                        const sp_node *q =
                            sp_find_child(s, MUC_OWNER_NS, "query");
                        const sp_node *x = sp_find_child(q, XDATA_NS, "x");

                        if (x) {
                            const char *pv = form_value(
                                x, "muc#roomconfig_persistentroom");
                            const char *mv = form_value(
                                x, "muc#roomconfig_membersonly");
                            const char *mod = form_value(
                                x, "muc#roomconfig_moderatedroom");
                            const char *wv = form_value(
                                x, "muc#roomconfig_whois");
                            const char *mx = form_value(
                                x, "muc#roomconfig_maxusers");
                            const char *rn = form_value(
                                x, "muc#roomconfig_roomname");

                            CHECK(pv && strcmp(pv, "1") == 0);
                            CHECK(mv && strcmp(mv, "1") == 0);
                            CHECK(mod && strcmp(mod, "1") == 0);
                            CHECK(wv && strcmp(wv, "moderators") == 0);
                            CHECK(mx && strcmp(mx, "5") == 0);
                            CHECK(rn && strcmp(rn, "Test") == 0);
                        } else {
                            CHECK(0);
                        }
                        mdg_tc_stanza_free(s);
                    }

                    /* persisted ban list */
                    send_iq(a, "alice ban list", "get", "bl1", room,
                            "<query "
                            "xmlns='http://jabber.org/protocol/muc#admin'>"
                            "<item affiliation='outcast'/></query>");
                    s = collect_iq_result(a, "alice ban list", "bl1", room,
                                          "alice@example.test/r1");
                    if (s) {
                        const sp_node *q =
                            sp_find_child(s, MUC_ADMIN_NS, "query");
                        const sp_node *bi =
                            sp_find_child(q, MUC_ADMIN_NS, "item");

                        check_name("alice ban list", bi, MUC_ADMIN_NS,
                                   "item");
                        if (bi) {
                            check_attr("alice ban list", bi, "jid",
                                       "bob@example.test");
                            check_attr("alice ban list", bi, "affiliation",
                                       "outcast");
                        }
                        mdg_tc_stanza_free(s);
                    }

                    /* locked room: created by carol, refused to alice while
                     * locked, destroyed on carol's disconnect. */
                    send_xml(c, "carol tmp create",
                             "<presence "
                             "to='tmp@conference.example.test/x'>"
                             "<x xmlns='http://jabber.org/protocol/muc'/>"
                             "</presence>");
                    s = collect_stanza(c, "carol tmp self", 4000);
                    if (s) {
                        check_self_presence("carol tmp self", s,
                                            "tmp@conference.example.test",
                                            "x", "carol@example.test/r1",
                                            "owner", "moderator", 1);
                        mdg_tc_stanza_free(s);
                    }
                    send_xml(a, "alice tmp locked join",
                             "<presence "
                             "to='tmp@conference.example.test/y'>"
                             "<x xmlns='http://jabber.org/protocol/muc'/>"
                             "</presence>");
                    s = collect_stanza(a, "alice tmp locked join", 4000);
                    if (s) {
                        check_presence_error(
                            "alice tmp locked join", s, NULL,
                            "tmp@conference.example.test/y",
                            "alice@example.test/r1", "cancel",
                            "item-not-found");
                        mdg_tc_stanza_free(s);
                    }
                    CHECK(mdg_tc_close(c) == 0);
                    CHECK(mdg_tc_wait_closed(c, 3000) == 1);
                    CHECK(mdg_test_wait_log(
                              g_log,
                              "destroyed locked room "
                              "tmp@conference.example.test",
                              3000) == 1);
                    mdg_tc_destroy(c);
                    c = NULL;
                    /* no leftover locked room: a fresh join creates a new
                     * room with alice as owner */
                    send_xml(a, "alice tmp new join",
                             "<presence "
                             "to='tmp@conference.example.test/y'>"
                             "<x xmlns='http://jabber.org/protocol/muc'/>"
                             "</presence>");
                    s = collect_stanza(a, "alice tmp new self", 4000);
                    if (s) {
                        check_self_presence("alice tmp new self", s,
                                            "tmp@conference.example.test",
                                            "y", "alice@example.test/r1",
                                            "owner", "moderator", 1);
                        item = presence_item(s);
                        check_attr("alice tmp new self", item, "jid",
                                   "alice@example.test/r1");
                        mdg_tc_stanza_free(s);
                    }
                    CHECK(mdg_tc_is_ready(a));
                }
                mdg_tc_destroy(c);
                c = NULL;
                mdg_tc_destroy(a);
                a = NULL;
                xp_io_destroy(loop);
                loop = NULL;
            }
            stop_server(&child, "muc moderation second server");
            memset(&child, 0, sizeof child);
        }
    }
    mdg_tc_destroy(c);
    mdg_tc_destroy(b);
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("muc moderation", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- test 3: no muc_domain keeps existing remote-domain routing ---------- */

static void test_muc_no_domain_behavior(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test", NULL) != 0) {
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
                sp_node *s;

                /* presence to MUC-like remote domain: presence handler's
                 * unchanged remote error */
                send_xml(a, "muc presence no domain",
                         "<presence id='p1' "
                         "to='room@conference.example.test/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>");
                s = collect_stanza(a, "muc presence no domain", 4000);
                if (s) {
                    check_presence_error(
                        "muc presence no domain", s, "p1",
                        "room@conference.example.test/n1",
                        "alice@example.test/r1", "cancel",
                        "remote-server-not-found");
                    mdg_tc_stanza_free(s);
                }
                /* message to MUC-like bare: message handler's remote error */
                send_xml(a, "muc message no domain",
                         "<message to='room@conference.example.test' "
                         "type='chat' id='m1'><body>hi</body></message>");
                s = collect_stanza(a, "muc message no domain", 4000);
                if (s) {
                    check_message_error("muc message no domain", s, "m1",
                                        "room@conference.example.test",
                                        "alice@example.test/r1", "cancel",
                                        "remote-server-not-found");
                    mdg_tc_stanza_free(s);
                }
                /* IQ to MUC-like bare: router's unchanged remote error */
                send_iq(a, "muc iq no domain", "get", "ri1",
                        "room@conference.example.test",
                        "<query xmlns='urn:xmpp:mam:2'/>");
                s = collect_stanza(a, "muc iq no domain", 4000);
                if (s) {
                    check_iq_error("muc iq no domain", s, "ri1", "cancel",
                                   "remote-server-not-found",
                                   "room@conference.example.test",
                                   "alice@example.test/r1");
                    mdg_tc_stanza_free(s);
                }
                CHECK(mdg_tc_is_ready(a));
            }
            mdg_tc_destroy(a);
            a = NULL;
            xp_io_destroy(loop);
            loop = NULL;
        }
        stop_server(&child, "muc no-domain server");
    }
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    dump_log_if_failed("muc no-domain", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_room_chat_and_mam();
    test_muc_moderation_config_and_restart();
    test_muc_no_domain_behavior();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_muc: all checks passed\n");
    return 0;
}
