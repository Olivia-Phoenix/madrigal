#include "mdg_message.h"

#include "mdg_auth.h"
#include "mdg_presence.h"
#include "mdg_registry.h"
#include "mdg_roster.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_i18n.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
#include "xmpp_platform.h"
#include "sqlite3.h"

#include <stdbool.h>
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

#define STREAM_HDR                                                            \
    "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'"          \
    " xmlns='jabber:client' version='1.0'>"

#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"
#define XML_NS "http://www.w3.org/XML/1998/namespace"

typedef struct {
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    char auth_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    xa_db *auth;
    mdg_registry *reg;
    mdg_session *alice_r1;
    mdg_session *alice_r2;
    mdg_session *bob_r1;
    mdg_session *bob_r2;
    mdg_session *carol_r1;
    int conn_alice_r1;
    int conn_alice_r2;
    int conn_bob_r1;
    int conn_bob_r2;
    int conn_carol_r1;
    mdg_roster roster;
    mdg_presence presence;
    mdg_message messages;
} fixture;

static int seed_message_accounts(xa_db *db, void *ctx)
{
    static const char *const jids[] = {
        "alice@example.test",
        "bob@example.test",
        "carol@example.test",
        "dave@example.test",
    };
    xa_error xa_err;
    char pw[MDG_RESOURCE_MAX];
    int64_t now = (int64_t)xp_wall_ms();
    size_t i;
    int ok = 1;

    (void)ctx;
    if (xi_opaque_prepare("adminpw", pw, sizeof pw) != XI_OK) {
        return -1;
    }
    xa_error_clear(&xa_err);
    if (xa_bootstrap(db, "admin@example.test", pw, now, &xa_err) != XA_OK) {
        ok = 0;
    }
    memset(pw, 0, sizeof pw);
    if (ok && xi_opaque_prepare("secret", pw, sizeof pw) != XI_OK) {
        ok = 0;
    }
    for (i = 0; ok && i < sizeof jids / sizeof jids[0]; i++) {
        xa_error_clear(&xa_err);
        if (xa_account_create(db, "admin@example.test", jids[i], NULL, pw,
                              now, &xa_err) != XA_OK) {
            ok = 0;
        }
    }
    memset(pw, 0, sizeof pw);
    if (ok) {
        xa_error_clear(&xa_err);
        if (xa_account_disable(db, "admin@example.test", "dave@example.test",
                               now + 1, &xa_err) != XA_OK) {
            ok = 0;
        }
    }
    return ok ? 0 : -1;
}

static void fixture_init(fixture *f)
{
    mdg_session *old = NULL;
    char err[512];
    xmp_error xerr;

    memset(f, 0, sizeof *f);
    if (mdg_test_make_temp_dir(f->dir, sizeof f->dir) != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_path_join(f->db_path, sizeof f->db_path, f->dir,
                           "madrigal.sqlite") != 0 ||
        mdg_test_path_join(f->auth_path, sizeof f->auth_path, f->dir,
                           "auth.sqlite") != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_template_persistence_copy("madrigal", f->db_path) != 0) {
        CHECK(0);
        return;
    }
    xmp_error_clear(&xerr);
    if (xmp_sqlite_open(f->db_path, &f->store, &xerr) != XMP_OK ||
        !f->store) {
        CHECK(0);
        return;
    }
    if (mdg_test_template_auth_copy("message-unit", f->auth_path,
                                    seed_message_accounts, NULL) != 0) {
        CHECK(0);
        return;
    }
    err[0] = '\0';
    if (mdg_auth_open(f->auth_path, &f->auth, err, sizeof err) != 0 ||
        !f->auth) {
        CHECK(0);
        return;
    }

    f->reg = mdg_registry_create();
    CHECK(f->reg != NULL);
    if (!f->reg) {
        return;
    }
    CHECK(mdg_registry_bind(f->reg, "alice", "example.test", "r1",
                            &f->conn_alice_r1, NULL, NULL, &f->alice_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->alice_r1 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "alice", "example.test", "r2",
                            &f->conn_alice_r2, NULL, NULL, &f->alice_r2,
                            &old) == MDG_BIND_OK);
    CHECK(f->alice_r2 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "bob", "example.test", "r1",
                            &f->conn_bob_r1, NULL, NULL, &f->bob_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->bob_r1 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "bob", "example.test", "r2",
                            &f->conn_bob_r2, NULL, NULL, &f->bob_r2,
                            &old) == MDG_BIND_OK);
    CHECK(f->bob_r2 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "carol", "example.test", "r1",
                            &f->conn_carol_r1, NULL, NULL, &f->carol_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->carol_r1 != NULL && old == NULL);
    mdg_session_activate(f->alice_r1);
    mdg_session_activate(f->alice_r2);
    mdg_session_activate(f->bob_r1);
    mdg_session_activate(f->bob_r2);
    /* carol/r1 stays reserved. */
    mdg_roster_init(&f->roster, f->store, f->reg, "example.test");
    mdg_presence_init(&f->presence, f->store, f->auth, f->reg, &f->roster,
                      "example.test");
    mdg_roster_set_presence(&f->roster, &f->presence);
    mdg_message_init(&f->messages, f->store, f->auth, f->reg, &f->presence,
                     "example.test");
}

static void fixture_destroy(fixture *f)
{
    mdg_presence_destroy(&f->presence);
    mdg_registry_destroy(f->reg);
    mdg_session_free(f->alice_r1);
    mdg_session_free(f->alice_r2);
    mdg_session_free(f->bob_r1);
    mdg_session_free(f->bob_r2);
    mdg_session_free(f->carol_r1);
    mdg_auth_close(f->auth);
    if (f->store) {
        xmp_close(f->store);
    }
    if (f->dir[0] != '\0') {
        mdg_test_remove_dir(f->dir);
    }
    memset(f, 0, sizeof *f);
}

typedef struct {
    mdg_presence *presence;
    const mdg_session *sender;
    mdg_out result;
    int status;
    int calls;
} pres_ctx;

static int pres_cb(void *ud, const sp_event *ev)
{
    pres_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            ctx->status = mdg_presence_handle(ctx->presence, ctx->sender,
                                              ev->root, &ctx->result);
        }
        ctx->calls++;
    }
    return 0;
}

static int presence_handle_xml(fixture *f, const mdg_session *sender,
                               const char *xml, mdg_out *out)
{
    sp_parser *p;
    pres_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.presence = &f->presence;
    ctx.sender = sender;
    ctx.status = -1;
    p = sp_parser_create(pres_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0) {
        ok = 1;
    }
    sp_parser_destroy(p);
    if (!ok) {
        mdg_out_free(&ctx.result);
        return -1;
    }
    *out = ctx.result;
    return 0;
}

static void make_available(fixture *f, const mdg_session *session, int priority)
{
    char xml[64];
    mdg_out res;

    (void)snprintf(xml, sizeof xml,
                   "<presence><priority>%d</priority></presence>", priority);
    CHECK(presence_handle_xml(f, session, xml, &res) == 0);
    mdg_out_free(&res);
}

static void make_unavailable(fixture *f, const mdg_session *session)
{
    mdg_out res;

    CHECK(presence_handle_xml(f, session, "<presence type='unavailable'/>",
                              &res) == 0);
    mdg_out_free(&res);
}

typedef struct {
    mdg_message *messages;
    const mdg_session *sender;
    mdg_out result;
    int status;
    int calls;
} msg_ctx;

static int msg_cb(void *ud, const sp_event *ev)
{
    msg_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            ctx->status = mdg_message_handle(ctx->messages, ctx->sender,
                                             ev->root, &ctx->result);
        }
        ctx->calls++;
    }
    return 0;
}

static int message_handle_xml_with(mdg_message *messages,
                                   const mdg_session *sender,
                                   const char *xml, mdg_out *out)
{
    sp_parser *p;
    msg_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.messages = messages;
    ctx.sender = sender;
    ctx.status = -1;
    p = sp_parser_create(msg_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0) {
        ok = 1;
    }
    sp_parser_destroy(p);
    if (!ok) {
        mdg_out_free(&ctx.result);
        return -1;
    }
    *out = ctx.result;
    return 0;
}

static int message_handle_xml(fixture *f, const mdg_session *sender,
                              const char *xml, mdg_out *out)
{
    return message_handle_xml_with(&f->messages, sender, xml, out);
}

static int parse_sg(const sg_node *n, sp_node **out)
{
    char *bytes = NULL;
    size_t len = 0;
    int rc;

    *out = NULL;
    if (mdg_sg_serialize(n, &bytes, &len) != MDG_SG_OK) {
        return -1;
    }
    rc = mdg_sp_parse_stanza(bytes, len, out) == MDG_SG_OK ? 0 : -1;
    free(bytes);
    return rc;
}

static sp_node *out_tree(const mdg_out_item *it)
{
    sp_node *t = NULL;

    if (!it || !it->stanza) {
        return NULL;
    }
    if (parse_sg(it->stanza, &t) != 0) {
        return NULL;
    }
    return t;
}

static const sp_node *child_named(const sp_node *n, const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->child_count; i++) {
        const sp_node *c = &n->children[i];

        if (c->local && strcmp(c->local, local) == 0) {
            return c;
        }
    }
    return NULL;
}

static const char *child_text(const sp_node *n, const char *local)
{
    const sp_node *c = child_named(n, local);

    return c && c->text ? c->text : NULL;
}

static void check_delivered_msg(const mdg_out_item *it, const void *conn,
                                const char *from, const char *to,
                                const char *type)
{
    sp_node *t;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "message");
    if (type) {
        CHECK_STR(mdg_sp_attr(t, "type"), type);
    } else {
        CHECK(mdg_sp_attr(t, "type") == NULL);
    }
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    mdg_sp_free(t);
}

static void check_message_error(const mdg_out_item *it, const void *conn,
                                const char *err_type, const char *condition,
                                const char *from, const char *to,
                                const char *id)
{
    sp_node *t;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "message");
    CHECK_STR(mdg_sp_attr(t, "type"), "error");
    if (id) {
        CHECK_STR(mdg_sp_attr(t, "id"), id);
    } else {
        CHECK(mdg_sp_attr(t, "id") == NULL);
    }
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    CHECK(t->child_count == 1);
    if (t->child_count == 1) {
        const sp_node *e = &t->children[0];

        CHECK_STR(e->ns, "jabber:client");
        CHECK_STR(e->local, "error");
        CHECK_STR(mdg_sp_attr(e, "type"), err_type);
        CHECK(e->child_count == 1);
        if (e->child_count == 1) {
            const sp_node *c = &e->children[0];

            CHECK_STR(c->ns, STANZAS_NS);
            CHECK_STR(c->local, condition);
            CHECK(c->child_count == 0);
        }
    }
    mdg_sp_free(t);
}

static int out_conn_count(const mdg_out *out, const void *conn)
{
    size_t i;
    int n = 0;

    for (i = 0; i < out->count; i++) {
        if (out->items[i].conn == conn) {
            n++;
        }
    }
    return n;
}

static int archive_rows(const mdg_message *m, const char *archive,
                        xmp_archive_page *page)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_archive_query q;

    memset(page, 0, sizeof *page);
    memset(&q, 0, sizeof q);
    q.limit = 50;
    xmp_error_clear(&err);
    if (!m || !m->store) {
        return -1;
    }
    if (xmp_read_begin(m->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    if (xmp_page(tx, archive, &q, page, &err) != XMP_OK) {
        xmp_rollback(tx);
        memset(page, 0, sizeof *page);
        return -1;
    }
    xmp_rollback(tx);
    return (int)page->count;
}

static int parse_archived_blob(const xmp_archived_message *row,
                               sp_node **out)
{
    *out = NULL;
    if (!row || !row->stanza.data || row->stanza.len == 0) {
        return -1;
    }
    return mdg_sp_parse_stanza(row->stanza.data, row->stanza.len, out) ==
                   MDG_SG_OK
               ? 0
               : -1;
}

static int stanza_id_count(const sp_node *root)
{
    size_t i;
    int n = 0;

    if (!root) {
        return 0;
    }
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];

        if (c->local && strcmp(c->local, "stanza-id") == 0 && c->ns &&
            strcmp(c->ns, "urn:xmpp:sid:0") == 0) {
            n++;
        }
    }
    return n;
}

static int stanza_id_of(const sp_node *root, const char **id_out,
                        const char **by_out)
{
    size_t i;

    if (id_out) {
        *id_out = NULL;
    }
    if (by_out) {
        *by_out = NULL;
    }
    if (!root) {
        return 0;
    }
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];

        if (c->local && strcmp(c->local, "stanza-id") == 0 && c->ns &&
            strcmp(c->ns, "urn:xmpp:sid:0") == 0) {
            if (id_out) {
                *id_out = mdg_sp_attr(c, "id");
            }
            if (by_out) {
                *by_out = mdg_sp_attr(c, "by");
            }
            return 1;
        }
    }
    return 0;
}

static int has_child_id_attr(const sp_node *root, const char *id)
{
    size_t i;

    if (!root) {
        return 0;
    }
    for (i = 0; i < root->child_count; i++) {
        const char *v = mdg_sp_attr(&root->children[i], "id");

        if (v && strcmp(v, id) == 0) {
            return 1;
        }
    }
    return 0;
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

        if (a->local && strcmp(a->local, local) == 0 &&
            strcmp(ans, ns ? ns : "") == 0) {
            return a->value;
        }
    }
    return NULL;
}

static char *serialize_item_bytes(const mdg_out_item *it, size_t *len_out)
{
    char *bytes = NULL;
    size_t len = 0;

    if (len_out) {
        *len_out = 0;
    }
    if (!it || !it->stanza ||
        mdg_sg_serialize(it->stanza, &bytes, &len) != MDG_SG_OK) {
        free(bytes);
        return NULL;
    }
    if (len_out) {
        *len_out = len;
    }
    return bytes;
}

static int blob_equals_item(const xmp_archived_message *row,
                            const mdg_out_item *it)
{
    size_t len = 0;
    char *bytes = serialize_item_bytes(it, &len);
    int eq;

    if (!bytes || !row) {
        free(bytes);
        return 0;
    }
    eq = len == row->stanza.len &&
         memcmp(bytes, row->stanza.data, len) == 0;
    free(bytes);
    return eq;
}

static sp_node *check_row_common(const xmp_archived_message *row,
                                 const char *with_jid, const char *body,
                                 const char *sid_by, char *uid_out,
                                 size_t uid_cap)
{
    sp_node *t = NULL;
    const char *id = NULL;
    const char *by = NULL;

    if (uid_out && uid_cap > 0) {
        uid_out[0] = '\0';
    }
    CHECK(row != NULL);
    if (!row) {
        return NULL;
    }
    CHECK_STR(row->with_jid, with_jid);
    if (body) {
        CHECK_STR(row->body, body);
    } else {
        CHECK(row->body == NULL);
    }
    CHECK(row->ts > 0);
    CHECK(parse_archived_blob(row, &t) == 0);
    if (!t) {
        return NULL;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "message");
    CHECK(mdg_sp_child(t, "urn:xmpp:delay", "delay") == NULL);
    CHECK(stanza_id_count(t) == 1);
    CHECK(stanza_id_of(t, &id, &by) == 1);
    CHECK(id != NULL && id[0] != '\0');
    CHECK_STR(by, sid_by);
    if (id) {
        CHECK_STR(row->uid, id);
        if (uid_out && uid_cap > 0) {
            snprintf(uid_out, uid_cap, "%s", id);
        }
    }
    return t;
}

static long normalized_size_of_xml(const char *from, const char *to,
                                   const char *xml)
{
    sp_node *parsed = NULL;
    sg_node *norm = NULL;
    char *bytes = NULL;
    size_t len = 0;
    long result = -1;

    if (mdg_sp_parse_stanza(xml, strlen(xml), &parsed) != MDG_SG_OK ||
        !parsed) {
        mdg_sp_free(parsed);
        return -1;
    }
    if (mdg_sg_copy_with(parsed, from, to, &norm) == MDG_SG_OK && norm &&
        mdg_sg_serialize(norm, &bytes, &len) == MDG_SG_OK) {
        result = (long)len;
    }
    free(bytes);
    mdg_sg_free(norm);
    mdg_sp_free(parsed);
    return result;
}

static char *build_body_message(const char *to_attr, const char *id,
                                size_t body_len)
{
    static const char suffix[] = "</body></message>";
    char open[256];
    int n;
    char *xml;
    size_t cap;

    if (to_attr) {
        n = snprintf(open, sizeof open,
                     "<message to='%s' id='%s'><body>", to_attr, id);
    } else {
        n = snprintf(open, sizeof open, "<message id='%s'><body>", id);
    }
    if (n < 0 || (size_t)n >= sizeof open) {
        return NULL;
    }
    cap = (size_t)n + body_len + sizeof suffix;
    xml = malloc(cap);
    if (!xml) {
        return NULL;
    }
    memcpy(xml, open, (size_t)n);
    memset(xml + n, 'a', body_len);
    memcpy(xml + n + body_len, suffix, sizeof suffix);
    return xml;
}

static void test_validation_and_errors(void)
{
    fixture f;
    mdg_out out;
    char *big;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1, 0);
    make_available(&f, f.bob_r1, 0);

    /* No to: delivered back to alice's own most-available resource. */
    CHECK(message_handle_xml(&f, f.alice_r1, "<message id='m1'/>", &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        sp_node *t;

        check_delivered_msg(&out.items[0], &f.conn_alice_r1,
                            "alice@example.test/r1", "alice@example.test", NULL);
        t = out_tree(&out.items[0]);
        if (t) {
            CHECK(t->child_count == 0);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&out);

    /* Malformed from with id echoed. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message from='not a jid' to='bob@example.test'"
                             " id='bad1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "modify",
                            "jid-malformed", "alice@example.test",
                            "alice@example.test/r1", "bad1");
    }
    mdg_out_free(&out);

    /* Empty from is malformed too; absent id is omitted. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message from='' to='bob@example.test'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "modify",
                            "jid-malformed", "alice@example.test",
                            "alice@example.test/r1", NULL);
    }
    mdg_out_free(&out);

    /* from mismatch. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message from='alice@example.test/r2' id='na1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "auth",
                            "not-authorized", "alice@example.test",
                            "alice@example.test/r1", "na1");
    }
    mdg_out_free(&out);

    /* Mixed-case from canonicalizes and is accepted. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message from='ALICE@example.test/r1' id='ok1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r1,
                            "alice@example.test/r1", "alice@example.test", NULL);
    }
    mdg_out_free(&out);

    /* Empty to is the sender's own bare JID. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='' id='et1'/>", &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r1,
                            "alice@example.test/r1", "alice@example.test",
                            NULL);
    }
    mdg_out_free(&out);

    /* Unknown type is treated as normal and preserved on the wire. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='bogus'"
                             " id='bt1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        sp_node *t = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        CHECK(t != NULL);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "type"), "bogus");
            CHECK_STR(mdg_sp_attr(t, "id"), "bt1");
            CHECK(t->child_count == 0);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&out);

    /* Malformed to. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='not a jid' id='t1'/>", &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "modify",
                            "jid-malformed", "alice@example.test",
                            "alice@example.test/r1", "t1");
    }
    mdg_out_free(&out);

    /* Remote domain; error from = raw to. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='x@example.net' id='rt1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                            "remote-server-not-found", "x@example.net",
                            "alice@example.test/r1", "rt1");
    }
    mdg_out_free(&out);

    /* Empty id is omitted from an error reply. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='x@example.net' id=''/>", &out) ==
          0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                            "remote-server-not-found", "x@example.net",
                            "alice@example.test/r1", NULL);
    }
    mdg_out_free(&out);

    /* Domain-only to. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='example.test' id='d1'/>", &out) ==
          0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                            "service-unavailable", "example.test",
                            "alice@example.test/r1", "d1");
    }
    mdg_out_free(&out);

    /* Unknown account. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='ghost@example.test' id='gh1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                            "service-unavailable", "ghost@example.test",
                            "alice@example.test/r1", "gh1");
    }
    mdg_out_free(&out);

    /* Groupchat to an unknown account also gets service-unavailable. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='ghost@example.test'"
                             " type='groupchat'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                            "service-unavailable", "ghost@example.test",
                            "alice@example.test/r1", NULL);
    }
    mdg_out_free(&out);

    /* Disabled account. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='dave@example.test' type='chat'"
                             " id='dv1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                            "service-unavailable", "dave@example.test",
                            "alice@example.test/r1", "dv1");
    }
    mdg_out_free(&out);

    /* Headline/error to an unknown account are silently dropped. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='ghost@example.test'"
                             " type='headline' id='hl1'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='ghost@example.test' type='error'"
                             " id='er1'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='dave@example.test'"
                             " type='headline'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    /* Oversize with raw to present: from = raw to. */
    big = build_body_message("bob@example.test", "big1", 33000);
    CHECK(big != NULL);
    if (big) {
        CHECK(message_handle_xml(&f, f.alice_r1, big, &out) == 0);
        CHECK(out.count == 1);
        if (out.count == 1) {
            check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                                "resource-constraint", "bob@example.test",
                                "alice@example.test/r1", "big1");
        }
        mdg_out_free(&out);
        free(big);
    }

    /* Oversize with no to: from = sender bare. */
    big = build_body_message(NULL, "big2", 33000);
    CHECK(big != NULL);
    if (big) {
        CHECK(message_handle_xml(&f, f.alice_r1, big, &out) == 0);
        CHECK(out.count == 1);
        if (out.count == 1) {
            check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                                "resource-constraint", "alice@example.test",
                                "alice@example.test/r1", "big2");
        }
        mdg_out_free(&out);
        free(big);
    }

    /* Canonicalized to on a body-bearing delivery. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='BOB@Example.Test' type='chat'"
                             " id='c1'><body>hello</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        sp_node *t;

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        t = out_tree(&out.items[0]);
        CHECK(t != NULL);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "type"), "chat");
            CHECK_STR(child_text(t, "body"), "hello");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_routing_bare_priorities(void)
{
    fixture f;
    mdg_out out;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1, 5);
    make_available(&f, f.alice_r2, 10);
    make_available(&f, f.bob_r1, 0);

    /* Bare chat to highest priority resource only. */
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test' type='chat'"
                             " id='c1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r2,
                            "bob@example.test/r1", "alice@example.test", "chat");
    }
    mdg_out_free(&out);

    /* Tie at max priority delivers to both (order-independent). */
    make_available(&f, f.alice_r1, 10);
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test' type='chat'"
                             " id='c2'/>",
                             &out) == 0);
    CHECK(out.count == 2);
    CHECK(out_conn_count(&out, &f.conn_alice_r1) == 1);
    CHECK(out_conn_count(&out, &f.conn_alice_r2) == 1);
    if (out.count == 2) {
        size_t i;

        for (i = 0; i < out.count; i++) {
            sp_node *t = out_tree(&out.items[i]);

            CHECK(t != NULL);
            if (t) {
                CHECK_STR(mdg_sp_attr(t, "from"), "bob@example.test/r1");
                CHECK_STR(mdg_sp_attr(t, "to"), "alice@example.test");
            }
            mdg_sp_free(t);
        }
    }
    mdg_out_free(&out);

    /* Negative priority resource is skipped. */
    make_available(&f, f.alice_r1, -1);
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test' type='chat'"
                             " id='c3'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r2,
                            "bob@example.test/r1", "alice@example.test", "chat");
    }
    mdg_out_free(&out);

    /* No candidates: body-bearing chat takes the offline branch (no output
     * in Task 6). */
    make_unavailable(&f, f.alice_r2);
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test' type='chat'"
                             " id='off1'><body>later</body></message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    /* Body-less normal with no candidates is silently dropped. */
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test' id='n1'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    /* Headline to alice: all non-negative candidates (r2 only). */
    make_available(&f, f.alice_r2, 10);
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test'"
                             " type='headline' id='h1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r2,
                            "bob@example.test/r1", "alice@example.test",
                            "headline");
    }
    mdg_out_free(&out);

    /* Headline to bob (priority 0) reaches bob_r1. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test'"
                             " type='headline' id='h2'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "headline");
    }
    mdg_out_free(&out);

    /* Groupchat to a bare local account errors service-unavailable. */
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test'"
                             " type='groupchat' id='g1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_bob_r1, "cancel",
                            "service-unavailable", "alice@example.test",
                            "bob@example.test/r1", "g1");
    }
    mdg_out_free(&out);

    /* Error type to a bare target is silently dropped. */
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test' type='error'"
                             " id='e1'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_routing_full_jid(void)
{
    fixture f;
    mdg_out out;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    /* Full match delivers to an active session that never sent presence. */
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/r1'"
                             " type='normal' id='n1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r1,
                            "bob@example.test/r1", "alice@example.test/r1",
                            "normal");
    }
    mdg_out_free(&out);

    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/r1'"
                             " type='chat' id='c1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r1,
                            "bob@example.test/r1", "alice@example.test/r1",
                            "chat");
    }
    mdg_out_free(&out);

    /* Full match delivers headline/error/groupchat as well. */
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/r1'"
                             " type='headline' id='h1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r1,
                            "bob@example.test/r1", "alice@example.test/r1",
                            "headline");
    }
    mdg_out_free(&out);

    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/r1'"
                             " type='error' id='e1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r1,
                            "bob@example.test/r1", "alice@example.test/r1",
                            "error");
    }
    mdg_out_free(&out);

    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/r1'"
                             " type='groupchat' id='g1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r1,
                            "bob@example.test/r1", "alice@example.test/r1",
                            "groupchat");
    }
    mdg_out_free(&out);

    /* No active match: normal and headline are silently dropped. */
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/ghost'"
                             " type='normal' id='gn1'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/ghost'"
                             " type='headline' id='gh1'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    /* Full chat with no match falls back to the bare most-available. */
    make_available(&f, f.alice_r1, 5);
    make_available(&f, f.alice_r2, 10);
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/ghost'"
                             " type='chat' id='gc1'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_delivered_msg(&out.items[0], &f.conn_alice_r2,
                            "bob@example.test/r1", "alice@example.test/ghost",
                            "chat");
    }
    mdg_out_free(&out);

    /* Full chat fallback with no available resources: body-less is silent,
     * body-bearing takes the offline branch (no output in Task 6). */
    make_unavailable(&f, f.alice_r1);
    make_unavailable(&f, f.alice_r2);
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/ghost'"
                             " type='chat' id='gc2'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='alice@example.test/ghost'"
                             " type='chat' id='gc3'><body>stale</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    /* Reserved session is not an active full-JID target. */
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='carol@example.test/r1'"
                             " type='normal' id='cr1'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='carol@example.test/r1'"
                             " type='chat' id='cr2'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_archive_sender_and_recipient_rows(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page alice_pg;
    xmp_archive_page bob_pg;
    xmp_archive_page take_pg;
    sp_node *t = NULL;
    char uid_r[128] = "";
    char uid_check[128] = "";
    char uid_s[128] = "";
    size_t len = 0;
    char *bytes = NULL;
    xmp_txn *wtx = NULL;
    xmp_error werr;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='m1'><body>hi</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        const char *id = NULL;
        const char *by = NULL;
        sp_node *t_out = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        CHECK(t_out != NULL);
        if (t_out) {
            CHECK_STR(mdg_sp_attr(t_out, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t_out, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t_out, "id"), "m1");
            CHECK_STR(mdg_sp_attr(t_out, "type"), "chat");
            CHECK_STR(child_text(t_out, "body"), "hi");
            CHECK(stanza_id_count(t_out) == 1);
            CHECK(stanza_id_of(t_out, &id, &by) == 1);
            CHECK(id != NULL && id[0] != '\0');
            CHECK_STR(by, "bob@example.test");
            if (id) {
                snprintf(uid_r, sizeof uid_r, "%s", id);
            }
        }
        mdg_sp_free(t_out);
    }
    bytes = out.count == 1 ? serialize_item_bytes(&out.items[0], &len) : NULL;
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 1);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 1);
    if (alice_pg.count == 1) {
        t = check_row_common(&alice_pg.items[0], "bob@example.test", "hi",
                             "alice@example.test", uid_s, sizeof uid_s);
        CHECK(uid_s[0] != '\0');
        CHECK(strcmp(uid_s, uid_r) != 0);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "m1");
            CHECK_STR(mdg_sp_attr(t, "type"), "chat");
        }
        mdg_sp_free(t);
        t = NULL;
    }
    if (bob_pg.count == 1) {
        t = check_row_common(&bob_pg.items[0], "alice@example.test", "hi",
                             "bob@example.test", uid_check,
                             sizeof uid_check);
        CHECK_STR(uid_check, uid_r);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "m1");
            CHECK_STR(mdg_sp_attr(t, "type"), "chat");
        }
        mdg_sp_free(t);
        t = NULL;
        if (out.count == 1) {
            CHECK(blob_equals_item(&bob_pg.items[0], &out.items[0]));
        }
    }
    if (bytes && bob_pg.count == 1) {
        CHECK(len == bob_pg.items[0].stanza.len);
        CHECK(len == bob_pg.items[0].stanza.len &&
              memcmp(bytes, bob_pg.items[0].stanza.data, len) == 0);
    }
    free(bytes);

    /* An online delivery is not stored as a pending offline row. */
    xmp_error_clear(&werr);
    memset(&take_pg, 0, sizeof take_pg);
    CHECK(xmp_write_begin(f.store, &wtx, &werr) == XMP_OK);
    if (wtx) {
        CHECK(xmp_offline_take(wtx, "bob@example.test", 10, 1024, &take_pg,
                               &werr) == XMP_OK);
        CHECK(take_pg.count == 0);
        CHECK(take_pg.complete == true);
        xmp_archive_page_free(&take_pg);
        CHECK(xmp_commit(wtx, &werr) == XMP_OK);
    }
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_archive_normal_type_delivery(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page alice_pg;
    xmp_archive_page bob_pg;
    xmp_archive_page take_pg;
    xmp_txn *wtx = NULL;
    xmp_error err;
    sp_node *t = NULL;
    char uid_r[128] = "";
    char uid_s[128] = "";
    char uid_check[128] = "";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='normal'"
                             " id='n1'><body>note</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        const char *id = NULL;
        const char *by = NULL;
        sp_node *t_out = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        CHECK(t_out != NULL);
        if (t_out) {
            CHECK_STR(mdg_sp_attr(t_out, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t_out, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t_out, "id"), "n1");
            CHECK_STR(mdg_sp_attr(t_out, "type"), "normal");
            CHECK_STR(child_text(t_out, "body"), "note");
            CHECK(stanza_id_count(t_out) == 1);
            CHECK(stanza_id_of(t_out, &id, &by) == 1);
            CHECK(id != NULL && id[0] != '\0');
            CHECK_STR(by, "bob@example.test");
            if (id) {
                snprintf(uid_r, sizeof uid_r, "%s", id);
            }
        }
        mdg_sp_free(t_out);
    }
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 1);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 1);
    if (alice_pg.count == 1) {
        t = check_row_common(&alice_pg.items[0], "bob@example.test", "note",
                             "alice@example.test", uid_s, sizeof uid_s);
        CHECK(uid_s[0] != '\0');
        CHECK(uid_s[0] != '\0' && strcmp(uid_s, uid_r) != 0);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "n1");
            CHECK_STR(mdg_sp_attr(t, "type"), "normal");
        }
        mdg_sp_free(t);
        t = NULL;
    }
    if (bob_pg.count == 1) {
        t = check_row_common(&bob_pg.items[0], "alice@example.test", "note",
                             "bob@example.test", uid_check,
                             sizeof uid_check);
        CHECK_STR(uid_check, uid_r);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "n1");
            CHECK_STR(mdg_sp_attr(t, "type"), "normal");
        }
        mdg_sp_free(t);
        t = NULL;
        if (out.count == 1) {
            CHECK(blob_equals_item(&bob_pg.items[0], &out.items[0]));
        }
    }
    /* An online delivery leaves no pending offline row in either archive. */
    xmp_error_clear(&err);
    memset(&take_pg, 0, sizeof take_pg);
    CHECK(xmp_write_begin(f.store, &wtx, &err) == XMP_OK);
    if (wtx) {
        CHECK(xmp_offline_take(wtx, "bob@example.test", 10, 1024, &take_pg,
                               &err) == XMP_OK);
        CHECK(take_pg.count == 0);
        CHECK(take_pg.complete == true);
        xmp_archive_page_free(&take_pg);
        memset(&take_pg, 0, sizeof take_pg);
        CHECK(xmp_offline_take(wtx, "alice@example.test", 10, 1024,
                               &take_pg, &err) == XMP_OK);
        CHECK(take_pg.count == 0);
        CHECK(take_pg.complete == true);
        xmp_archive_page_free(&take_pg);
        CHECK(xmp_commit(wtx, &err) == XMP_OK);
    }
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_offline_normal_stored_pending(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page alice_pg;
    xmp_archive_page bob_pg;
    xmp_archive_page taken;
    xmp_txn *wtx = NULL;
    xmp_error err;
    sp_node *t = NULL;
    char uid_r[128] = "";
    char uid_s[128] = "";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    /* Bob has no available resources: a body-bearing normal is stored. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='normal'"
                             " id='on1'><body>parked</body></message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 1);
    if (bob_pg.count == 1) {
        t = check_row_common(&bob_pg.items[0], "alice@example.test",
                             "parked", "bob@example.test", uid_r,
                             sizeof uid_r);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "on1");
            CHECK_STR(mdg_sp_attr(t, "type"), "normal");
        }
        mdg_sp_free(t);
        t = NULL;
    }
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 1);
    if (alice_pg.count == 1) {
        t = check_row_common(&alice_pg.items[0], "bob@example.test",
                             "parked", "alice@example.test", uid_s,
                             sizeof uid_s);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "on1");
            CHECK_STR(mdg_sp_attr(t, "type"), "normal");
        }
        mdg_sp_free(t);
        t = NULL;
        CHECK(uid_s[0] != '\0' && strcmp(uid_s, uid_r) != 0);
    }

    /* The recipient row is pending offline; the sender row is not. */
    xmp_error_clear(&err);
    memset(&taken, 0, sizeof taken);
    CHECK(xmp_write_begin(f.store, &wtx, &err) == XMP_OK);
    if (wtx) {
        CHECK(xmp_offline_take(wtx, "bob@example.test", 10, 1024, &taken,
                               &err) == XMP_OK);
        CHECK(taken.count == 1);
        CHECK(taken.complete == true);
        if (taken.count == 1) {
            CHECK_STR(taken.items[0].uid, uid_r);
            CHECK_STR(taken.items[0].with_jid, "alice@example.test");
            CHECK_STR(taken.items[0].body, "parked");
            if (bob_pg.count == 1) {
                CHECK(taken.items[0].stanza.len ==
                      bob_pg.items[0].stanza.len);
                CHECK(taken.items[0].stanza.len ==
                          bob_pg.items[0].stanza.len &&
                      memcmp(taken.items[0].stanza.data,
                             bob_pg.items[0].stanza.data,
                             bob_pg.items[0].stanza.len) == 0);
            }
        }
        xmp_archive_page_free(&taken);
        memset(&taken, 0, sizeof taken);
        CHECK(xmp_offline_take(wtx, "alice@example.test", 10, 1024, &taken,
                               &err) == XMP_OK);
        CHECK(taken.count == 0);
        CHECK(taken.complete == true);
        xmp_archive_page_free(&taken);
        CHECK(xmp_commit(wtx, &err) == XMP_OK);
    } else {
        CHECK(0);
    }
    xmp_archive_page_free(&bob_pg);
    xmp_archive_page_free(&alice_pg);
    fixture_destroy(&f);
}

static void test_archive_self_message_single_row(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page pg;
    xmp_archive_page other;
    sp_node *t = NULL;
    char uid[128] = "";
    char uid_check[128] = "";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1, 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='alice@example.test' type='chat'"
                             " id='s1'><body>note</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        const char *id = NULL;
        const char *by = NULL;
        sp_node *t_out = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_alice_r1);
        CHECK(t_out != NULL);
        if (t_out) {
            CHECK_STR(mdg_sp_attr(t_out, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t_out, "to"), "alice@example.test");
            CHECK_STR(mdg_sp_attr(t_out, "id"), "s1");
            CHECK_STR(mdg_sp_attr(t_out, "type"), "chat");
            CHECK_STR(child_text(t_out, "body"), "note");
            CHECK(stanza_id_count(t_out) == 1);
            CHECK(stanza_id_of(t_out, &id, &by) == 1);
            CHECK(id != NULL && id[0] != '\0');
            CHECK_STR(by, "alice@example.test");
            if (id) {
                snprintf(uid, sizeof uid, "%s", id);
            }
        }
        mdg_sp_free(t_out);
    }
    CHECK(archive_rows(&f.messages, "alice@example.test", &pg) == 1);
    if (pg.count == 1) {
        t = check_row_common(&pg.items[0], "alice@example.test", "note",
                             "alice@example.test", uid_check,
                             sizeof uid_check);
        CHECK_STR(uid_check, uid);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "alice@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "s1");
            CHECK_STR(mdg_sp_attr(t, "type"), "chat");
        }
        mdg_sp_free(t);
        t = NULL;
        if (out.count == 1) {
            CHECK(blob_equals_item(&pg.items[0], &out.items[0]));
        }
    }
    CHECK(archive_rows(&f.messages, "bob@example.test", &other) == 0);
    xmp_archive_page_free(&pg);
    xmp_archive_page_free(&other);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_non_body_not_archived(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page alice_pg;
    xmp_archive_page bob_pg;
    xmp_archive_page carol_pg;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);

    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='nb1'>"
                             "<composing xmlns='http://jabber.org/protocol/"
                             "chatstates'/></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        sp_node *t = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        CHECK(t != NULL);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "type"), "chat");
            CHECK_STR(mdg_sp_attr(t, "id"), "nb1");
            CHECK(mdg_sp_child(t, "http://jabber.org/protocol/chatstates",
                               "composing") != NULL);
            CHECK(stanza_id_count(t) == 0);
            CHECK(child_text(t, "body") == NULL);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&out);

    /* Body-less normal delivery is also unarchived. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' id='nb2'/>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        sp_node *t = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        if (t) {
            CHECK(stanza_id_count(t) == 0);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&out);

    /* Body-less chat to carol (no available resources) is not stored. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='carol@example.test' type='chat'"
                             " id='nb3'/>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 0);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 0);
    CHECK(archive_rows(&f.messages, "carol@example.test", &carol_pg) == 0);
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);
    xmp_archive_page_free(&carol_pg);
    fixture_destroy(&f);
}

static void test_plain_delivery_strips_client_stanza_id(void)
{
    fixture f;
    mdg_out out;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' id='m1'>"
                             "<stanza-id xmlns='urn:xmpp:sid:0' id='forged' "
                             "by='alice@example.test'/></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        sp_node *t = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        CHECK(t != NULL);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK(stanza_id_count(t) == 0);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void check_preserved_children(const sp_node *t, const char *uid,
                                     const char *by)
{
    size_t i;
    int bodies = 0;
    int saw_en = 0;
    int saw_fr = 0;
    const sp_node *th;
    const sp_node *x;
    const sp_node *keep;
    const char *sid_id = NULL;
    const char *sid_by = NULL;

    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
    CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
    CHECK_STR(mdg_sp_attr(t, "id"), "p1");
    CHECK_STR(mdg_sp_attr(t, "type"), "chat");

    for (i = 0; i < t->child_count; i++) {
        const sp_node *c = &t->children[i];
        const char *cns = c->ns ? c->ns : "";
        const char *lang;

        if (!c->local || strcmp(c->local, "body") != 0) {
            continue;
        }
        if (cns[0] != '\0' && strcmp(cns, "jabber:client") != 0) {
            continue;
        }
        bodies++;
        lang = attr_in_ns(c, XML_NS, "lang");
        if (c->text && strcmp(c->text, "hello") == 0 && lang &&
            strcmp(lang, "en") == 0) {
            saw_en = 1;
        }
        if (c->text && strcmp(c->text, "bonjour") == 0 && lang &&
            strcmp(lang, "fr") == 0) {
            saw_fr = 1;
        }
    }
    CHECK(bodies == 2);
    CHECK(saw_en);
    CHECK(saw_fr);

    th = child_named(t, "thread");
    CHECK(th != NULL &&
          strcmp(th && th->text ? th->text : "", "t1") == 0);

    x = mdg_sp_child(t, "urn:test:ext", "x");
    CHECK(x != NULL);
    if (x) {
        const sp_node *y = mdg_sp_child(x, "urn:test:ext", "y");

        CHECK(y != NULL);
    }

    keep = mdg_sp_child(t, "urn:test:other", "stanza-id");
    CHECK(keep != NULL);
    if (keep) {
        CHECK_STR(mdg_sp_attr(keep, "id"), "keep");
    }

    CHECK(!has_child_id_attr(t, "spoof"));
    CHECK(stanza_id_count(t) == 1);
    CHECK(stanza_id_of(t, &sid_id, &sid_by) == 1);
    CHECK(sid_id != NULL && strcmp(sid_id, uid) == 0);
    CHECK_STR(sid_by, by);

    CHECK(t->child_count > 0);
    if (t->child_count > 0) {
        const sp_node *last = &t->children[t->child_count - 1];

        CHECK_STR(last->local, "stanza-id");
        CHECK_STR(last->ns, "urn:xmpp:sid:0");
        CHECK_STR(mdg_sp_attr(last, "id"), uid);
        CHECK_STR(mdg_sp_attr(last, "by"), by);
    }
}

static void test_archive_preserves_children_and_bodies(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page alice_pg;
    xmp_archive_page bob_pg;
    sp_node *t = NULL;
    char uid_r[128] = "";
    char uid_s[128] = "";
    char uid_check[128] = "";
    static const char *const msg =
        "<message to='bob@example.test' type='chat' id='p1'>"
        "<body xml:lang='en'>hello</body>"
        "<body xml:lang='fr'>bonjour</body>"
        "<thread>t1</thread>"
        "<x xmlns='urn:test:ext'><y/></x>"
        "<stanza-id xmlns='urn:xmpp:sid:0' id='spoof' by='bob@example.test'/>"
        "<stanza-id xmlns='urn:test:other' id='keep'/>"
        "</message>";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);
    CHECK(message_handle_xml(&f, f.alice_r1, msg, &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        const char *id = NULL;
        const char *by = NULL;
        sp_node *t_out = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        if (t_out && stanza_id_of(t_out, &id, &by) == 1 && id) {
            snprintf(uid_r, sizeof uid_r, "%s", id);
        }
        check_preserved_children(t_out, uid_r, "bob@example.test");
        mdg_sp_free(t_out);
    }
    CHECK(uid_r[0] != '\0');
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 1);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 1);
    if (alice_pg.count == 1) {
        t = check_row_common(&alice_pg.items[0], "bob@example.test", "hello",
                             "alice@example.test", uid_s, sizeof uid_s);
        check_preserved_children(t, uid_s, "alice@example.test");
        mdg_sp_free(t);
        t = NULL;
        CHECK(strcmp(uid_s, uid_r) != 0);
    }
    if (bob_pg.count == 1) {
        t = check_row_common(&bob_pg.items[0], "alice@example.test", "hello",
                             "bob@example.test", uid_check,
                             sizeof uid_check);
        CHECK_STR(uid_check, uid_r);
        check_preserved_children(t, uid_r, "bob@example.test");
        mdg_sp_free(t);
        t = NULL;
        if (out.count == 1) {
            CHECK(blob_equals_item(&bob_pg.items[0], &out.items[0]));
        }
    }
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_size_budget_and_client_stanza_id(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page alice_pg;
    xmp_archive_page bob_pg;
    char *probe = NULL;
    char *exact = NULL;
    char *over = NULL;
    long base;
    size_t body_len;
    long exact_size;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);

    probe = build_body_message("bob@example.test", "big-edge", 1);
    CHECK(probe != NULL);
    base = probe ? normalized_size_of_xml("alice@example.test/r1",
                                          "bob@example.test", probe)
                 : -1;
    CHECK(base > 1);
    if (base <= 1 || (size_t)base >= MDG_MESSAGE_XML_MAX) {
        free(probe);
        fixture_destroy(&f);
        return;
    }
    body_len = MDG_MESSAGE_XML_MAX - (size_t)(base - 1);

    /* One byte over the budget: error, no delivery, no archive rows. */
    over = build_body_message("bob@example.test", "big-edge", body_len + 1);
    CHECK(over != NULL);
    if (over) {
        CHECK(normalized_size_of_xml("alice@example.test/r1",
                                     "bob@example.test", over) ==
              (long)MDG_MESSAGE_XML_MAX + 1);
        CHECK(message_handle_xml(&f, f.alice_r1, over, &out) == 0);
        CHECK(out.count == 1);
        if (out.count == 1) {
            check_message_error(&out.items[0], &f.conn_alice_r1, "cancel",
                                "resource-constraint", "bob@example.test",
                                "alice@example.test/r1", "big-edge");
        }
        mdg_out_free(&out);
        free(over);
    }
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 0);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 0);
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);

    /* Exactly at the budget: delivers and archives. */
    exact = build_body_message("bob@example.test", "big-edge", body_len);
    CHECK(exact != NULL);
    if (exact) {
        exact_size = normalized_size_of_xml("alice@example.test/r1",
                                            "bob@example.test", exact);
        CHECK(exact_size == (long)MDG_MESSAGE_XML_MAX);
        CHECK(message_handle_xml(&f, f.alice_r1, exact, &out) == 0);
        CHECK(out.count == 1);
        if (out.count == 1) {
            sp_node *t = out_tree(&out.items[0]);

            CHECK(out.items[0].conn == &f.conn_bob_r1);
            if (t) {
                CHECK_STR(mdg_sp_attr(t, "from"),
                          "alice@example.test/r1");
                CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
                CHECK(stanza_id_count(t) == 1);
                CHECK(child_text(t, "body") != NULL);
                if (child_text(t, "body")) {
                    CHECK(strlen(child_text(t, "body")) == body_len);
                }
            }
            mdg_sp_free(t);
        }
        mdg_out_free(&out);
        CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) ==
              1);
        CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 1);
        if (alice_pg.count == 1) {
            CHECK(alice_pg.items[0].body != NULL &&
                  strlen(alice_pg.items[0].body) == body_len);
        }
        if (bob_pg.count == 1) {
            CHECK(bob_pg.items[0].body != NULL &&
                  strlen(bob_pg.items[0].body) == body_len);
        }
        free(exact);
    }
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);
    free(probe);
    fixture_destroy(&f);
}

static void test_offline_store_flag(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page bob_pg;
    xmp_archive_page alice_pg;
    xmp_archive_page taken;
    xmp_txn *wtx = NULL;
    xmp_error err;
    sp_node *t = NULL;
    char uid_r[128] = "";
    char uid_s[128] = "";
    char uid_r2[128] = "";
    char uid_s2[128] = "";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    /* Bob has no available resources. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='off1'><body>later</body></message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 1);
    if (bob_pg.count == 1) {
        t = check_row_common(&bob_pg.items[0], "alice@example.test",
                             "later", "bob@example.test", uid_r,
                             sizeof uid_r);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "off1");
            CHECK_STR(mdg_sp_attr(t, "type"), "chat");
        }
        mdg_sp_free(t);
        t = NULL;
    }
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 1);
    if (alice_pg.count == 1) {
        t = check_row_common(&alice_pg.items[0], "bob@example.test", "later",
                             "alice@example.test", uid_s, sizeof uid_s);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "id"), "off1");
            CHECK_STR(mdg_sp_attr(t, "type"), "chat");
        }
        mdg_sp_free(t);
        t = NULL;
        CHECK(strcmp(uid_s, uid_r) != 0);
    }

    /* The recipient row is pending offline and claimed by xmp_offline_take. */
    xmp_error_clear(&err);
    memset(&taken, 0, sizeof taken);
    CHECK(xmp_write_begin(f.store, &wtx, &err) == XMP_OK);
    if (wtx) {
        CHECK(xmp_offline_take(wtx, "bob@example.test", 10, 1024, &taken,
                               &err) == XMP_OK);
        CHECK(taken.count == 1);
        CHECK(taken.complete == true);
        if (taken.count == 1) {
            CHECK_STR(taken.items[0].uid, uid_r);
            CHECK_STR(taken.items[0].with_jid, "alice@example.test");
            CHECK_STR(taken.items[0].body, "later");
            if (bob_pg.count == 1) {
                CHECK(taken.items[0].stanza.len ==
                      bob_pg.items[0].stanza.len);
                CHECK(taken.items[0].stanza.len ==
                          bob_pg.items[0].stanza.len &&
                      memcmp(taken.items[0].stanza.data,
                             bob_pg.items[0].stanza.data,
                             bob_pg.items[0].stanza.len) == 0);
            }
        }
        xmp_archive_page_free(&taken);
        CHECK(xmp_commit(wtx, &err) == XMP_OK);
    } else {
        CHECK(0);
    }
    /* Taking again returns nothing. */
    wtx = NULL;
    xmp_error_clear(&err);
    memset(&taken, 0, sizeof taken);
    CHECK(xmp_write_begin(f.store, &wtx, &err) == XMP_OK);
    if (wtx) {
        CHECK(xmp_offline_take(wtx, "bob@example.test", 10, 1024, &taken,
                               &err) == XMP_OK);
        CHECK(taken.count == 0);
        CHECK(taken.complete == true);
        xmp_archive_page_free(&taken);
        CHECK(xmp_commit(wtx, &err) == XMP_OK);
    }
    xmp_archive_page_free(&bob_pg);
    xmp_archive_page_free(&alice_pg);

    /* Full-JID chat fallback stores offline and keeps the full-addressed to. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test/ghost'"
                             " type='chat' id='off2'><body>ghost</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);

    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 2);
    if (bob_pg.count == 2) {
        t = check_row_common(&bob_pg.items[1], "alice@example.test",
                             "ghost", "bob@example.test", uid_r2,
                             sizeof uid_r2);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test/ghost");
            CHECK_STR(mdg_sp_attr(t, "id"), "off2");
            CHECK_STR(mdg_sp_attr(t, "type"), "chat");
        }
        mdg_sp_free(t);
        t = NULL;
    }
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 2);
    if (alice_pg.count == 2) {
        t = check_row_common(&alice_pg.items[1], "bob@example.test",
                             "ghost", "alice@example.test", uid_s2,
                             sizeof uid_s2);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test/ghost");
        }
        mdg_sp_free(t);
        t = NULL;
        CHECK(strcmp(uid_s2, uid_r2) != 0);
    }
    xmp_archive_page_free(&bob_pg);
    xmp_archive_page_free(&alice_pg);

    /* Full-JID normal with no active match is silently dropped. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test/ghost'"
                             " type='normal' id='noff'><body>drop</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 2);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 2);
    xmp_archive_page_free(&bob_pg);
    xmp_archive_page_free(&alice_pg);
    fixture_destroy(&f);
}

static void test_store_failure_atomic(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page alice_pg;
    xmp_archive_page bob_pg;
    mdg_message bad;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);
    bad = f.messages;
    bad.store = NULL;

    CHECK(message_handle_xml_with(&bad, f.alice_r1,
                                  "<message to='bob@example.test'"
                                  " type='chat' id='fail1'><body>hi</body>"
                                  "</message>",
                                  &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "wait",
                            "internal-server-error", "bob@example.test",
                            "alice@example.test/r1", "fail1");
    }
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 0);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 0);
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);

    /* Offline decision with a missing store fails the same way. */
    make_unavailable(&f, f.bob_r1);
    CHECK(message_handle_xml_with(&bad, f.alice_r1,
                                  "<message to='bob@example.test'"
                                  " type='chat' id='fail2'><body>hi</body>"
                                  "</message>",
                                  &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_message_error(&out.items[0], &f.conn_alice_r1, "wait",
                            "internal-server-error", "bob@example.test",
                            "alice@example.test/r1", "fail2");
    }
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 0);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 0);
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);

    /* Non-archived delivery needs no store work and still delivers. */
    make_available(&f, f.bob_r1, 0);
    CHECK(message_handle_xml_with(&bad, f.alice_r1,
                                  "<message to='bob@example.test'"
                                  " type='headline' id='h1'><body>note</body>"
                                  "</message>",
                                  &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        sp_node *t = out_tree(&out.items[0]);

        CHECK(out.items[0].conn == &f.conn_bob_r1);
        if (t) {
            CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
            CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "type"), "headline");
            CHECK_STR(child_text(t, "body"), "note");
            CHECK(stanza_id_count(t) == 0);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 0);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 0);
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);
    fixture_destroy(&f);
}

static int create_fail_recipient_append_trigger(const char *db_path)
{
    sqlite3 *db = NULL;
    char *errmsg = NULL;
    int rc;

    if (!db_path || db_path[0] == '\0') {
        return -1;
    }
    rc = sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE, NULL);
    if (rc != SQLITE_OK || !db) {
        if (db) {
            sqlite3_close(db);
        }
        return -1;
    }
    rc = sqlite3_exec(
        db,
        "CREATE TRIGGER mdg_test_fail_recipient_append "
        "BEFORE INSERT ON messages "
        "WHEN NEW.archive = 'bob@example.test' "
        "BEGIN SELECT RAISE(ABORT, 'injected append failure'); END;",
        NULL, NULL, &errmsg);
    sqlite3_free(errmsg);
    sqlite3_close(db);
    return rc == SQLITE_OK ? 0 : -1;
}

static void test_archive_append_failure_rolls_back(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page alice_pg;
    xmp_archive_page bob_pg;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);
    /* Fail only the recipient append so the sender row is already inserted
     * inside the archive transaction; rollback must undo that row too. */
    CHECK(create_fail_recipient_append_trigger(f.db_path) == 0);

    CHECK(message_handle_xml_with(&f.messages, f.alice_r1,
                                  "<message to='bob@example.test'"
                                  " type='chat' id='rb1'><body>hi</body>"
                                  "</message>",
                                  &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        CHECK(out.items[0].conn == &f.conn_alice_r1);
        check_message_error(&out.items[0], &f.conn_alice_r1, "wait",
                            "internal-server-error", "bob@example.test",
                            "alice@example.test/r1", "rb1");
    }
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "alice@example.test", &alice_pg) == 0);
    CHECK(archive_rows(&f.messages, "bob@example.test", &bob_pg) == 0);
    xmp_archive_page_free(&alice_pg);
    xmp_archive_page_free(&bob_pg);
    fixture_destroy(&f);
}

static int append_pending_row(fixture *f, const char *archive,
                              const char *with_jid, int64_t ts,
                              const char *stanza, const char *body)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_new_message msg;
    xmp_append_result result;
    char uid[XMP_UID_BUF];

    memset(&msg, 0, sizeof msg);
    memset(&result, 0, sizeof result);
    memset(uid, 0, sizeof uid);

    xmp_error_clear(&err);
    if (xmp_new_uid(f->store, uid, &err) != XMP_OK) {
        return -1;
    }
    msg.kind = XMP_KIND_CHAT;
    msg.with_jid = with_jid;
    msg.ts = ts;
    msg.stanza.data = (const uint8_t *)stanza;
    msg.stanza.len = stanza ? strlen(stanza) : 0;
    msg.body = body;
    msg.mirror_of = NULL;
    msg.offline = true;

    xmp_error_clear(&err);
    if (xmp_write_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_append(tx, archive, uid, &msg, &result, &err) != XMP_OK ||
        !result.stored) {
        xmp_rollback(tx);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        return -1;
    }
    return 0;
}

static void check_offline_item(const mdg_out_item *it, const void *conn,
                               const char *id, const char *body,
                               const char *sid_id, const char *stamp)
{
    sp_node *t;
    const char *sid = NULL;
    const char *by = NULL;
    const sp_node *delay;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "message");
    CHECK_STR(mdg_sp_attr(t, "from"), "alice@example.test/r1");
    CHECK_STR(mdg_sp_attr(t, "to"), "bob@example.test");
    CHECK_STR(mdg_sp_attr(t, "type"), "chat");
    CHECK_STR(mdg_sp_attr(t, "id"), id);
    CHECK_STR(child_text(t, "body"), body);
    CHECK(stanza_id_count(t) == 1);
    CHECK(stanza_id_of(t, &sid, &by) == 1);
    CHECK_STR(sid, sid_id);
    CHECK_STR(by, "bob@example.test");
    delay = mdg_sp_child(t, "urn:xmpp:delay", "delay");
    CHECK(delay != NULL);
    if (delay) {
        CHECK_STR(mdg_sp_attr(delay, "from"), "example.test");
        CHECK_STR(mdg_sp_attr(delay, "stamp"), stamp);
        CHECK(delay->child_count == 0);
    }
    CHECK(t->child_count >= 2);
    if (t->child_count > 0) {
        const sp_node *last = &t->children[t->child_count - 1];

        CHECK_STR(last->local, "delay");
        CHECK_STR(last->ns, "urn:xmpp:delay");
    }
    mdg_sp_free(t);
}

static void check_out_id(const mdg_out_item *it, const void *conn,
                         const char *id)
{
    sp_node *t;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (t) {
        CHECK_STR(mdg_sp_attr(t, "id"), id);
        mdg_sp_free(t);
    }
}

static int build_offline_xml(char *buf, size_t cap, const char *id,
                             size_t body_len)
{
    char body[256];
    int n;

    if (body_len >= sizeof body) {
        return -1;
    }
    memset(body, 'x', body_len);
    body[body_len] = '\0';
    n = snprintf(buf, cap,
                 "<message xmlns='jabber:client'"
                 " from='alice@example.test/r1' to='bob@example.test'"
                 " type='chat' id='%s'><body>%s</body></message>",
                 id, body);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static void test_offline_step_delivers_in_order_with_delay(void)
{
    fixture f;
    mdg_out out;
    int has_more = 1;
    static const char *const s1 =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='m1'><body>one</body>"
        "<stanza-id xmlns='urn:xmpp:sid:0' id='u1' by='bob@example.test'/>"
        "</message>";
    static const char *const s2 =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='m2'><body>two</body>"
        "<stanza-id xmlns='urn:xmpp:sid:0' id='u2' by='bob@example.test'/>"
        "</message>";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    /* Fractional milliseconds are floored to whole seconds. */
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             1767225600999LL, s1, "one") == 0);
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             1767225601999LL, s2, "two") == 0);

    memset(&out, 0, sizeof out);
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(has_more == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        check_offline_item(&out.items[0], &f.conn_bob_r1, "m1", "one", "u1",
                           "2026-01-01T00:00:00Z");
        check_offline_item(&out.items[1], &f.conn_bob_r1, "m2", "two", "u2",
                           "2026-01-01T00:00:01Z");
    }
    mdg_out_free(&out);

    /* Queue is empty now: nothing returned and no more pending. */
    has_more = 1;
    memset(&out, 0, sizeof out);
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 0);
    CHECK(has_more == 0);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_offline_step_limits(void)
{
    fixture f;
    mdg_out out;
    int has_more;
    char b1[512];
    char b2[512];
    char b3[512];
    static const char *const s1 =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='m1'><body>a</body>"
        "</message>";
    static const char *const s2 =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='m2'><body>b</body>"
        "</message>";
    static const char *const s3 =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='m3'><body>c</body>"
        "</message>";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    /* Item limit: two rows claimed, third remains pending. */
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             1000, s1, "a") == 0);
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             2000, s2, "b") == 0);
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             3000, s3, "c") == 0);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 2, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 2);
    CHECK(has_more == 1);
    if (out.count == 2) {
        check_out_id(&out.items[0], &f.conn_bob_r1, "m1");
        check_out_id(&out.items[1], &f.conn_bob_r1, "m2");
    }
    mdg_out_free(&out);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 2, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 1);
    CHECK(has_more == 0);
    if (out.count == 1) {
        check_out_id(&out.items[0], &f.conn_bob_r1, "m3");
    }
    mdg_out_free(&out);

    /* Byte limit: ~220-byte stanzas stop the take after one row. */
    CHECK(build_offline_xml(b1, sizeof b1, "b1", 100) == 0);
    CHECK(build_offline_xml(b2, sizeof b2, "b2", 100) == 0);
    CHECK(build_offline_xml(b3, sizeof b3, "b3", 100) == 0);
    CHECK(strlen(b1) > 125 && strlen(b1) < 250);
    CHECK(strlen(b1) + strlen(b2) > 250);
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             4000, b1, "x") == 0);
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             5000, b2, "x") == 0);
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             6000, b3, "x") == 0);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 250, &out,
                                   &has_more) == 0);
    CHECK(out.count == 1);
    CHECK(has_more == 1);
    if (out.count == 1) {
        check_out_id(&out.items[0], &f.conn_bob_r1, "b1");
    }
    mdg_out_free(&out);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 250, &out,
                                   &has_more) == 0);
    CHECK(out.count == 1);
    CHECK(has_more == 1);
    if (out.count == 1) {
        check_out_id(&out.items[0], &f.conn_bob_r1, "b2");
    }
    mdg_out_free(&out);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 250, &out,
                                   &has_more) == 0);
    CHECK(out.count == 1);
    CHECK(has_more == 0);
    if (out.count == 1) {
        check_out_id(&out.items[0], &f.conn_bob_r1, "b3");
    }
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_offline_step_skips_corrupt_blob(void)
{
    fixture f;
    mdg_out out;
    int has_more;
    static const char *const bad = "not-xml";
    static const char *const valid =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='ok1'><body>ok</body>"
        "<stanza-id xmlns='urn:xmpp:sid:0' id='u3' by='bob@example.test'/>"
        "</message>";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             1767225600000LL, bad, "bad") == 0);
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             1767225601000LL, valid, "ok") == 0);

    /* The corrupt row is claimed and skipped; the valid row remains. */
    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 1, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 0);
    CHECK(has_more == 1);
    mdg_out_free(&out);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 1, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 1);
    CHECK(has_more == 0);
    if (out.count == 1) {
        check_offline_item(&out.items[0], &f.conn_bob_r1, "ok1", "ok", "u3",
                           "2026-01-01T00:00:01Z");
    }
    mdg_out_free(&out);

    /* All-corrupt queue drains in one step. */
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             7000, bad, "bad") == 0);
    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             8000, "<message", "bad") == 0);
    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 0);
    CHECK(has_more == 0);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_offline_step_errors_and_args(void)
{
    fixture f;
    mdg_out out;
    int has_more;
    mdg_message no_store;
    static const char *const valid =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='e1'><body>kept</body>"
        "<stanza-id xmlns='urn:xmpp:sid:0' id='u4' by='bob@example.test'/>"
        "</message>";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    /* Empty queue succeeds with nothing returned. */
    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 0);
    CHECK(has_more == 0);
    mdg_out_free(&out);

    CHECK(append_pending_row(&f, "bob@example.test", "alice@example.test",
                             1767225600000LL, valid, "kept") == 0);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(NULL, f.bob_r1, 16, 100000, &out,
                                   &has_more) == -1);
    CHECK(out.count == 0);
    CHECK(has_more == 0);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, NULL, 16, 100000, &out,
                                   &has_more) == -1);
    CHECK(out.count == 0);
    CHECK(has_more == 0);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, NULL,
                                   &has_more) == -1);
    CHECK(has_more == 0);

    memset(&out, 0, sizeof out);
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   NULL) == -1);
    CHECK(out.count == 0);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 0, 100000, &out,
                                   &has_more) == -1);
    CHECK(out.count == 0);
    CHECK(has_more == 0);

    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 0, &out,
                                   &has_more) == -1);
    CHECK(out.count == 0);
    CHECK(has_more == 0);

    no_store = f.messages;
    no_store.store = NULL;
    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&no_store, f.bob_r1, 16, 100000, &out,
                                   &has_more) == -1);
    CHECK(out.count == 0);
    CHECK(has_more == 0);

    /* The argument errors claimed nothing: the row is still pending. */
    memset(&out, 0, sizeof out);
    has_more = 9;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 1);
    CHECK(has_more == 0);
    if (out.count == 1) {
        check_offline_item(&out.items[0], &f.conn_bob_r1, "e1", "kept", "u4",
                           "2026-01-01T00:00:00Z");
    }
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static int set_prefs(fixture *f, const char *owner, xmp_mam_default def,
                     const char *const *always, size_t always_count,
                     const char *const *never, size_t never_count)
{
    xmp_mam_prefs p;
    xmp_txn *tx = NULL;
    xmp_error err;

    memset(&p, 0, sizeof p);
    p.default_pref = def;
    p.always.items = (char **)always;
    p.always.count = always_count;
    p.never.items = (char **)never;
    p.never.count = never_count;
    xmp_error_clear(&err);
    if (xmp_write_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_mam_prefs_set(tx, owner, &p, &err) != XMP_OK) {
        xmp_rollback(tx);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        return -1;
    }
    return 0;
}

static int add_roster_item(fixture *f, const char *owner, const char *contact)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item item;

    memset(&item, 0, sizeof item);
    xmp_error_clear(&err);
    if (xmp_write_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_roster_set(tx, owner, contact, NULL, NULL, 0, &item, &err) !=
        XMP_OK) {
        xmp_rollback(tx);
        xmp_roster_item_free(&item);
        return -1;
    }
    xmp_roster_item_free(&item);
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        return -1;
    }
    return 0;
}

static int remove_roster_item(fixture *f, const char *owner,
                              const char *contact)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    bool removed = false;

    xmp_error_clear(&err);
    if (xmp_write_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_roster_remove(tx, owner, contact, &removed, &err) != XMP_OK) {
        xmp_rollback(tx);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        return -1;
    }
    return removed ? 0 : -1;
}

static int archive_row_count(mdg_message *m, const char *archive)
{
    xmp_archive_page pg;
    int n = archive_rows(m, archive, &pg);

    if (n >= 0) {
        xmp_archive_page_free(&pg);
    }
    return n;
}

static int archive_has_bounds(mdg_message *m, const char *archive, int *has)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_archive_bounds bounds;
    bool b = false;

    memset(&bounds, 0, sizeof bounds);
    *has = 0;
    xmp_error_clear(&err);
    if (xmp_read_begin(m->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    if (xmp_bounds(tx, archive, &bounds, &b, &err) != XMP_OK) {
        xmp_rollback(tx);
        return -1;
    }
    xmp_rollback(tx);
    *has = b ? 1 : 0;
    return 0;
}

static int reopen_fixture_store(fixture *f)
{
    xmp_error err;

    xmp_close(f->store);
    f->store = NULL;
    xmp_error_clear(&err);
    if (xmp_sqlite_open(f->db_path, &f->store, &err) != XMP_OK ||
        !f->store) {
        return -1;
    }
    f->messages.store = f->store;
    f->presence.store = f->store;
    f->roster.store = f->store;
    return 0;
}

static void check_plain_delivered(const mdg_out_item *it, const void *conn,
                                  const char *from, const char *to,
                                  const char *type, const char *id,
                                  const char *body)
{
    sp_node *t;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "message");
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    CHECK_STR(mdg_sp_attr(t, "type"), type);
    if (id) {
        CHECK_STR(mdg_sp_attr(t, "id"), id);
    } else {
        CHECK(mdg_sp_attr(t, "id") == NULL);
    }
    if (body) {
        CHECK_STR(child_text(t, "body"), body);
    }
    CHECK(stanza_id_count(t) == 0);
    mdg_sp_free(t);
}

static void check_archived_wire(const mdg_out_item *it, const void *conn,
                                const char *from, const char *to,
                                const char *type, const char *id,
                                const char *body, const char *sid_by,
                                char *uid_out, size_t uid_cap)
{
    sp_node *t;
    const char *uid = NULL;
    const char *by = NULL;

    if (uid_out && uid_cap > 0) {
        uid_out[0] = '\0';
    }
    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "message");
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    CHECK_STR(mdg_sp_attr(t, "type"), type);
    if (id) {
        CHECK_STR(mdg_sp_attr(t, "id"), id);
    }
    if (body) {
        CHECK_STR(child_text(t, "body"), body);
    }
    CHECK(stanza_id_count(t) == 1);
    CHECK(stanza_id_of(t, &uid, &by) == 1);
    CHECK(uid != NULL && uid[0] != '\0');
    CHECK_STR(by, sid_by);
    if (uid_out && uid_cap > 0 && uid) {
        snprintf(uid_out, uid_cap, "%s", uid);
    }
    mdg_sp_free(t);
}

static void check_offline_message(const mdg_out_item *it, const void *conn,
                                  const char *from, const char *to,
                                  const char *id, const char *body,
                                  const char *sid_by, const char *sid_id)
{
    sp_node *t;
    const sp_node *delay;
    const char *sid = NULL;
    const char *by = NULL;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "message");
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    CHECK_STR(mdg_sp_attr(t, "type"), "chat");
    CHECK_STR(mdg_sp_attr(t, "id"), id);
    CHECK_STR(child_text(t, "body"), body);
    if (sid_by) {
        CHECK(stanza_id_count(t) == 1);
        CHECK(stanza_id_of(t, &sid, &by) == 1);
        CHECK_STR(sid, sid_id);
        CHECK_STR(by, sid_by);
    } else {
        CHECK(stanza_id_count(t) == 0);
    }
    delay = mdg_sp_child(t, "urn:xmpp:delay", "delay");
    CHECK(delay != NULL);
    if (delay) {
        const char *stamp = mdg_sp_attr(delay, "stamp");

        CHECK_STR(mdg_sp_attr(delay, "from"), "example.test");
        CHECK(stamp != NULL && strlen(stamp) == 20 && stamp[19] == 'Z');
        CHECK(delay->child_count == 0);
    }
    CHECK(t->child_count > 0);
    if (t->child_count > 0) {
        const sp_node *last = &t->children[t->child_count - 1];

        CHECK_STR(last->local, "delay");
        CHECK_STR(last->ns, "urn:xmpp:delay");
    }
    mdg_sp_free(t);
}

static void test_prefs_recipient_never_online(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page pg;
    int has_bounds = 1;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    make_available(&f, f.bob_r1, 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='m1'><body>hi</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_bob_r1,
                              "alice@example.test/r1", "bob@example.test",
                              "chat", "m1", "hi");
    }
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "alice@example.test", &pg) == 1);
    if (pg.count == 1) {
        sp_node *t = check_row_common(&pg.items[0], "bob@example.test", "hi",
                                      "alice@example.test", NULL, 0);

        mdg_sp_free(t);
    }
    xmp_archive_page_free(&pg);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 0);
    CHECK(archive_has_bounds(&f.messages, "bob@example.test", &has_bounds) ==
          0);
    CHECK(has_bounds == 0);
    fixture_destroy(&f);
}

static void test_prefs_sender_never_online(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page pg;
    char uid_wire[128] = "";
    char uid_row[128] = "";
    sp_node *t;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    make_available(&f, f.bob_r1, 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='m1'><body>hi</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "m1", "hi", "bob@example.test",
                            uid_wire, sizeof uid_wire);
    }
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 0);
    CHECK(archive_rows(&f.messages, "bob@example.test", &pg) == 1);
    if (pg.count == 1) {
        t = check_row_common(&pg.items[0], "alice@example.test", "hi",
                             "bob@example.test", uid_row, sizeof uid_row);
        mdg_sp_free(t);
        CHECK_STR(uid_row, uid_wire);
        if (out.count == 1) {
            CHECK(blob_equals_item(&pg.items[0], &out.items[0]));
        }
    }
    xmp_archive_page_free(&pg);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_prefs_both_never_online(void)
{
    fixture f;
    mdg_out out;
    int has_a = 1;
    int has_b = 1;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    make_available(&f, f.bob_r1, 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='m1'><body>hi</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_bob_r1,
                              "alice@example.test/r1", "bob@example.test",
                              "chat", "m1", "hi");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 0);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 0);
    CHECK(archive_has_bounds(&f.messages, "alice@example.test", &has_a) == 0);
    CHECK(has_a == 0);
    CHECK(archive_has_bounds(&f.messages, "bob@example.test", &has_b) == 0);
    CHECK(has_b == 0);
    fixture_destroy(&f);
}

static void test_prefs_always_overrides_never_default(void)
{
    fixture f;
    mdg_out out;
    static const char *const always_bare[] = { "alice@example.test" };
    static const char *const always_r9[] = { "alice@example.test/r9" };
    static const char *const always_r1[] = { "alice@example.test/r1" };

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);
    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_NEVER,
                    always_bare, 1, NULL, 0) == 0);

    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='m1'><body>one</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "m1", "one", "bob@example.test", NULL,
                            0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 1);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 1);

    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_NEVER,
                    always_r9, 1, NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='m2'><body>two</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_bob_r1,
                              "alice@example.test/r1", "bob@example.test",
                              "chat", "m2", "two");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 1);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 2);

    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_NEVER,
                    always_r1, 1, NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='m3'><body>three</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "m3", "three", "bob@example.test", NULL,
                            0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 2);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 3);

    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='m4'><body>four</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_bob_r1,
                              "alice@example.test/r1", "bob@example.test",
                              "chat", "m4", "four");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 2);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 4);
    fixture_destroy(&f);
}

static void test_prefs_never_entry_bare_and_full_matching(void)
{
    fixture f;
    mdg_out out;
    static const char *const always_bare[] = { "bob@example.test" };
    static const char *const always_r1[] = { "bob@example.test/r1" };
    static const char *const never_r1[] = { "bob@example.test/r1" };

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);

    /* Bare always entry matches a full target. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_NEVER,
                    always_bare, 1, NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test/r1'"
                             " type='chat' id='a1'><body>barefull</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test/r1",
                            "chat", "a1", "barefull", "bob@example.test",
                            NULL, 0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 1);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 1);

    /* Full always entry matches only that resource. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_NEVER,
                    always_r1, 1, NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test/r1'"
                             " type='chat' id='a2'><body>fullr1</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test/r1",
                            "chat", "a2", "fullr1", "bob@example.test", NULL,
                            0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 2);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 2);

    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='a3'><body>baremiss</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "a3", "baremiss", "bob@example.test",
                            NULL, 0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 2);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 3);

    /* Out-of-band overlap in both lists: never wins over always. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_ALWAYS,
                    always_r1, 1, never_r1, 1) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test/r1'"
                             " type='chat' id='a4'><body>overlap</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test/r1",
                            "chat", "a4", "overlap", "bob@example.test", NULL,
                            0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 2);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 4);

    /* A full never entry does not match a bare target; default applies. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_ALWAYS,
                    always_r1, 1, never_r1, 1) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='a5'><body>defaultflex</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "a5", "defaultflex", "bob@example.test",
                            NULL, 0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 3);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 5);

    /* Bare always vs full never: only the full target is denied. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_ALWAYS,
                    always_bare, 1, never_r1, 1) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test/r1'"
                             " type='chat' id='a6'><body>neverfull</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test/r1",
                            "chat", "a6", "neverfull", "bob@example.test",
                            NULL, 0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 3);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 6);

    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='a7'><body>alwaysbare</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "a7", "alwaysbare", "bob@example.test",
                            NULL, 0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 4);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 7);
    fixture_destroy(&f);
}

static void test_prefs_roster_default(void)
{
    fixture f;
    mdg_out out;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1, 0);
    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_ROSTER, NULL, 0,
                    NULL, 0) == 0);

    /* No roster item: recipient roster default denies. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='r1'><body>one</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_bob_r1,
                              "alice@example.test/r1", "bob@example.test",
                              "chat", "r1", "one");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 1);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 0);

    /* Any roster item (subscription none here) allows. */
    CHECK(add_roster_item(&f, "bob@example.test", "alice@example.test") == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='r2'><body>two</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "r2", "two", "bob@example.test", NULL, 0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 2);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 1);

    /* Incoming matching uses the sender's bare JID, not its full JID. */
    CHECK(remove_roster_item(&f, "bob@example.test", "alice@example.test") ==
          0);
    CHECK(add_roster_item(&f, "bob@example.test", "alice@example.test/r1") ==
          0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='r3'><body>three</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_bob_r1,
                              "alice@example.test/r1", "bob@example.test",
                              "chat", "r3", "three");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 3);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 1);

    /* Sender roster default also checks the owner's bare target item. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_ROSTER, NULL, 0,
                    NULL, 0) == 0);
    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_ALWAYS, NULL, 0,
                    NULL, 0) == 0);
    CHECK(remove_roster_item(&f, "bob@example.test",
                             "alice@example.test/r1") == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='r4'><body>four</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "r4", "four", "bob@example.test", NULL,
                            0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 3);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 2);

    CHECK(add_roster_item(&f, "alice@example.test", "bob@example.test") == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='r5'><body>five</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_bob_r1,
                            "alice@example.test/r1", "bob@example.test",
                            "chat", "r5", "five", "bob@example.test", NULL,
                            0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 4);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 3);
    fixture_destroy(&f);
}

static void test_prefs_offline_denied_hidden(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page pg;
    int has_bounds = 1;
    int has_more = 1;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='off1'><body>secret</body>"
                             "<stanza-id xmlns='urn:xmpp:sid:0' id='spoof'"
                             " by='bob@example.test'/></message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "bob@example.test", &pg) == 0);
    xmp_archive_page_free(&pg);
    CHECK(archive_has_bounds(&f.messages, "bob@example.test", &has_bounds) ==
          0);
    CHECK(has_bounds == 0);
    CHECK(archive_rows(&f.messages, "alice@example.test", &pg) == 1);
    if (pg.count == 1) {
        sp_node *t = check_row_common(&pg.items[0], "bob@example.test",
                                      "secret", "alice@example.test", NULL, 0);

        mdg_sp_free(t);
    }
    xmp_archive_page_free(&pg);

    /* Denied sender as well: only the hidden offline recipient row remains. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='off2'><body>secret2</body></message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 1);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 0);

    make_available(&f, f.bob_r1, 0);

    /* Pending hidden row survives reopening the store database. */
    CHECK(reopen_fixture_store(&f) == 0);
    CHECK(archive_has_bounds(&f.messages, "bob@example.test", &has_bounds) ==
          0);
    CHECK(has_bounds == 0);

    memset(&out, 0, sizeof out);
    has_more = 1;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(has_more == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        check_offline_message(&out.items[0], &f.conn_bob_r1,
                              "alice@example.test/r1", "bob@example.test",
                              "off1", "secret", NULL, NULL);
        check_offline_message(&out.items[1], &f.conn_bob_r1,
                              "alice@example.test/r1", "bob@example.test",
                              "off2", "secret2", NULL, NULL);
    }
    mdg_out_free(&out);

    CHECK(archive_row_count(&f.messages, "bob@example.test") == 0);
    CHECK(archive_has_bounds(&f.messages, "bob@example.test", &has_bounds) ==
          0);
    CHECK(has_bounds == 0);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 1);

    /* The hidden rows were deleted by the take: nothing pending remains. */
    memset(&out, 0, sizeof out);
    has_more = 1;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 0);
    CHECK(has_more == 0);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_prefs_self_message_online_and_offline(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page pg;
    int has_bounds = 1;
    int has_more = 1;
    char uid_off[128] = "";
    char uid_row[128] = "";
    char uid_online[128] = "";

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    /* Offline self message allowed: visible row, delivered with stanza-id. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='alice@example.test' type='chat'"
                             " id='s1'><body>selfoff</body></message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "alice@example.test", &pg) == 1);
    if (pg.count == 1) {
        sp_node *t = check_row_common(&pg.items[0], "alice@example.test",
                                      "selfoff", "alice@example.test",
                                      uid_off, sizeof uid_off);

        mdg_sp_free(t);
    }
    xmp_archive_page_free(&pg);
    memset(&out, 0, sizeof out);
    has_more = 1;
    CHECK(mdg_message_offline_step(&f.messages, f.alice_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(has_more == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_offline_message(&out.items[0], &f.conn_alice_r1,
                              "alice@example.test/r1", "alice@example.test",
                              "s1", "selfoff", "alice@example.test", uid_off);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 1);

    /* Offline self message denied: hidden row, delay, no stanza-id, deleted. */
    CHECK(set_prefs(&f, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.bob_r1,
                             "<message to='bob@example.test' type='chat'"
                             " id='s2'><body>selfden</body></message>",
                             &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 0);
    CHECK(archive_has_bounds(&f.messages, "bob@example.test", &has_bounds) ==
          0);
    CHECK(has_bounds == 0);
    memset(&out, 0, sizeof out);
    has_more = 1;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(has_more == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_offline_message(&out.items[0], &f.conn_bob_r1,
                              "bob@example.test/r1", "bob@example.test", "s2",
                              "selfden", NULL, NULL);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "bob@example.test") == 0);
    memset(&out, 0, sizeof out);
    has_more = 1;
    CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000, &out,
                                   &has_more) == 0);
    CHECK(out.count == 0);
    CHECK(has_more == 0);
    mdg_out_free(&out);

    /* Online self message allowed: one visible row and archived delivery. */
    make_available(&f, f.alice_r2, 0);
    CHECK(message_handle_xml(&f, f.alice_r2,
                             "<message to='alice@example.test' type='chat'"
                             " id='s3'><body>onlineok</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_alice_r2,
                            "alice@example.test/r2", "alice@example.test",
                            "chat", "s3", "onlineok", "alice@example.test",
                            uid_online, sizeof uid_online);
    }
    CHECK(archive_rows(&f.messages, "alice@example.test", &pg) == 2);
    if (pg.count == 2) {
        sp_node *t = check_row_common(&pg.items[1], "alice@example.test",
                                      "onlineok", "alice@example.test",
                                      uid_row, sizeof uid_row);

        mdg_sp_free(t);
        CHECK_STR(uid_row, uid_online);
        if (out.count == 1) {
            CHECK(blob_equals_item(&pg.items[1], &out.items[0]));
        }
    }
    xmp_archive_page_free(&pg);
    mdg_out_free(&out);

    /* Online self message denied: no row and plain delivery. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_NEVER, NULL, 0,
                    NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r2,
                             "<message to='alice@example.test' type='chat'"
                             " id='s4'><body>denonline</body></message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_alice_r2,
                              "alice@example.test/r2", "alice@example.test",
                              "chat", "s4", "denonline");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 2);
    fixture_destroy(&f);
}

static void test_prefs_self_never_full_target(void)
{
    fixture f;
    mdg_out out;
    xmp_archive_page pg;
    static const char *const never_r1[] = { "alice@example.test/r1" };
    static const char *const never_bare[] = { "alice@example.test" };
    static const char *const always_r1[] = { "alice@example.test/r1" };

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1, 0);
    make_available(&f, f.alice_r2, 0);
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_ALWAYS, NULL, 0,
                    never_r1, 1) == 0);

    /* Full never entry denies only the matching resource. */
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='alice@example.test/r1'"
                             " type='chat' id='f1'><body>r1den</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_alice_r1,
                              "alice@example.test/r1", "alice@example.test/r1",
                              "chat", "f1", "r1den");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 0);

    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='alice@example.test/r2'"
                             " type='chat' id='f2'><body>r2ok</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_alice_r2,
                            "alice@example.test/r1", "alice@example.test/r2",
                            "chat", "f2", "r2ok", "alice@example.test", NULL,
                            0);
    }
    mdg_out_free(&out);
    CHECK(archive_rows(&f.messages, "alice@example.test", &pg) == 1);
    if (pg.count == 1) {
        sp_node *t = check_row_common(&pg.items[0], "alice@example.test",
                                      "r2ok", "alice@example.test", NULL, 0);

        CHECK_STR(mdg_sp_attr(t, "to"), "alice@example.test/r2");
        mdg_sp_free(t);
    }
    xmp_archive_page_free(&pg);

    /* Bare never entry matches the full self target's bare JID. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_ALWAYS, NULL, 0,
                    never_bare, 1) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='alice@example.test/r1'"
                             " type='chat' id='f3'><body>bareden</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_alice_r1,
                              "alice@example.test/r1", "alice@example.test/r1",
                              "chat", "f3", "bareden");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 1);

    /* Default never with a full always entry matching the target resource. */
    CHECK(set_prefs(&f, "alice@example.test", XMP_MAM_DEFAULT_NEVER,
                    always_r1, 1, NULL, 0) == 0);
    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='alice@example.test/r1'"
                             " type='chat' id='f4'><body>r1allow</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_archived_wire(&out.items[0], &f.conn_alice_r1,
                            "alice@example.test/r1", "alice@example.test/r1",
                            "chat", "f4", "r1allow", "alice@example.test",
                            NULL, 0);
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 2);

    CHECK(message_handle_xml(&f, f.alice_r1,
                             "<message to='alice@example.test/r2'"
                             " type='chat' id='f5'><body>r2default</body>"
                             "</message>",
                             &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_plain_delivered(&out.items[0], &f.conn_alice_r2,
                              "alice@example.test/r1", "alice@example.test/r2",
                              "chat", "f5", "r2default");
    }
    mdg_out_free(&out);
    CHECK(archive_row_count(&f.messages, "alice@example.test") == 2);
    fixture_destroy(&f);
}

int main(void)
{
    test_validation_and_errors();
    test_routing_bare_priorities();
    test_routing_full_jid();
    test_archive_sender_and_recipient_rows();
    test_archive_normal_type_delivery();
    test_offline_normal_stored_pending();
    test_archive_self_message_single_row();
    test_non_body_not_archived();
    test_plain_delivery_strips_client_stanza_id();
    test_archive_preserves_children_and_bodies();
    test_size_budget_and_client_stanza_id();
    test_offline_store_flag();
    test_store_failure_atomic();
    test_archive_append_failure_rolls_back();
    test_offline_step_delivers_in_order_with_delay();
    test_offline_step_limits();
    test_offline_step_skips_corrupt_blob();
    test_offline_step_errors_and_args();
    test_prefs_recipient_never_online();
    test_prefs_sender_never_online();
    test_prefs_both_never_online();
    test_prefs_always_overrides_never_default();
    test_prefs_never_entry_bare_and_full_matching();
    test_prefs_roster_default();
    test_prefs_offline_denied_hidden();
    test_prefs_self_message_online_and_offline();
    test_prefs_self_never_full_target();
    if (g_failures != 0) {
        fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    printf("all message unit tests passed\n");
    return 0;
}
