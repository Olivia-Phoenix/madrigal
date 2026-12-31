#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_message.h"

#include "mdg_async.h"
#include "mdg_async_wire.h"
#include "mdg_auth.h"
#include "mdg_message_async.h"
#include "mdg_presence.h"
#include "mdg_registry.h"
#include "mdg_roster.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_i18n.h"
#include "xmpp_io.h"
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
    xp_io *loop;
    mdg_async *async;
    mdg_async_callbacks cb;
    size_t delivered_count;
    char *delivered_xml[32];
    mdg_conn_token delivered_conn[32];
    int offline_updates;
    int offline_last_has_more;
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
    size_t i;

    for (i = 0; i < 32; i++) {
        free(f->delivered_xml[i]);
        f->delivered_xml[i] = NULL;
    }
    if (f->async) {
        mdg_async_destroy(f->async);
        f->async = NULL;
    }
    if (f->loop) {
        xp_io_destroy(f->loop);
        f->loop = NULL;
    }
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

/* ---- Task 6 async message archive/offline-take tests ------------------- */

static mdg_conn_id msg_conn_id(mdg_conn_token token)
{
    return (mdg_conn_id)(uintptr_t)token;
}

static int msg_async_conn_current(void *ctx, mdg_conn_id conn,
                                  uint64_t serial, const char *full)
{
    (void)ctx;
    (void)conn;
    (void)serial;
    (void)full;
    return 1;
}

static int msg_async_replay(void *ctx, mdg_conn_id conn, const sp_node *root)
{
    (void)ctx;
    (void)conn;
    (void)root;
    return 0;
}

static void msg_async_deliver(void *ctx, const mdg_out *out)
{
    fixture *f = (fixture *)ctx;
    size_t i;

    if (!out || !out->items) {
        return;
    }
    for (i = 0; i < out->count; i++) {
        char *bytes = NULL;
        size_t len = 0;
        char *copy;
        size_t slot = f->delivered_count;

        if (slot >= 32) {
            f->delivered_count++;
            continue;
        }
        if (mdg_sg_serialize(out->items[i].stanza, &bytes, &len) !=
            MDG_SG_OK) {
            bytes = NULL;
            len = 0;
        }
        copy = (char *)malloc(len + 1u);
        CHECK(copy != NULL);
        if (copy) {
            if (len > 0 && bytes) {
                memcpy(copy, bytes, len);
            }
            copy[len] = '\0';
        }
        free(bytes);
        f->delivered_xml[slot] = copy;
        f->delivered_conn[slot] = out->items[i].conn;
        f->delivered_count++;
    }
}

static struct mdg_message *msg_async_messages_cb(void *ctx)
{
    return &((fixture *)ctx)->messages;
}

static int msg_async_offline_update_cb(void *ctx, mdg_conn_id conn,
                                       uint64_t serial, const char *bare,
                                       const char *full, int has_more)
{
    fixture *f = (fixture *)ctx;

    (void)conn;
    (void)serial;
    (void)bare;
    (void)full;
    f->offline_updates++;
    f->offline_last_has_more = has_more;
    return has_more;
}

static void fixture_async_init(fixture *f)
{
    fixture_init(f);
    if (!f->store || !f->auth || !f->reg) {
        return;
    }
    f->loop = xp_io_create();
    if (!f->loop) {
        return;
    }
    f->cb.ctx = f;
    f->cb.conn_current = msg_async_conn_current;
    f->cb.replay_stanza = msg_async_replay;
    f->cb.deliver_out = msg_async_deliver;
    f->cb.messages = msg_async_messages_cb;
    f->cb.offline_drain_update = msg_async_offline_update_cb;
    f->async = mdg_async_create(f->loop, f->store, &f->cb);
}

static int msg_async_wait_clear(fixture *f, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        mdg_async_poll(f->async);
        if (mdg_async_pending_count(f->async) == 0) {
            return 1;
        }
        if (xp_wall_ms() >= deadline) {
            return 0;
        }
        mdg_thread_sleep_ms(5);
    }
}

static void msg_clear_delivered(fixture *f)
{
    size_t i;

    for (i = 0; i < 32; i++) {
        free(f->delivered_xml[i]);
        f->delivered_xml[i] = NULL;
    }
    memset(f->delivered_conn, 0, sizeof f->delivered_conn);
    f->delivered_count = 0;
}

typedef struct {
    sp_node *tree;
    int calls;
    int status;
} msg_owned_ctx;

static int msg_owned_cb(void *ud, const sp_event *ev)
{
    msg_owned_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            if (mdg_sp_clone(ev->root, &ctx->tree) != MDG_SG_OK) {
                ctx->status = -1;
            } else {
                ctx->status = 0;
            }
        }
        ctx->calls++;
    }
    return 0;
}

static int parse_owned_xml(const char *xml, sp_node **out)
{
    sp_parser *p;
    msg_owned_ctx ctx;
    int ok = 0;

    *out = NULL;
    memset(&ctx, 0, sizeof ctx);
    ctx.status = -1;
    p = sp_parser_create(msg_owned_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0 && ctx.tree != NULL) {
        ok = 1;
    }
    sp_parser_destroy(p);
    if (!ok) {
        mdg_sp_free(ctx.tree);
        return -1;
    }
    *out = ctx.tree;
    return 0;
}

static int message_async_xml(fixture *f, const mdg_session *sender,
                             const char *xml, mdg_out *sync_out,
                             int *submitted, int *handled)
{
    sp_node *root = NULL;
    int rc;

    memset(sync_out, 0, sizeof *sync_out);
    *submitted = 0;
    *handled = 0;
    if (parse_owned_xml(xml, &root) != 0 || !root) {
        return -1;
    }
    rc = mdg_message_async_handle(f->async, msg_conn_id(sender->conn), sender,
                                  root, sync_out, submitted);
    *handled = rc;
    mdg_sp_free(root);
    return 0;
}

static void put_u32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static void set_msg_env(const char *name, const char *value)
{
#ifdef _WIN32
    _putenv_s(name, value ? value : "");
#else
    if (value) {
        setenv(name, value, 1);
    } else {
        unsetenv(name);
    }
#endif
}

static int msg_wait_path(const char *path, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        FILE *fp = fopen(path, "rb");

        if (fp) {
            fclose(fp);
            return 1;
        }
        if (xp_wall_ms() >= deadline) {
            return 0;
        }
        mdg_thread_sleep_ms(5);
    }
}

static char *dup_test_text(const char *s)
{
    size_t n;
    char *p;

    if (!s) {
        return NULL;
    }
    n = strlen(s) + 1u;
    p = (char *)malloc(n);
    if (p) {
        memcpy(p, s, n);
    }
    return p;
}

static int append_offline_row_ex(fixture *f, const char *archive,
                                 const char *with_jid, int64_t ts,
                                 const unsigned char *stanza, size_t stanza_len,
                                 const char *body, int hidden,
                                 char uid_out[XMP_UID_BUF])
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_new_message msg;
    xmp_append_result result;
    char uid[XMP_UID_BUF];
    int redact = stanza_len == 0;
    static const char *const placeholder =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='redacted'/>";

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
    msg.stanza.data = redact ? (const uint8_t *)placeholder : stanza;
    msg.stanza.len = redact ? strlen(placeholder) : stanza_len;
    msg.body = redact ? NULL : body;
    msg.mirror_of = NULL;
    msg.offline = true;
    msg.hidden = hidden ? true : false;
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
    if (redact) {
        bool redacted = false;

        xmp_error_clear(&err);
        if (xmp_redact(tx, archive, uid, &redacted, &err) != XMP_OK ||
            !redacted) {
            xmp_rollback(tx);
            return -1;
        }
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        return -1;
    }
    if (uid_out) {
        snprintf(uid_out, XMP_UID_BUF, "%s", uid);
    }
    return 0;
}

static int pending_offline_count(fixture *f, const char *owner)
{
    xmp_archive_page page;
    xmp_txn *tx = NULL;
    xmp_error err;
    int count;

    memset(&page, 0, sizeof page);
    xmp_error_clear(&err);
    if (xmp_write_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return -1;
    }
    if (mdg_message_offline_take_txn(tx, owner, 100, 1000000, &page,
                                     &err) != XMP_OK) {
        xmp_rollback(tx);
        xmp_archive_page_free(&page);
        return -1;
    }
    count = (int)page.count;
    xmp_rollback(tx);
    xmp_archive_page_free(&page);
    return count;
}

static char *replace_substr(const char *s, const char *needle,
                            const char *repl)
{
    size_t sl = strlen(s);
    size_t nl = strlen(needle);
    size_t rl = strlen(repl);
    size_t count = 0;
    const char *p = s;
    char *out;
    char *q;
    size_t i;

    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += nl;
    }
    out = (char *)malloc(sl + count * (rl + 1) + 1u);
    if (!out) {
        return NULL;
    }
    q = out;
    p = s;
    for (i = 0; i < sl;) {
        if (nl > 0 && strncmp(p + i, needle, nl) == 0) {
            memcpy(q, repl, rl);
            q += rl;
            i += nl;
        } else {
            *q++ = s[i++];
        }
    }
    *q = '\0';
    return out;
}

static char *mask_message_uid(const char *xml, char *uid_out,
                              size_t uid_cap)
{
    sp_node *root = NULL;
    const char *id = NULL;
    const char *by = NULL;
    char *masked;

    if (uid_out && uid_cap > 0) {
        uid_out[0] = '\0';
    }
    if (parse_owned_xml(xml, &root) != 0 || !root) {
        return NULL;
    }
    CHECK(stanza_id_of(root, &id, &by) == 1);
    CHECK_STR(by, "bob@example.test");
    if (id) {
        if (uid_out && uid_cap > 0) {
            snprintf(uid_out, uid_cap, "%s", id);
        }
        masked = replace_substr(xml, id, "UID");
    } else {
        masked = replace_substr(xml, "never", "never");
    }
    mdg_sp_free(root);
    return masked;
}

static int delivered_blob_matches_row(const char *delivered,
                                      const xmp_archived_message *row)
{
    size_t len;

    if (!delivered || !row || !row->stanza.data) {
        return 0;
    }
    len = strlen(delivered);
    return len == row->stanza.len &&
           memcmp(delivered, row->stanza.data, len) == 0;
}

static void test_async_message_codecs(void)
{
    mdg_async_message_request req;
    mdg_async_message_request rq;
    mdg_async_message_response resp;
    mdg_async_message_response rp;
    mdg_async_message_offline_request oreq;
    mdg_async_message_offline_request orq;
    xmp_archive_page page;
    xmp_archive_page decoded;
    unsigned char reqbuf[1024];
    unsigned char respbuf[256];
    unsigned char oreqbuf[256];
    unsigned char *opagebuf;
    size_t need;
    size_t out_len = 0;
    size_t oneed;
    size_t osize;
    char stanza[] = "<message xmlns='jabber:client' to='bob@example.test' "
                    "type='chat' id='c1'><body>hello</body></message>";
    size_t i;

    memset(&req, 0, sizeof req);
    req.msg_type = MDG_MESSAGE_TYPE_CHAT;
    req.has_resource = 1;
    req.offline = 0;
    req.ts = 1767225600123LL;
    req.sender_bare = (char *)"alice@example.test";
    req.sender_full = (char *)"alice@example.test/r1";
    req.canonical_to = (char *)"bob@example.test";
    req.target_bare = (char *)"bob@example.test";
    req.body = (char *)"hello";
    req.stanza = (unsigned char *)stanza;
    req.stanza_len = strlen(stanza);
    need = mdg_async_message_request_size(&req);
    CHECK(need > 32 && need <= MDG_ASYNC_MESSAGE_REQUEST_CAP);
    CHECK(mdg_async_message_request_pack(reqbuf, sizeof reqbuf, &req,
                                         &out_len) == 0);
    CHECK(out_len == need);
    CHECK(mdg_async_message_request_pack(reqbuf, need - 1, &req,
                                         &out_len) != 0);
    memset(&rq, 0, sizeof rq);
    CHECK(mdg_async_message_request_unpack(reqbuf, need, &rq) == 0);
    CHECK(rq.msg_type == MDG_MESSAGE_TYPE_CHAT && rq.has_resource == 1 &&
          rq.offline == 0 && rq.ts == 1767225600123LL);
    CHECK_STR(rq.sender_bare, "alice@example.test");
    CHECK_STR(rq.sender_full, "alice@example.test/r1");
    CHECK_STR(rq.canonical_to, "bob@example.test");
    CHECK_STR(rq.target_bare, "bob@example.test");
    CHECK_STR(rq.body, "hello");
    CHECK(rq.stanza_len == strlen(stanza) &&
          memcmp(rq.stanza, stanza, strlen(stanza)) == 0);
    mdg_async_message_request_free(&rq);
    CHECK(mdg_async_message_request_unpack(reqbuf, need - 1, &rq) != 0);
    CHECK(mdg_async_message_request_unpack(reqbuf, need + 1, &rq) != 0);
    put_u32_le(reqbuf, 2);
    CHECK(mdg_async_message_request_unpack(reqbuf, need, &rq) != 0);
    put_u32_le(reqbuf, 1);
    put_u32_le(reqbuf + 4, 9);
    CHECK(mdg_async_message_request_unpack(reqbuf, need, &rq) != 0);
    put_u32_le(reqbuf + 4, 1);
    put_u32_le(reqbuf + 8, 2);
    CHECK(mdg_async_message_request_unpack(reqbuf, need, &rq) != 0);
    put_u32_le(reqbuf + 8, 1);
    req.stanza_len = MDG_MESSAGE_XML_MAX + 1u;
    CHECK(mdg_async_message_request_size(&req) == 0);
    req.stanza_len = strlen(stanza);
    req.sender_bare = (char *)"bad@";
    CHECK(mdg_async_message_request_size(&req) == 0);
    req.sender_bare = (char *)"alice@example.test";
    {
        char *bigbody = (char *)malloc(MDG_MESSAGE_XML_MAX + 2u);

        CHECK(bigbody != NULL);
        if (bigbody) {
            memset(bigbody, 'b', MDG_MESSAGE_XML_MAX + 1u);
            bigbody[MDG_MESSAGE_XML_MAX + 1u] = '\0';
            req.body = bigbody;
            CHECK(mdg_async_message_request_size(&req) == 0);
            free(bigbody);
            req.body = (char *)"hello";
        }
    }

    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MESSAGE_ARCHIVE_OK;
    resp.flags = MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_SENDER |
                 MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_RECIPIENT |
                 MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_RECIPIENT_VISIBLE;
    snprintf(resp.sender_uid, sizeof resp.sender_uid, "%s", "uid-sender");
    snprintf(resp.recipient_uid, sizeof resp.recipient_uid, "%s", "uid-recv");
    need = mdg_async_message_response_size(&resp);
    CHECK(need == 16u + 14u + 12u);
    CHECK(mdg_async_message_response_pack(respbuf, sizeof respbuf, &resp,
                                          &out_len) == 0);
    CHECK(out_len == need);
    memset(&rp, 0, sizeof rp);
    CHECK(mdg_async_message_response_unpack(respbuf, need, &rp) == 0);
    CHECK(rp.outcome == MDG_MESSAGE_ARCHIVE_OK && rp.flags == resp.flags);
    CHECK_STR(rp.sender_uid, "uid-sender");
    CHECK_STR(rp.recipient_uid, "uid-recv");
    CHECK(mdg_async_message_response_pack(respbuf, need - 1, &resp,
                                          &out_len) != 0);
    CHECK(mdg_async_message_response_unpack(respbuf, need - 1, &rp) != 0);
    put_u32_le(respbuf, 2);
    CHECK(mdg_async_message_response_unpack(respbuf, need, &rp) != 0);
    put_u32_le(respbuf, 1);
    put_u32_le(respbuf + 4, 99);
    CHECK(mdg_async_message_response_unpack(respbuf, need, &rp) != 0);
    put_u32_le(respbuf + 4, MDG_MESSAGE_ARCHIVE_OK);
    put_u32_le(respbuf + 8, 0x10u);
    CHECK(mdg_async_message_response_unpack(respbuf, need, &rp) != 0);
    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MESSAGE_ARCHIVE_OK;
    resp.flags = MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_RECIPIENT |
                 MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_RECIPIENT_VISIBLE |
                 MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_HIDDEN_OFFLINE;
    CHECK(mdg_async_message_response_size(&resp) == 0);
    resp.flags = MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_SENDER;
    CHECK(mdg_async_message_response_size(&resp) == 0);
    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MESSAGE_ARCHIVE_DUPLICATE;
    need = mdg_async_message_response_size(&resp);
    CHECK(need == 24u);
    CHECK(mdg_async_message_response_pack(respbuf, sizeof respbuf, &resp,
                                          &out_len) == 0);
    CHECK(mdg_async_message_response_unpack(respbuf, out_len, &rp) == 0);
    CHECK(rp.outcome == MDG_MESSAGE_ARCHIVE_DUPLICATE);

    memset(&oreq, 0, sizeof oreq);
    oreq.owner_bare = (char *)"bob@example.test";
    oreq.max_items = 16;
    oreq.max_bytes = 24576;
    need = mdg_async_message_offline_request_size(&oreq);
    CHECK(need > 16 && need <= MDG_ASYNC_MESSAGE_OFFLINE_REQUEST_CAP);
    CHECK(mdg_async_message_offline_request_pack(
              oreqbuf, sizeof oreqbuf, &oreq, &out_len) == 0);
    CHECK(mdg_async_message_offline_request_unpack(oreqbuf, out_len, &orq) ==
          0);
    CHECK_STR(orq.owner_bare, "bob@example.test");
    CHECK(orq.max_items == 16 && orq.max_bytes == 24576);
    mdg_async_message_offline_request_free(&orq);
    CHECK(mdg_async_message_offline_request_unpack(oreqbuf, out_len - 1,
                                                   &orq) != 0);
    oreq.max_items = 0;
    CHECK(mdg_async_message_offline_request_size(&oreq) == 0);

    memset(&page, 0, sizeof page);
    page.complete = false;
    page.count = 3;
    page.items = (xmp_archived_message *)calloc(3, sizeof *page.items);
    CHECK(page.items != NULL);
    if (page.items) {
        static const char *const visible_stanza =
            "<message xmlns='jabber:client' from='alice@example.test/r1' "
            "to='bob@example.test' type='chat' id='m1'><body>one</body>"
            "<stanza-id xmlns='urn:xmpp:sid:0' id='u1' "
            "by='bob@example.test'/></message>";
        static const char *const hidden_stanza =
            "<message xmlns='jabber:client' from='alice@example.test/r1' "
            "to='bob@example.test' type='chat' id='m2'><body>two</body>"
            "</message>";
        memset(page.items[0].uid, 0, sizeof page.items[0].uid);
        snprintf(page.items[0].uid, sizeof page.items[0].uid, "%s",
                 "uid-visible");
        page.items[0].ts = 1767225600000LL;
        page.items[0].with_jid = dup_test_text("alice@example.test");
        page.items[0].body = dup_test_text("one");
        page.items[0].stanza.data = (uint8_t *)dup_test_text(visible_stanza);
        page.items[0].stanza.len = strlen(visible_stanza);

        snprintf(page.items[1].uid, sizeof page.items[1].uid, "%s",
                 "uid-hidden");
        page.items[1].ts = 1767225601000LL;
        page.items[1].with_jid = NULL;
        page.items[1].body = NULL;
        page.items[1].stanza.data = (uint8_t *)dup_test_text(hidden_stanza);
        page.items[1].stanza.len = strlen(hidden_stanza);

        snprintf(page.items[2].uid, sizeof page.items[2].uid, "%s",
                 "uid-redacted");
        page.items[2].ts = 1767225602000LL;
        page.items[2].with_jid = dup_test_text("alice@example.test");
        page.items[2].body = NULL;
        page.items[2].stanza.data = NULL;
        page.items[2].stanza.len = 0;
    }
    oneed = mdg_async_message_offline_response_size(&page);
    CHECK(oneed > 16 && oneed <= MDG_ASYNC_MESSAGE_OFFLINE_RESPONSE_CAP);
    opagebuf = (unsigned char *)malloc(oneed);
    CHECK(opagebuf != NULL);
    if (opagebuf) {
        CHECK(mdg_async_message_offline_response_pack(opagebuf, oneed, &page,
                                                      &osize) == 0);
        CHECK(osize == oneed);
        memset(&decoded, 0, sizeof decoded);
        CHECK(mdg_async_message_offline_response_unpack(opagebuf, oneed,
                                                        &decoded) == 0);
        CHECK(decoded.count == 3 && !decoded.complete &&
              decoded.has_items);
        CHECK_STR(decoded.items[0].uid, "uid-visible");
        CHECK_STR(decoded.items[0].with_jid, "alice@example.test");
        CHECK_STR(decoded.items[0].body, "one");
        CHECK(decoded.items[1].with_jid == NULL &&
              decoded.items[1].body == NULL);
        CHECK(decoded.items[2].stanza.data == NULL &&
              decoded.items[2].stanza.len == 0);
        CHECK_STR(decoded.last_uid, "uid-redacted");
        xmp_archive_page_free(&decoded);
        CHECK(mdg_async_message_offline_response_unpack(opagebuf, oneed - 1,
                                                        &decoded) != 0);
        put_u32_le(opagebuf, 2);
        CHECK(mdg_async_message_offline_response_unpack(opagebuf, oneed,
                                                        &decoded) != 0);
        put_u32_le(opagebuf, 1);
        put_u32_le(opagebuf + 8, 0x4u);
        CHECK(mdg_async_message_offline_response_unpack(opagebuf, oneed,
                                                        &decoded) != 0);
        free(opagebuf);
    }
    /* Max-size row fits; duplicate body+stanza exceeds the 64 KiB cap. */
    if (page.items) {
        unsigned char *big = (unsigned char *)malloc(MDG_MESSAGE_XML_MAX);
        char *bigbody = (char *)malloc(MDG_MESSAGE_XML_MAX + 1u);

        CHECK(big != NULL && bigbody != NULL);
        if (big && bigbody) {
            memset(big, 'x', MDG_MESSAGE_XML_MAX);
            memset(bigbody, 'b', MDG_MESSAGE_XML_MAX);
            bigbody[MDG_MESSAGE_XML_MAX] = '\0';
            free(page.items[0].stanza.data);
            free(page.items[0].body);
            page.items[0].stanza.data = big;
            page.items[0].stanza.len = MDG_MESSAGE_XML_MAX;
            page.items[0].body = bigbody;
            need = mdg_async_message_offline_response_size(&page);
            CHECK(need > MDG_ASYNC_MESSAGE_OFFLINE_RESPONSE_CAP);
            opagebuf = (unsigned char *)malloc(need);
            CHECK(opagebuf != NULL);
            if (opagebuf) {
                CHECK(mdg_async_message_offline_response_pack(
                          opagebuf, MDG_ASYNC_MESSAGE_OFFLINE_RESPONSE_CAP,
                          &page, &osize) != 0);
                free(opagebuf);
            }
        } else {
            free(big);
            free(bigbody);
        }
    }
    if (page.items) {
        for (i = 0; i < page.count; i++) {
            free(page.items[i].with_jid);
            free(page.items[i].body);
            free(page.items[i].stanza.data);
        }
        free(page.items);
    }
}

static void test_async_archive_parity(void)
{
    /* Online archived visible message: exact output bytes except random UID,
     * wire copy equals stored recipient blob, sender/recipient rows present. */
    {
        fixture fs;
        fixture fa;
        mdg_out sout;
        mdg_out aout;
        xmp_archive_page pa;
        xmp_archive_page pb;
        char *masked_s;
        char *masked_a;
        char suid[64];
        char auid[64];
        int submitted = 0;
        int handled = 0;
        static const char *const xml =
            "<message to='bob@example.test' type='chat' id='p1'>"
            "<body>hello</body>"
            "<stanza-id xmlns='urn:xmpp:sid:0' id='spoof'"
            " by='bob@example.test'/></message>";

        memset(suid, 0, sizeof suid);
        memset(auid, 0, sizeof auid);
        fixture_init(&fs);
        if (!fs.store || !fs.auth || !fs.reg) {
            fixture_destroy(&fs);
            return;
        }
        make_available(&fs, fs.alice_r1, 0);
        make_available(&fs, fs.bob_r1, 0);
        CHECK(message_handle_xml(&fs, fs.alice_r1, xml, &sout) == 0);
        CHECK(sout.count == 1);
        fixture_async_init(&fa);
        if (!fa.async) {
            mdg_out_free(&sout);
            fixture_destroy(&fs);
            fixture_destroy(&fa);
            return;
        }
        make_available(&fa, fa.alice_r1, 0);
        make_available(&fa, fa.bob_r1, 0);
        CHECK(message_async_xml(&fa, fa.alice_r1, xml, &aout, &submitted,
                                &handled) == 0);
        CHECK(handled == 1 && submitted == 1 && aout.count == 0);
        mdg_out_free(&aout);
        CHECK(msg_async_wait_clear(&fa, 4000) == 1);
        CHECK(fa.delivered_count == 1);
        if (sout.count == 1 && fa.delivered_count == 1) {
            size_t slen = 0;
            char *sxml = serialize_item_bytes(&sout.items[0], &slen);
            char *sxml_nul;

            CHECK(sxml != NULL);
            if (sxml) {
                sxml_nul = (char *)malloc(slen + 1u);
                CHECK(sxml_nul != NULL);
                if (sxml_nul) {
                    memcpy(sxml_nul, sxml, slen);
                    sxml_nul[slen] = '\0';
                    masked_s = mask_message_uid(sxml_nul, suid, sizeof suid);
                    masked_a = mask_message_uid(fa.delivered_xml[0], auid,
                                               sizeof auid);
                    CHECK(masked_s != NULL && masked_a != NULL);
                    if (masked_s && masked_a) {
                        CHECK(strcmp(masked_s, masked_a) == 0);
                    }
                    free(masked_s);
                    free(masked_a);
                    free(sxml_nul);
                }
                free(sxml);
            }
        }
        mdg_out_free(&sout);
        CHECK(archive_rows(&fs.messages, "alice@example.test", &pa) == 1);
        CHECK(archive_rows(&fs.messages, "bob@example.test", &pb) == 1);
        xmp_archive_page_free(&pa);
        xmp_archive_page_free(&pb);
        CHECK(archive_rows(&fa.messages, "alice@example.test", &pa) == 1);
        CHECK(archive_rows(&fa.messages, "bob@example.test", &pb) == 1);
        if (pb.count == 1) {
            CHECK(delivered_blob_matches_row(
                fa.delivered_xml[0], &pb.items[0]));
            CHECK_STR(auid, pb.items[0].uid);
        }
        xmp_archive_page_free(&pa);
        xmp_archive_page_free(&pb);
        fixture_destroy(&fa);
        fixture_destroy(&fs);
    }

    /* Offline decision: no delivery, rows stored offline on both sides. */
    {
        fixture fs;
        fixture fa;
        mdg_out sout;
        mdg_out aout;
        xmp_archive_page pa;
        xmp_archive_page pb;
        int submitted = 0;
        int handled = 0;
        static const char *const xml =
            "<message to='bob@example.test' type='chat' id='p2'>"
            "<body>offline</body></message>";

        fixture_init(&fs);
        if (!fs.store || !fs.auth || !fs.reg) {
            fixture_destroy(&fs);
            return;
        }
        make_available(&fs, fs.alice_r1, 0);
        CHECK(message_handle_xml(&fs, fs.alice_r1, xml, &sout) == 0);
        CHECK(sout.count == 0);
        mdg_out_free(&sout);
        fixture_async_init(&fa);
        if (!fa.async) {
            fixture_destroy(&fs);
            fixture_destroy(&fa);
            return;
        }
        make_available(&fa, fa.alice_r1, 0);
        CHECK(message_async_xml(&fa, fa.alice_r1, xml, &aout, &submitted,
                                &handled) == 0);
        CHECK(handled == 1 && submitted == 1 && aout.count == 0);
        mdg_out_free(&aout);
        CHECK(msg_async_wait_clear(&fa, 4000) == 1);
        CHECK(fa.delivered_count == 0);
        CHECK(archive_rows(&fs.messages, "alice@example.test", &pa) == 1);
        CHECK(archive_rows(&fs.messages, "bob@example.test", &pb) == 1);
        xmp_archive_page_free(&pa);
        xmp_archive_page_free(&pb);
        pa.count = 0;
        pb.count = 0;
        memset(&pa, 0, sizeof pa);
        memset(&pb, 0, sizeof pb);
        CHECK(archive_rows(&fa.messages, "alice@example.test", &pa) == 1);
        CHECK(archive_rows(&fa.messages, "bob@example.test", &pb) == 1);
        CHECK(pending_offline_count(&fs, "bob@example.test") == 1);
        CHECK(pending_offline_count(&fa, "bob@example.test") == 1);
        xmp_archive_page_free(&pa);
        xmp_archive_page_free(&pb);
        fixture_destroy(&fa);
        fixture_destroy(&fs);
    }

    /* Denied online both owners: plain delivery, no rows, no stanza-id. */
    {
        fixture fs;
        fixture fa;
        mdg_out sout;
        mdg_out aout;
        char *sxml;
        xmp_archive_page pg;
        int submitted = 0;
        int handled = 0;
        static const char *const xml =
            "<message to='bob@example.test' type='chat' id='p3'>"
            "<body>denied</body></message>";

        fixture_init(&fs);
        if (!fs.store || !fs.auth || !fs.reg) {
            fixture_destroy(&fs);
            return;
        }
        make_available(&fs, fs.alice_r1, 0);
        make_available(&fs, fs.bob_r1, 0);
        CHECK(set_prefs(&fs, "alice@example.test", XMP_MAM_DEFAULT_NEVER,
                        NULL, 0, NULL, 0) == 0);
        CHECK(set_prefs(&fs, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL,
                        0, NULL, 0) == 0);
        CHECK(message_handle_xml(&fs, fs.alice_r1, xml, &sout) == 0);
        CHECK(sout.count == 1);
        fixture_async_init(&fa);
        if (!fa.async) {
            mdg_out_free(&sout);
            fixture_destroy(&fs);
            fixture_destroy(&fa);
            return;
        }
        make_available(&fa, fa.alice_r1, 0);
        make_available(&fa, fa.bob_r1, 0);
        CHECK(set_prefs(&fa, "alice@example.test", XMP_MAM_DEFAULT_NEVER,
                        NULL, 0, NULL, 0) == 0);
        CHECK(set_prefs(&fa, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL,
                        0, NULL, 0) == 0);
        CHECK(message_async_xml(&fa, fa.alice_r1, xml, &aout, &submitted,
                                &handled) == 0);
        CHECK(handled == 1 && submitted == 1 && aout.count == 0);
        mdg_out_free(&aout);
        CHECK(msg_async_wait_clear(&fa, 4000) == 1);
        CHECK(fa.delivered_count == 1);
        sxml = sout.count == 1 ? serialize_item_bytes(&sout.items[0], NULL)
                               : NULL;
        CHECK(sxml != NULL && fa.delivered_xml[0] != NULL);
        if (sxml && fa.delivered_xml[0]) {
            CHECK(strcmp(sxml, fa.delivered_xml[0]) == 0);
            CHECK(strstr(fa.delivered_xml[0], "stanza-id") == NULL);
        }
        free(sxml);
        mdg_out_free(&sout);
        CHECK(archive_rows(&fa.messages, "alice@example.test", &pg) == 0);
        CHECK(archive_rows(&fa.messages, "bob@example.test", &pg) == 0);
        xmp_archive_page_free(&pg);
        fixture_destroy(&fa);
        fixture_destroy(&fs);
    }

    /* Denied offline recipient: hidden pending row, no delivery now, later
     * offline step delivers without stanza-id. */
    {
        fixture fs;
        fixture fa;
        mdg_out sout;
        mdg_out aout;
        mdg_out offout;
        xmp_archive_page pg;
        int has_more = 1;
        int submitted = 0;
        int handled = 0;
        static const char *const xml =
            "<message to='bob@example.test' type='chat' id='p4'>"
            "<body>hidden</body></message>";

        fixture_init(&fs);
        if (!fs.store || !fs.auth || !fs.reg) {
            fixture_destroy(&fs);
            return;
        }
        make_available(&fs, fs.alice_r1, 0);
        CHECK(set_prefs(&fs, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL,
                        0, NULL, 0) == 0);
        CHECK(message_handle_xml(&fs, fs.alice_r1, xml, &sout) == 0);
        CHECK(sout.count == 0);
        mdg_out_free(&sout);
        fixture_async_init(&fa);
        if (!fa.async) {
            fixture_destroy(&fs);
            fixture_destroy(&fa);
            return;
        }
        make_available(&fa, fa.alice_r1, 0);
        CHECK(set_prefs(&fa, "bob@example.test", XMP_MAM_DEFAULT_NEVER, NULL,
                        0, NULL, 0) == 0);
        CHECK(message_async_xml(&fa, fa.alice_r1, xml, &aout, &submitted,
                                &handled) == 0);
        CHECK(handled == 1 && submitted == 1 && aout.count == 0);
        mdg_out_free(&aout);
        CHECK(msg_async_wait_clear(&fa, 4000) == 1);
        CHECK(fa.delivered_count == 0);
        CHECK(archive_rows(&fa.messages, "bob@example.test", &pg) == 0);
        xmp_archive_page_free(&pg);
        CHECK(pending_offline_count(&fa, "bob@example.test") == 1);
        memset(&offout, 0, sizeof offout);
        CHECK(mdg_message_offline_step(&fa.messages, fa.bob_r1, 16, 100000,
                                       &offout, &has_more) == 0);
        CHECK(has_more == 0 && offout.count == 1);
        if (offout.count == 1) {
            char *xml_out = serialize_item_bytes(&offout.items[0], NULL);

            CHECK(xml_out != NULL);
            if (xml_out) {
                sp_node *t = NULL;

                CHECK(parse_owned_xml(xml_out, &t) == 0 && t != NULL);
                if (t) {
                    CHECK(stanza_id_count(t) == 0);
                    CHECK_STR(child_text(t, "body"), "hidden");
                    CHECK(mdg_sp_attr(t, "id") &&
                          strcmp(mdg_sp_attr(t, "id"), "p4") == 0);
                    CHECK(mdg_sp_child(t, "urn:xmpp:delay", "delay") != NULL);
                }
                mdg_sp_free(t);
                free(xml_out);
            }
        }
        mdg_out_free(&offout);
        fixture_destroy(&fa);
        fixture_destroy(&fs);
    }
}

typedef struct {
    mdg_message_async_ctx ctx;
    int free_calls;
} msg_ctx_track;

static void msg_ctx_track_free(void *vp)
{
    msg_ctx_track *t = (msg_ctx_track *)vp;

    if (t) {
        t->free_calls++;
    }
}

static void test_async_archive_errors_and_duplicate(void)
{
    fixture f;
    mdg_out aout;
    sp_node *root = NULL;
    int submitted = 0;
    int handled = 0;
    char gate[MDG_TEST_PATH_MAX + 32];
    char release[MDG_TEST_PATH_MAX + 64];
    char fail[MDG_TEST_PATH_MAX + 64];
    static const char *const xml =
        "<message to='bob@example.test' type='chat' id='e1'>"
        "<body>fail</body></message>";

    fixture_async_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1, 0);
    make_available(&f, f.bob_r1, 0);

    snprintf(gate, sizeof gate, "%s/message_archive_gate", f.dir);
    snprintf(release, sizeof release, "%s.release", gate);
    snprintf(fail, sizeof fail, "%s.fail", gate);
    CHECK(mdg_test_write_file(release, "1") == 0);
    CHECK(mdg_test_write_file(fail, "1") == 0);
    set_msg_env("MDG_TEST_ASYNC_GATE", gate);
    set_msg_env("MDG_TEST_ASYNC_GATE_OP", "message_archive");
    CHECK(message_async_xml(&f, f.alice_r1, xml, &aout, &submitted,
                            &handled) == 0);
    CHECK(handled == 1 && submitted == 1 && aout.count == 0);
    mdg_out_free(&aout);
    CHECK(msg_async_wait_clear(&f, 4000) == 1);
    set_msg_env("MDG_TEST_ASYNC_GATE", NULL);
    set_msg_env("MDG_TEST_ASYNC_GATE_OP", NULL);
    CHECK(f.delivered_count == 1);
    CHECK(f.delivered_conn[0] == f.alice_r1->conn);
    if (f.delivered_xml[0]) {
        sp_node *t = NULL;

        CHECK(parse_owned_xml(f.delivered_xml[0], &t) == 0 && t != NULL);
        if (t) {
            const sp_node *e;

            CHECK_STR(mdg_sp_attr(t, "type"), "error");
            CHECK_STR(mdg_sp_attr(t, "id"), "e1");
            CHECK_STR(mdg_sp_attr(t, "from"), "bob@example.test");
            CHECK_STR(mdg_sp_attr(t, "to"), "alice@example.test/r1");
            e = mdg_sp_child(t, "jabber:client", "error");
            CHECK(e != NULL);
            if (e) {
                CHECK_STR(mdg_sp_attr(e, "type"), "wait");
                CHECK(mdg_sp_child(e, "urn:ietf:params:xml:ns:xmpp-stanzas",
                                   "internal-server-error") != NULL);
            }
            mdg_sp_free(t);
        }
    }
    {
        xmp_archive_page pg;

        CHECK(archive_rows(&f.messages, "alice@example.test", &pg) == 0);
        CHECK(archive_rows(&f.messages, "bob@example.test", &pg) == 0);
        xmp_archive_page_free(&pg);
    }
    msg_clear_delivered(&f);

    /* Duplicate outcome completion maps to wait/internal; duplicate token is
     * ignored and the op_ctx is freed once. */
    {
        mdg_async_message_response resp;
        unsigned char payload[64];
        size_t plen = 0;
        msg_ctx_track track;
        mdg_async_key key;
        uint64_t token;
        static const char *const dup_xml =
            "<message to='bob@example.test' type='chat' id='e2'>"
            "<body>dup</body></message>";

        CHECK(parse_owned_xml(dup_xml, &root) == 0 && root != NULL);
        memset(&resp, 0, sizeof resp);
        resp.outcome = MDG_MESSAGE_ARCHIVE_DUPLICATE;
        CHECK(mdg_async_message_response_pack(payload, sizeof payload, &resp,
                                              &plen) == 0);
        memset(&track, 0, sizeof track);
        snprintf(track.ctx.sender_bare, sizeof track.ctx.sender_bare, "%s",
                 "alice@example.test");
        snprintf(track.ctx.sender_full, sizeof track.ctx.sender_full, "%s",
                 "alice@example.test/r1");
        snprintf(track.ctx.canonical_to, sizeof track.ctx.canonical_to, "%s",
                 "bob@example.test");
        snprintf(track.ctx.target_bare, sizeof track.ctx.target_bare, "%s",
                 "bob@example.test");
        track.ctx.msg_type = MDG_MESSAGE_TYPE_CHAT;
        memset(&key, 0, sizeof key);
        key.kind = MDG_ASYNC_KEY_ACCOUNT;
        key.len = 18;
        memcpy(key.value, "alice@example.test", 19);
        token = mdg_async_test_add_pending(
            f.async, &mdg_async_desc_message_archive,
            msg_conn_id(f.alice_r1->conn), f.alice_r1->serial,
            f.alice_r1->bare, f.alice_r1->full, root, &key, 1, &track,
            msg_ctx_track_free);
        CHECK(token != 0);
        mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload, plen);
        CHECK(track.free_calls == 1);
        CHECK(f.delivered_count == 1);
        CHECK(f.delivered_conn[0] == f.alice_r1->conn);
        CHECK(f.delivered_xml[0] &&
              strstr(f.delivered_xml[0], "internal-server-error") != NULL);
        mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload, plen);
        CHECK(track.free_calls == 1);
        CHECK(f.delivered_count == 1);
        CHECK(mdg_async_pending_count(f.async) == 0);
        mdg_sp_free(root);
        root = NULL;
    }
    fixture_destroy(&f);
}

static void test_async_archive_timeout_late_and_detach(void)
{
    fixture f;
    mdg_out aout;
    int submitted = 0;
    int handled = 0;
    char gate[MDG_TEST_PATH_MAX + 32];
    char reached[MDG_TEST_PATH_MAX + 64];
    char release[MDG_TEST_PATH_MAX + 64];
    static const char *const late_xml =
        "<message to='bob@example.test' type='chat' id='late1'>"
        "<body>late</body></message>";
    static const char *const det_xml =
        "<message to='bob@example.test' type='chat' id='det1'>"
        "<body>detached</body></message>";

    fixture_async_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1, 0);
    make_available(&f, f.bob_r1, 0);
    snprintf(gate, sizeof gate, "%s/message_late_gate", f.dir);
    snprintf(reached, sizeof reached, "%s.reached", gate);
    snprintf(release, sizeof release, "%s.release", gate);
    set_msg_env("MDG_TEST_ASYNC_GATE", gate);
    set_msg_env("MDG_TEST_ASYNC_GATE_OP", "message_archive");
    CHECK(message_async_xml(&f, f.alice_r1, late_xml, &aout, &submitted,
                            &handled) == 0);
    CHECK(handled == 1 && submitted == 1 && aout.count == 0);
    mdg_out_free(&aout);
    CHECK(msg_wait_path(reached, 3000) == 1);
    mdg_async_test_set_timeout_ms(f.async, 5000);
    mdg_async_test_expire_pending(f.async);
    mdg_async_poll(f.async);
    CHECK(f.delivered_count == 1);
    CHECK(f.delivered_conn[0] == f.alice_r1->conn);
    CHECK(f.delivered_xml[0] &&
          strstr(f.delivered_xml[0], "internal-server-error") != NULL);
    CHECK(mdg_test_write_file(release, "1") == 0);
    CHECK(msg_async_wait_clear(&f, 4000) == 1);
    set_msg_env("MDG_TEST_ASYNC_GATE", NULL);
    set_msg_env("MDG_TEST_ASYNC_GATE_OP", NULL);
    CHECK(f.delivered_count == 2);
    CHECK(f.delivered_conn[1] == f.bob_r1->conn);
    {
        xmp_archive_page pa;
        xmp_archive_page pb;

        CHECK(archive_rows(&f.messages, "alice@example.test", &pa) == 1);
        CHECK(archive_rows(&f.messages, "bob@example.test", &pb) == 1);
        if (f.delivered_xml[1] && pb.count == 1) {
            CHECK(delivered_blob_matches_row(f.delivered_xml[1],
                                             &pb.items[0]));
        }
        xmp_archive_page_free(&pa);
        xmp_archive_page_free(&pb);
    }
    msg_clear_delivered(&f);

    /* Detached initiator: target still receives post-commit output, old
     * initiator gets no reply/error. */
    {
        char gate2[MDG_TEST_PATH_MAX + 32];
        char reached2[MDG_TEST_PATH_MAX + 64];
        char release2[MDG_TEST_PATH_MAX + 64];

        snprintf(gate2, sizeof gate2, "%s/message_det_gate", f.dir);
        snprintf(reached2, sizeof reached2, "%s.reached", gate2);
        snprintf(release2, sizeof release2, "%s.release", gate2);
        set_msg_env("MDG_TEST_ASYNC_GATE", gate2);
        set_msg_env("MDG_TEST_ASYNC_GATE_OP", "message_archive");
        CHECK(message_async_xml(&f, f.alice_r1, det_xml, &aout, &submitted,
                                &handled) == 0);
        CHECK(handled == 1 && submitted == 1 && aout.count == 0);
        mdg_out_free(&aout);
        CHECK(msg_wait_path(reached2, 3000) == 1);
        mdg_async_conn_dropped(f.async, msg_conn_id(f.alice_r1->conn));
        CHECK(mdg_test_write_file(release2, "1") == 0);
        CHECK(msg_async_wait_clear(&f, 4000) == 1);
        set_msg_env("MDG_TEST_ASYNC_GATE", NULL);
        set_msg_env("MDG_TEST_ASYNC_GATE_OP", NULL);
        CHECK(f.delivered_count == 1);
        CHECK(f.delivered_conn[0] == f.bob_r1->conn);
    }
    fixture_destroy(&f);
}

static void test_async_offline_take_basic_and_rollback(void)
{
    /* Commit-before-build with hidden/corrupt/redacted rows, has_more. */
    {
        fixture f;
        char uid1[XMP_UID_BUF];
        char uid2[XMP_UID_BUF];
        char uidh[XMP_UID_BUF];
        static const char *const s1 =
            "<message xmlns='jabber:client' from='alice@example.test/r1'"
            " to='bob@example.test' type='chat' id='m1'><body>one</body>"
            "<stanza-id xmlns='urn:xmpp:sid:0' id='u1'"
            " by='bob@example.test'/></message>";
        static const char *const sh =
            "<message xmlns='jabber:client' from='alice@example.test/r1'"
            " to='bob@example.test' type='chat' id='mh'><body>hidden</body>"
            "</message>";
        static const char *const s2 =
            "<message xmlns='jabber:client' from='alice@example.test/r1'"
            " to='bob@example.test' type='chat' id='m2'><body>two</body>"
            "<stanza-id xmlns='urn:xmpp:sid:0' id='u2'"
            " by='bob@example.test'/></message>";
        static const char *const bad = "not-xml";

        fixture_async_init(&f);
        if (!f.async) {
            fixture_destroy(&f);
            return;
        }
        CHECK(append_offline_row_ex(&f, "bob@example.test",
                                    "alice@example.test", 1767225600000LL,
                                    (const unsigned char *)s1, strlen(s1),
                                    "one", 0, uid1) == 0);
        CHECK(append_offline_row_ex(&f, "bob@example.test",
                                    "alice@example.test", 1767225601000LL,
                                    (const unsigned char *)sh, strlen(sh),
                                    "hidden", 1, uidh) == 0);
        CHECK(append_offline_row_ex(&f, "bob@example.test",
                                    "alice@example.test", 1767225602000LL,
                                    (const unsigned char *)bad, strlen(bad),
                                    "bad", 0, NULL) == 0);
        CHECK(append_offline_row_ex(&f, "bob@example.test",
                                    "alice@example.test", 1767225603000LL,
                                    (const unsigned char *)s2, strlen(s2),
                                    "two", 0, uid2) == 0);
        CHECK(append_offline_row_ex(&f, "bob@example.test",
                                    "alice@example.test", 1767225604000LL,
                                    NULL, 0, NULL, 0, NULL) == 0);
        CHECK(mdg_message_async_offline_take(
                  f.async, msg_conn_id(f.bob_r1->conn), f.bob_r1, 16,
                  100000) == 1);
        CHECK(msg_async_wait_clear(&f, 4000) == 1);
        CHECK(f.offline_updates == 1 && f.offline_last_has_more == 0);
        CHECK(f.delivered_count == 3);
        CHECK(pending_offline_count(&f, "bob@example.test") == 0);
        if (f.delivered_count == 3) {
            sp_node *t = NULL;

            CHECK(parse_owned_xml(f.delivered_xml[0], &t) == 0 && t != NULL);
            if (t) {
                const char *sid = NULL;
                const char *by = NULL;

                CHECK_STR(mdg_sp_attr(t, "id"), "m1");
                CHECK(stanza_id_of(t, &sid, &by) == 1);
                CHECK_STR(sid, "u1");
                CHECK_STR(by, "bob@example.test");
                CHECK(mdg_sp_child(t, "urn:xmpp:delay", "delay") != NULL);
            }
            mdg_sp_free(t);
            t = NULL;
            CHECK(parse_owned_xml(f.delivered_xml[1], &t) == 0 && t != NULL);
            if (t) {
                CHECK_STR(mdg_sp_attr(t, "id"), "mh");
                CHECK(stanza_id_count(t) == 0);
                CHECK(mdg_sp_child(t, "urn:xmpp:delay", "delay") != NULL);
            }
            mdg_sp_free(t);
            t = NULL;
            CHECK(parse_owned_xml(f.delivered_xml[2], &t) == 0 && t != NULL);
            if (t) {
                const char *sid = NULL;

                CHECK_STR(mdg_sp_attr(t, "id"), "m2");
                CHECK(stanza_id_of(t, &sid, NULL) == 1);
                CHECK_STR(sid, "u2");
            }
            mdg_sp_free(t);
        }
        CHECK(f.delivered_conn[0] == f.bob_r1->conn);
        fixture_destroy(&f);
    }

    /* has_more across two batches. */
    {
        fixture f;
        static const char *const sx =
            "<message xmlns='jabber:client' from='alice@example.test/r1'"
            " to='bob@example.test' type='chat' id='%s'><body>x</body>"
            "</message>";
        int i;

        fixture_async_init(&f);
        if (!f.async) {
            fixture_destroy(&f);
            return;
        }
        for (i = 0; i < 3; i++) {
            char buf[256];

            snprintf(buf, sizeof buf, sx, i == 0 ? "a" : i == 1 ? "b" : "c");
            CHECK(append_offline_row_ex(&f, "bob@example.test",
                                        "alice@example.test",
                                        1767225600000LL + i * 1000,
                                        (const unsigned char *)buf,
                                        strlen(buf), "x", 0, NULL) == 0);
        }
        CHECK(mdg_message_async_offline_take(
                  f.async, msg_conn_id(f.bob_r1->conn), f.bob_r1, 2,
                  100000) == 1);
        CHECK(msg_async_wait_clear(&f, 4000) == 1);
        CHECK(f.delivered_count == 2);
        CHECK(f.offline_updates == 1 && f.offline_last_has_more == 1);
        CHECK(pending_offline_count(&f, "bob@example.test") == 1);
        CHECK(mdg_message_async_offline_take(
                  f.async, msg_conn_id(f.bob_r1->conn), f.bob_r1, 2,
                  100000) == 1);
        CHECK(msg_async_wait_clear(&f, 4000) == 1);
        CHECK(f.delivered_count == 3);
        CHECK(f.offline_updates == 2 && f.offline_last_has_more == 0);
        CHECK(pending_offline_count(&f, "bob@example.test") == 0);
        fixture_destroy(&f);
    }

    /* Gate rollback leaves rows pending for a later take. */
    {
        fixture f;
        mdg_out out;
        int has_more = 1;
        char gate[MDG_TEST_PATH_MAX + 32];
        char release[MDG_TEST_PATH_MAX + 64];
        char fail[MDG_TEST_PATH_MAX + 64];
        static const char *const sx =
            "<message xmlns='jabber:client' from='alice@example.test/r1'"
            " to='bob@example.test' type='chat' id='rb'><body>x</body>"
            "</message>";

        fixture_async_init(&f);
        if (!f.async) {
            fixture_destroy(&f);
            return;
        }
        CHECK(append_offline_row_ex(&f, "bob@example.test",
                                    "alice@example.test", 1767225600000LL,
                                    (const unsigned char *)sx, strlen(sx),
                                    "x", 0, NULL) == 0);
        CHECK(append_offline_row_ex(&f, "bob@example.test",
                                    "alice@example.test", 1767225601000LL,
                                    (const unsigned char *)sx, strlen(sx),
                                    "x", 0, NULL) == 0);
        snprintf(gate, sizeof gate, "%s/offline_take_fail", f.dir);
        snprintf(release, sizeof release, "%s.release", gate);
        snprintf(fail, sizeof fail, "%s.fail", gate);
        CHECK(mdg_test_write_file(release, "1") == 0);
        CHECK(mdg_test_write_file(fail, "1") == 0);
        set_msg_env("MDG_TEST_ASYNC_GATE", gate);
        set_msg_env("MDG_TEST_ASYNC_GATE_OP", "message_offline_take");
        CHECK(mdg_message_async_offline_take(
                  f.async, msg_conn_id(f.bob_r1->conn), f.bob_r1, 16,
                  100000) == 1);
        CHECK(msg_async_wait_clear(&f, 4000) == 1);
        set_msg_env("MDG_TEST_ASYNC_GATE", NULL);
        set_msg_env("MDG_TEST_ASYNC_GATE_OP", NULL);
        CHECK(f.delivered_count == 0);
        CHECK(f.offline_updates == 1 && f.offline_last_has_more == 0);
        CHECK(pending_offline_count(&f, "bob@example.test") == 2);
        memset(&out, 0, sizeof out);
        CHECK(mdg_message_offline_step(&f.messages, f.bob_r1, 16, 100000,
                                       &out, &has_more) == 0);
        CHECK(out.count == 2 && has_more == 0);
        mdg_out_free(&out);
        fixture_destroy(&f);
    }

    /* Over-cap page response rolls back before claim. */
    {
        fixture f;
        unsigned char *big = (unsigned char *)malloc(40000);
        char *bigbody = (char *)malloc(30001);

        CHECK(big != NULL && bigbody != NULL);
        if (!big || !bigbody) {
            free(big);
            free(bigbody);
            return;
        }
        memset(big, 'x', 40000);
        memset(bigbody, 'b', 30000);
        bigbody[30000] = '\0';
        fixture_async_init(&f);
        if (!f.async) {
            free(big);
            free(bigbody);
            fixture_destroy(&f);
            return;
        }
        CHECK(append_offline_row_ex(&f, "bob@example.test",
                                    "alice@example.test", 1767225600000LL,
                                    big, 40000, bigbody, 0, NULL) == 0);
        CHECK(mdg_message_async_offline_take(
                  f.async, msg_conn_id(f.bob_r1->conn), f.bob_r1, 16,
                  100000) == 1);
        CHECK(msg_async_wait_clear(&f, 4000) == 1);
        CHECK(f.delivered_count == 0);
        CHECK(f.offline_updates == 1 && f.offline_last_has_more == 0);
        CHECK(pending_offline_count(&f, "bob@example.test") == 1);
        free(big);
        free(bigbody);
        fixture_destroy(&f);
    }
}

static void test_async_offline_take_no_timeout_and_detach(void)
{
    fixture f;
    char gate[MDG_TEST_PATH_MAX + 32];
    char reached[MDG_TEST_PATH_MAX + 64];
    char release[MDG_TEST_PATH_MAX + 64];
    static const char *const sx =
        "<message xmlns='jabber:client' from='alice@example.test/r1'"
        " to='bob@example.test' type='chat' id='nt'><body>x</body>"
        "</message>";

    fixture_async_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    CHECK(append_offline_row_ex(&f, "bob@example.test",
                                "alice@example.test", 1767225600000LL,
                                (const unsigned char *)sx, strlen(sx), "x", 0,
                                NULL) == 0);
    CHECK(append_offline_row_ex(&f, "bob@example.test",
                                "alice@example.test", 1767225601000LL,
                                (const unsigned char *)sx, strlen(sx), "x", 0,
                                NULL) == 0);
    snprintf(gate, sizeof gate, "%s/offline_take_hold", f.dir);
    snprintf(reached, sizeof reached, "%s.reached", gate);
    snprintf(release, sizeof release, "%s.release", gate);
    set_msg_env("MDG_TEST_ASYNC_GATE", gate);
    set_msg_env("MDG_TEST_ASYNC_GATE_OP", "message_offline_take");
    mdg_async_test_set_timeout_ms(f.async, 5);
    CHECK(mdg_message_async_offline_take(
              f.async, msg_conn_id(f.bob_r1->conn), f.bob_r1, 16,
              100000) == 1);
    CHECK(msg_wait_path(reached, 3000) == 1);
    CHECK(f.delivered_count == 0);
    mdg_async_test_expire_pending(f.async);
    mdg_thread_sleep_ms(20);
    mdg_async_poll(f.async);
    CHECK(f.delivered_count == 0);
    CHECK(f.offline_updates == 0);
    CHECK(mdg_async_pending_count(f.async) == 1);
    mdg_async_conn_dropped(f.async, msg_conn_id(f.bob_r1->conn));
    CHECK(mdg_test_write_file(release, "1") == 0);
    CHECK(msg_async_wait_clear(&f, 4000) == 1);
    set_msg_env("MDG_TEST_ASYNC_GATE", NULL);
    set_msg_env("MDG_TEST_ASYNC_GATE_OP", NULL);
    CHECK(f.delivered_count == 0);
    CHECK(f.offline_updates == 1 && f.offline_last_has_more == 0);
    CHECK(pending_offline_count(&f, "bob@example.test") == 0);
    fixture_destroy(&f);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "mdg_message: platform init failed\n");
        return 1;
    }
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
    test_async_message_codecs();
    test_async_archive_parity();
    test_async_archive_errors_and_duplicate();
    test_async_archive_timeout_late_and_detach();
    test_async_offline_take_basic_and_rollback();
    test_async_offline_take_no_timeout_and_detach();
    xp_io_global_cleanup();
    if (g_failures != 0) {
        fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    printf("all message unit tests passed\n");
    return 0;
}
