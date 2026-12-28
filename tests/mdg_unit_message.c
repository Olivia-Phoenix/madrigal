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

static int message_handle_xml(fixture *f, const mdg_session *sender,
                              const char *xml, mdg_out *out)
{
    sp_parser *p;
    msg_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.messages = &f->messages;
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

int main(void)
{
    test_validation_and_errors();
    test_routing_bare_priorities();
    test_routing_full_jid();
    if (g_failures != 0) {
        fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    printf("all message unit tests passed\n");
    return 0;
}
