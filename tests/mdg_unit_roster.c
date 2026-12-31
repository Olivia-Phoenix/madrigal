#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_roster.h"

#include "mdg_async.h"
#include "mdg_async_wire.h"
#include "mdg_registry.h"
#include "mdg_roster_async.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_io.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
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
#define ROSTER_NS "jabber:iq:roster"

typedef struct {
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    mdg_registry *reg;
    mdg_session *alice_r1;
    mdg_session *alice_r2;
    mdg_session *bob_r1;
    mdg_session *carol_r1;
    int conn_alice_r1;
    int conn_alice_r2;
    int conn_bob_r1;
    int conn_carol_r1;
    mdg_roster roster;
    xp_io *loop;
    mdg_async *async;
    mdg_async_callbacks cb;
    size_t delivered_count;
    char *delivered_xml[8];
    mdg_conn_token delivered_conn[8];
} fixture;

static char *serialize_tree(const sg_node *tree);

static void fixture_init(fixture *f)
{
    mdg_session *old = NULL;
    xmp_error err;

    memset(f, 0, sizeof *f);
    if (mdg_test_make_temp_dir(f->dir, sizeof f->dir) != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_path_join(f->db_path, sizeof f->db_path, f->dir,
                           "madrigal.sqlite") != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_template_persistence_copy("madrigal", f->db_path) != 0) {
        CHECK(0);
        return;
    }
    xmp_error_clear(&err);
    if (xmp_sqlite_open(f->db_path, &f->store, &err) != XMP_OK ||
        !f->store) {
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
    CHECK(mdg_registry_bind(f->reg, "carol", "example.test", "r1",
                            &f->conn_carol_r1, NULL, NULL, &f->carol_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->carol_r1 != NULL && old == NULL);
    mdg_session_activate(f->alice_r1);
    mdg_session_activate(f->alice_r2);
    mdg_session_activate(f->bob_r1);
    /* carol/r1 stays reserved. */
    mdg_roster_init(&f->roster, f->store, f->reg, "example.test");
}

static void fixture_destroy(fixture *f)
{
    size_t i;

    if (!f)
        return;
    if (f->async) {
        mdg_async_destroy(f->async);
        f->async = NULL;
    }
    if (f->loop) {
        xp_io_destroy(f->loop);
        f->loop = NULL;
    }
    for (i = 0; i < 8; i++) {
        free(f->delivered_xml[i]);
        f->delivered_xml[i] = NULL;
    }
    if (f->reg)
        mdg_registry_destroy(f->reg);
    mdg_session_free(f->alice_r1);
    mdg_session_free(f->alice_r2);
    mdg_session_free(f->bob_r1);
    mdg_session_free(f->carol_r1);
    if (f->store)
        xmp_close(f->store);
    mdg_test_remove_dir(f->dir);
    memset(f, 0, sizeof *f);
}

/* ---- handle helper: parse XML and invoke mdg_roster_handle ------------ */

typedef struct {
    mdg_roster *roster;
    const mdg_session *sender;
    mdg_out result;
    int status;
    int calls;
} handle_ctx;

static int handle_cb(void *ud, const sp_event *ev)
{
    handle_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            ctx->status = mdg_roster_handle(ctx->roster, ctx->sender,
                                            ev->root, &ctx->result);
        }
        ctx->calls++;
    }
    return 0;
}

static int handle_xml(mdg_roster *r, const mdg_session *sender,
                      const char *xml, mdg_out *out)
{
    sp_parser *p;
    handle_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.roster = r;
    ctx.sender = sender;
    ctx.status = -1;
    p = sp_parser_create(handle_cb, &ctx);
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

/* ---- serialize and parse back into an owned tree ---------------------- */

static char *serialize_tree(const sg_node *tree)
{
    size_t cap = 1024;

    for (;;) {
        char *buf = malloc(cap);
        sg_buffer b;
        sg_status st;

        if (!buf) {
            return NULL;
        }
        b.data = buf;
        b.len = 0;
        b.cap = cap;
        st = sg_other_top(&b, tree);
        if (st == SG_OK && b.len < cap) {
            buf[b.len] = '\0';
            return buf;
        }
        free(buf);
        if (st != SG_OK && st != SG_ENOSPC) {
            return NULL;
        }
        if (cap > ((size_t)1 << 20)) {
            return NULL;
        }
        cap *= 2;
    }
}

static long serialized_len(const sg_node *node)
{
    size_t cap = 1024;

    for (;;) {
        char *buf = malloc(cap);
        sg_buffer b;
        sg_status st;

        if (!buf) {
            return -1;
        }
        b.data = buf;
        b.len = 0;
        b.cap = cap;
        st = sg_other_top(&b, node);
        free(buf);
        if (st == SG_OK && b.len < cap) {
            return (long)b.len;
        }
        if (st != SG_OK && st != SG_ENOSPC) {
            return -1;
        }
        if (cap > ((size_t)1 << 20)) {
            return -1;
        }
        cap *= 2;
    }
}

typedef struct {
    sg_node *tree;
    int calls;
    int status;
} parse_ctx;

static int parse_cb(void *ud, const sp_event *ev)
{
    parse_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            if (mdg_sg_from_sp(ev->root, NULL, &ctx->tree) == MDG_SG_OK &&
                ctx->tree) {
                ctx->status = 0;
            } else {
                ctx->status = -1;
            }
        }
        ctx->calls++;
    }
    return 0;
}

static int parse_xml_owned(const char *xml, sg_node **out)
{
    sp_parser *p;
    parse_ctx ctx;
    int ok = 0;

    *out = NULL;
    memset(&ctx, 0, sizeof ctx);
    ctx.status = -1;
    p = sp_parser_create(parse_cb, &ctx);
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
        mdg_sg_free(ctx.tree);
        return -1;
    }
    *out = ctx.tree;
    return 0;
}

typedef struct {
    sg_node *tree;
    char *xml;
} parsed_action;

static int parse_action(const mdg_out_item *a, parsed_action *out)
{
    memset(out, 0, sizeof *out);
    if (!a || !a->stanza) {
        return -1;
    }
    out->xml = serialize_tree(a->stanza);
    if (!out->xml) {
        return -1;
    }
    if (parse_xml_owned(out->xml, &out->tree) != 0) {
        free(out->xml);
        memset(out, 0, sizeof *out);
        return -1;
    }
    return 0;
}

static void parsed_action_free(parsed_action *p)
{
    if (!p) {
        return;
    }
    mdg_sg_free(p->tree);
    free(p->xml);
    memset(p, 0, sizeof *p);
}

/* ---- structural assertions on parsed trees ---------------------------- */

static const char *sg_attr_val(const sg_node *n, const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->attr_count; i++) {
        const char *ans = n->attrs[i].ns ? n->attrs[i].ns : "";

        if (ans[0] == '\0' && n->attrs[i].local &&
            strcmp(n->attrs[i].local, local) == 0) {
            return n->attrs[i].value;
        }
    }
    return NULL;
}

static size_t count_attr(const sg_node *n, const char *local)
{
    size_t i;
    size_t count = 0;

    if (!n) {
        return 0;
    }
    for (i = 0; i < n->attr_count; i++) {
        const char *ans = n->attrs[i].ns ? n->attrs[i].ns : "";

        if (ans[0] == '\0' && n->attrs[i].local &&
            strcmp(n->attrs[i].local, local) == 0) {
            count++;
        }
    }
    return count;
}

static void check_iq_common(const sg_node *root, const char *type,
                            const char *from, const char *to)
{
    CHECK(root != NULL);
    if (!root) {
        return;
    }
    CHECK_STR(root->ns, "jabber:client");
    CHECK_STR(root->local, "iq");
    CHECK_STR(sg_attr_val(root, "type"), type);
    CHECK(count_attr(root, "type") == 1);
    CHECK(count_attr(root, "from") == 1);
    CHECK(count_attr(root, "to") == 1);
    CHECK_STR(sg_attr_val(root, "from"), from);
    CHECK_STR(sg_attr_val(root, "to"), to);
}

static void check_iq_full(const sg_node *root, const char *type,
                          const char *id, const char *from, const char *to)
{
    check_iq_common(root, type, from, to);
    CHECK(root != NULL);
    if (!root) {
        return;
    }
    if (id) {
        CHECK_STR(sg_attr_val(root, "id"), id);
    } else {
        CHECK(sg_attr_val(root, "id") == NULL);
    }
    CHECK(count_attr(root, "id") == (id ? 1u : 0u));
    CHECK(root->attr_count == (id ? 4u : 3u));
}

static void check_error_fields(const parsed_action *p, const char *err_type,
                               const char *condition, const char *from,
                               const char *to, const char *id,
                               size_t payload_children)
{
    const sg_node *root = p->tree;
    const sg_node *err;
    const sg_node *cond;

    check_iq_full(root, "error", id, from, to);
    if (!root) {
        return;
    }
    CHECK(root->child_count == payload_children + 1);
    if (root->child_count == 0) {
        return;
    }
    err = &root->children[root->child_count - 1];
    CHECK_STR(err->ns, "jabber:client");
    CHECK_STR(err->local, "error");
    CHECK_STR(sg_attr_val(err, "type"), err_type);
    CHECK(err->attr_count == 1);
    CHECK(err->child_count == 1);
    if (err->child_count != 1) {
        return;
    }
    cond = &err->children[0];
    CHECK_STR(cond->ns, STANZAS_NS);
    CHECK_STR(cond->local, condition);
    CHECK(cond->attr_count == 0);
    CHECK(cond->child_count == 0);
}

static void check_item(const sg_node *item, const char *jid, const char *name,
                       const char *subscription, const char *ask,
                       const char *const *groups, size_t group_count)
{
    size_t i;

    CHECK(item != NULL);
    if (!item) {
        return;
    }
    CHECK_STR(item->ns, ROSTER_NS);
    CHECK_STR(item->local, "item");
    CHECK_STR(sg_attr_val(item, "jid"), jid);
    if (name) {
        CHECK_STR(sg_attr_val(item, "name"), name);
    } else {
        CHECK(sg_attr_val(item, "name") == NULL);
        CHECK(count_attr(item, "name") == 0);
    }
    if (subscription) {
        CHECK_STR(sg_attr_val(item, "subscription"), subscription);
    } else {
        CHECK(sg_attr_val(item, "subscription") == NULL);
        CHECK(count_attr(item, "subscription") == 0);
    }
    if (ask) {
        CHECK_STR(sg_attr_val(item, "ask"), ask);
    } else {
        CHECK(sg_attr_val(item, "ask") == NULL);
        CHECK(count_attr(item, "ask") == 0);
    }
    CHECK(item->attr_count ==
          (size_t)(1 + (name ? 1 : 0) + (subscription ? 1 : 0) +
                   (ask ? 1 : 0)));
    CHECK(item->child_count == group_count);
    for (i = 0; i < group_count && i < item->child_count; i++) {
        const sg_node *g = &item->children[i];

        CHECK_STR(g->ns, ROSTER_NS);
        CHECK_STR(g->local, "group");
        CHECK_STR(g->text, groups[i]);
        CHECK(g->attr_count == 0);
        CHECK(g->child_count == 0);
    }
}

/* Every output must be a roster push to one active alice resource carrying a
 * single subscription='remove' item for contact; the two push ids must be
 * id1 and id2 across the two resources. */
static void check_alice_remove_pushes(const fixture *f, const mdg_out *out,
                                      const char *contact, const char *id1,
                                      const char *id2)
{
    parsed_action p;
    int saw_r1 = 0;
    int saw_r2 = 0;
    int saw_id1 = 0;
    int saw_id2 = 0;
    size_t i;

    CHECK(out->count == 2);
    if (out->count != 2) {
        return;
    }
    for (i = 0; i < out->count; i++) {
        const sg_node *q;
        const char *id;
        const char *to;

        CHECK(out->items[i].conn == &f->conn_alice_r1 ||
              out->items[i].conn == &f->conn_alice_r2);
        if (out->items[i].conn == &f->conn_alice_r1) {
            saw_r1++;
            to = "alice@example.test/r1";
        } else {
            saw_r2++;
            to = "alice@example.test/r2";
        }
        CHECK(parse_action(&out->items[i], &p) == 0);
        if (p.tree) {
            check_iq_common(p.tree, "set", "alice@example.test", to);
            id = sg_attr_val(p.tree, "id");
            CHECK(id != NULL);
            if (id) {
                if (strcmp(id, id1) == 0) {
                    saw_id1++;
                } else if (strcmp(id, id2) == 0) {
                    saw_id2++;
                }
            }
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->attr_count == 0);
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], contact, NULL, "remove",
                               NULL, NULL, 0);
                }
            }
        }
        parsed_action_free(&p);
    }
    CHECK(saw_r1 == 1 && saw_r2 == 1);
    CHECK(saw_id1 == 1 && saw_id2 == 1);
}

/* ---- XML builders ------------------------------------------------------ */

static char *build_item_set_xml(const char *id, const char *jid,
                                const char *name, const char *const *groups,
                                size_t group_count)
{
    size_t cap = 256;
    size_t len = 0;
    size_t i;
    char *buf;
    int n;

    cap += strlen(id) + strlen(jid);
    if (name) {
        cap += strlen(name) + 16;
    }
    for (i = 0; i < group_count; i++) {
        cap += strlen(groups[i]) + 32;
    }
    buf = malloc(cap);
    if (!buf) {
        return NULL;
    }
    n = snprintf(buf, cap,
                 "<iq type='set' id='%s'><query xmlns='jabber:iq:roster'>"
                 "<item jid='%s'",
                 id, jid);
    if (n < 0 || (size_t)n >= cap) {
        free(buf);
        return NULL;
    }
    len = (size_t)n;
    if (name) {
        n = snprintf(buf + len, cap - len, " name='%s'", name);
        if (n < 0 || (size_t)n >= cap - len) {
            free(buf);
            return NULL;
        }
        len += (size_t)n;
    }
    n = snprintf(buf + len, cap - len, ">");
    if (n < 0 || (size_t)n >= cap - len) {
        free(buf);
        return NULL;
    }
    len += (size_t)n;
    for (i = 0; i < group_count; i++) {
        n = snprintf(buf + len, cap - len, "<group>%s</group>", groups[i]);
        if (n < 0 || (size_t)n >= cap - len) {
            free(buf);
            return NULL;
        }
        len += (size_t)n;
    }
    n = snprintf(buf + len, cap - len, "</item></query></iq>");
    if (n < 0 || (size_t)n >= cap - len) {
        free(buf);
        return NULL;
    }
    return buf;
}

/* ---- tests ------------------------------------------------------------- */

static void test_empty_get(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->attr_count == 0);
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);
    CHECK(res.items == NULL && res.count == 0);

    /* Text-only content in the query is ignored (no element children). */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g2'>"
                     "<query xmlns='jabber:iq:roster'>text</query></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);

    /* A ver attribute on the query is ignored (no roster versioning). */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='vg1'>"
                     "<query xmlns='jabber:iq:roster' ver='v9'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        const sg_node *q;

        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "vg1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->attr_count == 0);
                CHECK(sg_attr_val(q, "ver") == NULL);
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_set_add_pushes(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    const char *groups[2] = { "Friends", "Work" };
    int i;
    int saw_r1 = 0;
    int saw_r2 = 0;
    int saw_id1 = 0;
    int saw_id2 = 0;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='s1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='Bob@Example.TEST' name='Bob'>"
                     "<group>Work</group><group>Friends</group>"
                     "<group>Work</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        const sg_node *q;

        /* First action: result IQ to the sender. */
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "s1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);

        /* Actions 1 and 2: pushes to alice/r1 and alice/r2 only. */
        for (i = 1; i < 3; i++) {
            const char *id;
            const char *expected_to;

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            CHECK(res.items[i].conn != &f.conn_bob_r1);
            CHECK(res.items[i].conn != &f.conn_carol_r1);
            expected_to = (res.items[i].conn == &f.conn_alice_r1)
                              ? "alice@example.test/r1"
                              : "alice@example.test/r2";
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1 = 1;
            } else {
                saw_r2 = 1;
            }
            CHECK(parse_action(&res.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                expected_to);
                id = sg_attr_val(p.tree, "id");
                CHECK(id != NULL);
                if (id) {
                    CHECK(strncmp(id, "mdg-roster-push-", 16) == 0);
                    if (strcmp(id, "mdg-roster-push-1") == 0) {
                        saw_id1++;
                    } else if (strcmp(id, "mdg-roster-push-2") == 0) {
                        saw_id2++;
                    }
                }
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->attr_count == 0);
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test",
                                   "Bob", "none", NULL, groups, 2);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    CHECK(saw_r1 && saw_r2);
    CHECK(saw_id1 == 1 && saw_id2 == 1);
    mdg_out_free(&res);

    /* Follow-up get returns the stored item with sorted groups. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g2'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g2", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "bob@example.test", "Bob",
                               "none", NULL, groups, 2);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_update_preserves_state(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    bool found = false;
    const char *new_groups[2] = { "Another", "NewGroup" };
    int i;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    /* Seed one item through the handler. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='a1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' name='Old'>"
                     "<group>OldGroup</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    mdg_out_free(&res);

    /* Server-side state update in a write transaction. */
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_set_state(tx, "alice@example.test",
                                   "bob@example.test", XMP_ROSTER_TO, true,
                                   &err) == XMP_OK);
        CHECK(xmp_commit(tx, &err) == XMP_OK);
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='u1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' name='NewName'>"
                     "<group>NewGroup</group><group>Another</group>"
                     "<group>NewGroup</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "u1", "alice@example.test",
                          "alice@example.test/r1");
        }
        parsed_action_free(&p);

        for (i = 1; i < 3; i++) {
            const sg_node *q;

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            CHECK(parse_action(&res.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                res.items[i].conn == &f.conn_alice_r1
                                    ? "alice@example.test/r1"
                                    : "alice@example.test/r2");
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test",
                                   "NewName", "to", "subscribe", new_groups,
                                   2);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    mdg_out_free(&res);

    /* Get reflects name, groups and preserved state. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "bob@example.test",
                               "NewName", "to", "subscribe", new_groups, 2);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Store itself reflects both. */
    xmp_error_clear(&err);
    memset(&stored, 0, sizeof stored);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_get(tx, "alice@example.test", "bob@example.test",
                             &stored, &found, &err) == XMP_OK);
        CHECK(found);
        if (found) {
            CHECK_STR(stored.jid, "bob@example.test");
            CHECK_STR(stored.name, "NewName");
            CHECK(stored.subscription == XMP_ROSTER_TO);
            CHECK(stored.ask_subscribe);
            CHECK(stored.group_count == 2);
            if (stored.group_count == 2) {
                CHECK_STR(stored.groups[0], "Another");
                CHECK_STR(stored.groups[1], "NewGroup");
            }
            xmp_roster_item_free(&stored);
        }
        xmp_rollback(tx);
    }

    fixture_destroy(&f);
}

static void test_remove_and_missing(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    int i;
    int saw_r1 = 0;
    int saw_r2 = 0;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='a1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' name='Bob'>"
                     "<group>Work</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    mdg_out_free(&res);

    CHECK(handle_xml(&f.roster, f.alice_r2,
                     "<iq type='set' id='rm1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' subscription='remove'/>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        const sg_node *q;

        CHECK(res.items[0].conn == &f.conn_alice_r2);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "rm1", "alice@example.test",
                          "alice@example.test/r2");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);

        for (i = 1; i < 3; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1 = 1;
            } else {
                saw_r2 = 1;
            }
            CHECK(parse_action(&res.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                res.items[i].conn == &f.conn_alice_r1
                                    ? "alice@example.test/r1"
                                    : "alice@example.test/r2");
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test", NULL,
                                   "remove", NULL, NULL, 0);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    CHECK(saw_r1 && saw_r2);
    mdg_out_free(&res);

    /* Get is empty after removal. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Removing again: single item-not-found error, payload echoed, no pushes. */
    CHECK(handle_xml(&f.roster, f.alice_r2,
                     "<iq type='set' id='rm2'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' subscription='remove'/>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        const sg_node *q;

        CHECK(res.items[0].conn == &f.conn_alice_r2);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "cancel", "item-not-found",
                               "alice@example.test", "alice@example.test/r2",
                               "rm2", 1);
            CHECK(p.tree->child_count == 2);
            if (p.tree->child_count == 2) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "bob@example.test", NULL,
                               "remove", NULL, NULL, 0);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_fallback_non_roster(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    /* No to attribute: error from is the sender's bare JID. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='x1'><q xmlns='urn:x'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "cancel", "service-unavailable",
                               "alice@example.test", "alice@example.test/r1",
                               "x1", 1);
            CHECK(p.tree->child_count == 2);
            if (p.tree->child_count == 2) {
                CHECK_STR(p.tree->children[0].ns, "urn:x");
                CHECK_STR(p.tree->children[0].local, "q");
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Present to (own bare with case variant): error from is the raw to. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='x2' to='ALICE@Example.Test'>"
                     "<q xmlns='urn:x'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "cancel", "service-unavailable",
                               "ALICE@Example.Test",
                               "alice@example.test/r1", "x2", 1);
            CHECK(p.tree->child_count == 2);
            if (p.tree->child_count == 2) {
                CHECK_STR(p.tree->children[0].ns, "urn:x");
                CHECK_STR(p.tree->children[0].local, "q");
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Empty IQ: same error with no payload echoed beyond the error child. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='x3'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "cancel", "service-unavailable",
                               "alice@example.test", "alice@example.test/r1",
                               "x3", 0);
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void expect_bad_request(fixture *f, const char *xml, const char *id,
                               size_t payload_children)
{
    mdg_out res;
    parsed_action p;

    memset(&p, 0, sizeof p);
    CHECK(handle_xml(&f->roster, f->alice_r1, xml, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f->conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "modify", "bad-request",
                               "alice@example.test", "alice@example.test/r1",
                               id, payload_children);
            if (payload_children >= 1 && p.tree->child_count >= 2) {
                CHECK_STR(p.tree->children[0].ns, ROSTER_NS);
                CHECK_STR(p.tree->children[0].local, "query");
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);
}

static void test_validation_errors(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    char xml[4096];
    char big[1030];
    char groupsbuf[4096];
    size_t off;
    int i;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    expect_bad_request(&f,
        "<iq type='get' id='v1'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test'/></query></iq>", "v1", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v2'><query xmlns='jabber:iq:roster'/></iq>",
        "v2", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v3'><query xmlns='jabber:iq:roster'>"
        "<item jid='a@example.test'/><item jid='b@example.test'/>"
        "</query></iq>", "v3", 1);
    /* Extra non-item child inside the query beside the item. */
    expect_bad_request(&f,
        "<iq type='set' id='v4'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test'/><foo xmlns='urn:x'/>"
        "</query></iq>", "v4", 1);
    /* Query with a single non-item child. */
    expect_bad_request(&f,
        "<iq type='set' id='v4b'><query xmlns='jabber:iq:roster'>"
        "<foo xmlns='urn:x'/></query></iq>", "v4b", 1);
    /* Roster query plus another IQ element child. */
    expect_bad_request(&f,
        "<iq type='set' id='v5'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test'/></query><x xmlns='urn:x'/></iq>",
        "v5", 2);
    expect_bad_request(&f,
        "<iq type='set' id='v6'><query xmlns='jabber:iq:roster'>"
        "<item name='x'/></query></iq>", "v6", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v7'><query xmlns='jabber:iq:roster'>"
        "<item jid='@example.test'/></query></iq>", "v7", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v8'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test/res'/></query></iq>", "v8", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v9'><query xmlns='jabber:iq:roster'>"
        "<item jid='example.test'/></query></iq>", "v9", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v10'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test' subscription='to'/></query></iq>",
        "v10", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v11'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test' ask='subscribe'/></query></iq>",
        "v11", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v12'><query xmlns='jabber:iq:roster'>"
        "<item jid='@example.test' subscription='remove'/></query></iq>",
        "v12", 1);

    memset(big, 'n', 1025);
    big[1025] = '\0';
    snprintf(xml, sizeof xml,
             "<iq type='set' id='v13'><query xmlns='jabber:iq:roster'>"
             "<item jid='bob@example.test' name='%s'/></query></iq>",
             big);
    expect_bad_request(&f, xml, "v13", 1);

    expect_bad_request(&f,
        "<iq type='set' id='v14'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test'><group/></item></query></iq>",
        "v14", 1);

    memset(big, 'g', 1025);
    big[1025] = '\0';
    snprintf(xml, sizeof xml,
             "<iq type='set' id='v15'><query xmlns='jabber:iq:roster'>"
             "<item jid='bob@example.test'><group>%s</group></item>"
             "</query></iq>",
             big);
    expect_bad_request(&f, xml, "v15", 1);

    groupsbuf[0] = '\0';
    off = 0;
    for (i = 0; i < 65; i++) {
        int n = snprintf(groupsbuf + off, sizeof groupsbuf - off,
                         "<group>g%d</group>", i);

        if (n < 0 || (size_t)n >= sizeof groupsbuf - off) {
            CHECK(0);
            break;
        }
        off += (size_t)n;
    }
    snprintf(xml, sizeof xml,
             "<iq type='set' id='v16'><query xmlns='jabber:iq:roster'>"
             "<item jid='bob@example.test'>%s</item></query></iq>",
             groupsbuf);
    expect_bad_request(&f, xml, "v16", 1);

    /* The roster stayed empty through every rejected request. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_remote_domain(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    const char *groups[1] = { "G" };
    int i;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='rd1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='Someone@Remote.TEST' name='Rem'>"
                     "<group>G</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "rd1", "alice@example.test",
                          "alice@example.test/r1");
        }
        parsed_action_free(&p);
        for (i = 1; i < 3; i++) {
            const sg_node *q;

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            CHECK(parse_action(&res.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                res.items[i].conn == &f.conn_alice_r1
                                    ? "alice@example.test/r1"
                                    : "alice@example.test/r2");
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "someone@remote.test",
                                   "Rem", "none", NULL, groups, 1);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    mdg_out_free(&res);

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='rd2'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "rd2", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "someone@remote.test", "Rem",
                               "none", NULL, groups, 1);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_budgets(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    char longname[1025];
    char groupbufs[12][1025];
    const char *groups12[12];
    char group4bufs[4][1025];
    const char *groups4[4];
    char jid[64];
    char id[32];
    char *xml;
    int i;
    int j;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    /* Raw-valid item over MDG_ROSTER_ITEM_XML_MAX: 12 groups x 1024 bytes. */
    memset(longname, 'n', 1024);
    longname[1024] = '\0';
    for (j = 0; j < 12; j++) {
        memset(groupbufs[j], 'a' + j, 1024);
        groupbufs[j][1024] = '\0';
        groups12[j] = groupbufs[j];
    }
    xml = build_item_set_xml("b1", "bob@example.test", longname, groups12,
                             12);
    CHECK(xml != NULL);
    if (xml) {
        CHECK(handle_xml(&f.roster, f.alice_r1, xml, &res) == 0);
        CHECK(res.count == 1);
        if (res.count == 1) {
            const sg_node *q;

            CHECK(res.items[0].conn == &f.conn_alice_r1);
            CHECK(parse_action(&res.items[0], &p) == 0);
            if (p.tree) {
                check_error_fields(&p, "wait", "resource-constraint",
                                   "alice@example.test",
                                   "alice@example.test/r1", "b1", 1);
                CHECK(p.tree->child_count == 2);
                if (p.tree->child_count == 2) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test",
                                   longname, NULL, NULL, groups12, 12);
                    }
                }
            }
            parsed_action_free(&p);
        }
        mdg_out_free(&res);
        free(xml);
    }

    /* Rejected item left the roster unchanged. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g0'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "g0", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                CHECK(p.tree->children[0].child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Six under-item-budget items fill the query to just under 32 KiB. */
    for (j = 0; j < 4; j++) {
        memset(group4bufs[j], 'x', 1024);
        group4bufs[j][0] = (char)('a' + j);
        group4bufs[j][1024] = '\0';
        groups4[j] = group4bufs[j];
    }
    for (i = 0; i < 6; i++) {
        snprintf(jid, sizeof jid, "u%d@example.test", i);
        snprintf(id, sizeof id, "ok%d", i);
        xml = build_item_set_xml(id, jid, longname, groups4, 4);
        CHECK(xml != NULL);
        if (xml) {
            CHECK(handle_xml(&f.roster, f.alice_r1, xml, &res) == 0);
            CHECK(res.count == 3);
            if (res.count == 3) {
                CHECK(res.items[0].conn == &f.conn_alice_r1);
                CHECK(parse_action(&res.items[0], &p) == 0);
                if (p.tree) {
                    check_iq_full(p.tree, "result", id, "alice@example.test",
                                  "alice@example.test/r1");
                }
                parsed_action_free(&p);
            }
            mdg_out_free(&res);
            free(xml);
        }
    }

    /* Seventh item overflows the full-query budget: rejected, no pushes. */
    xml = build_item_set_xml("over", "u6@example.test", longname, groups4, 4);
    CHECK(xml != NULL);
    if (xml) {
        CHECK(handle_xml(&f.roster, f.alice_r1, xml, &res) == 0);
        CHECK(res.count == 1);
        if (res.count == 1) {
            CHECK(res.items[0].conn == &f.conn_alice_r1);
            CHECK(parse_action(&res.items[0], &p) == 0);
            if (p.tree) {
                check_error_fields(&p, "wait", "resource-constraint",
                                   "alice@example.test",
                                   "alice@example.test/r1", "over", 1);
            }
            parsed_action_free(&p);
        }
        mdg_out_free(&res);
        free(xml);
    }

    /* Earlier items remain via get and the get stays within budget. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 6);
                for (j = 0; j < 6 && (size_t)j < q->child_count; j++) {
                    char expected_jid[64];

                    snprintf(expected_jid, sizeof expected_jid,
                             "u%d@example.test", j);
                    check_item(&q->children[j], expected_jid, longname,
                               "none", NULL, groups4, 4);
                }
                {
                    long qlen = serialized_len(q);

                    CHECK(qlen > 0);
                    CHECK(qlen <= (long)MDG_ROSTER_QUERY_XML_MAX);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_measure_helpers(void)
{
    char small_jid[] = "bob@example.test";
    xmp_roster_item small;
    xmp_roster_item big;
    xmp_roster_item five[5];
    xmp_roster_items query;
    static char big_name[1025];
    static char big_groups[64][1025];
    char *big_group_ptrs[64];
    static char name5[1025];
    static char groups5[5][6][1001];
    char *group5_ptrs[5][6];
    static char jids[5][32];
    int i;
    int j;

    memset(&small, 0, sizeof small);
    small.jid = small_jid;
    small.subscription = XMP_ROSTER_NONE;
    CHECK(mdg_roster_measure_item(&small) == 1);

    memset(big_name, 'x', 1024);
    big_name[1024] = '\0';
    for (j = 0; j < 64; j++) {
        memset(big_groups[j], 'a' + (j % 26), 1024);
        big_groups[j][1024] = '\0';
        big_group_ptrs[j] = big_groups[j];
    }
    memset(&big, 0, sizeof big);
    big.jid = small_jid;
    big.name = big_name;
    big.groups = big_group_ptrs;
    big.group_count = 64;
    big.subscription = XMP_ROSTER_NONE;
    CHECK(mdg_roster_measure_item(&big) == 0);

    memset(&query, 0, sizeof query);
    query.items = &small;
    query.count = 1;
    CHECK(mdg_roster_measure_query(&query) == 1);

    memset(name5, 'n', 1024);
    name5[1024] = '\0';
    memset(five, 0, sizeof five);
    for (i = 0; i < 5; i++) {
        snprintf(jids[i], sizeof jids[i], "u%d@example.test", i);
        for (j = 0; j < 6; j++) {
            memset(groups5[i][j], 'a' + j, 1000);
            groups5[i][j][1000] = '\0';
            group5_ptrs[i][j] = groups5[i][j];
        }
        five[i].jid = jids[i];
        five[i].name = name5;
        five[i].groups = group5_ptrs[i];
        five[i].group_count = 6;
        five[i].subscription = XMP_ROSTER_NONE;
        CHECK(mdg_roster_measure_item(&five[i]) == 1);
    }
    memset(&query, 0, sizeof query);
    query.items = five;
    query.count = 5;
    CHECK(mdg_roster_measure_query(&query) == 0);

    CHECK(mdg_roster_measure_item(NULL) == -1);
    CHECK(mdg_roster_measure_query(NULL) == -1);
}

static void test_get_over_budget_oob(void)
{
    fixture f;
    char longname[1025];
    char groupbufs[6][1001];
    const char *groups[6];
    char jid[32];
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    xmp_roster_items items;
    mdg_out res;
    parsed_action p;
    int i;
    int j;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    memset(longname, 'n', 1024);
    longname[1024] = '\0';
    for (j = 0; j < 6; j++) {
        memset(groupbufs[j], 'a' + j, 1000);
        groupbufs[j][1000] = '\0';
        groups[j] = groupbufs[j];
    }

    /* Seed an over-budget roster directly, bypassing the handler check. */
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        for (i = 0; i < 5; i++) {
            snprintf(jid, sizeof jid, "u%d@example.test", i);
            memset(&stored, 0, sizeof stored);
            CHECK(xmp_roster_set(tx, "alice@example.test", jid, longname,
                                 groups, 6, &stored, &err) == XMP_OK);
            xmp_roster_item_free(&stored);
        }
        CHECK(xmp_commit(tx, &err) == XMP_OK);
        tx = NULL;
    }

    /* Each seeded item fits its own budget; the query as a whole does not. */
    xmp_error_clear(&err);
    memset(&items, 0, sizeof items);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_list(tx, "alice@example.test", &items, &err) ==
              XMP_OK);
        xmp_rollback(tx);
        tx = NULL;
    }
    CHECK(items.count == 5);
    CHECK(mdg_roster_measure_query(&items) == 0);
    for (i = 0; i < 5 && (size_t)i < items.count; i++) {
        CHECK(mdg_roster_measure_item(&items.items[i]) == 1);
    }
    xmp_roster_items_free(&items);

    /* A get returns one internal-server-error and no partial roster. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='ob1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        const sg_node *q;

        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "wait", "internal-server-error",
                               "alice@example.test",
                               "alice@example.test/r1", "ob1", 1);
            CHECK(p.tree->child_count == 2);
            if (p.tree->child_count == 2) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_exported_push_and_result(void)
{
    fixture f;
    mdg_out out;
    parsed_action p;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    const char *groups[1] = { "Friends" };
    sg_node *result;
    mdg_out res;
    int i;
    int saw_r1 = 0;
    int saw_r2 = 0;
    int saw_id1 = 0;
    int saw_id2 = 0;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }
    CHECK(f.roster.presence == NULL);

    xmp_error_clear(&err);
    memset(&stored, 0, sizeof stored);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_set(tx, "alice@example.test", "bob@example.test",
                             "Bob", groups, 1, &stored, &err) == XMP_OK);
        CHECK(xmp_commit(tx, &err) == XMP_OK);
    }

    memset(&out, 0, sizeof out);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", &stored, NULL,
                               &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        for (i = 0; i < 2; i++) {
            const sg_node *q;
            const char *id;

            CHECK(out.items[i].conn == &f.conn_alice_r1 ||
                  out.items[i].conn == &f.conn_alice_r2);
            if (out.items[i].conn == &f.conn_alice_r1) {
                saw_r1 = 1;
            } else {
                saw_r2 = 1;
            }
            CHECK(parse_action(&out.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                out.items[i].conn == &f.conn_alice_r1
                                    ? "alice@example.test/r1"
                                    : "alice@example.test/r2");
                id = sg_attr_val(p.tree, "id");
                CHECK(id != NULL);
                if (id) {
                    if (strcmp(id, "mdg-roster-push-1") == 0) {
                        saw_id1++;
                    } else if (strcmp(id, "mdg-roster-push-2") == 0) {
                        saw_id2++;
                    }
                }
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->attr_count == 0);
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test",
                                   "Bob", "none", NULL, groups, 1);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    CHECK(saw_r1 && saw_r2);
    CHECK(saw_id1 == 1 && saw_id2 == 1);
    mdg_out_free(&out);

    /* Remove push: one item per active alice resource, ids continue. */
    memset(&out, 0, sizeof out);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", NULL,
                               "bob@example.test", &out) == 0);
    check_alice_remove_pushes(&f, &out, "bob@example.test",
                              "mdg-roster-push-3", "mdg-roster-push-4");
    mdg_out_free(&out);

    /* remove_contact wins when both item and remove_contact are non-NULL. */
    memset(&out, 0, sizeof out);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", &stored,
                               "bob@example.test", &out) == 0);
    check_alice_remove_pushes(&f, &out, "bob@example.test",
                              "mdg-roster-push-5", "mdg-roster-push-6");
    mdg_out_free(&out);

    result = mdg_roster_build_result("r", "a@b", "a@b/r", NULL);
    CHECK(result != NULL);
    if (result) {
        const sg_node *q;

        check_iq_full(result, "result", "r", "a@b", "a@b/r");
        CHECK(result->child_count == 1);
        if (result->child_count == 1) {
            q = &result->children[0];
            CHECK_STR(q->ns, ROSTER_NS);
            CHECK_STR(q->local, "query");
            CHECK(q->attr_count == 0);
            CHECK(q->child_count == 0);
        }
        mdg_sg_free(result);
    }

    mdg_roster_set_presence(&f.roster, NULL);
    CHECK(f.roster.presence == NULL);
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "bob@example.test", "Bob",
                               "none", NULL, groups, 1);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    xmp_roster_item_free(&stored);
    fixture_destroy(&f);
}

static void test_invalid_args(void)
{
    fixture f;
    mdg_out res;
    mdg_out out;
    mdg_roster r2;
    sp_node dummy;
    xmp_roster_item item;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    memset(&dummy, 0, sizeof dummy);
    dummy.local = "iq";
    dummy.ns = "jabber:client";
    dummy.text = "";

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_roster_handle(NULL, f.alice_r1, &dummy, &res) == -1);
    CHECK(res.items == NULL && res.count == 0);

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_roster_handle(&f.roster, NULL, &dummy, &res) == -1);
    CHECK(res.items == NULL && res.count == 0);

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_roster_handle(&f.roster, f.alice_r1, NULL, &res) == -1);
    CHECK(res.items == NULL && res.count == 0);

    CHECK(mdg_roster_handle(&f.roster, f.alice_r1, &dummy, NULL) == -1);

    mdg_roster_init(&r2, NULL, f.reg, "example.test");
    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_roster_handle(&r2, f.alice_r1, &dummy, &res) == -1);
    CHECK(res.items == NULL && res.count == 0);

    mdg_roster_init(NULL, f.store, f.reg, "example.test");
    mdg_out_free(NULL);
    memset(&res, 0, sizeof res);
    mdg_out_free(&res);
    CHECK(res.items == NULL && res.count == 0);

    /* Exported push guards reject without adding output. */
    memset(&item, 0, sizeof item);
    item.jid = "bob@example.test";
    item.subscription = XMP_ROSTER_NONE;
    memset(&out, 0, sizeof out);
    CHECK(mdg_roster_push_item(NULL, "alice@example.test", &item, NULL,
                               &out) == -1);
    CHECK(out.items == NULL && out.count == 0);
    CHECK(mdg_roster_push_item(&f.roster, NULL, &item, NULL, &out) == -1);
    CHECK(out.items == NULL && out.count == 0);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", &item, NULL,
                               NULL) == -1);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", NULL, NULL,
                               &out) == -1);
    CHECK(out.items == NULL && out.count == 0);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_arena_ownership_and_failure(void)
{
    fixture f;
    mdg_out out;
    int n;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='ar1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' name='Bob'/>"
                     "</query></iq>",
                     &out) == 0);
    CHECK(out.count >= 1);
    CHECK(out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);
    CHECK(out.mode == MDG_OUT_HEAP && out.arena == NULL);

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='ar2'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);

    /* Validation errors are arena-backed too. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='ar3'>"
                     "<query xmlns='jabber:iq:roster'><item/></query></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);

    /* Forced arena failures leave no stale arena and free cleanly. */
    for (n = 0; n < 48; n++) {
        int rc;

        mdg_sg_test_fail_arena_alloc_after(n);
        memset(&out, 0, sizeof out);
        rc = handle_xml(&f.roster, f.alice_r1,
                        "<iq type='get' id='ar4'>"
                        "<query xmlns='jabber:iq:roster'/></iq>",
                        &out);
        mdg_sg_test_fail_arena_alloc_after(-1);
        if (rc == 0) {
            CHECK(out.mode == MDG_OUT_ARENA && out.arena != NULL);
            mdg_out_free(&out);
        } else {
            CHECK(out.count == 0 && out.mode == MDG_OUT_HEAP &&
                  out.arena == NULL);
        }
    }
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='ar5'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

/* ---- async roster set tests (Phase 4.3 Task 4) -------------------------- */

static mdg_conn_id roster_conn_id(mdg_conn_token token)
{
    return (mdg_conn_id)(uintptr_t)token;
}

static int roster_async_conn_current(void *ctx, mdg_conn_id conn,
                                     uint64_t session_serial,
                                     const char *full)
{
    (void)ctx;
    (void)conn;
    (void)session_serial;
    (void)full;
    return 1;
}

static int roster_async_replay(void *ctx, mdg_conn_id conn,
                               const sp_node *root)
{
    (void)ctx;
    (void)conn;
    (void)root;
    return 0;
}

static void roster_async_deliver(void *ctx, const mdg_out *out)
{
    fixture *f = (fixture *)ctx;
    size_t i;

    if (!out || !out->items)
        return;
    for (i = 0; i < out->count; i++) {
        if (f->delivered_count < 8) {
            f->delivered_xml[f->delivered_count] =
                serialize_tree(out->items[i].stanza);
            f->delivered_conn[f->delivered_count] = out->items[i].conn;
        }
        f->delivered_count++;
    }
}

static int roster_async_push_cb(void *ctx, const char *owner_bare,
                                const xmp_roster_item *item,
                                mdg_conn_id exclude_conn, mdg_out *out)
{
    fixture *f = (fixture *)ctx;
    mdg_conn_token exclude = MDG_CONN_TOKEN_NONE;

    if (exclude_conn != MDG_WM_CONN_NONE)
        exclude = (mdg_conn_token)(uintptr_t)exclude_conn;
    return mdg_roster_push_item_filtered(&f->roster, owner_bare, item, NULL,
                                         exclude, out);
}

static int fixture_async_init(fixture *f)
{
    fixture_init(f);
    if (!f->store || !f->reg)
        return -1;
    f->loop = xp_io_create();
    if (!f->loop)
        return -1;
    f->cb.ctx = f;
    f->cb.conn_current = roster_async_conn_current;
    f->cb.replay_stanza = roster_async_replay;
    f->cb.deliver_out = roster_async_deliver;
    f->cb.roster_push = roster_async_push_cb;
    f->async = mdg_async_create(f->loop, f->store, &f->cb);
    return f->async ? 0 : -1;
}

static int fixture_async_wait_clear(fixture *f, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        mdg_async_poll(f->async);
        if (mdg_async_pending_count(f->async) == 0)
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(5);
    }
}

static void fixture_clear_delivered(fixture *f)
{
    size_t i;

    for (i = 0; i < 8; i++) {
        free(f->delivered_xml[i]);
        f->delivered_xml[i] = NULL;
        f->delivered_conn[i] = NULL;
    }
    f->delivered_count = 0;
}

static sp_node *parse_sp_xml(const char *xml)
{
    sp_node *root = NULL;

    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK ||
        !root) {
        mdg_sp_free(root);
        return NULL;
    }
    return root;
}

static void check_delivered_error(fixture *f, size_t idx,
                                  const char *err_type,
                                  const char *condition, const char *id,
                                  const char *from, const char *to,
                                  size_t payload_children)
{
    parsed_action p;
    sg_node *tree = NULL;

    CHECK(idx < f->delivered_count);
    if (idx >= 8 || !f->delivered_xml[idx]) {
        CHECK(0);
        return;
    }
    if (parse_xml_owned(f->delivered_xml[idx], &tree) != 0 || !tree) {
        CHECK(0);
        return;
    }
    memset(&p, 0, sizeof p);
    p.tree = tree;
    check_error_fields(&p, err_type, condition, from, to, id,
                       payload_children);
    mdg_sg_free(tree);
}

static void put_u32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static void test_async_roster_set_codec_roundtrip(void)
{
    const char *groups[2] = { "Work", "Friends" };
    unsigned char *buf;
    size_t need;
    size_t out_len = 0;
    mdg_async_roster_set_request_decoded req;
    mdg_async_roster_set_response_decoded resp;
    char jid[] = "bob@example.test";
    char name[] = "Bob";
    char *item_groups[2] = { "Friends", "Work" };
    xmp_roster_item item;
    char longbuf[MDG_ROSTER_GROUP_MAX + 2];
    const char *one_long[1];
    const char *many_req[MDG_ROSTER_GROUPS_MAX + 1];
    char *many[MDG_ROSTER_GROUPS_MAX + 1];
    int i;

    need = mdg_async_roster_set_request_size(
        "alice@example.test", "bob@example.test", "Bob", groups, 2);
    CHECK(need > 16 && need <= MDG_ASYNC_ROSTER_SET_REQUEST_CAP);
    buf = (unsigned char *)malloc(need ? need : 1);
    CHECK(buf != NULL);
    if (!buf)
        return;
    CHECK(mdg_async_roster_set_request_pack(
              buf, need, "alice@example.test", "bob@example.test", "Bob",
              groups, 2, &out_len) == 0);
    CHECK(out_len == need);
    CHECK(mdg_async_roster_set_request_pack(
              buf, need - 1, "alice@example.test", "bob@example.test",
              "Bob", groups, 2, &out_len) != 0);
    memset(&req, 0, sizeof req);
    CHECK(mdg_async_roster_set_request_unpack(buf, need, &req) == 0);
    CHECK_STR(req.owner, "alice@example.test");
    CHECK_STR(req.contact, "bob@example.test");
    CHECK_STR(req.name, "Bob");
    CHECK(req.group_count == 2);
    if (req.group_count == 2) {
        CHECK_STR(req.groups[0], "Work");
        CHECK_STR(req.groups[1], "Friends");
    }
    mdg_async_roster_set_request_decoded_free(&req);

    /* Empty name and no groups round-trip. */
    need = mdg_async_roster_set_request_size(
        "alice@example.test", "bob@example.test", NULL, NULL, 0);
    CHECK(need > 16 && need <= MDG_ASYNC_ROSTER_SET_REQUEST_CAP);
    if (need > 0) {
        unsigned char *tmp = (unsigned char *)realloc(buf, need);

        if (tmp)
            buf = tmp;
        CHECK(tmp != NULL);
        if (tmp) {
            CHECK(mdg_async_roster_set_request_pack(
                      buf, need, "alice@example.test",
                      "bob@example.test", NULL, NULL, 0, &out_len) == 0);
            memset(&req, 0, sizeof req);
            CHECK(mdg_async_roster_set_request_unpack(buf, need, &req) == 0);
            CHECK_STR(req.owner, "alice@example.test");
            CHECK_STR(req.contact, "bob@example.test");
            CHECK(req.name == NULL);
            CHECK(req.group_count == 0);
            mdg_async_roster_set_request_decoded_free(&req);
        }
    }

    memset(&item, 0, sizeof item);
    item.jid = jid;
    item.name = name;
    item.groups = item_groups;
    item.group_count = 2;
    item.subscription = XMP_ROSTER_TO;
    item.ask_subscribe = true;
    need = mdg_async_roster_set_response_size(MDG_ROSTER_SET_OUTCOME_OK, 1,
                                              1, &item);
    CHECK(need > 32 && need <= MDG_ASYNC_ROSTER_SET_RESPONSE_CAP);
    {
        unsigned char *rbuf = (unsigned char *)malloc(need ? need : 1);

        CHECK(rbuf != NULL);
        if (rbuf) {
            CHECK(mdg_async_roster_set_response_pack(
                      rbuf, need, MDG_ROSTER_SET_OUTCOME_OK, 1, 1, &item,
                      &out_len) == 0);
            CHECK(out_len == need);
            CHECK(mdg_async_roster_set_response_pack(
                      rbuf, need - 1, MDG_ROSTER_SET_OUTCOME_OK, 1, 1,
                      &item, &out_len) != 0);
            memset(&resp, 0, sizeof resp);
            CHECK(mdg_async_roster_set_response_unpack(
                      rbuf, need, &resp) == 0);
            CHECK(resp.outcome == MDG_ROSTER_SET_OUTCOME_OK);
            CHECK(resp.item_fits == 1 && resp.query_fits == 1);
            CHECK_STR(resp.item.jid, "bob@example.test");
            CHECK_STR(resp.item.name, "Bob");
            CHECK(resp.item.group_count == 2);
            if (resp.item.group_count == 2) {
                CHECK_STR(resp.item.groups[0], "Friends");
                CHECK_STR(resp.item.groups[1], "Work");
            }
            CHECK(resp.item.subscription == XMP_ROSTER_TO);
            CHECK(resp.item.ask_subscribe);
            mdg_async_roster_set_response_decoded_free(&resp);

            /* Header-only failure outcome (no stored item). */
            need = mdg_async_roster_set_response_size(
                MDG_ROSTER_SET_OUTCOME_STORE_FAILED, -1, -1, NULL);
            CHECK(need == 32);
            CHECK(mdg_async_roster_set_response_pack(
                      rbuf, 32, MDG_ROSTER_SET_OUTCOME_STORE_FAILED, -1, -1,
                      NULL, &out_len) == 0);
            CHECK(out_len == 32);
            memset(&resp, 0, sizeof resp);
            CHECK(mdg_async_roster_set_response_unpack(
                      rbuf, 32, &resp) == 0);
            CHECK(resp.outcome == MDG_ROSTER_SET_OUTCOME_STORE_FAILED);
            CHECK(resp.item_fits == -1 && resp.query_fits == -1);
            CHECK(resp.item.jid == NULL);
            mdg_async_roster_set_response_decoded_free(&resp);
            free(rbuf);
        }
    }

    /* Bounds rejected by size/pack. */
    for (i = 0; i < 65; i++) {
        many[i] = (char *)"g";
        many_req[i] = "g";
    }
    CHECK(mdg_async_roster_set_request_size(
              "alice@example.test", "bob@example.test", NULL, many_req,
              65) == 0);
    memset(longbuf, 'g', MDG_ROSTER_GROUP_MAX + 1);
    longbuf[MDG_ROSTER_GROUP_MAX + 1] = '\0';
    one_long[0] = longbuf;
    CHECK(mdg_async_roster_set_request_size(
              "alice@example.test", "bob@example.test", NULL, one_long,
              1) == 0);
    for (i = 0; i < 64; i++)
        many[i] = longbuf;
    item.groups = many;
    item.group_count = 64;
    CHECK(mdg_async_roster_set_response_size(
              MDG_ROSTER_SET_OUTCOME_OK, 1, 1, &item) == 0);
    free(buf);
}

static void test_async_roster_set_codec_corrupt(void)
{
    const char *groups[2] = { "Friends", "Work" };
    unsigned char req[512];
    unsigned char resp[512];
    unsigned char scratch[1024];
    size_t req_len = 0;
    size_t resp_len = 0;
    mdg_async_roster_set_request_decoded rq;
    mdg_async_roster_set_response_decoded rp;
    char jid[] = "bob@example.test";
    char name[] = "Bob";
    char *item_groups[2] = { "Friends", "Work" };
    xmp_roster_item item;
    size_t sub_off;
    size_t ask_off;

    CHECK(mdg_async_roster_set_request_pack(
              req, sizeof req, "alice@example.test", "bob@example.test",
              "Bob", groups, 2, &req_len) == 0);
    CHECK(req_len > 16);
    memset(&item, 0, sizeof item);
    item.jid = jid;
    item.name = name;
    item.groups = item_groups;
    item.group_count = 2;
    item.subscription = XMP_ROSTER_TO;
    item.ask_subscribe = true;
    CHECK(mdg_async_roster_set_response_pack(
              resp, sizeof resp, MDG_ROSTER_SET_OUTCOME_OK, 1, 1, &item,
              &resp_len) == 0);
    CHECK(resp_len > 32);
    sub_off = 32 + 4 + strlen("bob@example.test") + 4 + strlen("Bob");
    ask_off = sub_off + 4;

    CHECK(mdg_async_roster_set_request_unpack(NULL, 0, &rq) != 0);
    CHECK(mdg_async_roster_set_response_unpack(NULL, 0, &rp) != 0);
    for (size_t cut = 0; cut < req_len; cut++) {
        memset(&rq, 0, sizeof rq);
        CHECK(mdg_async_roster_set_request_unpack(req, cut, &rq) != 0);
        mdg_async_roster_set_request_decoded_free(&rq);
    }
    for (size_t cut = 0; cut < resp_len; cut++) {
        memset(&rp, 0, sizeof rp);
        CHECK(mdg_async_roster_set_response_unpack(resp, cut, &rp) != 0);
        mdg_async_roster_set_response_decoded_free(&rp);
    }

    memcpy(scratch, req, req_len);
    put_u32_le(scratch + 0, 2);
    CHECK(mdg_async_roster_set_request_unpack(scratch, req_len, &rq) != 0);
    memcpy(scratch, req, req_len);
    put_u32_le(scratch + 4, 65);
    CHECK(mdg_async_roster_set_request_unpack(scratch, req_len, &rq) != 0);
    memcpy(scratch, req, req_len);
    put_u32_le(scratch + 8, 1);
    CHECK(mdg_async_roster_set_request_unpack(scratch, req_len, &rq) != 0);
    memcpy(scratch, req, req_len);
    scratch[req_len] = 0;
    CHECK(mdg_async_roster_set_request_unpack(scratch, req_len + 1, &rq) !=
          0);
    memcpy(scratch, req, req_len);
    scratch[20] = '@';
    CHECK(mdg_async_roster_set_request_unpack(scratch, req_len, &rq) != 0);
    /* Contact starts after owner string (16 header + 4+ownerlen prefix). */
    memcpy(scratch, req, req_len);
    scratch[16 + 4 + strlen("alice@example.test") + 4] = '@';
    CHECK(mdg_async_roster_set_request_unpack(scratch, req_len, &rq) != 0);

    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 0, 2);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 4, 99);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 8, 2);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 12, (uint32_t)-2);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 16, 2);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 20, 65);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 24, 1);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 28, 1);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + sub_off, 99);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + ask_off, 2);
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, resp, resp_len);
    scratch[resp_len] = 0;
    CHECK(mdg_async_roster_set_response_unpack(scratch, resp_len + 1, &rp) !=
          0);
}

static void test_async_roster_set_commit_and_push(void)
{
    fixture fs;
    fixture fa;
    mdg_out res;
    parsed_action p;
    char *expected[8] = { 0 };
    size_t expected_count = 0;
    size_t i;
    const char *xml =
        "<iq type='set' id='as1'>"
        "<query xmlns='jabber:iq:roster'>"
        "<item jid='Bob@Example.TEST' name='Bob'>"
        "<group>Work</group><group>Friends</group><group>Work</group>"
        "</item></query></iq>";
    sp_node *root = NULL;
    mdg_out sync_out;
    int submitted = -1;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    bool found = false;

    fixture_init(&fs);
    if (!fs.store || !fs.reg) {
        fixture_destroy(&fs);
        return;
    }
    CHECK(handle_xml(&fs.roster, fs.alice_r1, xml, &res) == 0);
    for (i = 0; i < res.count && i < 8; i++) {
        CHECK(parse_action(&res.items[i], &p) == 0);
        expected[i] = p.xml;
        p.xml = NULL;
        parsed_action_free(&p);
        expected_count++;
    }
    CHECK(expected_count == 3);
    mdg_out_free(&res);
    fixture_destroy(&fs);

    if (fixture_async_init(&fa) != 0) {
        fixture_destroy(&fa);
        for (i = 0; i < 8; i++)
            free(expected[i]);
        return;
    }
    root = parse_sp_xml(xml);
    CHECK(root != NULL);
    if (root) {
        memset(&sync_out, 0, sizeof sync_out);
        CHECK(mdg_roster_async_set(
                  fa.async, roster_conn_id(&fa.conn_alice_r1), fa.alice_r1,
                  root, &root->children[0], &sync_out, &submitted) == 0);
        CHECK(submitted == 1);
        CHECK(sync_out.count == 0);
        mdg_out_free(&sync_out);
        CHECK(fixture_async_wait_clear(&fa, 4000) == 1);
    }
    CHECK(fa.delivered_count == expected_count);
    for (i = 0; i < expected_count && i < fa.delivered_count; i++) {
        CHECK(expected[i] != NULL && fa.delivered_xml[i] != NULL);
        if (expected[i] && fa.delivered_xml[i])
            CHECK(strcmp(expected[i], fa.delivered_xml[i]) == 0);
    }
    if (fa.delivered_count >= 1) {
        CHECK(fa.delivered_conn[0] == &fa.conn_alice_r1);
    }
    if (fa.delivered_count >= 3) {
        CHECK((fa.delivered_conn[1] == &fa.conn_alice_r1 &&
               fa.delivered_conn[2] == &fa.conn_alice_r2) ||
              (fa.delivered_conn[2] == &fa.conn_alice_r1 &&
               fa.delivered_conn[1] == &fa.conn_alice_r2));
        CHECK(fa.delivered_conn[1] != &fa.conn_bob_r1);
        CHECK(fa.delivered_conn[1] != &fa.conn_carol_r1);
        CHECK(fa.delivered_conn[2] != &fa.conn_bob_r1);
        CHECK(fa.delivered_conn[2] != &fa.conn_carol_r1);
    }

    xmp_error_clear(&err);
    memset(&stored, 0, sizeof stored);
    CHECK(xmp_read_begin(fa.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_get(tx, "alice@example.test", "bob@example.test",
                             &stored, &found, &err) == XMP_OK);
        CHECK(found);
        if (found) {
            CHECK_STR(stored.jid, "bob@example.test");
            CHECK_STR(stored.name, "Bob");
            CHECK(stored.group_count == 2);
            if (stored.group_count == 2) {
                CHECK_STR(stored.groups[0], "Friends");
                CHECK_STR(stored.groups[1], "Work");
            }
            xmp_roster_item_free(&stored);
        }
        xmp_rollback(tx);
    }
    mdg_sp_free(root);
    for (i = 0; i < 8; i++)
        free(expected[i]);
    fixture_destroy(&fa);
}

static int seed_roster_item_direct(xmp_persistence *store, const char *owner,
                                   const char *contact, const char *name,
                                   const char *const *groups,
                                   size_t group_count)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    xmp_status st;

    memset(&stored, 0, sizeof stored);
    xmp_error_clear(&err);
    if (xmp_write_begin(store, &tx, &err) != XMP_OK || !tx)
        return -1;
    st = xmp_roster_set(tx, owner, contact, name, groups, group_count,
                        &stored, &err);
    if (st != XMP_OK) {
        xmp_rollback(tx);
        xmp_roster_item_free(&stored);
        return -1;
    }
    st = xmp_commit(tx, &err);
    xmp_roster_item_free(&stored);
    return st == XMP_OK ? 0 : -1;
}

static void test_async_roster_set_budget_rollback(void)
{
    fixture f;
    static char longname[1025];
    static char groupbufs[12][1025];
    const char *groups12[12];
    static char groups4bufs[4][1025];
    const char *groups4[4];
    char jid[64];
    char *xml;
    sp_node *root = NULL;
    mdg_out sync_out;
    parsed_action p;
    int submitted = -1;
    int i;
    int j;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items list;

    if (fixture_async_init(&f) != 0) {
        fixture_destroy(&f);
        return;
    }
    memset(longname, 'n', 1024);
    longname[1024] = '\0';
    for (j = 0; j < 12; j++) {
        memset(groupbufs[j], 'a' + j, 1024);
        groupbufs[j][1024] = '\0';
        groups12[j] = groupbufs[j];
    }

    /* Item over budget: exec returns resource-constraint, DB unchanged. */
    xml = build_item_set_xml("b1", "bob@example.test", longname, groups12,
                             12);
    CHECK(xml != NULL);
    if (xml) {
        root = parse_sp_xml(xml);
        CHECK(root != NULL);
        if (root) {
            memset(&sync_out, 0, sizeof sync_out);
            CHECK(mdg_roster_async_set(
                      f.async, roster_conn_id(&f.conn_alice_r1), f.alice_r1,
                      root, &root->children[0], &sync_out, &submitted) == 0);
            CHECK(submitted == 1);
            mdg_out_free(&sync_out);
            CHECK(fixture_async_wait_clear(&f, 4000) == 1);
            CHECK(f.delivered_count == 1);
            check_delivered_error(&f, 0, "wait", "resource-constraint", "b1",
                                  "alice@example.test",
                                  "alice@example.test/r1", 1);
            CHECK(f.delivered_conn[0] == &f.conn_alice_r1);
            mdg_sp_free(root);
            root = NULL;
        }
        free(xml);
    }

    /* Roster remains empty after the rejected item. */
    memset(&list, 0, sizeof list);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_list(tx, "alice@example.test", &list, &err) ==
              XMP_OK);
        CHECK(list.count == 0);
        xmp_roster_items_free(&list);
        xmp_rollback(tx);
    }

    /* Fill the roster under the query budget, then overflow it. */
    for (j = 0; j < 4; j++) {
        memset(groups4bufs[j], 'x', 1024);
        groups4bufs[j][0] = (char)('a' + j);
        groups4bufs[j][1024] = '\0';
        groups4[j] = groups4bufs[j];
    }
    for (i = 0; i < 6; i++) {
        snprintf(jid, sizeof jid, "u%d@example.test", i);
        CHECK(seed_roster_item_direct(f.store, "alice@example.test", jid,
                                      longname, groups4, 4) == 0);
    }
    fixture_clear_delivered(&f);
    xml = build_item_set_xml("over", "u6@example.test", longname, groups4, 4);
    CHECK(xml != NULL);
    if (xml) {
        root = parse_sp_xml(xml);
        CHECK(root != NULL);
        if (root) {
            memset(&sync_out, 0, sizeof sync_out);
            CHECK(mdg_roster_async_set(
                      f.async, roster_conn_id(&f.conn_alice_r1), f.alice_r1,
                      root, &root->children[0], &sync_out, &submitted) == 0);
            CHECK(submitted == 1);
            mdg_out_free(&sync_out);
            CHECK(fixture_async_wait_clear(&f, 4000) == 1);
            CHECK(f.delivered_count == 1);
            check_delivered_error(&f, 0, "wait", "resource-constraint",
                                  "over", "alice@example.test",
                                  "alice@example.test/r1", 1);
            mdg_sp_free(root);
            root = NULL;
        }
        free(xml);
    }
    memset(&list, 0, sizeof list);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_list(tx, "alice@example.test", &list, &err) ==
              XMP_OK);
        CHECK(list.count == 6);
        xmp_roster_items_free(&list);
        xmp_rollback(tx);
    }

    /* >64 distinct groups rejected synchronously before submit. */
    {
        char many_xml[8194];
        size_t off;

        off = (size_t)snprintf(many_xml, sizeof many_xml,
                               "<iq type='set' id='mg'>"
                               "<query xmlns='jabber:iq:roster'>"
                               "<item jid='bob@example.test'>");
        for (i = 0; i < 65; i++) {
            off += (size_t)snprintf(many_xml + off, sizeof many_xml - off,
                                    "<group>g%d</group>", i);
        }
        snprintf(many_xml + off, sizeof many_xml - off,
                 "</item></query></iq>");
        root = parse_sp_xml(many_xml);
        CHECK(root != NULL);
        if (root) {
            fixture_clear_delivered(&f);
            memset(&sync_out, 0, sizeof sync_out);
            CHECK(mdg_roster_async_set(
                      f.async, roster_conn_id(&f.conn_alice_r1), f.alice_r1,
                      root, &root->children[0], &sync_out, &submitted) == 0);
            CHECK(submitted == 0);
            CHECK(sync_out.count == 1);
            if (sync_out.count == 1) {
                CHECK(sync_out.items[0].conn == &f.conn_alice_r1);
                CHECK(parse_action(&sync_out.items[0], &p) == 0);
                if (p.tree)
                    check_error_fields(&p, "modify", "bad-request",
                                       "alice@example.test",
                                       "alice@example.test/r1", "mg", 1);
                parsed_action_free(&p);
            }
            mdg_out_free(&sync_out);
            CHECK(mdg_async_pending_count(f.async) == 0);
            CHECK(f.delivered_count == 0);
            mdg_sp_free(root);
        }
    }
    fixture_destroy(&f);
}

typedef struct {
    int free_calls;
} roster_async_track;

static void roster_async_track_free(void *op_ctx)
{
    roster_async_track *t = (roster_async_track *)op_ctx;

    if (t)
        t->free_calls++;
}

static void make_roster_key(mdg_async_key *key, const char *owner)
{
    memset(key, 0, sizeof *key);
    key->kind = MDG_ASYNC_KEY_ACCOUNT;
    key->len = (uint16_t)strlen(owner);
    memcpy(key->value, owner, (size_t)key->len + 1u);
}

static void test_async_roster_set_store_failure(void)
{
    fixture f;
    sp_node *root = NULL;
    mdg_async_key key;
    roster_async_track track;
    uint64_t token;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items list;

    if (fixture_async_init(&f) != 0) {
        fixture_destroy(&f);
        return;
    }
    root = parse_sp_xml(
        "<iq type='set' id='st1'>"
        "<query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test' name='Bob'/></query></iq>");
    CHECK(root != NULL);
    if (!root) {
        fixture_destroy(&f);
        return;
    }
    make_roster_key(&key, "alice@example.test");
    memset(&track, 0, sizeof track);
    token = mdg_async_test_add_pending(
        f.async, &mdg_async_desc_roster_set,
        roster_conn_id(&f.conn_alice_r1), 7, "alice@example.test",
        "alice@example.test/r1", root, &key, 1, &track,
        roster_async_track_free);
    CHECK(token != 0);
    mdg_async_test_complete(f.async, token, XMP_UNAVAILABLE, NULL, NULL, 0);
    CHECK(f.delivered_count == 1);
    check_delivered_error(&f, 0, "wait", "internal-server-error", "st1",
                          "alice@example.test", "alice@example.test/r1", 1);
    CHECK(f.delivered_conn[0] == &f.conn_alice_r1);
    CHECK(track.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    mdg_async_test_complete(f.async, token, XMP_UNAVAILABLE, NULL, NULL, 0);
    CHECK(f.delivered_count == 1);
    CHECK(track.free_calls == 1);

    memset(&list, 0, sizeof list);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_list(tx, "alice@example.test", &list, &err) ==
              XMP_OK);
        CHECK(list.count == 0);
        xmp_roster_items_free(&list);
        xmp_rollback(tx);
    }
    mdg_sp_free(root);
    fixture_destroy(&f);
}

static void test_async_roster_set_submit_failure(void)
{
    fixture f;
    sp_node *root = NULL;
    sp_node *get_root = NULL;
    mdg_out sync_out;
    parsed_action p;
    int submitted = -1;
    uint64_t token;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items list;

    if (fixture_async_init(&f) != 0) {
        fixture_destroy(&f);
        return;
    }
    get_root = parse_sp_xml(
        "<iq type='get' id='g1'>"
        "<query xmlns='jabber:iq:roster'/></iq>");
    root = parse_sp_xml(
        "<iq type='set' id='sf1'>"
        "<query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test' name='Bob'/></query></iq>");
    CHECK(get_root != NULL && root != NULL);
    if (!get_root || !root) {
        mdg_sp_free(get_root);
        mdg_sp_free(root);
        fixture_destroy(&f);
        return;
    }
    token = mdg_async_test_add_roster_pending(
        f.async, roster_conn_id(&f.conn_alice_r1), 7, "alice@example.test",
        "alice@example.test/r1", get_root);
    CHECK(token != 0);
    memset(&sync_out, 0, sizeof sync_out);
    CHECK(mdg_roster_async_set(
              f.async, roster_conn_id(&f.conn_alice_r1), f.alice_r1, root,
              &root->children[0], &sync_out, &submitted) == 0);
    CHECK(submitted == 0);
    CHECK(sync_out.count == 1);
    if (sync_out.count == 1) {
        CHECK(sync_out.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&sync_out.items[0], &p) == 0);
        if (p.tree)
            check_error_fields(&p, "wait", "internal-server-error",
                               "alice@example.test",
                               "alice@example.test/r1", "sf1", 1);
        parsed_action_free(&p);
    }
    mdg_out_free(&sync_out);
    CHECK(f.delivered_count == 0);
    memset(&list, 0, sizeof list);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_list(tx, "alice@example.test", &list, &err) ==
              XMP_OK);
        CHECK(list.count == 0);
        xmp_roster_items_free(&list);
        xmp_rollback(tx);
    }
    mdg_sp_free(get_root);
    mdg_sp_free(root);
    fixture_destroy(&f);
}

static void check_push_xml(const char *xml, const char *to,
                           const char *contact, const char *name,
                           const char *subscription, const char *ask,
                           const char *const *groups, size_t group_count)
{
    parsed_action p;

    memset(&p, 0, sizeof p);
    if (!xml || parse_xml_owned(xml, &p.tree) != 0 || !p.tree) {
        CHECK(0);
        return;
    }
    check_iq_common(p.tree, "set", "alice@example.test", to);
    CHECK(sg_attr_val(p.tree, "id") != NULL);
    CHECK(p.tree->child_count == 1);
    if (p.tree->child_count == 1) {
        const sg_node *q = &p.tree->children[0];

        CHECK_STR(q->ns, ROSTER_NS);
        CHECK_STR(q->local, "query");
        CHECK(q->child_count == 1);
        if (q->child_count == 1) {
            check_item(&q->children[0], contact, name, subscription, ask,
                       groups, group_count);
        }
    }
    parsed_action_free(&p);
}

static void test_async_roster_set_expired_and_detached(void)
{
    fixture f;
    sp_node *root = NULL;
    mdg_async_key key;
    roster_async_track track;
    uint64_t token;
    char jid[] = "bob@example.test";
    char name[] = "Bob";
    char *groups[2] = { "Friends", "Work" };
    const char *const_groups[2] = { "Friends", "Work" };
    xmp_roster_item item;
    unsigned char *payload;
    size_t payload_len = 0;

    if (fixture_async_init(&f) != 0) {
        fixture_destroy(&f);
        return;
    }
    root = parse_sp_xml(
        "<iq type='set' id='ex1'>"
        "<query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test' name='Bob'>"
        "<group>Work</group><group>Friends</group></item>"
        "</query></iq>");
    CHECK(root != NULL);
    if (!root) {
        fixture_destroy(&f);
        return;
    }
    memset(&item, 0, sizeof item);
    item.jid = jid;
    item.name = name;
    item.groups = groups;
    item.group_count = 2;
    item.subscription = XMP_ROSTER_TO;
    item.ask_subscribe = true;
    payload_len = mdg_async_roster_set_response_size(
        MDG_ROSTER_SET_OUTCOME_OK, 1, 1, &item);
    payload = (unsigned char *)malloc(payload_len ? payload_len : 1);
    CHECK(payload != NULL);
    if (!payload) {
        mdg_sp_free(root);
        fixture_destroy(&f);
        return;
    }
    CHECK(mdg_async_roster_set_response_pack(
              payload, payload_len, MDG_ROSTER_SET_OUTCOME_OK, 1, 1, &item,
              &payload_len) == 0);
    make_roster_key(&key, "alice@example.test");

    memset(&track, 0, sizeof track);
    mdg_async_test_set_timeout_ms(f.async, 5000);
    token = mdg_async_test_add_pending(
        f.async, &mdg_async_desc_roster_set,
        roster_conn_id(&f.conn_alice_r1), 11, "alice@example.test",
        "alice@example.test/r1", root, &key, 1, &track,
        roster_async_track_free);
    CHECK(token != 0);
    mdg_async_test_expire_pending(f.async);
    mdg_async_poll(f.async);
    CHECK(f.delivered_count == 1);
    check_delivered_error(&f, 0, "wait", "internal-server-error", "ex1",
                          "alice@example.test", "alice@example.test/r1", 1);
    CHECK(track.free_calls == 0);
    CHECK(mdg_async_pending_count(f.async) == 1);

    /* Late completion: no result/push to expired initiator, push to r2. */
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(f.delivered_count == 2);
    CHECK(f.delivered_conn[1] == &f.conn_alice_r2);
    check_push_xml(f.delivered_xml[1], "alice@example.test/r2",
                   "bob@example.test", "Bob", "to", "subscribe",
                   const_groups, 2);
    CHECK(track.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(f.delivered_count == 2);
    CHECK(track.free_calls == 1);

    /* Detached initiator: still pushes committed item to r2 only. */
    memset(&track, 0, sizeof track);
    token = mdg_async_test_add_pending(
        f.async, &mdg_async_desc_roster_set,
        roster_conn_id(&f.conn_alice_r1), 12, "alice@example.test",
        "alice@example.test/r1", root, &key, 1, &track,
        roster_async_track_free);
    CHECK(token != 0);
    mdg_async_conn_dropped(f.async, roster_conn_id(&f.conn_alice_r1));
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(f.delivered_count == 3);
    CHECK(f.delivered_conn[2] == &f.conn_alice_r2);
    check_push_xml(f.delivered_xml[2], "alice@example.test/r2",
                   "bob@example.test", "Bob", "to", "subscribe",
                   const_groups, 2);
    CHECK(track.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);

    free(payload);
    mdg_sp_free(root);
    fixture_destroy(&f);
}

static void test_async_roster_set_update_idempotent(void)
{
    fixture f;
    sp_node *root = NULL;
    mdg_out sync_out;
    int submitted = -1;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    xmp_roster_items list;
    bool found = false;
    const char *groups[2] = { "A", "B" };
    const char *xml =
        "<iq type='set' id='up1'>"
        "<query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test' name='New'>"
        "<group>B</group><group>A</group><group>B</group></item>"
        "</query></iq>";

    if (fixture_async_init(&f) != 0) {
        fixture_destroy(&f);
        return;
    }
    root = parse_sp_xml(xml);
    CHECK(root != NULL);
    if (root) {
        memset(&sync_out, 0, sizeof sync_out);
        CHECK(mdg_roster_async_set(
                  f.async, roster_conn_id(&f.conn_alice_r1), f.alice_r1,
                  root, &root->children[0], &sync_out, &submitted) == 0);
        CHECK(submitted == 1);
        mdg_out_free(&sync_out);
        CHECK(fixture_async_wait_clear(&f, 4000) == 1);
        CHECK(f.delivered_count == 3);
    }
    /* Preserve subscription/ask bits across the async update. */
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_set_state(tx, "alice@example.test",
                                   "bob@example.test", XMP_ROSTER_TO, true,
                                   &err) == XMP_OK);
        CHECK(xmp_commit(tx, &err) == XMP_OK);
    }
    fixture_clear_delivered(&f);
    if (root) {
        memset(&sync_out, 0, sizeof sync_out);
        submitted = -1;
        CHECK(mdg_roster_async_set(
                  f.async, roster_conn_id(&f.conn_alice_r1), f.alice_r1,
                  root, &root->children[0], &sync_out, &submitted) == 0);
        CHECK(submitted == 1);
        mdg_out_free(&sync_out);
        CHECK(fixture_async_wait_clear(&f, 4000) == 1);
        CHECK(f.delivered_count == 3);
    }
    fixture_clear_delivered(&f);
    if (root) {
        memset(&sync_out, 0, sizeof sync_out);
        submitted = -1;
        CHECK(mdg_roster_async_set(
                  f.async, roster_conn_id(&f.conn_alice_r1), f.alice_r1,
                  root, &root->children[0], &sync_out, &submitted) == 0);
        CHECK(submitted == 1);
        mdg_out_free(&sync_out);
        CHECK(fixture_async_wait_clear(&f, 4000) == 1);
        CHECK(f.delivered_count == 3);
    }
    xmp_error_clear(&err);
    memset(&stored, 0, sizeof stored);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        memset(&list, 0, sizeof list);
        CHECK(xmp_roster_list(tx, "alice@example.test", &list, &err) ==
              XMP_OK);
        CHECK(list.count == 1);
        xmp_roster_items_free(&list);
        CHECK(xmp_roster_get(tx, "alice@example.test", "bob@example.test",
                             &stored, &found, &err) == XMP_OK);
        CHECK(found);
        if (found) {
            CHECK_STR(stored.name, "New");
            CHECK(stored.subscription == XMP_ROSTER_TO);
            CHECK(stored.ask_subscribe);
            CHECK(stored.group_count == 2);
            if (stored.group_count == 2) {
                CHECK_STR(stored.groups[0], groups[0]);
                CHECK_STR(stored.groups[1], groups[1]);
            }
            xmp_roster_item_free(&stored);
        }
        xmp_rollback(tx);
    }
    mdg_sp_free(root);
    fixture_destroy(&f);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "mdg_roster: platform init failed\n");
        return 1;
    }
    test_empty_get();
    test_set_add_pushes();
    test_update_preserves_state();
    test_remove_and_missing();
    test_fallback_non_roster();
    test_validation_errors();
    test_remote_domain();
    test_budgets();
    test_measure_helpers();
    test_get_over_budget_oob();
    test_exported_push_and_result();
    test_invalid_args();
    test_arena_ownership_and_failure();
    test_async_roster_set_codec_roundtrip();
    test_async_roster_set_codec_corrupt();
    test_async_roster_set_commit_and_push();
    test_async_roster_set_budget_rollback();
    test_async_roster_set_store_failure();
    test_async_roster_set_submit_failure();
    test_async_roster_set_expired_and_detached();
    test_async_roster_set_update_idempotent();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_roster: all checks passed\n");
    return 0;
}
